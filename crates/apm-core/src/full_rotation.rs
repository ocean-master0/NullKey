//! Atomic `FullKeyRotation`: generates a brand-new `VaultDEK` + hybrid PQ keypairs, re-encrypts
//! every non-quarantined vault row and blind index inside one SQLite `BEGIN EXCLUSIVE` transaction,
//! re-seals the audit log + external anchor, bumps `pwd_wrap_epoch` & `dek_epoch`, and emits an
//! old-key-signed `KeyRotationCert`.

use std::time::{SystemTime, UNIX_EPOCH};

use apm_crypto::aead::domains::{
    AAD_PASSWORD_TOTP, CTX_CUSTOM_FIELDS, CTX_PASSWORD_HISTORY, CTX_PASSWORD_TOTP, CTX_VAULT_CARDS,
    CTX_VAULT_IDENTITY,
};
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::blind_index::compute_blind_index;
use apm_crypto::kdf::{
    Argon2ParamsConfig, derive_master_kek, hash_master_password_argon2id, verify_argon2_phc,
};
use apm_crypto::memlock::random_bytes;
use apm_crypto::pqc::{HybridKemKeypair, HybridSigningKeypair};
use apm_crypto::{PinnedSecret32, UnlockedVaultKeys};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::audit_log::{audit_mac_key, rekey_audit_log_on_conn, write_external_anchor};
use crate::db::Database;
use crate::error::{Result, VaultError};
use crate::sync_delta::{
    KeyRotationCert, VaultKeyEpochs, aad_v4_backup_code, aad_v4_custom_field, aad_v4_history,
    aad_v4_totp_secret, get_vault_key_epochs,
};

const CTX_WEBSITE: &[u8] = b"website";
const CTX_USERNAME: &[u8] = b"username";
const CTX_PASSWORD: &[u8] = b"password";
const CTX_NOTES: &[u8] = b"notes";
const AAD_WEBSITE: &[u8] = b"passwords:website:3";
const AAD_USERNAME: &[u8] = b"passwords:username:3";
const AAD_PASSWORD: &[u8] = b"passwords:password:3";
const AAD_NOTES: &[u8] = b"passwords:notes:3";

const CTX_NOTE_TITLE: &[u8] = b"note-title";
const CTX_NOTE_CONTENT: &[u8] = b"note-content";
const AAD_NOTE_TITLE: &[u8] = b"secure_notes:title:3";
const AAD_NOTE_CONTENT: &[u8] = b"secure_notes:content:3";

const CTX_BACKUP_CODE: &[u8] = b"backup-code";
const LEGACY_AAD_BACKUP_CODE: &[u8] = b"backup_codes:encrypted_code:3";
const CTX_TWOFA: &[u8] = b"twofa";
const LEGACY_AAD_TWOFA: &[u8] = b"settings:twofa_secret_key:3";

pub const SETTING_LAST_ROTATION_CERT: &str = "last_key_rotation_cert_v1";
pub const SETTING_FULL_REKEY_PENDING: &str = "full_dek_rekey_pending";

pub struct FullKeyRotationOutput {
    pub new_keys: UnlockedVaultKeys,
    pub cert: KeyRotationCert,
    pub epochs: VaultKeyEpochs,
    pub rekeyed_rows: usize,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn rewrap_field(
    cipher: &str,
    old_dek: &[u8; 32],
    new_dek: &[u8; 32],
    ctx: &[u8],
    old_aad: &[u8],
    new_aad: &[u8],
) -> Result<String> {
    if cipher.is_empty() {
        return Ok(String::new());
    }
    let pt = decrypt_v3_field_b64(cipher, old_dek, ctx, old_aad)?;
    Ok(encrypt_v3_field_b64(&pt, new_dek, ctx, new_aad)?)
}

#[allow(clippy::too_many_arguments)]
pub fn execute_full_key_rotation(
    db: &Database,
    current_keys: &UnlockedVaultKeys,
    current_password: &str,
    new_password: &str,
    pepper: &[u8],
    profile_id: &str,
    min_length: usize,
    min_strength: u8,
    use_mobile_kdf: bool,
) -> Result<FullKeyRotationOutput> {
    if new_password.chars().count() < min_length {
        return Err(VaultError::Validation(format!(
            "new master password must be at least {min_length} characters"
        )));
    }
    let strength = crate::password_utils::calculate_password_strength(new_password);
    if strength < min_strength {
        return Err(VaultError::Validation(format!(
            "new master password too weak ({strength}/100, min {min_strength})"
        )));
    }

    // Refuse colliding with Duress Password if present.
    if let Some(db_file) = db.db_file_path()?
        && let Some(data_dir) = db_file.parent()
    {
        let decoy_path = data_dir.join("decoy.db");
        if decoy_path.is_file() {
            let decoy_db = Database::open_readonly(&decoy_path)?;
            if let Some((d_hash, _)) = decoy_db.get_master_password_hash()? {
                let d_str = std::str::from_utf8(&d_hash)
                    .map_err(|_| VaultError::Authentication("invalid verifier".into()))?;
                if verify_argon2_phc(new_password, d_str) {
                    return Err(VaultError::Validation(
                        "New master password must not match the configured Duress Password.".into(),
                    ));
                }
            }
        }
    }

    let (stored_hash, _) = db
        .get_master_password_hash()?
        .ok_or_else(|| VaultError::Authentication("master verifier missing".into()))?;
    let hash_str = std::str::from_utf8(&stored_hash)
        .map_err(|_| VaultError::Authentication("invalid verifier".into()))?;
    if !verify_argon2_phc(current_password, hash_str) {
        return Err(VaultError::Authentication(
            "current master password is incorrect".into(),
        ));
    }

    let prev_epochs = get_vault_key_epochs(db)?;
    let new_epochs = VaultKeyEpochs {
        pwd_wrap_epoch: prev_epochs.pwd_wrap_epoch.saturating_add(1),
        dek_epoch: prev_epochs.dek_epoch.saturating_add(1),
    };

    let raw_new_dek = Zeroizing::new(random_bytes::<32>()?);
    let new_keys = UnlockedVaultKeys {
        vault_dek: PinnedSecret32::new(*raw_new_dek),
        kem_keypair: HybridKemKeypair::generate(),
        signing_keypair: HybridSigningKeypair::generate(),
    };
    let kdf_params = if use_mobile_kdf {
        Argon2ParamsConfig::new_mobile_random()?
    } else {
        Argon2ParamsConfig::new_random()?
    };
    let kdf_salt = kdf_params.decoded_salt()?;
    let new_kek = derive_master_kek(
        new_password,
        &kdf_salt,
        pepper,
        kdf_params.m_cost_kib,
        kdf_params.t_cost,
        kdf_params.p_cost,
    )?;
    let new_sealed = new_keys.seal_with_kek_epochs(
        &new_kek,
        &kdf_params,
        new_epochs.pwd_wrap_epoch,
        new_epochs.dek_epoch,
    )?;
    let new_phc = hash_master_password_argon2id(new_password)?;
    let cert = KeyRotationCert::sign(
        profile_id,
        prev_epochs.dek_epoch,
        new_epochs.dek_epoch,
        &current_keys.signing_keypair,
        new_keys.signing_keypair.verifying_key(),
        &new_keys.kem_keypair.public_key().mlkem1024_pk,
        new_keys.kem_keypair.public_key().x25519_pk,
        unix_now(),
    )?;
    let cert_json = serde_json::to_string(&cert)
        .map_err(|e| VaultError::Storage(format!("serialize KeyRotationCert: {e}")))?;

    let old_dek = &*current_keys.vault_dek;
    let new_dek = &*new_keys.vault_dek;
    let (rekeyed_rows, ext_head) = {
        let conn = db.lock_conn()?;
        conn.execute_batch("BEGIN EXCLUSIVE;")?;
        let tx_res = (|| -> Result<(usize, (i64, String))> {
            let count = rekey_all_tables(&conn, old_dek, new_dek)?;
            let head = rekey_audit_log_on_conn(&conn, old_dek, new_dek)?;
            Database::save_master_auth_on_conn(
                &conn,
                &B64.encode(new_phc.as_bytes()),
                &B64.encode(&kdf_salt),
            )?;
            Database::save_vault_keys_on_conn(&conn, &new_sealed)?;
            conn.execute(
                "INSERT INTO settings (key, value, updated_at)
                 VALUES (?1, ?2, CURRENT_TIMESTAMP)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
                params![SETTING_LAST_ROTATION_CERT, cert_json],
            )?;
            conn.execute(
                "INSERT INTO settings (key, value, updated_at)
                 VALUES (?1, 'false', CURRENT_TIMESTAMP)
                 ON CONFLICT(key) DO UPDATE SET value = 'false', updated_at = CURRENT_TIMESTAMP",
                [SETTING_FULL_REKEY_PENDING],
            )?;
            Ok((count, head))
        })();
        match tx_res {
            Ok(out) => {
                conn.execute_batch("COMMIT;")?;
                out
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    };

    if ext_head.0 > 0
        && let Ok(mac_key) = audit_mac_key(new_dek)
    {
        write_external_anchor(db, &mac_key, ext_head.0, &ext_head.1);
    }

    Ok(FullKeyRotationOutput {
        new_keys,
        cert,
        epochs: new_epochs,
        rekeyed_rows,
    })
}

fn rekey_all_tables(conn: &Connection, old_dek: &[u8; 32], new_dek: &[u8; 32]) -> Result<usize> {
    let mut total = 0usize;

    // 1. `passwords`
    {
        let mut stmt = conn.prepare(
            "SELECT id, website, username, password, COALESCE(notes, ''), totp_secret, crypto_version, deleted_at_hlc
             FROM passwords",
        )?;
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, enc_site, enc_user, enc_pwd, enc_notes, enc_totp, cv, deleted_at) in rows {
            if cv == 0 {
                continue;
            }
            let site_pt = decrypt_v3_field_b64(&enc_site, old_dek, CTX_WEBSITE, AAD_WEBSITE)?;
            let new_site = encrypt_v3_field_b64(&site_pt, new_dek, CTX_WEBSITE, AAD_WEBSITE)?;
            let new_user = rewrap_field(
                &enc_user,
                old_dek,
                new_dek,
                CTX_USERNAME,
                AAD_USERNAME,
                AAD_USERNAME,
            )?;
            let new_pwd = rewrap_field(
                &enc_pwd,
                old_dek,
                new_dek,
                CTX_PASSWORD,
                AAD_PASSWORD,
                AAD_PASSWORD,
            )?;
            let new_notes = rewrap_field(
                &enc_notes, old_dek, new_dek, CTX_NOTES, AAD_NOTES, AAD_NOTES,
            )?;
            let new_totp = match enc_totp {
                Some(t) if !t.is_empty() => Some(rewrap_field(
                    &t,
                    old_dek,
                    new_dek,
                    CTX_PASSWORD_TOTP,
                    AAD_PASSWORD_TOTP,
                    AAD_PASSWORD_TOTP,
                )?),
                other => other,
            };
            let new_blind = if deleted_at.is_none() {
                Some(compute_blind_index(new_dek, CTX_WEBSITE, &site_pt)?)
            } else {
                None
            };
            conn.execute(
                "UPDATE passwords
                 SET website=?1, website_blind_idx=?2, username=?3, password=?4, notes=?5, totp_secret=?6
                 WHERE id=?7",
                params![new_site, new_blind, new_user, new_pwd, new_notes, new_totp, id],
            )?;
            total += 1;
        }
    }

    // 2. `secure_notes`
    {
        let mut stmt = conn.prepare(
            "SELECT id, title, content, crypto_version, deleted_at_hlc FROM secure_notes",
        )?;
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, enc_title, enc_content, cv, deleted_at) in rows {
            if cv == 0 {
                continue;
            }
            let title_pt =
                decrypt_v3_field_b64(&enc_title, old_dek, CTX_NOTE_TITLE, AAD_NOTE_TITLE)?;
            let new_title =
                encrypt_v3_field_b64(&title_pt, new_dek, CTX_NOTE_TITLE, AAD_NOTE_TITLE)?;
            let new_content = rewrap_field(
                &enc_content,
                old_dek,
                new_dek,
                CTX_NOTE_CONTENT,
                AAD_NOTE_CONTENT,
                AAD_NOTE_CONTENT,
            )?;
            let new_blind = if deleted_at.is_none() {
                Some(compute_blind_index(new_dek, CTX_NOTE_TITLE, &title_pt)?)
            } else {
                None
            };
            conn.execute(
                "UPDATE secure_notes SET title=?1, title_blind_idx=?2, content=?3 WHERE id=?4",
                params![new_title, new_blind, new_content, id],
            )?;
            total += 1;
        }
    }

    // 3. `vault_cards`
    {
        let mut stmt = conn.prepare(
            "SELECT id, enc_title, enc_brand, enc_last4, enc_cardholder, enc_number,
                    enc_exp_month, enc_exp_year, enc_cvv, enc_pin, enc_notes, crypto_version, deleted_at_hlc
             FROM vault_cards",
        )?;
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, Option<String>>(12)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, et, eb, el4, ech, en, em, ey, ecvv, epin, enotes, cv, deleted_at) in rows {
            if cv == 0 {
                continue;
            }
            let aad = |col: &str| format!("vault_cards:{col}:{id}:3").into_bytes();
            let title_pt = decrypt_v3_field_b64(&et, old_dek, CTX_VAULT_CARDS, &aad("title"))?;
            let nt = encrypt_v3_field_b64(&title_pt, new_dek, CTX_VAULT_CARDS, &aad("title"))?;
            let nb = rewrap_field(
                &eb,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("brand"),
                &aad("brand"),
            )?;
            let nl4 = rewrap_field(
                &el4,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("last4"),
                &aad("last4"),
            )?;
            let nch = rewrap_field(
                &ech,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("cardholder"),
                &aad("cardholder"),
            )?;
            let nn = rewrap_field(
                &en,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("number"),
                &aad("number"),
            )?;
            let nm = rewrap_field(
                &em,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("exp_month"),
                &aad("exp_month"),
            )?;
            let ny = rewrap_field(
                &ey,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("exp_year"),
                &aad("exp_year"),
            )?;
            let ncvv = rewrap_field(
                &ecvv,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("cvv"),
                &aad("cvv"),
            )?;
            let npin = rewrap_field(
                &epin,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("pin"),
                &aad("pin"),
            )?;
            let nnotes = rewrap_field(
                &enotes,
                old_dek,
                new_dek,
                CTX_VAULT_CARDS,
                &aad("notes"),
                &aad("notes"),
            )?;
            let new_blind = if deleted_at.is_none() {
                Some(compute_blind_index(new_dek, CTX_VAULT_CARDS, &title_pt)?)
            } else {
                None
            };
            conn.execute(
                "UPDATE vault_cards SET
                    enc_title=?1, title_blind_idx=?2, enc_brand=?3, enc_last4=?4, enc_cardholder=?5,
                    enc_number=?6, enc_exp_month=?7, enc_exp_year=?8, enc_cvv=?9, enc_pin=?10, enc_notes=?11
                 WHERE id=?12",
                params![nt, new_blind, nb, nl4, nch, nn, nm, ny, ncvv, npin, nnotes, id],
            )?;
            total += 1;
        }
    }

    // 4. `vault_identities`
    {
        let mut stmt = conn.prepare(
            "SELECT id, enc_title, enc_subtitle, enc_payload_json, crypto_version, deleted_at_hlc
             FROM vault_identities",
        )?;
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, et, es, ep, cv, deleted_at) in rows {
            if cv == 0 {
                continue;
            }
            let aad = |col: &str| format!("vault_identities:{col}:{id}:3").into_bytes();
            let title_pt = decrypt_v3_field_b64(&et, old_dek, CTX_VAULT_IDENTITY, &aad("title"))?;
            let nt = encrypt_v3_field_b64(&title_pt, new_dek, CTX_VAULT_IDENTITY, &aad("title"))?;
            let ns = rewrap_field(
                &es,
                old_dek,
                new_dek,
                CTX_VAULT_IDENTITY,
                &aad("subtitle"),
                &aad("subtitle"),
            )?;
            let np = rewrap_field(
                &ep,
                old_dek,
                new_dek,
                CTX_VAULT_IDENTITY,
                &aad("payload_json"),
                &aad("payload_json"),
            )?;
            let new_blind = if deleted_at.is_none() {
                Some(compute_blind_index(new_dek, CTX_VAULT_IDENTITY, &title_pt)?)
            } else {
                None
            };
            conn.execute(
                "UPDATE vault_identities SET enc_title=?1, title_blind_idx=?2, enc_subtitle=?3, enc_payload_json=?4 WHERE id=?5",
                params![nt, new_blind, ns, np, id],
            )?;
            total += 1;
        }
    }

    // 5. `password_history` (re-key & normalize to AAD v4)
    {
        let mut stmt = conn.prepare(
            "SELECT id, sync_uuid, password_id, password_sync_uuid, seq, encrypted_password, crypto_version
             FROM password_history",
        )?;
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, sync_uuid, pid, p_uuid, seq, enc, cv) in rows {
            if cv == 0 {
                continue;
            }
            let new_aad = aad_v4_history(&p_uuid, &sync_uuid);
            let old_aad_v3 = format!("pwd_history:{pid}:{seq}").into_bytes();
            let pt = decrypt_v3_field_b64(&enc, old_dek, CTX_PASSWORD_HISTORY, &new_aad).or_else(
                |_| decrypt_v3_field_b64(&enc, old_dek, CTX_PASSWORD_HISTORY, &old_aad_v3),
            )?;
            let new_enc = encrypt_v3_field_b64(&pt, new_dek, CTX_PASSWORD_HISTORY, &new_aad)?;
            conn.execute(
                "UPDATE password_history SET encrypted_password=?1, crypto_version=4 WHERE id=?2",
                params![new_enc, id],
            )?;
            total += 1;
        }
    }

    // 6. `entry_custom_fields` (re-key & normalize to AAD v4)
    {
        let mut stmt = conn.prepare(
            "SELECT id, parent_kind, parent_id, parent_sync_uuid, enc_label, enc_value, crypto_version
             FROM entry_custom_fields",
        )?;
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, pkind, pid, p_uuid, el, ev, cv) in rows {
            if cv == 0 {
                continue;
            }
            let new_l_aad = aad_v4_custom_field(&pkind, &p_uuid, &id, "label");
            let new_v_aad = aad_v4_custom_field(&pkind, &p_uuid, &id, "value");
            let old_l_v3 = format!("custom_fields:{pkind}:{pid}:label:3").into_bytes();
            let old_v_v3 = format!("custom_fields:{pkind}:{pid}:value:3").into_bytes();
            let pl = decrypt_v3_field_b64(&el, old_dek, CTX_CUSTOM_FIELDS, &new_l_aad)
                .or_else(|_| decrypt_v3_field_b64(&el, old_dek, CTX_CUSTOM_FIELDS, &old_l_v3))?;
            let pv = decrypt_v3_field_b64(&ev, old_dek, CTX_CUSTOM_FIELDS, &new_v_aad)
                .or_else(|_| decrypt_v3_field_b64(&ev, old_dek, CTX_CUSTOM_FIELDS, &old_v_v3))?;
            let nl = encrypt_v3_field_b64(&pl, new_dek, CTX_CUSTOM_FIELDS, &new_l_aad)?;
            let nv = encrypt_v3_field_b64(&pv, new_dek, CTX_CUSTOM_FIELDS, &new_v_aad)?;
            conn.execute(
                "UPDATE entry_custom_fields SET enc_label=?1, enc_value=?2, crypto_version=4 WHERE id=?3",
                params![nl, nv, id],
            )?;
            total += 1;
        }
    }

    // 7. `backup_codes` (re-key & normalize to AAD v4)
    {
        let mut stmt =
            conn.prepare("SELECT id, sync_uuid, encrypted_code, crypto_version FROM backup_codes")?;
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, sync_uuid, enc, cv) in rows {
            if cv == 0 {
                continue;
            }
            let new_aad = aad_v4_backup_code(&sync_uuid);
            let pt =
                decrypt_v3_field_b64(&enc, old_dek, CTX_BACKUP_CODE, &new_aad).or_else(|_| {
                    decrypt_v3_field_b64(&enc, old_dek, CTX_BACKUP_CODE, LEGACY_AAD_BACKUP_CODE)
                })?;
            let new_enc = encrypt_v3_field_b64(&pt, new_dek, CTX_BACKUP_CODE, &new_aad)?;
            conn.execute(
                "UPDATE backup_codes SET encrypted_code=?1, crypto_version=4 WHERE id=?2",
                params![new_enc, id],
            )?;
            total += 1;
        }
    }

    // 8. `login_2fa_state` + legacy `settings["twofa_secret_key"]`
    let twofa_row: Option<(Option<String>, i64)> = conn
        .query_row(
            "SELECT totp_secret_enc, totp_epoch FROM login_2fa_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((Some(enc), epoch)) = twofa_row
        && !enc.is_empty()
    {
        let aad = aad_v4_totp_secret(epoch.max(0) as u64);
        let pt = decrypt_v3_field_b64(&enc, old_dek, CTX_TWOFA, &aad)
            .or_else(|_| decrypt_v3_field_b64(&enc, old_dek, CTX_TWOFA, LEGACY_AAD_TWOFA))?;
        let new_enc = encrypt_v3_field_b64(&pt, new_dek, CTX_TWOFA, &aad)?;
        conn.execute(
            "UPDATE login_2fa_state SET totp_secret_enc=?1 WHERE id=1",
            [new_enc],
        )?;
        total += 1;
    }

    let legacy_2fa: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = 'twofa_secret_key'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(raw_json) = legacy_2fa
        && let Ok(enc) = serde_json::from_str::<String>(&raw_json)
        && !enc.is_empty()
    {
        let new_enc = rewrap_field(
            &enc,
            old_dek,
            new_dek,
            CTX_TWOFA,
            LEGACY_AAD_TWOFA,
            LEGACY_AAD_TWOFA,
        )?;
        let out_json = serde_json::to_string(&new_enc)
            .map_err(|e| VaultError::Storage(format!("serialize rekeyed 2fa secret: {e}")))?;
        conn.execute(
            "UPDATE settings SET value=?1, updated_at=CURRENT_TIMESTAMP WHERE key='twofa_secret_key'",
            [out_json],
        )?;
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_log::{append_sealed_audit_event, seal_pending_and_verify};
    use crate::auth::VaultSession;
    use crate::config::{AppConfig, PathConfig, SecurityConfig};
    use crate::notes::save_note;
    use crate::passwords::{get_decrypted_password, save_password};
    use crate::sync_delta::migrate_db_to_v3_sync_schema;
    use tempfile::TempDir;

    #[test]
    fn full_key_rotation_rekeys_rows_audit_chain_epochs_and_emits_valid_cert() {
        let dir = TempDir::new().unwrap();
        let cfg = AppConfig {
            security: SecurityConfig::default(),
            paths: PathConfig::from_base(dir.path()),
        };
        cfg.paths.ensure_dirs().unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "Old#Str0ngPass!99").unwrap();
        migrate_db_to_v3_sync_schema(&sess.db, sess.dek(), "dev1").unwrap();
        let pid = save_password(
            &sess.db,
            sess.dek(),
            "github.com",
            "alice",
            "OldEntry#1",
            "note",
            false,
        )
        .unwrap();
        save_note(&sess.db, sess.dek(), "Secret Note", "body", false).unwrap();
        append_sealed_audit_event(&sess.db, sess.dek(), "USER_EDIT", "info", "saved entry")
            .unwrap();

        let old_vk = sess.keys().signing_keypair.verifying_key().clone();
        let old_dek = *sess.dek();
        let out = execute_full_key_rotation(
            &sess.db,
            sess.keys(),
            "Old#Str0ngPass!99",
            "New#Str0ngPass!88",
            sess.pepper(),
            "default",
            8,
            40,
            true,
        )
        .unwrap();

        assert_ne!(*out.new_keys.vault_dek, old_dek);
        assert_eq!(out.epochs.pwd_wrap_epoch, 2);
        assert_eq!(out.epochs.dek_epoch, 2);
        assert!(out.rekeyed_rows >= 2);
        assert!(out.cert.verify_chained_from(&old_vk).is_ok());

        // Old DEK cannot decrypt rotated entry; new DEK decrypts cleanly!
        assert!(get_decrypted_password(&sess.db, &old_dek, pid).is_err());
        let p = get_decrypted_password(&sess.db, &out.new_keys.vault_dek, pid).unwrap();
        assert_eq!(p.password.as_str(), "OldEntry#1");

        // Audit chain + external anchor stay valid under new DEK!
        let rep = seal_pending_and_verify(&sess.db, &out.new_keys.vault_dek).unwrap();
        assert!(!rep.tamper_detected);
        drop(sess);

        // Cold re-unlock succeeds with new Master Password and persisted epoch=2!
        let reopened = VaultSession::unlock(&cfg, "New#Str0ngPass!88").unwrap();
        let keys = reopened.db.get_vault_keys().unwrap().unwrap();
        assert_eq!(keys.dek_epoch, 2);
        assert_eq!(keys.pwd_wrap_epoch, 2);
    }
}
