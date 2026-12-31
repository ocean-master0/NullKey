use std::collections::HashSet;
use std::path::PathBuf;

use apm_crypto::UnlockedVaultKeys;
use apm_crypto::aead::encrypt_v3_field_b64;
use apm_crypto::blind_index::compute_blind_index;
use apm_crypto::kdf::{derive_v1_pbkdf2_key, hash_master_password_argon2id};
use apm_crypto::legacy::{
    V1FieldValue, decrypt_v1_field_from_storage, decrypt_v1_note_content_from_storage,
    decrypt_v1_password_from_storage, verify_v1_master_password,
};
use apm_crypto::memlock::random_bytes;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::db::{Database, MAX_SUPPORTED_SCHEMA_VERSION};
use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationReport {
    pub backup_path: PathBuf,
    pub passwords_migrated: usize,
    pub notes_migrated: usize,
    pub backup_codes_migrated: usize,
    pub twofa_migrated: bool,
    pub quarantined_entries: usize,
}

fn load_v1_salt(db: &Database, cfg: &AppConfig, auth_salt: &[u8]) -> Result<Vec<u8>> {
    if !auth_salt.is_empty() {
        return Ok(auth_salt.to_vec());
    }
    if let Some(hex_salt) = db.get_setting::<String>("salt")?
        && let Ok(bytes) = hex::decode(hex_salt.trim())
        && !bytes.is_empty()
    {
        return Ok(bytes);
    }
    let salt_file = cfg.paths.salt_file();
    if salt_file.exists() {
        let bytes = std::fs::read(&salt_file)
            .map_err(|e| VaultError::Migration(format!("failed reading V1 salt.bin: {e}")))?;
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }
    Err(VaultError::Migration(
        "cannot locate V1 salt in master_auth, settings, or salt.bin".into(),
    ))
}

fn extract_field(val: V1FieldValue) -> String {
    match val {
        V1FieldValue::Plaintext(s) | V1FieldValue::WasPlaintext(s) => s,
    }
}

/// Compute a collision-free blind index within a single migration batch (BUG-010)
/// so V1 rows differing only in whitespace/case (e.g. "GitHub" and "github ") never
/// violate `UNIQUE` indexes while still preserving original plaintext titles/websites.
fn unique_blind_index(
    dek: &[u8; 32],
    context: &[u8],
    base_value: &str,
    row_id: i64,
    seen: &mut HashSet<String>,
) -> Result<String> {
    let mut candidate = compute_blind_index(dek, context, base_value)?;
    if seen.insert(candidate.clone()) {
        return Ok(candidate);
    }
    for suffix_idx in 0usize..100 {
        let tagged = if suffix_idx == 0 {
            format!("{base_value} (#{row_id})")
        } else {
            format!("{base_value} (#{row_id}-{suffix_idx})")
        };
        candidate = compute_blind_index(dek, context, &tagged)?;
        if seen.insert(candidate.clone()) {
            return Ok(candidate);
        }
    }
    Err(VaultError::Migration(
        "exceeded unique blind-index disambiguation retries".into(),
    ))
}

/// Upgrade an existing Python V1 SQLite vault (`user_version <= 1`) atomically to V2 PQC format.
pub fn migrate_v1_database_if_needed(
    db: &Database,
    cfg: &AppConfig,
    master_password: &str,
    pepper: &[u8],
) -> Result<MigrationReport> {
    let schema_ver = db.schema_version()?;
    if schema_ver > MAX_SUPPORTED_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedSchemaVersion {
            found: schema_ver,
            max_supported: MAX_SUPPORTED_SCHEMA_VERSION,
        });
    }
    if schema_ver >= 2 && db.get_vault_keys()?.is_some() {
        return Err(VaultError::Migration(
            "database is already migrated to schema v2".into(),
        ));
    }

    // 1. Verify V1 master password BEFORE making any schema/file mutations.
    let (stored_hash, auth_salt) = db
        .get_master_password_hash()?
        .ok_or_else(|| VaultError::Authentication("V1 vault has no master_auth entry".into()))?;
    let v1_salt = load_v1_salt(db, cfg, &auth_salt)?;
    let valid = verify_v1_master_password(
        master_password,
        &stored_hash,
        &v1_salt,
        cfg.security.pbkdf2_iterations,
    )?;
    if !valid {
        return Err(VaultError::Authentication(
            "incorrect master password for V1 vault migration".into(),
        ));
    }

    // 2. Create pre-migration rollback snapshot via SQLite Online Backup API.
    let ts = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let backup_path = cfg
        .paths
        .backups_dir()
        .join(format!("passwords.db.pre_pqc_migration.{ts}.bak"));
    let pre_stats = db.create_vault_backup(&backup_path)?;

    // 3. Derive V1 keys and new V2 Two-Tier PQC keyring.
    let v1_master_key = derive_v1_pbkdf2_key(
        master_password,
        &v1_salt,
        cfg.security.pbkdf2_iterations,
        b"vault",
    )?;
    let v1_2fa_key = derive_v1_pbkdf2_key(
        master_password,
        &v1_salt,
        cfg.security.pbkdf2_iterations,
        b"2fa",
    )?;

    let (v2_keys, sealed_keyring) = UnlockedVaultKeys::generate_new(master_password, pepper)?;
    let new_phc = hash_master_password_argon2id(master_password)?;
    let new_auth_salt = random_bytes::<32>()?;

    // 4. Perform DDL + record re-encryption inside ONE atomic SQLite transaction (BUG-011).
    let mut passwords_migrated = 0usize;
    let mut notes_migrated = 0usize;
    let mut backup_codes_migrated = 0usize;
    let mut twofa_migrated = false;
    let mut quarantined_entries = 0usize;
    let mut seen_site_blind_idxs = HashSet::new();
    let mut seen_note_blind_idxs = HashSet::new();

    {
        let mut conn = db.lock_conn()?;
        let tx = conn.transaction()?;
        Database::ensure_v2_columns_on_conn(&tx)?;

        // --- Passwords ---
        let pwd_rows: Vec<(i64, String, String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, website, username, password, COALESCE(notes, '') FROM passwords ORDER BY id ASC",
            )?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            mapped.collect::<std::result::Result<Vec<_>, _>>()?
        };

        for (id, raw_site, raw_user, raw_pwd, raw_notes) in pwd_rows {
            let site_res = decrypt_v1_field_from_storage(&raw_site, &v1_master_key, b"website");
            let user_res = decrypt_v1_field_from_storage(&raw_user, &v1_master_key, b"username");
            let notes_res = decrypt_v1_field_from_storage(&raw_notes, &v1_master_key, b"notes");
            let pwd_res = decrypt_v1_password_from_storage(&raw_pwd, &v1_master_key);

            match (site_res, user_res, pwd_res, notes_res) {
                (Ok(site_v), Ok(user_v), Ok(pwd_pt), Ok(notes_v)) => {
                    let site = extract_field(site_v);
                    let user = extract_field(user_v);
                    let notes = extract_field(notes_v);

                    let blind_idx = unique_blind_index(
                        &v2_keys.vault_dek,
                        b"website",
                        &site,
                        id,
                        &mut seen_site_blind_idxs,
                    )?;
                    let enc_site = encrypt_v3_field_b64(
                        &site,
                        &v2_keys.vault_dek,
                        b"website",
                        b"passwords:website:3",
                    )?;
                    let enc_user = encrypt_v3_field_b64(
                        &user,
                        &v2_keys.vault_dek,
                        b"username",
                        b"passwords:username:3",
                    )?;
                    let enc_pwd = encrypt_v3_field_b64(
                        &pwd_pt,
                        &v2_keys.vault_dek,
                        b"password",
                        b"passwords:password:3",
                    )?;
                    let enc_notes = encrypt_v3_field_b64(
                        &notes,
                        &v2_keys.vault_dek,
                        b"notes",
                        b"passwords:notes:3",
                    )?;

                    tx.execute(
                        "UPDATE passwords
                         SET website = ?1, website_blind_idx = ?2, username = ?3, password = ?4,
                             notes = ?5, crypto_version = 3, password_updated_at = COALESCE(password_updated_at, updated_at)
                         WHERE id = ?6",
                        params![enc_site, blind_idx, enc_user, enc_pwd, enc_notes, id],
                    )?;
                    passwords_migrated += 1;
                }
                (site_res_q, user_res_q, _, notes_res_q) => {
                    // Preserve decryptable metadata and substitute readable V3 placeholders for
                    // undecryptable metadata columns so repaired/quarantined rows never retain raw V1 blobs (BUG-032).
                    let site = site_res_q
                        .map(extract_field)
                        .unwrap_or_else(|_| format!("<Unavailable #{id}>"));
                    let user = user_res_q
                        .map(extract_field)
                        .unwrap_or_else(|_| "<Unavailable>".into());
                    let notes = notes_res_q.map(extract_field).unwrap_or_default();
                    let blind_idx = unique_blind_index(
                        &v2_keys.vault_dek,
                        b"website",
                        &site,
                        id,
                        &mut seen_site_blind_idxs,
                    )?;
                    let enc_site = encrypt_v3_field_b64(
                        &site,
                        &v2_keys.vault_dek,
                        b"website",
                        b"passwords:website:3",
                    )?;
                    let enc_user = encrypt_v3_field_b64(
                        &user,
                        &v2_keys.vault_dek,
                        b"username",
                        b"passwords:username:3",
                    )?;
                    let enc_notes = encrypt_v3_field_b64(
                        &notes,
                        &v2_keys.vault_dek,
                        b"notes",
                        b"passwords:notes:3",
                    )?;

                    tx.execute(
                        "UPDATE passwords
                         SET website = ?1, website_blind_idx = ?2, username = ?3, notes = ?4, crypto_version = 0
                         WHERE id = ?5",
                        params![enc_site, blind_idx, enc_user, enc_notes, id],
                    )?;
                    quarantined_entries += 1;
                }
            }
        }

        // --- Secure Notes ---
        let note_rows: Vec<(i64, String, String)> = {
            let mut stmt =
                tx.prepare("SELECT id, title, content FROM secure_notes ORDER BY id ASC")?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            mapped.collect::<std::result::Result<Vec<_>, _>>()?
        };

        for (id, raw_title, raw_content) in note_rows {
            let title_res =
                decrypt_v1_field_from_storage(&raw_title, &v1_master_key, b"note-title");
            let content_res = decrypt_v1_note_content_from_storage(&raw_content, &v1_master_key);

            match (title_res, content_res) {
                (Ok(title_v), Ok(content_v)) => {
                    let title = extract_field(title_v);
                    let content = extract_field(content_v);
                    let blind_idx = unique_blind_index(
                        &v2_keys.vault_dek,
                        b"note-title",
                        &title,
                        id,
                        &mut seen_note_blind_idxs,
                    )?;
                    let enc_title = encrypt_v3_field_b64(
                        &title,
                        &v2_keys.vault_dek,
                        b"note-title",
                        b"secure_notes:title:3",
                    )?;
                    let enc_content = if content.is_empty() {
                        String::new()
                    } else {
                        encrypt_v3_field_b64(
                            &content,
                            &v2_keys.vault_dek,
                            b"note-content",
                            b"secure_notes:content:3",
                        )?
                    };
                    tx.execute(
                        "UPDATE secure_notes
                         SET title = ?1, title_blind_idx = ?2, content = ?3, crypto_version = 3
                         WHERE id = ?4",
                        params![enc_title, blind_idx, enc_content, id],
                    )?;
                    notes_migrated += 1;
                }
                (title_res_q, content_res_q) => {
                    let title = title_res_q
                        .map(extract_field)
                        .unwrap_or_else(|_| format!("<Unavailable Note #{id}>"));
                    let blind_idx = unique_blind_index(
                        &v2_keys.vault_dek,
                        b"note-title",
                        &title,
                        id,
                        &mut seen_note_blind_idxs,
                    )?;
                    let enc_title = encrypt_v3_field_b64(
                        &title,
                        &v2_keys.vault_dek,
                        b"note-title",
                        b"secure_notes:title:3",
                    )?;
                    let enc_content = match content_res_q {
                        Ok(c) => {
                            let content = extract_field(c);
                            if content.is_empty() {
                                String::new()
                            } else {
                                encrypt_v3_field_b64(
                                    &content,
                                    &v2_keys.vault_dek,
                                    b"note-content",
                                    b"secure_notes:content:3",
                                )?
                            }
                        }
                        Err(_) => String::new(),
                    };
                    tx.execute(
                        "UPDATE secure_notes
                         SET title = ?1, title_blind_idx = ?2, content = ?3, crypto_version = 0
                         WHERE id = ?4",
                        params![enc_title, blind_idx, enc_content, id],
                    )?;
                    quarantined_entries += 1;
                }
            }
        }

        // --- Backup Codes ---
        let code_rows: Vec<(i64, String)> = {
            let mut stmt =
                tx.prepare("SELECT id, encrypted_code FROM backup_codes ORDER BY id ASC")?;
            let mapped =
                stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            mapped.collect::<std::result::Result<Vec<_>, _>>()?
        };

        for (id, raw_code) in code_rows {
            if let Ok(plain_code) = decrypt_v1_password_from_storage(&raw_code, &v1_master_key) {
                let enc_code = encrypt_v3_field_b64(
                    &plain_code,
                    &v2_keys.vault_dek,
                    b"backup-code",
                    b"backup_codes:encrypted_code:3",
                )?;
                tx.execute(
                    "UPDATE backup_codes SET encrypted_code = ?1, crypto_version = 3 WHERE id = ?2",
                    params![enc_code, id],
                )?;
                backup_codes_migrated += 1;
            } else {
                tx.execute(
                    "UPDATE backup_codes SET crypto_version = 0 WHERE id = ?1",
                    [id],
                )?;
                quarantined_entries += 1;
            }
        }

        // --- 2FA Secret Setting ---
        let twofa_raw_json: Option<String> = tx
            .query_row(
                "SELECT value FROM settings WHERE key = 'twofa_secret_key'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(json_val) = twofa_raw_json
            && let Ok(Some(secret_str)) = serde_json::from_str::<Option<String>>(&json_val)
            && !secret_str.is_empty()
        {
            match if looks_like_base32(&secret_str) {
                Ok(Zeroizing::new(secret_str))
            } else {
                decrypt_v1_password_from_storage(&secret_str, &v1_2fa_key)
            } {
                Ok(plain_secret) => {
                    let v3_secret = encrypt_v3_field_b64(
                        &plain_secret,
                        &v2_keys.vault_dek,
                        b"twofa",
                        b"settings:twofa_secret_key:3",
                    )?;
                    let new_json = serde_json::to_string(&v3_secret)
                        .map_err(|e| VaultError::Migration(e.to_string()))?;
                    tx.execute(
                        "UPDATE settings SET value = ?1, updated_at = CURRENT_TIMESTAMP WHERE key = 'twofa_secret_key'",
                        [new_json],
                    )?;
                    twofa_migrated = true;
                }
                Err(_) => {
                    crate::logging::log_security_event(
                        "V1 2FA Secret Quarantined During Migration",
                        &[("reason", "v1_2fa_decryption_failed")],
                    );
                    tx.execute("DELETE FROM settings WHERE key = 'twofa_secret_key'", [])?;
                    // Reset `twofa_enabled` so deleting an unreadable V1 seed never causes permanent lockout (`BUG-036`).
                    tx.execute(
                        "INSERT INTO settings (key, value, updated_at)
                         VALUES ('twofa_enabled', 'false', CURRENT_TIMESTAMP)
                         ON CONFLICT(key) DO UPDATE SET value = 'false', updated_at = CURRENT_TIMESTAMP",
                        [],
                    )?;
                    quarantined_entries += 1;
                }
            }
        }

        // --- Save new master_auth, vault_keys & schema version ---
        Database::save_master_auth_on_conn(
            &tx,
            &STANDARD.encode(new_phc.as_bytes()),
            &STANDARD.encode(new_auth_salt),
        )?;
        Database::save_vault_keys_on_conn(&tx, &sealed_keyring)?;
        tx.execute_batch("PRAGMA user_version = 2;")?;
        tx.commit()?;
    }

    // 6. Post-migration row-count integrity verification.
    let post_stats = Database::validate_vault_backup(db.db_path())?;
    if post_stats.passwords != pre_stats.passwords
        || post_stats.notes != pre_stats.notes
        || post_stats.backup_codes != pre_stats.backup_codes
    {
        return Err(VaultError::Migration(format!(
            "post-migration row count mismatch; restore from {}",
            backup_path.display()
        )));
    }

    Ok(MigrationReport {
        backup_path,
        passwords_migrated,
        notes_migrated,
        backup_codes_migrated,
        twofa_migrated,
        quarantined_entries,
    })
}

fn looks_like_base32(value: &str) -> bool {
    let cleaned: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 16 || cleaned.len() > 128 {
        return false;
    }
    if !cleaned
        .chars()
        .all(|c| matches!(c, 'A'..='Z' | '2'..='7' | '='))
    {
        return false;
    }
    let trimmed_eq = cleaned.trim_end_matches('=');
    !trimmed_eq.is_empty() && !trimmed_eq.contains('=')
}
