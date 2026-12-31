use apm_crypto::aead::domains::{AAD_PASSWORD_TOTP, CTX_PASSWORD_HISTORY, CTX_PASSWORD_TOTP};
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::blind_index::compute_blind_index;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::db::Database;
use crate::error::{Result, VaultError};

const CTX_WEBSITE: &[u8] = b"website";
const CTX_USERNAME: &[u8] = b"username";
const CTX_PASSWORD: &[u8] = b"password";
const CTX_NOTES: &[u8] = b"notes";

const AAD_WEBSITE: &[u8] = b"passwords:website:3";
const AAD_USERNAME: &[u8] = b"passwords:username:3";
const AAD_PASSWORD: &[u8] = b"passwords:password:3";
const AAD_NOTES: &[u8] = b"passwords:notes:3";
pub const MAX_PASSWORD_HISTORY: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordHistoryEntryMeta {
    pub id: i64,
    pub seq: i64,
    pub replaced_at: String,
}

fn history_aad(password_id: i64, seq: i64) -> String {
    format!("pwd_history:{password_id}:{seq}")
}

fn record_password_history_on_tx(
    tx: &rusqlite::Transaction<'_>,
    vault_dek: &[u8; 32],
    password_id: i64,
    old_enc_pwd: &str,
) -> Result<()> {
    let Ok(old_pwd) = decrypt_v3_field_b64(old_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)
    else {
        return Ok(());
    };
    if old_pwd.is_empty() {
        return Ok(());
    }
    let next_seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM password_history WHERE password_id = ?1",
        [password_id],
        |r| r.get(0),
    )?;
    let aad = history_aad(password_id, next_seq);
    let enc_hist = encrypt_v3_field_b64(&old_pwd, vault_dek, CTX_PASSWORD_HISTORY, aad.as_bytes())?;
    tx.execute(
        "INSERT INTO password_history (password_id, seq, encrypted_password, crypto_version)
         VALUES (?1, ?2, ?3, 3)",
        params![password_id, next_seq, enc_hist],
    )?;
    tx.execute(
        "DELETE FROM password_history
         WHERE password_id = ?1
           AND id NOT IN (
               SELECT id FROM password_history
               WHERE password_id = ?1
               ORDER BY seq DESC
               LIMIT ?2
           )",
        params![password_id, MAX_PASSWORD_HISTORY as i64],
    )?;
    Ok(())
}

/// Write a `v3` sync-ready password history snapshot bound to AAD v4 (`password_sync_uuid`,
/// `hist_sync_uuid`) while NEVER evicting rows marked `is_conflict_archive = 1`.
pub fn save_password_history_aad_v4(
    tx: &rusqlite::Transaction<'_>,
    vault_dek: &[u8; 32],
    password_id: i64,
    password_sync_uuid: &str,
    plaintext_password: &str,
    hlc_now: &str,
) -> Result<String> {
    let hist_sync_uuid = uuid::Uuid::new_v4().to_string();
    let next_seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM password_history WHERE password_id = ?1",
        [password_id],
        |r| r.get(0),
    )?;
    let aad = crate::sync_delta::aad_v4_history(password_sync_uuid, &hist_sync_uuid);
    let enc_hist = encrypt_v3_field_b64(plaintext_password, vault_dek, CTX_PASSWORD_HISTORY, &aad)?;
    tx.execute(
        "INSERT INTO password_history (
            sync_uuid, password_id, password_sync_uuid, seq, encrypted_password,
            is_conflict_archive, crypto_version, updated_hlc, sync_rev
         ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 4, ?6, 1)",
        params![
            hist_sync_uuid,
            password_id,
            password_sync_uuid,
            next_seq,
            enc_hist,
            hlc_now
        ],
    )?;
    // Evict only non-conflict history rows beyond MAX_PASSWORD_HISTORY; conflict archives are preserved!
    tx.execute(
        "DELETE FROM password_history
         WHERE password_id = ?1
           AND is_conflict_archive = 0
           AND id NOT IN (
               SELECT id FROM password_history
               WHERE password_id = ?1 AND is_conflict_archive = 0
               ORDER BY seq DESC, updated_hlc DESC
               LIMIT ?2
           )",
        params![password_id, MAX_PASSWORD_HISTORY as i64],
    )?;
    Ok(hist_sync_uuid)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordSummary {
    pub id: i64,
    pub website: String,
    pub username: String,
    pub quarantined: bool,
    pub has_totp: bool,
    pub password_updated_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct DecryptedPasswordEntry {
    pub id: i64,
    pub website: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub has_totp: bool,
    pub totp_config: Option<Zeroizing<String>>,
    pub quarantined: bool,
    pub password_updated_at: Option<String>,
    pub updated_at: String,
}

/// Validate website string (mirrors V1 `< > " ' &` rejection).
pub fn validate_website_name(website: &str) -> Result<()> {
    let trimmed = website.trim();
    if trimmed.is_empty() {
        return Err(VaultError::Validation("website cannot be empty".into()));
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '\'' | '&'))
    {
        return Err(VaultError::Validation(
            "website name contains invalid characters".into(),
        ));
    }
    Ok(())
}

/// List password entries (decrypts only `website` & `username` metadata, never passwords).
pub fn list_password_summaries(
    db: &Database,
    vault_dek: &[u8; 32],
) -> Result<Vec<PasswordSummary>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT id, website, username, crypto_version, password_updated_at, updated_at,
                COALESCE(totp_secret, '') != '' AS has_totp
         FROM passwords ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, bool>(6)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (id, enc_site, enc_user, crypto_ver, pwd_updated, updated_at, has_totp) = row?;
        let quarantined = crypto_ver == 0;
        let website = decrypt_v3_field_b64(&enc_site, vault_dek, CTX_WEBSITE, AAD_WEBSITE)
            .map(|z| z.to_string())
            .unwrap_or_else(|_| format!("<Encrypted #{id}>"));
        let username = decrypt_v3_field_b64(&enc_user, vault_dek, CTX_USERNAME, AAD_USERNAME)
            .map(|z| z.to_string())
            .unwrap_or_else(|_| "<Unavailable>".into());
        out.push(PasswordSummary {
            id,
            website,
            username,
            quarantined,
            has_totp,
            password_updated_at: pwd_updated,
            updated_at,
        });
    }
    out.sort_by_key(|a| a.website.to_lowercase());
    Ok(out)
}

/// Decrypt a single password entry on explicit View / Copy / Export / Health demand.
pub fn get_decrypted_password(
    db: &Database,
    vault_dek: &[u8; 32],
    id: i64,
) -> Result<DecryptedPasswordEntry> {
    let conn = db.lock_conn()?;
    let row = conn
        .query_row(
            "SELECT website, username, password, COALESCE(notes, ''), crypto_version,
                    password_updated_at, updated_at, COALESCE(totp_secret, '')
             FROM passwords WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| VaultError::NotFound(format!("password id={id} not found")))?;

    let (enc_site, enc_user, enc_pwd, enc_notes, crypto_ver, pwd_updated, updated_at, enc_totp) =
        row;
    if crypto_ver == 0 {
        return Err(VaultError::Storage(
            "this password entry is quarantined and needs Repair".into(),
        ));
    }

    let website = decrypt_v3_field_b64(&enc_site, vault_dek, CTX_WEBSITE, AAD_WEBSITE)?.to_string();
    let username =
        decrypt_v3_field_b64(&enc_user, vault_dek, CTX_USERNAME, AAD_USERNAME)?.to_string();
    let password = decrypt_v3_field_b64(&enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)?;
    let notes = if enc_notes.is_empty() {
        Zeroizing::new(String::new())
    } else {
        decrypt_v3_field_b64(&enc_notes, vault_dek, CTX_NOTES, AAD_NOTES)?
    };
    let totp_config = if enc_totp.is_empty() {
        None
    } else {
        Some(decrypt_v3_field_b64(
            &enc_totp,
            vault_dek,
            CTX_PASSWORD_TOTP,
            AAD_PASSWORD_TOTP,
        )?)
    };

    Ok(DecryptedPasswordEntry {
        id,
        website,
        username,
        password,
        notes,
        has_totp: totp_config.is_some(),
        totp_config,
        quarantined: false,
        password_updated_at: pwd_updated,
        updated_at,
    })
}

pub(crate) fn save_password_on_tx(
    tx: &rusqlite::Transaction<'_>,
    vault_dek: &[u8; 32],
    website: &str,
    username: &str,
    password: &str,
    notes: &str,
    overwrite: bool,
) -> Result<i64> {
    let website = website.trim();
    let username = username.trim();
    validate_website_name(website)?;
    if username.is_empty() || password.is_empty() {
        return Err(VaultError::Validation(
            "website, username, and password are required".into(),
        ));
    }

    let blind_idx = compute_blind_index(vault_dek, CTX_WEBSITE, website)?;
    let enc_site = encrypt_v3_field_b64(website, vault_dek, CTX_WEBSITE, AAD_WEBSITE)?;
    let enc_user = encrypt_v3_field_b64(username, vault_dek, CTX_USERNAME, AAD_USERNAME)?;
    let enc_pwd = encrypt_v3_field_b64(password, vault_dek, CTX_PASSWORD, AAD_PASSWORD)?;
    let enc_notes = encrypt_v3_field_b64(notes, vault_dek, CTX_NOTES, AAD_NOTES)?;

    let is_v3 = crate::sync_delta::is_v3_conn(tx);
    let existing: Option<(i64, String)> = if is_v3 {
        tx.query_row(
            "SELECT id, password FROM passwords WHERE website_blind_idx = ?1 AND deleted_at_hlc IS NULL",
            [&blind_idx],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    } else {
        tx.query_row(
            "SELECT id, password FROM passwords WHERE website_blind_idx = ?1",
            [&blind_idx],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    };

    let row_id = if let Some((id, old_enc_pwd)) = existing {
        if !overwrite {
            return Err(VaultError::DuplicateEntry(website.to_string()));
        }
        let pwd_changed = decrypt_v3_field_b64(&old_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)
            .map(|old| old.as_str() != password)
            .unwrap_or(true);

        if is_v3 {
            let hlc = crate::sync_delta::fallback_hlc_now();
            if pwd_changed {
                if let Ok(old_pt) =
                    decrypt_v3_field_b64(&old_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)
                    && !old_pt.is_empty()
                {
                    let p_uuid: String =
                        tx.query_row("SELECT sync_uuid FROM passwords WHERE id = ?1", [id], |r| {
                            r.get(0)
                        })?;
                    save_password_history_aad_v4(tx, vault_dek, id, &p_uuid, &old_pt, &hlc)?;
                }
                tx.execute(
                    "UPDATE passwords
                     SET website = ?1, username = ?2, password = ?3, notes = ?4,
                         crypto_version = 3, password_updated_at = CURRENT_TIMESTAMP,
                         updated_at = CURRENT_TIMESTAMP,
                         base_hlc = updated_hlc, updated_hlc = ?5, sync_rev = sync_rev + 1
                     WHERE id = ?6",
                    params![enc_site, enc_user, enc_pwd, enc_notes, hlc, id],
                )?;
            } else {
                tx.execute(
                    "UPDATE passwords
                     SET website = ?1, username = ?2, notes = ?3,
                         crypto_version = 3, updated_at = CURRENT_TIMESTAMP,
                         base_hlc = updated_hlc, updated_hlc = ?4, sync_rev = sync_rev + 1
                     WHERE id = ?5",
                    params![enc_site, enc_user, enc_notes, hlc, id],
                )?;
            }
        } else if pwd_changed {
            record_password_history_on_tx(tx, vault_dek, id, &old_enc_pwd)?;
            tx.execute(
                "UPDATE passwords
                 SET website = ?1, username = ?2, password = ?3, notes = ?4,
                     crypto_version = 3, password_updated_at = CURRENT_TIMESTAMP,
                     updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?5",
                params![enc_site, enc_user, enc_pwd, enc_notes, id],
            )?;
        } else {
            tx.execute(
                "UPDATE passwords
                 SET website = ?1, username = ?2, notes = ?3,
                     crypto_version = 3, updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?4",
                params![enc_site, enc_user, enc_notes, id],
            )?;
        }
        id
    } else if is_v3 {
        let sync_uuid = uuid::Uuid::new_v4().to_string();
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "INSERT INTO passwords (
                sync_uuid, website, website_blind_idx, username, password, notes,
                crypto_version, password_updated_at, updated_at, updated_hlc, sync_rev
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?7, 1)",
            params![
                sync_uuid, enc_site, blind_idx, enc_user, enc_pwd, enc_notes, hlc
            ],
        )?;
        tx.last_insert_rowid()
    } else {
        tx.execute(
            "INSERT INTO passwords (
                website, website_blind_idx, username, password, notes,
                crypto_version, password_updated_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
            params![enc_site, blind_idx, enc_user, enc_pwd, enc_notes],
        )?;
        tx.last_insert_rowid()
    };

    Ok(row_id)
}

/// Save or update a standalone Site TOTP entry inside `passwords` (allows empty username/password).
pub fn save_standalone_totp_entry(
    db: &Database,
    vault_dek: &[u8; 32],
    label: &str,
    account: &str,
    totp_config_uri: &str,
    overwrite: bool,
) -> Result<i64> {
    let label = label.trim();
    validate_website_name(label)?;
    if totp_config_uri.trim().is_empty() {
        return Err(VaultError::Validation(
            "TOTP secret or otpauth URI cannot be empty".into(),
        ));
    }

    let blind_idx = compute_blind_index(vault_dek, CTX_WEBSITE, label)?;
    let enc_site = encrypt_v3_field_b64(label, vault_dek, CTX_WEBSITE, AAD_WEBSITE)?;
    let enc_user = encrypt_v3_field_b64(account.trim(), vault_dek, CTX_USERNAME, AAD_USERNAME)?;
    let enc_pwd = encrypt_v3_field_b64("", vault_dek, CTX_PASSWORD, AAD_PASSWORD)?;
    let enc_notes = encrypt_v3_field_b64("", vault_dek, CTX_NOTES, AAD_NOTES)?;
    let enc_totp = encrypt_v3_field_b64(
        totp_config_uri.trim(),
        vault_dek,
        CTX_PASSWORD_TOTP,
        AAD_PASSWORD_TOTP,
    )?;

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let is_v3 = crate::sync_delta::is_v3_conn(&tx);
    let existing: Option<i64> = if is_v3 {
        tx.query_row(
            "SELECT id FROM passwords WHERE website_blind_idx = ?1 AND deleted_at_hlc IS NULL",
            [&blind_idx],
            |r| r.get(0),
        )
        .optional()?
    } else {
        tx.query_row(
            "SELECT id FROM passwords WHERE website_blind_idx = ?1",
            [&blind_idx],
            |r| r.get(0),
        )
        .optional()?
    };
    let row_id = if let Some(id) = existing {
        if !overwrite {
            return Err(VaultError::DuplicateEntry(label.to_string()));
        }
        if is_v3 {
            let hlc = crate::sync_delta::fallback_hlc_now();
            tx.execute(
                "UPDATE passwords SET totp_secret = ?1, updated_at = CURRENT_TIMESTAMP,
                 base_hlc = updated_hlc, updated_hlc = ?2, sync_rev = sync_rev + 1 WHERE id = ?3",
                params![enc_totp, hlc, id],
            )?;
        } else {
            tx.execute(
                "UPDATE passwords SET totp_secret = ?1, updated_at = CURRENT_TIMESTAMP WHERE id = ?2",
                params![enc_totp, id],
            )?;
        }
        id
    } else if is_v3 {
        let sync_uuid = uuid::Uuid::new_v4().to_string();
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "INSERT INTO passwords (
                sync_uuid, website, website_blind_idx, username, password, notes, totp_secret,
                crypto_version, password_updated_at, updated_at, updated_hlc, sync_rev
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?8, 1)",
            params![
                sync_uuid, enc_site, blind_idx, enc_user, enc_pwd, enc_notes, enc_totp, hlc
            ],
        )?;
        tx.last_insert_rowid()
    } else {
        tx.execute(
            "INSERT INTO passwords (
                website, website_blind_idx, username, password, notes, totp_secret,
                crypto_version, password_updated_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
            params![enc_site, blind_idx, enc_user, enc_pwd, enc_notes, enc_totp],
        )?;
        tx.last_insert_rowid()
    };
    tx.commit()?;
    Ok(row_id)
}

/// Add or update a password entry using `0x03` randomized AEAD + `BLAKE3` blind index.
pub fn save_password(
    db: &Database,
    vault_dek: &[u8; 32],
    website: &str,
    username: &str,
    password: &str,
    notes: &str,
    overwrite: bool,
) -> Result<i64> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let row_id = save_password_on_tx(
        &tx, vault_dek, website, username, password, notes, overwrite,
    )?;
    tx.commit()?;
    Ok(row_id)
}

/// Update an existing password row by primary key `id` (supports renaming website cleanly).
pub fn update_password_by_id(
    db: &Database,
    vault_dek: &[u8; 32],
    id: i64,
    website: &str,
    username: &str,
    password: &str,
    notes: &str,
) -> Result<()> {
    let website = website.trim();
    let username = username.trim();
    validate_website_name(website)?;
    if username.is_empty() || password.is_empty() {
        return Err(VaultError::Validation(
            "website, username, and password are required".into(),
        ));
    }

    let blind_idx = compute_blind_index(vault_dek, CTX_WEBSITE, website)?;
    let enc_site = encrypt_v3_field_b64(website, vault_dek, CTX_WEBSITE, AAD_WEBSITE)?;
    let enc_user = encrypt_v3_field_b64(username, vault_dek, CTX_USERNAME, AAD_USERNAME)?;
    let enc_pwd = encrypt_v3_field_b64(password, vault_dek, CTX_PASSWORD, AAD_PASSWORD)?;
    let enc_notes = encrypt_v3_field_b64(notes, vault_dek, CTX_NOTES, AAD_NOTES)?;

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;

    let is_v3 = crate::sync_delta::is_v3_conn(&tx);
    let conflict: Option<i64> = if is_v3 {
        tx.query_row(
            "SELECT id FROM passwords WHERE website_blind_idx = ?1 AND id != ?2 AND deleted_at_hlc IS NULL",
            params![blind_idx, id],
            |r| r.get(0),
        )
        .optional()?
    } else {
        tx.query_row(
            "SELECT id FROM passwords WHERE website_blind_idx = ?1 AND id != ?2",
            params![blind_idx, id],
            |r| r.get(0),
        )
        .optional()?
    };
    if conflict.is_some() {
        return Err(VaultError::DuplicateEntry(website.to_string()));
    }

    let old_enc_pwd: Option<String> = tx
        .query_row("SELECT password FROM passwords WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(old_enc_pwd) = old_enc_pwd else {
        return Err(VaultError::NotFound(format!("password id={id} not found")));
    };
    let pwd_changed = decrypt_v3_field_b64(&old_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)
        .map(|old| old.as_str() != password)
        .unwrap_or(true);

    if is_v3 {
        let hlc = crate::sync_delta::fallback_hlc_now();
        if pwd_changed {
            if let Ok(old_pt) =
                decrypt_v3_field_b64(&old_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)
                && !old_pt.is_empty()
            {
                let p_uuid: String =
                    tx.query_row("SELECT sync_uuid FROM passwords WHERE id = ?1", [id], |r| {
                        r.get(0)
                    })?;
                save_password_history_aad_v4(&tx, vault_dek, id, &p_uuid, &old_pt, &hlc)?;
            }
            tx.execute(
                "UPDATE passwords
                 SET website = ?1, website_blind_idx = ?2, username = ?3, password = ?4, notes = ?5,
                     crypto_version = 3, password_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP,
                     base_hlc = updated_hlc, updated_hlc = ?6, sync_rev = sync_rev + 1
                 WHERE id = ?7",
                params![enc_site, blind_idx, enc_user, enc_pwd, enc_notes, hlc, id],
            )?;
        } else {
            tx.execute(
                "UPDATE passwords
                 SET website = ?1, website_blind_idx = ?2, username = ?3, notes = ?4,
                     crypto_version = 3, updated_at = CURRENT_TIMESTAMP,
                     base_hlc = updated_hlc, updated_hlc = ?5, sync_rev = sync_rev + 1
                 WHERE id = ?6",
                params![enc_site, blind_idx, enc_user, enc_notes, hlc, id],
            )?;
        }
    } else if pwd_changed {
        record_password_history_on_tx(&tx, vault_dek, id, &old_enc_pwd)?;
        tx.execute(
            "UPDATE passwords
             SET website = ?1, website_blind_idx = ?2, username = ?3, password = ?4, notes = ?5,
                 crypto_version = 3, password_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
             WHERE id = ?6",
            params![enc_site, blind_idx, enc_user, enc_pwd, enc_notes, id],
        )?;
    } else {
        tx.execute(
            "UPDATE passwords
             SET website = ?1, website_blind_idx = ?2, username = ?3, notes = ?4,
                 crypto_version = 3, updated_at = CURRENT_TIMESTAMP
             WHERE id = ?5",
            params![enc_site, blind_idx, enc_user, enc_notes, id],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Repair a quarantined (`crypto_version == 0`) or corrupted entry with a new password.
pub fn repair_password(
    db: &Database,
    vault_dek: &[u8; 32],
    id: i64,
    new_password: &str,
) -> Result<()> {
    if new_password.is_empty() {
        return Err(VaultError::Validation(
            "repaired password cannot be empty".into(),
        ));
    }
    let enc_pwd = encrypt_v3_field_b64(new_password, vault_dek, CTX_PASSWORD, AAD_PASSWORD)?;
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let old_row: Option<(String, String, String, Option<String>, String, i64)> = tx
        .query_row(
            "SELECT website, username, COALESCE(notes, ''), website_blind_idx, password, crypto_version
             FROM passwords WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((raw_site, raw_user, raw_notes, existing_blind_idx, old_enc_pwd, crypto_ver)) =
        old_row
    else {
        return Err(VaultError::NotFound(format!("password id={id} not found")));
    };
    let is_v3 = crate::sync_delta::is_v3_conn(&tx);
    if crypto_ver != 0 {
        let changed = decrypt_v3_field_b64(&old_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)
            .map(|p| p.as_str() != new_password)
            .unwrap_or(false);
        if changed {
            if is_v3 {
                if let Ok(old_pt) =
                    decrypt_v3_field_b64(&old_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD)
                    && !old_pt.is_empty()
                {
                    let p_uuid: String =
                        tx.query_row("SELECT sync_uuid FROM passwords WHERE id = ?1", [id], |r| {
                            r.get(0)
                        })?;
                    let hlc = crate::sync_delta::fallback_hlc_now();
                    save_password_history_aad_v4(&tx, vault_dek, id, &p_uuid, &old_pt, &hlc)?;
                }
            } else {
                record_password_history_on_tx(&tx, vault_dek, id, &old_enc_pwd)?;
            }
        }
    }

    // Ensure metadata columns & blind index are valid V3 before promoting crypto_version = 3 (BUG-032).
    let site_plain = decrypt_v3_field_b64(&raw_site, vault_dek, CTX_WEBSITE, AAD_WEBSITE)
        .map(|z| z.to_string())
        .unwrap_or_else(|_| format!("Repaired Entry #{id}"));
    let user_plain = decrypt_v3_field_b64(&raw_user, vault_dek, CTX_USERNAME, AAD_USERNAME)
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "<Unavailable>".into());
    let notes_plain = if raw_notes.is_empty() {
        String::new()
    } else {
        decrypt_v3_field_b64(&raw_notes, vault_dek, CTX_NOTES, AAD_NOTES)
            .map(|z| z.to_string())
            .unwrap_or_default()
    };
    let metadata_needs_rewrap =
        decrypt_v3_field_b64(&raw_site, vault_dek, CTX_WEBSITE, AAD_WEBSITE).is_err()
            || decrypt_v3_field_b64(&raw_user, vault_dek, CTX_USERNAME, AAD_USERNAME).is_err()
            || (!raw_notes.is_empty()
                && decrypt_v3_field_b64(&raw_notes, vault_dek, CTX_NOTES, AAD_NOTES).is_err())
            || existing_blind_idx
                .as_deref()
                .map(|s| s.is_empty())
                .unwrap_or(true);

    if metadata_needs_rewrap {
        let enc_site = encrypt_v3_field_b64(&site_plain, vault_dek, CTX_WEBSITE, AAD_WEBSITE)?;
        let enc_user = encrypt_v3_field_b64(&user_plain, vault_dek, CTX_USERNAME, AAD_USERNAME)?;
        let enc_notes = encrypt_v3_field_b64(&notes_plain, vault_dek, CTX_NOTES, AAD_NOTES)?;
        let mut blind_idx = compute_blind_index(vault_dek, CTX_WEBSITE, &site_plain)?;
        let collision: Option<i64> = if is_v3 {
            tx.query_row(
                "SELECT id FROM passwords WHERE website_blind_idx = ?1 AND id != ?2 AND deleted_at_hlc IS NULL",
                params![blind_idx, id],
                |r| r.get(0),
            )
            .optional()?
        } else {
            tx.query_row(
                "SELECT id FROM passwords WHERE website_blind_idx = ?1 AND id != ?2",
                params![blind_idx, id],
                |r| r.get(0),
            )
            .optional()?
        };
        if collision.is_some() {
            blind_idx =
                compute_blind_index(vault_dek, CTX_WEBSITE, &format!("{site_plain} (#{id})"))?;
        }
        if is_v3 {
            let hlc = crate::sync_delta::fallback_hlc_now();
            tx.execute(
                "UPDATE passwords
                 SET website = ?1, website_blind_idx = ?2, username = ?3, notes = ?4,
                     password = ?5, crypto_version = 3,
                     password_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP,
                     base_hlc = updated_hlc, updated_hlc = ?6, sync_rev = sync_rev + 1
                 WHERE id = ?7",
                params![enc_site, blind_idx, enc_user, enc_notes, enc_pwd, hlc, id],
            )?;
        } else {
            tx.execute(
                "UPDATE passwords
                 SET website = ?1, website_blind_idx = ?2, username = ?3, notes = ?4,
                     password = ?5, crypto_version = 3,
                     password_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?6",
                params![enc_site, blind_idx, enc_user, enc_notes, enc_pwd, id],
            )?;
        }
    } else if is_v3 {
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "UPDATE passwords
             SET password = ?1, crypto_version = 3,
                 password_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP,
                 base_hlc = updated_hlc, updated_hlc = ?2, sync_rev = sync_rev + 1
             WHERE id = ?3",
            params![enc_pwd, hlc, id],
        )?;
    } else {
        tx.execute(
            "UPDATE passwords
             SET password = ?1, crypto_version = 3,
                 password_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
             WHERE id = ?2",
            params![enc_pwd, id],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Delete a password entry by ID and cascade-delete attached custom fields inside one transaction.
pub fn delete_password(db: &Database, id: i64) -> Result<bool> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    crate::custom_fields::delete_custom_fields_on_tx(
        &tx,
        crate::custom_fields::ParentKind::Password,
        &id.to_string(),
    )?;
    let affected = tx.execute("DELETE FROM passwords WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(affected > 0)
}

pub(crate) fn set_password_totp_on_tx(
    tx: &rusqlite::Transaction<'_>,
    vault_dek: &[u8; 32],
    id: i64,
    normalized_totp: Option<&str>,
) -> Result<()> {
    let enc_totp = match normalized_totp {
        Some(cfg) if !cfg.trim().is_empty() => Some(encrypt_v3_field_b64(
            cfg.trim(),
            vault_dek,
            CTX_PASSWORD_TOTP,
            AAD_PASSWORD_TOTP,
        )?),
        _ => None,
    };

    let is_v3 = crate::sync_delta::is_v3_conn(tx);
    let affected = if is_v3 {
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "UPDATE passwords
             SET totp_secret = ?1,
                 totp_meta = ?2,
                 updated_at = CURRENT_TIMESTAMP,
                 base_hlc = updated_hlc,
                 updated_hlc = ?3,
                 sync_rev = sync_rev + 1
             WHERE id = ?4",
            params![enc_totp, enc_totp.as_ref().map(|_| "totp_v1"), hlc, id],
        )?
    } else {
        tx.execute(
            "UPDATE passwords
             SET totp_secret = ?1,
                 totp_meta = ?2,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?3",
            params![enc_totp, enc_totp.as_ref().map(|_| "totp_v1"), id],
        )?
    };
    if affected == 0 {
        return Err(VaultError::NotFound(format!("password id={id} not found")));
    }
    Ok(())
}

/// Set or clear a per-entry encrypted TOTP configuration (`Doc 16`) without touching other fields.
pub fn set_password_totp(
    db: &Database,
    vault_dek: &[u8; 32],
    id: i64,
    normalized_totp: Option<&str>,
) -> Result<()> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    set_password_totp_on_tx(&tx, vault_dek, id, normalized_totp)?;
    tx.commit()?;
    Ok(())
}

pub struct BatchPasswordItem<'a> {
    pub website: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub notes: &'a str,
    pub overwrite: bool,
    pub totp_normalized: Option<&'a str>,
}

pub struct BatchNoteItem<'a> {
    pub title: &'a str,
    pub content: &'a str,
    pub overwrite: bool,
}

/// Atomically import a batch of passwords (with optional TOTP) and secure notes
/// inside a single SQLite transaction (`BUG-024`).
pub fn commit_import_batch_atomic(
    db: &Database,
    vault_dek: &[u8; 32],
    passwords: &[BatchPasswordItem<'_>],
    notes: &[BatchNoteItem<'_>],
) -> Result<(usize, usize, usize, usize)> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let mut imported_passwords = 0usize;
    let mut updated_passwords = 0usize;
    let mut imported_notes = 0usize;
    let mut updated_notes = 0usize;

    for p in passwords {
        let blind_idx = compute_blind_index(vault_dek, CTX_WEBSITE, p.website.trim())?;
        let existed: bool = tx
            .query_row(
                "SELECT COUNT(*) > 0 FROM passwords WHERE website_blind_idx = ?1",
                [&blind_idx],
                |r| r.get(0),
            )
            .unwrap_or(false);
        let id = save_password_on_tx(
            &tx,
            vault_dek,
            p.website,
            p.username,
            p.password,
            p.notes,
            p.overwrite,
        )?;
        if let Some(totp_cfg) = p.totp_normalized {
            set_password_totp_on_tx(&tx, vault_dek, id, Some(totp_cfg))?;
        }
        if existed && p.overwrite {
            updated_passwords += 1;
        } else {
            imported_passwords += 1;
        }
    }

    for n in notes {
        let n_bidx = compute_blind_index(vault_dek, crate::notes::CTX_NOTE_TITLE, n.title.trim())?;
        let existed: bool = tx
            .query_row(
                "SELECT COUNT(*) > 0 FROM secure_notes WHERE title_blind_idx = ?1",
                [&n_bidx],
                |r| r.get(0),
            )
            .unwrap_or(false);
        crate::notes::save_note_on_tx(&tx, vault_dek, n.title, n.content, n.overwrite)?;
        if existed && n.overwrite {
            updated_notes += 1;
        } else {
            imported_notes += 1;
        }
    }

    tx.commit()?;
    Ok((
        imported_passwords,
        updated_passwords,
        imported_notes,
        updated_notes,
    ))
}

/// List password version history metadata (`seq` descending, max 5) without decrypting secrets.
pub fn list_password_history(
    db: &Database,
    password_id: i64,
) -> Result<Vec<PasswordHistoryEntryMeta>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT id, seq, replaced_at
         FROM password_history
         WHERE password_id = ?1
         ORDER BY seq DESC",
    )?;
    let rows = stmt.query_map([password_id], |r| {
        Ok(PasswordHistoryEntryMeta {
            id: r.get(0)?,
            seq: r.get(1)?,
            replaced_at: r.get(2)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Decrypt a specific historical password bound to AAD v4 (`v3` schema) or legacy v3 AAD.
pub fn reveal_password_history_secret(
    db: &Database,
    vault_dek: &[u8; 32],
    password_id: i64,
    history_id: i64,
) -> Result<Zeroizing<String>> {
    let conn = db.lock_conn()?;
    let schema_ver: u32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
        .unwrap_or(2);
    if schema_ver >= 3 {
        let row: Option<(String, String, i64, i64, String)> = conn
            .query_row(
                "SELECT sync_uuid, password_sync_uuid, seq, crypto_version, encrypted_password
                 FROM password_history
                 WHERE id = ?1 AND password_id = ?2",
                params![history_id, password_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((h_uuid, p_uuid, seq, cv, enc_pwd)) = row else {
            return Err(VaultError::NotFound(format!(
                "history entry id={history_id} for password id={password_id} not found"
            )));
        };
        let aad_v4 = crate::sync_delta::aad_v4_history(&p_uuid, &h_uuid);
        if cv >= 4
            && let Ok(pt) = decrypt_v3_field_b64(&enc_pwd, vault_dek, CTX_PASSWORD_HISTORY, &aad_v4)
        {
            return Ok(pt);
        }
        let aad_v3 = history_aad(password_id, seq);
        return Ok(decrypt_v3_field_b64(
            &enc_pwd,
            vault_dek,
            CTX_PASSWORD_HISTORY,
            aad_v3.as_bytes(),
        )?);
    }

    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, encrypted_password
             FROM password_history
             WHERE id = ?1 AND password_id = ?2",
            params![history_id, password_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((seq, enc_pwd)) = row else {
        return Err(VaultError::NotFound(format!(
            "history entry id={history_id} for password id={password_id} not found"
        )));
    };
    let aad = history_aad(password_id, seq);
    Ok(decrypt_v3_field_b64(
        &enc_pwd,
        vault_dek,
        CTX_PASSWORD_HISTORY,
        aad.as_bytes(),
    )?)
}

/// Restore a historical password version as current (automatically snapshots current password too).
pub fn restore_password_from_history(
    db: &Database,
    vault_dek: &[u8; 32],
    password_id: i64,
    history_id: i64,
) -> Result<()> {
    let target_pwd = reveal_password_history_secret(db, vault_dek, password_id, history_id)?;
    let current = get_decrypted_password(db, vault_dek, password_id)?;
    update_password_by_id(
        db,
        vault_dek,
        password_id,
        &current.website,
        &current.username,
        &target_pwd,
        &current.notes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn editing_password_fields_preserves_existing_totp_secret() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("vault.db")).unwrap();
        let dek = [9u8; 32];

        let id = save_password(
            &db,
            &dek,
            "github.com",
            "dev@example.com",
            "Pass123!Strong",
            "note1",
            false,
        )
        .unwrap();
        set_password_totp(&db, &dek, id, Some("JBSWY3DPEHPK3PXP")).unwrap();

        update_password_by_id(
            &db,
            &dek,
            id,
            "github.com",
            "dev+updated@example.com",
            "Pass123!Strong",
            "note2",
        )
        .unwrap();

        let dec = get_decrypted_password(&db, &dek, id).unwrap();
        assert!(dec.has_totp);
        assert_eq!(
            dec.totp_config.as_deref().map(String::as_str),
            Some("JBSWY3DPEHPK3PXP")
        );

        let summaries = list_password_summaries(&db, &dek).unwrap();
        assert!(summaries[0].has_totp);

        set_password_totp(&db, &dek, id, None).unwrap();
        let dec2 = get_decrypted_password(&db, &dek, id).unwrap();
        assert!(!dec2.has_totp);
    }

    #[test]
    fn password_history_rolls_max_5_versions_restores_and_cascades() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("vault.db")).unwrap();
        let dek = [11u8; 32];

        let id = save_password(
            &db,
            &dek,
            "aws.amazon.com",
            "admin",
            "Secret#0",
            "n0",
            false,
        )
        .unwrap();

        // Editing non-password fields must NOT create history
        update_password_by_id(&db, &dek, id, "aws.amazon.com", "admin2", "Secret#0", "n1").unwrap();
        assert_eq!(list_password_history(&db, id).unwrap().len(), 0);

        // Rotate password 7 times -> latest 5 previous secrets kept (Secret#6..Secret#2)
        for i in 1..=7 {
            let next = format!("Secret#{i}");
            update_password_by_id(&db, &dek, id, "aws.amazon.com", "admin2", &next, "n1").unwrap();
        }
        let hist = list_password_history(&db, id).unwrap();
        assert_eq!(hist.len(), MAX_PASSWORD_HISTORY);
        let latest_hist = reveal_password_history_secret(&db, &dek, id, hist[0].id).unwrap();
        assert_eq!(latest_hist.as_str(), "Secret#6");

        // Restore Secret#2 (oldest kept) -> becomes current AND snapshots Secret#7
        let oldest_id = hist[4].id;
        restore_password_from_history(&db, &dek, id, oldest_id).unwrap();
        let cur = get_decrypted_password(&db, &dek, id).unwrap();
        assert_eq!(cur.password.as_str(), "Secret#2");

        let hist_after = list_password_history(&db, id).unwrap();
        assert_eq!(hist_after.len(), MAX_PASSWORD_HISTORY);
        let newest_snap = reveal_password_history_secret(&db, &dek, id, hist_after[0].id).unwrap();
        assert_eq!(newest_snap.as_str(), "Secret#7");

        // Deleting parent entry cascades cleanly
        assert!(delete_password(&db, id).unwrap());
        assert!(list_password_history(&db, id).unwrap().is_empty());
    }
}
