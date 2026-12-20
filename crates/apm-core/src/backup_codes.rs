use std::collections::HashSet;

use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::db::Database;
use crate::error::{Result, VaultError};

const CTX_BACKUP_CODE: &[u8] = b"backup-code";
const AAD_BACKUP_CODE: &[u8] = b"backup_codes:encrypted_code:3";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupPlatformSummary {
    pub platform_id: String,
    pub platform_name: String,
    pub password_id: Option<i64>,
    pub added_at: String,
    pub remaining: usize,
    pub used: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedBackupCode {
    #[zeroize(skip)]
    pub id: i64,
    pub code: String,
    #[zeroize(skip)]
    pub is_used: bool,
    #[zeroize(skip)]
    pub used_at: Option<String>,
    #[zeroize(skip)]
    pub created_at: String,
}

fn clean_codes(codes: &[String]) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut cleaned = Vec::new();
    for raw in codes {
        let code = raw.trim();
        if !code.is_empty() && seen.insert(code.to_string()) {
            cleaned.push(code.to_string());
        }
    }
    if cleaned.is_empty() {
        return Err(VaultError::Validation(
            "at least one backup code is required".into(),
        ));
    }
    Ok(cleaned)
}

pub fn create_backup_platform(
    db: &Database,
    vault_dek: &[u8; 32],
    platform_name: &str,
    codes: &[String],
    password_id: Option<i64>,
) -> Result<String> {
    let name = platform_name.trim();
    if name.is_empty() {
        return Err(VaultError::Validation("platform name is required".into()));
    }
    let cleaned = clean_codes(codes)?;
    let platform_id = Uuid::new_v4().to_string();

    let mut encrypted = Vec::with_capacity(cleaned.len());
    for c in &cleaned {
        encrypted.push(encrypt_v3_field_b64(
            c,
            vault_dek,
            CTX_BACKUP_CODE,
            AAD_BACKUP_CODE,
        )?);
    }

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    for enc_code in &encrypted {
        tx.execute(
            "INSERT INTO backup_codes (
                platform_id, platform_name, password_id, encrypted_code,
                crypto_version, is_used, used_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 3, 0, NULL, CURRENT_TIMESTAMP)",
            params![platform_id, name, password_id, enc_code],
        )?;
    }
    tx.commit()?;
    Ok(platform_id)
}

pub fn add_backup_codes(
    db: &Database,
    vault_dek: &[u8; 32],
    platform_id: &str,
    codes: &[String],
) -> Result<()> {
    let cleaned = clean_codes(codes)?;
    let mut encrypted = Vec::with_capacity(cleaned.len());
    for c in &cleaned {
        encrypted.push(encrypt_v3_field_b64(
            c,
            vault_dek,
            CTX_BACKUP_CODE,
            AAD_BACKUP_CODE,
        )?);
    }

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let meta: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT platform_name, password_id FROM backup_codes WHERE platform_id = ?1 LIMIT 1",
            [platform_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (platform_name, password_id) = meta
        .ok_or_else(|| VaultError::NotFound(format!("backup platform {platform_id} not found")))?;

    for enc_code in &encrypted {
        tx.execute(
            "INSERT INTO backup_codes (
                platform_id, platform_name, password_id, encrypted_code,
                crypto_version, is_used, used_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 3, 0, NULL, CURRENT_TIMESTAMP)",
            params![platform_id, platform_name, password_id, enc_code],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub fn list_backup_platforms(db: &Database) -> Result<Vec<BackupPlatformSummary>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT
            platform_id,
            platform_name,
            password_id,
            MIN(created_at) AS added_at,
            SUM(CASE WHEN is_used = 0 THEN 1 ELSE 0 END) AS remaining,
            SUM(CASE WHEN is_used = 1 THEN 1 ELSE 0 END) AS used,
            COUNT(*) AS total
         FROM backup_codes
         GROUP BY platform_id, platform_name, password_id
         ORDER BY platform_name COLLATE NOCASE ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(BackupPlatformSummary {
            platform_id: r.get(0)?,
            platform_name: r.get(1)?,
            password_id: r.get(2)?,
            added_at: r.get(3)?,
            remaining: r.get::<_, i64>(4)?.max(0) as usize,
            used: r.get::<_, i64>(5)?.max(0) as usize,
            total: r.get::<_, i64>(6)?.max(0) as usize,
        })
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

pub fn list_backup_codes(
    db: &Database,
    vault_dek: &[u8; 32],
    platform_id: &str,
) -> Result<Vec<DecryptedBackupCode>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT id, encrypted_code, is_used, used_at, created_at
         FROM backup_codes
         WHERE platform_id = ?1
         ORDER BY is_used ASC, created_at ASC, id ASC",
    )?;
    let rows = stmt.query_map([platform_id], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (id, enc_code, is_used, used_at, created_at) = row?;
        let code = decrypt_v3_field_b64(&enc_code, vault_dek, CTX_BACKUP_CODE, AAD_BACKUP_CODE)
            .map(|z| z.to_string())
            .unwrap_or_else(|_| "<decrypt failed>".into());
        out.push(DecryptedBackupCode {
            id,
            code,
            is_used: is_used != 0,
            used_at,
            created_at,
        });
    }
    Ok(out)
}

pub fn set_backup_code_used(db: &Database, code_id: i64, is_used: bool) -> Result<()> {
    let conn = db.lock_conn()?;
    let affected = if is_used {
        conn.execute(
            "UPDATE backup_codes
             SET is_used = 1, used_at = COALESCE(used_at, CURRENT_TIMESTAMP), updated_at = CURRENT_TIMESTAMP
             WHERE id = ?1",
            [code_id],
        )?
    } else {
        conn.execute(
            "UPDATE backup_codes
             SET is_used = 0, used_at = NULL, updated_at = CURRENT_TIMESTAMP
             WHERE id = ?1",
            [code_id],
        )?
    };
    if affected == 0 {
        return Err(VaultError::NotFound(format!(
            "backup code id={code_id} not found"
        )));
    }
    Ok(())
}

pub fn delete_backup_platform(db: &Database, platform_id: &str) -> Result<bool> {
    let conn = db.lock_conn()?;
    let affected = conn.execute(
        "DELETE FROM backup_codes WHERE platform_id = ?1",
        [platform_id],
    )?;
    Ok(affected > 0)
}
