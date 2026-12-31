//! Single-use Emergency 2FA Recovery Codes (Step-2 TOTP bypass ONLY — never Master Password!).
//!
//! Codes are 12-character Crockford Base32 (`XXXX-XXXX-XXXX`, 60-bit CSPRNG entropy),
//! stored strictly as `HMAC-SHA3-256(HKDF-SHA3-256(VaultDEK, batch_id, info), norm_code)`.
//! Verification always scans ALL rows in constant time (no early return).

use apm_crypto::kdf::{constant_time_eq, hkdf_sha3_256, hmac_sha3_256};
use apm_crypto::memlock::random_bytes;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::Database;
use crate::error::{Result, VaultError};

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const HKDF_RECOVERY_INFO: &[u8] = b"nullkey/2fa-recovery-v1";
pub const DEFAULT_RECOVERY_CODE_COUNT: u8 = 10;
pub const MIN_RECOVERY_CODE_COUNT: u8 = 1;
pub const MAX_RECOVERY_CODE_COUNT: u8 = 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryCodeStatus {
    pub batch_epoch: u64,
    pub total: usize,
    pub remaining: usize,
}

#[derive(Debug, Clone)]
pub struct GeneratedRecoveryBatch {
    pub batch_id: String,
    pub batch_epoch: u64,
    pub codes: Zeroizing<Vec<String>>,
}

/// Strictly normalize Crockford Base32 input (Turkish-locale-safe ASCII only).
pub fn normalize_recovery_code(raw: &str) -> Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(12));
    for b in raw.bytes() {
        if b == b'-' || b.is_ascii_whitespace() {
            continue;
        }
        let ch = match b.to_ascii_uppercase() {
            b'I' | b'L' => b'1',
            b'O' => b'0',
            c if CROCKFORD_ALPHABET.contains(&c) => c,
            _ => {
                return Err(VaultError::Validation(
                    "recovery code contains invalid character".into(),
                ));
            }
        };
        out.push(ch as char);
    }
    if out.len() != 12 {
        return Err(VaultError::Validation(
            "recovery code must be 12 Crockford Base32 characters".into(),
        ));
    }
    Ok(out)
}

fn generate_one_code() -> Result<Zeroizing<String>> {
    // 60 bits = 12 * 5-bit symbols from 8 CSPRNG bytes.
    let raw = Zeroizing::new(random_bytes::<8>()?);
    let mut val = u64::from_be_bytes(*raw) >> 4;
    let mut chars = [0u8; 12];
    for i in (0..12).rev() {
        chars[i] = CROCKFORD_ALPHABET[(val & 0x1F) as usize];
        val >>= 5;
    }
    let formatted = format!(
        "{}-{}-{}",
        std::str::from_utf8(&chars[0..4]).unwrap_or("0000"),
        std::str::from_utf8(&chars[4..8]).unwrap_or("0000"),
        std::str::from_utf8(&chars[8..12]).unwrap_or("0000"),
    );
    Ok(Zeroizing::new(formatted))
}

fn derive_code_mac(vault_dek: &[u8; 32], batch_id: &str, norm_code: &str) -> Result<[u8; 32]> {
    let key = hkdf_sha3_256(vault_dek, Some(batch_id.as_bytes()), HKDF_RECOVERY_INFO)?;
    Ok(hmac_sha3_256(key.as_ref(), norm_code.as_bytes())?)
}

/// Generate a fresh batch of single-use recovery codes, bumping `login_2fa_state.recovery_batch_epoch`
/// so all previous batches are permanently dead (even across offline sync!).
pub fn generate_recovery_batch(
    db: &Database,
    vault_dek: &[u8; 32],
    count: u8,
    hlc_now: &str,
) -> Result<GeneratedRecoveryBatch> {
    if !(MIN_RECOVERY_CODE_COUNT..=MAX_RECOVERY_CODE_COUNT).contains(&count) {
        return Err(VaultError::Validation(format!(
            "recovery code count must be in {MIN_RECOVERY_CODE_COUNT}..={MAX_RECOVERY_CODE_COUNT}"
        )));
    }
    let batch_id = Uuid::new_v4().to_string();
    let mut display_codes = Zeroizing::new(Vec::with_capacity(count as usize));
    let mut macs = Vec::with_capacity(count as usize);

    for _ in 0..count {
        let code = generate_one_code()?;
        let norm = normalize_recovery_code(&code)?;
        let mac = derive_code_mac(vault_dek, &batch_id, &norm)?;
        display_codes.push(code.to_string());
        macs.push(mac);
    }

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let prev_epoch: i64 = tx
        .query_row(
            "SELECT recovery_batch_epoch FROM login_2fa_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let next_epoch = prev_epoch.saturating_add(1);

    tx.execute(
        "INSERT INTO login_2fa_state (id, totp_enabled, totp_epoch, recovery_batch_epoch, updated_hlc)
         VALUES (1, 0, 0, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET
             recovery_batch_epoch = ?1,
             updated_hlc = ?2",
        params![next_epoch, hlc_now],
    )?;

    // Tombstone prior batches locally as well (monotonic epoch already prevents resurrection).
    tx.execute(
        "UPDATE login_2fa_recovery_codes
         SET deleted_at_hlc = ?1, updated_hlc = ?1
         WHERE batch_epoch < ?2 AND deleted_at_hlc IS NULL",
        params![hlc_now, next_epoch],
    )?;

    for mac in macs {
        let sync_uuid = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO login_2fa_recovery_codes (
                sync_uuid, batch_id, batch_epoch, code_hmac_sha3, used_at_unix, updated_hlc, deleted_at_hlc
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, NULL)",
            params![sync_uuid, batch_id, next_epoch, mac.as_slice(), hlc_now],
        )?;
    }
    tx.commit()?;

    Ok(GeneratedRecoveryBatch {
        batch_id,
        batch_epoch: next_epoch as u64,
        codes: display_codes,
    })
}

/// Revoke all recovery codes by bumping `recovery_batch_epoch` atomically.
pub fn revoke_all_recovery_codes(db: &Database, hlc_now: &str) -> Result<u64> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let prev_epoch: i64 = tx
        .query_row(
            "SELECT recovery_batch_epoch FROM login_2fa_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let next_epoch = prev_epoch.saturating_add(1);
    tx.execute(
        "INSERT INTO login_2fa_state (id, totp_enabled, totp_epoch, recovery_batch_epoch, updated_hlc)
         VALUES (1, 0, 0, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET
             recovery_batch_epoch = ?1,
             updated_hlc = ?2",
        params![next_epoch, hlc_now],
    )?;
    tx.execute(
        "UPDATE login_2fa_recovery_codes
         SET deleted_at_hlc = ?1, updated_hlc = ?1
         WHERE deleted_at_hlc IS NULL",
        [hlc_now],
    )?;
    tx.commit()?;
    Ok(next_epoch as u64)
}

pub fn recovery_code_status(db: &Database) -> Result<RecoveryCodeStatus> {
    let conn = db.lock_conn()?;
    let active_epoch: i64 = conn
        .query_row(
            "SELECT recovery_batch_epoch FROM login_2fa_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM login_2fa_recovery_codes
         WHERE batch_epoch = ?1 AND deleted_at_hlc IS NULL",
        [active_epoch],
        |r| r.get(0),
    )?;
    let remaining: i64 = conn.query_row(
        "SELECT COUNT(*) FROM login_2fa_recovery_codes
         WHERE batch_epoch = ?1 AND deleted_at_hlc IS NULL AND used_at_unix IS NULL",
        [active_epoch],
        |r| r.get(0),
    )?;
    Ok(RecoveryCodeStatus {
        batch_epoch: active_epoch.max(0) as u64,
        total: total.max(0) as usize,
        remaining: remaining.max(0) as usize,
    })
}

/// Verify and consume a single-use recovery code in constant time across ALL rows.
/// Returns `Ok(true)` if valid & freshly marked used; `Ok(false)` otherwise.
pub fn verify_and_consume_recovery_code(
    db: &Database,
    vault_dek: &[u8; 32],
    raw_code: &str,
    now_unix: i64,
    hlc_now: &str,
) -> Result<bool> {
    let Ok(norm) = normalize_recovery_code(raw_code) else {
        return Ok(false);
    };

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let active_epoch: i64 = tx
        .query_row(
            "SELECT recovery_batch_epoch FROM login_2fa_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);

    struct RecoveryCodeRow {
        sync_uuid: String,
        batch_id: String,
        batch_epoch: i64,
        stored_mac: Vec<u8>,
        used_at: Option<i64>,
        deleted_at: Option<String>,
    }

    let rows: Vec<RecoveryCodeRow> = {
        let mut stmt = tx.prepare(
            "SELECT sync_uuid, batch_id, batch_epoch, code_hmac_sha3, used_at_unix, deleted_at_hlc
             FROM login_2fa_recovery_codes",
        )?;
        let iter = stmt.query_map([], |r| {
            Ok(RecoveryCodeRow {
                sync_uuid: r.get(0)?,
                batch_id: r.get(1)?,
                batch_epoch: r.get(2)?,
                stored_mac: r.get(3)?,
                used_at: r.get(4)?,
                deleted_at: r.get(5)?,
            })
        })?;
        iter.collect::<std::result::Result<Vec<_>, _>>()?
    };

    // Constant-time scan over ALL rows (zero early exit!).
    let mut matched_uuid: Option<String> = None;
    let mut matched_usable = false;
    for RecoveryCodeRow {
        sync_uuid,
        batch_id,
        batch_epoch,
        stored_mac,
        used_at,
        deleted_at,
    } in rows
    {
        let candidate_mac = derive_code_mac(vault_dek, &batch_id, &norm)?;
        let is_eq = constant_time_eq(&candidate_mac, &stored_mac);
        let is_usable = batch_epoch == active_epoch
            && used_at.is_none()
            && deleted_at.is_none()
            && active_epoch > 0;
        if is_eq {
            matched_uuid = Some(sync_uuid);
            matched_usable = is_usable;
        }
    }

    if let Some(uuid) = matched_uuid
        && matched_usable
    {
        tx.execute(
            "UPDATE login_2fa_recovery_codes
             SET used_at_unix = ?1, updated_hlc = ?2
             WHERE sync_uuid = ?3 AND used_at_unix IS NULL",
            params![now_unix, hlc_now, uuid],
        )?;
        tx.commit()?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_normalization_handles_turkish_and_ambiguous_chars() {
        let norm = normalize_recovery_code("o1il-2345-abcd").unwrap();
        assert_eq!(norm.as_str(), "01112345ABCD");
        assert!(normalize_recovery_code("1234-5678-901").is_err());
        assert!(normalize_recovery_code("1234-5678-901U").is_err());
    }
}
