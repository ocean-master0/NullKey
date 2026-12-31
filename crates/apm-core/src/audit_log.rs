//! Tamper-evident hash-chained Security Audit Log & Intruder Alert tracker (`Doc 19`).
//!
//! Pre-unlock failures (`AUTH_FAILED`, `TOTP_FAILED`) append `"unsealed:"` non-secret summaries
//! linked into the `SHA3-256` chain. On the next legitimate unlock, `seal_pending_and_verify`
//! verifies continuity and attaches a keyed `HMAC-SHA3-256` (`mac_hex`) without mutating
//! `entry_hash_hex` so downstream `prev_hash_hex` links remain unbroken.

use apm_crypto::aead::domains::CTX_AUDIT_CHAIN;
use apm_crypto::aead::{decrypt_v3_field_b64, derive_v3_field_key, encrypt_v3_field_b64};
use apm_crypto::kdf::{constant_time_eq, hmac_sha3_256, sha3_256_digest};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::db::Database;
use crate::error::{Result, VaultError};
use crate::fs_security::{replace_file_safely, restrict_file_to_owner};

const SETTING_AUDIT_ANCHOR: &str = "audit_chain_anchor";
const SETTING_AUDIT_ACK_SEQ: &str = "audit_last_acknowledged_seq";
const SETTING_AUDIT_ACK_MAC: &str = "audit_last_acknowledged_mac";
pub const MAX_AUDIT_ROWS: usize = 2_000;
const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// External HMAC-sealed audit chain head stored beside the SQLite file to detect full-DB rollback attacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExternalAuditAnchor {
    last_seq: i64,
    head_hash_hex: String,
    mac_hex: String,
}

fn external_anchor_path(db: &Database) -> Option<std::path::PathBuf> {
    let db_path = db.db_path();
    let s = db_path.to_str()?;
    if s.is_empty() || s == ":memory:" {
        return None;
    }
    let parent = db_path.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    let stem = db_path.file_stem()?.to_str()?;
    Some(parent.join(format!(".{stem}.audit_anchor.json")))
}

fn compute_external_anchor_mac(
    mac_key: &[u8; 32],
    last_seq: i64,
    head_hash_hex: &str,
) -> Result<String> {
    let msg = format!("ext_anchor:{last_seq}:{head_hash_hex}");
    Ok(hex::encode(hmac_sha3_256(mac_key, msg.as_bytes())?))
}

pub(crate) fn write_external_anchor(
    db: &Database,
    mac_key: &[u8; 32],
    last_seq: i64,
    head_hash_hex: &str,
) {
    let Some(path) = external_anchor_path(db) else {
        return;
    };
    let Ok(mac_hex) = compute_external_anchor_mac(mac_key, last_seq, head_hash_hex) else {
        return;
    };
    let anchor = ExternalAuditAnchor {
        last_seq,
        head_hash_hex: head_hash_hex.to_string(),
        mac_hex,
    };
    let Ok(bytes) = serde_json::to_vec_pretty(&anchor) else {
        return;
    };
    let staging = path.with_extension("json.tmp");
    if std::fs::write(&staging, &bytes).is_ok() {
        let _ = restrict_file_to_owner(&staging);
        let _ = replace_file_safely(&staging, &path);
    }
}

/// Returns `(rollback_or_tamper_detected, existing_anchor_seq)`.
fn check_external_anchor(
    db: &Database,
    mac_key: &[u8; 32],
    db_last_seq: i64,
    db_head_hash: &str,
) -> (bool, Option<i64>) {
    let Some(path) = external_anchor_path(db) else {
        return (false, None);
    };
    if !path.is_file() {
        return (false, None);
    }
    let Ok(bytes) = std::fs::read(&path) else {
        return (true, None);
    };
    let Ok(ext) = serde_json::from_slice::<ExternalAuditAnchor>(&bytes) else {
        return (true, None);
    };
    let Ok(expected_mac) = compute_external_anchor_mac(mac_key, ext.last_seq, &ext.head_hash_hex)
    else {
        return (true, Some(ext.last_seq));
    };
    if !constant_time_eq(ext.mac_hex.as_bytes(), expected_mac.as_bytes()) {
        return (true, Some(ext.last_seq));
    }
    if db_last_seq < ext.last_seq
        || (db_last_seq == ext.last_seq
            && !constant_time_eq(db_head_hash.as_bytes(), ext.head_hash_hex.as_bytes()))
    {
        return (true, Some(ext.last_seq));
    }
    (false, Some(ext.last_seq))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditChainAnchor {
    cutoff_seq: i64,
    entry_hash_hex: String,
    mac_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditVerificationReport {
    pub total_events: usize,
    pub tamper_detected: bool,
    pub broken_at_seq: Option<i64>,
    pub unseen_alert_count: usize,
    pub latest_alert_timestamp: Option<String>,
    pub last_seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventView {
    pub seq: i64,
    pub timestamp_utc: String,
    pub event_type: String,
    pub severity: String,
    pub detail: String,
    pub sealed: bool,
}

fn compute_entry_hash_hex(
    seq: i64,
    timestamp_utc: &str,
    event_type: &str,
    severity: &str,
    detail_enc: &str,
    prev_hash_hex: &str,
) -> String {
    let material =
        format!("{seq}|{timestamp_utc}|{event_type}|{severity}|{detail_enc}|{prev_hash_hex}");
    hex::encode(sha3_256_digest(material.as_bytes()))
}

pub(crate) fn audit_mac_key(vault_dek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    derive_v3_field_key(vault_dek, b"audit_chain_mac").map_err(VaultError::from)
}

fn detail_aad(seq: i64, prev_hash_hex: &str) -> String {
    format!("audit:{seq}:{prev_hash_hex}")
}

fn load_anchor(conn: &rusqlite::Connection) -> Result<Option<AuditChainAnchor>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [SETTING_AUDIT_ANCHOR],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        Some(s) => serde_json::from_str::<AuditChainAnchor>(&s)
            .map(Some)
            .map_err(|e| VaultError::Storage(format!("corrupted audit_chain_anchor: {e}"))),
        None => Ok(None),
    }
}

fn get_last_chain_tip(conn: &rusqlite::Connection) -> Result<(i64, String)> {
    let tail: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, entry_hash_hex FROM security_audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((seq, hash)) = tail {
        return Ok((seq, hash));
    }
    if let Some(anchor) = load_anchor(conn)? {
        return Ok((anchor.cutoff_seq, anchor.entry_hash_hex));
    }
    Ok((0, GENESIS_PREV_HASH.to_string()))
}

/// Appends a pre-unlock non-secret audit event (e.g., failed Master Password / TOTP attempt).
/// NEVER pass passwords, usernames, or secrets in `safe_non_secret_detail`.
pub fn append_unsealed_audit_event(
    db: &Database,
    event_type: &str,
    severity: &str,
    safe_non_secret_detail: &str,
) -> Result<i64> {
    let ts = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let detail_enc = format!("unsealed:{safe_non_secret_detail}");
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;

    let (last_seq, prev_hash_hex) = get_last_chain_tip(&tx)?;
    let seq = last_seq + 1;
    let entry_hash_hex =
        compute_entry_hash_hex(seq, &ts, event_type, severity, &detail_enc, &prev_hash_hex);

    tx.execute(
        "INSERT INTO security_audit_log
         (seq, timestamp_utc, event_type, severity, detail_enc, prev_hash_hex, entry_hash_hex, mac_hex)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
        params![
            seq,
            ts,
            event_type,
            severity,
            detail_enc,
            prev_hash_hex,
            entry_hash_hex
        ],
    )?;
    tx.commit()?;
    Ok(seq)
}

/// Appends an encrypted, HMAC-authenticated audit event while vault is unlocked,
/// pruning entries past `MAX_AUDIT_ROWS` using an authenticated chain anchor.
pub fn append_sealed_audit_event(
    db: &Database,
    vault_dek: &[u8; 32],
    event_type: &str,
    severity: &str,
    detail: &str,
) -> Result<i64> {
    let ts = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let mac_key = audit_mac_key(vault_dek)?;
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;

    let (last_seq, prev_hash_hex) = get_last_chain_tip(&tx)?;
    let seq = last_seq + 1;
    let aad = detail_aad(seq, &prev_hash_hex);
    let detail_enc = encrypt_v3_field_b64(detail, vault_dek, CTX_AUDIT_CHAIN, aad.as_bytes())?;
    let entry_hash_hex =
        compute_entry_hash_hex(seq, &ts, event_type, severity, &detail_enc, &prev_hash_hex);
    let mac_hex = hex::encode(hmac_sha3_256(mac_key.as_ref(), entry_hash_hex.as_bytes())?);

    tx.execute(
        "INSERT INTO security_audit_log
         (seq, timestamp_utc, event_type, severity, detail_enc, prev_hash_hex, entry_hash_hex, mac_hex)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            seq,
            ts,
            event_type,
            severity,
            detail_enc,
            prev_hash_hex,
            entry_hash_hex,
            mac_hex
        ],
    )?;

    let count: i64 = tx.query_row("SELECT COUNT(*) FROM security_audit_log", [], |r| r.get(0))?;
    if count as usize > MAX_AUDIT_ROWS {
        let excess = count as usize - MAX_AUDIT_ROWS;
        // Verify existing anchor + pruned prefix chain before overwriting anchor and deleting rows (`BUG-034`).
        let existing_anchor = load_anchor(&tx).ok().flatten();
        let prefix_valid =
            verify_pruned_prefix_on_tx(&tx, &mac_key, existing_anchor.as_ref(), excess)?;
        if prefix_valid {
            let anchor_row: Option<(i64, String, Option<String>)> = tx
                .query_row(
                    "SELECT seq, entry_hash_hex, mac_hex
                     FROM security_audit_log
                     ORDER BY seq ASC
                     LIMIT 1 OFFSET ?1",
                    [excess as i64 - 1],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((cutoff_seq, entry_hash_hex, mac_hex)) = anchor_row {
                let sealed_mac = match mac_hex {
                    Some(m) => {
                        let expected_m = hex::encode(hmac_sha3_256(
                            mac_key.as_ref(),
                            entry_hash_hex.as_bytes(),
                        )?);
                        if !constant_time_eq(m.as_bytes(), expected_m.as_bytes()) {
                            tx.commit()?;
                            return Ok(seq);
                        }
                        m
                    }
                    None => {
                        hex::encode(hmac_sha3_256(mac_key.as_ref(), entry_hash_hex.as_bytes())?)
                    }
                };
                let anchor = AuditChainAnchor {
                    cutoff_seq,
                    entry_hash_hex,
                    mac_hex: Some(sealed_mac),
                };
                let anchor_json = serde_json::to_string(&anchor)
                    .map_err(|e| VaultError::Storage(format!("anchor serialize error: {e}")))?;
                tx.execute(
                    "INSERT INTO settings (key, value, updated_at)
                     VALUES (?1, ?2, CURRENT_TIMESTAMP)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
                    params![SETTING_AUDIT_ANCHOR, anchor_json],
                )?;
                tx.execute(
                    "DELETE FROM security_audit_log WHERE seq <= ?1",
                    [cutoff_seq],
                )?;
            }
        }
    }

    let committed_head = entry_hash_hex.clone();
    tx.commit()?;
    drop(conn);
    // Advance external anti-rollback anchor only if the DB hasn't already been rolled back.
    let (ext_bad, _) = check_external_anchor(db, &mac_key, seq, &committed_head);
    if !ext_bad {
        write_external_anchor(db, &mac_key, seq, &committed_head);
    }
    Ok(seq)
}

fn verify_pruned_prefix_on_tx(
    tx: &rusqlite::Transaction<'_>,
    mac_key: &[u8; 32],
    anchor: Option<&AuditChainAnchor>,
    limit: usize,
) -> Result<bool> {
    if let Some(a) = anchor {
        let Some(ref a_mac) = a.mac_hex else {
            return Ok(false);
        };
        let expected_anchor_mac = hex::encode(hmac_sha3_256(mac_key, a.entry_hash_hex.as_bytes())?);
        if !constant_time_eq(a_mac.as_bytes(), expected_anchor_mac.as_bytes()) {
            return Ok(false);
        }
    }
    let start_seq = anchor.map_or(1, |a| a.cutoff_seq + 1);
    let mut expected_prev = anchor.map_or_else(
        || GENESIS_PREV_HASH.to_string(),
        |a| a.entry_hash_hex.clone(),
    );
    let mut stmt = tx.prepare(
        "SELECT seq, timestamp_utc, event_type, severity, detail_enc, prev_hash_hex, entry_hash_hex, mac_hex
         FROM security_audit_log
         ORDER BY seq ASC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, Option<String>>(7)?,
        ))
    })?;
    for (expected_seq, row) in (start_seq..).zip(rows) {
        let (rseq, ts, et, sev, denc, prev, hash, mac_opt) = row?;
        if rseq != expected_seq || prev != expected_prev {
            return Ok(false);
        }
        let recomputed = compute_entry_hash_hex(rseq, &ts, &et, &sev, &denc, &prev);
        if !constant_time_eq(recomputed.as_bytes(), hash.as_bytes()) {
            return Ok(false);
        }
        if let Some(m) = mac_opt {
            let expected_m = hex::encode(hmac_sha3_256(mac_key, hash.as_bytes())?);
            if !constant_time_eq(m.as_bytes(), expected_m.as_bytes()) {
                return Ok(false);
            }
        }
        expected_prev = hash;
    }
    Ok(true)
}

/// Verifies hash & HMAC continuity across `security_audit_log`, seals any pending pre-unlock
/// rows by attaching `mac_hex`, and counts unseen `warn`/`critical` alerts since last acknowledge.
pub fn seal_pending_and_verify(
    db: &Database,
    vault_dek: &[u8; 32],
) -> Result<AuditVerificationReport> {
    let mac_key = audit_mac_key(vault_dek)?;
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;

    let anchor = match load_anchor(&tx) {
        Ok(a) => a,
        Err(_) => {
            return Ok(AuditVerificationReport {
                total_events: 0,
                tamper_detected: true,
                broken_at_seq: Some(0),
                unseen_alert_count: 1,
                latest_alert_timestamp: None,
                last_seq: 0,
            });
        }
    };
    let mut expected_seq = anchor.as_ref().map_or(1, |a| a.cutoff_seq + 1);
    let mut expected_prev = anchor.as_ref().map_or_else(
        || GENESIS_PREV_HASH.to_string(),
        |a| a.entry_hash_hex.clone(),
    );

    if let Some(ref a) = anchor {
        let valid = match a.mac_hex {
            Some(ref a_mac) => {
                let expected_anchor_mac = hex::encode(hmac_sha3_256(
                    mac_key.as_ref(),
                    a.entry_hash_hex.as_bytes(),
                )?);
                constant_time_eq(a_mac.as_bytes(), expected_anchor_mac.as_bytes())
            }
            None => false,
        };
        if !valid {
            return Ok(AuditVerificationReport {
                total_events: 0,
                tamper_detected: true,
                broken_at_seq: Some(a.cutoff_seq),
                unseen_alert_count: 1,
                latest_alert_timestamp: None,
                last_seq: a.cutoff_seq,
            });
        }
    }

    let ack_raw: Option<String> = tx
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [SETTING_AUDIT_ACK_SEQ],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    let ack_mac_raw: Option<String> = tx
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [SETTING_AUDIT_ACK_MAC],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .map(|s| s.trim().trim_matches('"').to_string());
    let mut ack_tampered = false;
    let ack_seq: i64 = match ack_raw.and_then(|s| s.trim().trim_matches('"').parse::<i64>().ok()) {
        Some(v) if v > 0 => {
            if let Some(ref stored_mac) = ack_mac_raw {
                let msg = format!("ack_seq:{v}");
                let expected = hex::encode(hmac_sha3_256(mac_key.as_ref(), msg.as_bytes())?);
                if constant_time_eq(stored_mac.as_bytes(), expected.as_bytes()) {
                    v
                } else {
                    ack_tampered = true;
                    0
                }
            } else {
                // Legacy unauthenticated ack_seq cannot suppress alerts (`BUG-035` / `P1-02`).
                ack_tampered = true;
                0
            }
        }
        _ => 0,
    };

    type RawAuditRow = (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    );

    let rows: Vec<RawAuditRow> = {
        let mut stmt = tx.prepare(
            "SELECT seq, timestamp_utc, event_type, severity, detail_enc,
                    prev_hash_hex, entry_hash_hex, mac_hex
             FROM security_audit_log
             ORDER BY seq ASC",
        )?;
        let mapped = stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })?;
        let mut collected = Vec::new();
        for item in mapped {
            collected.push(item?);
        }
        collected
    };

    let mut tamper_detected = false;
    let mut broken_at_seq = None;
    let mut unseen_alert_count = 0usize;
    let mut latest_alert_timestamp = None;
    let mut last_seq = anchor.as_ref().map_or(0, |a| a.cutoff_seq);
    let mut to_seal: Vec<(i64, String)> = Vec::new();

    for (seq, ts, event_type, severity, detail_enc, prev_hash_hex, entry_hash_hex, mac_hex) in &rows
    {
        if !tamper_detected {
            let recomputed =
                compute_entry_hash_hex(*seq, ts, event_type, severity, detail_enc, prev_hash_hex);
            let chain_ok = *seq == expected_seq
                && prev_hash_hex == &expected_prev
                && constant_time_eq(entry_hash_hex.as_bytes(), recomputed.as_bytes());
            if !chain_ok {
                tamper_detected = true;
                broken_at_seq = Some(expected_seq.min(*seq));
            } else if let Some(stored_mac) = mac_hex {
                let expected_mac =
                    hex::encode(hmac_sha3_256(mac_key.as_ref(), entry_hash_hex.as_bytes())?);
                if !constant_time_eq(stored_mac.as_bytes(), expected_mac.as_bytes()) {
                    tamper_detected = true;
                    broken_at_seq = Some(*seq);
                }
            } else if detail_enc.starts_with("unsealed:") {
                let new_mac =
                    hex::encode(hmac_sha3_256(mac_key.as_ref(), entry_hash_hex.as_bytes())?);
                to_seal.push((*seq, new_mac));
            } else {
                // Sealed row missing its MAC => tampered
                tamper_detected = true;
                broken_at_seq = Some(*seq);
            }
        }

        if *seq > ack_seq && (severity == "warn" || severity == "critical") {
            unseen_alert_count += 1;
            latest_alert_timestamp = Some(ts.clone());
        }

        expected_seq = *seq + 1;
        expected_prev = entry_hash_hex.clone();
        last_seq = *seq;
    }

    for (seq, new_mac) in to_seal {
        tx.execute(
            "UPDATE security_audit_log SET mac_hex = ?1 WHERE seq = ?2",
            params![new_mac, seq],
        )?;
    }
    tx.commit()?;
    drop(conn);

    if ack_tampered {
        tamper_detected = true;
    }
    let (ext_bad, ext_seq) = check_external_anchor(db, &mac_key, last_seq, &expected_prev);
    if ext_bad {
        tamper_detected = true;
        if broken_at_seq.is_none() {
            broken_at_seq = Some(last_seq);
        }
    } else if !tamper_detected && last_seq > 0 && ext_seq.is_none_or(|prev| last_seq > prev) {
        write_external_anchor(db, &mac_key, last_seq, &expected_prev);
    }
    if tamper_detected {
        unseen_alert_count = unseen_alert_count.max(1);
    }

    Ok(AuditVerificationReport {
        total_events: rows.len(),
        tamper_detected,
        broken_at_seq,
        unseen_alert_count,
        latest_alert_timestamp,
        last_seq,
    })
}

pub fn list_audit_events(
    db: &Database,
    vault_dek: &[u8; 32],
    alerts_only: bool,
    limit: usize,
) -> Result<(AuditVerificationReport, Vec<AuditEventView>)> {
    let report = seal_pending_and_verify(db, vault_dek)?;
    let conn = db.lock_conn()?;
    let cap = limit.clamp(1, 500) as i64;
    let sql = if alerts_only {
        "SELECT seq, timestamp_utc, event_type, severity, detail_enc, prev_hash_hex, mac_hex
         FROM security_audit_log
         WHERE severity IN ('warn', 'critical')
         ORDER BY seq DESC
         LIMIT ?1"
    } else {
        "SELECT seq, timestamp_utc, event_type, severity, detail_enc, prev_hash_hex, mac_hex
         FROM security_audit_log
         ORDER BY seq DESC
         LIMIT ?1"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([cap], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })?;

    let mut out = Vec::new();
    for r in rows {
        let (seq, ts, event_type, severity, detail_enc, prev_hash_hex, mac_hex) = r?;
        let detail = if let Some(rest) = detail_enc.strip_prefix("unsealed:") {
            rest.to_string()
        } else {
            let aad = detail_aad(seq, &prev_hash_hex);
            decrypt_v3_field_b64(&detail_enc, vault_dek, CTX_AUDIT_CHAIN, aad.as_bytes())
                .map(|z| z.to_string())
                .unwrap_or_else(|_| "<Tampered or unreadable audit detail>".to_string())
        };
        out.push(AuditEventView {
            seq,
            timestamp_utc: ts,
            event_type,
            severity,
            detail,
            sealed: mac_hex.is_some(),
        });
    }
    Ok((report, out))
}

pub fn acknowledge_audit_alerts(db: &Database, last_seq: i64) -> Result<()> {
    db.save_setting(SETTING_AUDIT_ACK_SEQ, &last_seq)
}

/// Persist an HMAC-authenticated audit alert acknowledgment watermark (`BUG-035`).
pub fn acknowledge_audit_alerts_sealed(
    db: &Database,
    vault_dek: &[u8; 32],
    last_seq: i64,
) -> Result<()> {
    let mac_key = audit_mac_key(vault_dek)?;
    let msg = format!("ack_seq:{last_seq}");
    let mac_hex = hex::encode(hmac_sha3_256(mac_key.as_ref(), msg.as_bytes())?);
    db.save_setting(SETTING_AUDIT_ACK_SEQ, &last_seq)?;
    db.save_setting(SETTING_AUDIT_ACK_MAC, &mac_hex)
}

/// Re-encrypt and re-MAC the entire `security_audit_log`, anchor, and ack watermark inside an
/// active `FullKeyRotation` transaction. Returns `(last_seq, head_hash_hex)` for updating the
/// external `.{stem}.audit_anchor.json` after commit.
pub(crate) fn rekey_audit_log_on_conn(
    conn: &rusqlite::Connection,
    old_dek: &[u8; 32],
    new_dek: &[u8; 32],
) -> Result<(i64, String)> {
    let new_mac_key = audit_mac_key(new_dek)?;
    let old_anchor = load_anchor(conn).ok().flatten();
    let mut prev_hash_hex = old_anchor.as_ref().map_or_else(
        || GENESIS_PREV_HASH.to_string(),
        |a| a.entry_hash_hex.clone(),
    );
    if let Some(mut anchor) = old_anchor {
        let re_mac = hex::encode(hmac_sha3_256(
            new_mac_key.as_ref(),
            anchor.entry_hash_hex.as_bytes(),
        )?);
        anchor.mac_hex = Some(re_mac);
        let json = serde_json::to_string(&anchor)
            .map_err(|e| VaultError::Storage(format!("serialize rekeyed anchor: {e}")))?;
        conn.execute(
            "INSERT INTO settings (key, value, updated_at)
             VALUES (?1, ?2, CURRENT_TIMESTAMP)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
            params![SETTING_AUDIT_ANCHOR, json],
        )?;
    }

    let rows: Vec<(i64, String, String, String, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp_utc, event_type, severity, detail_enc, prev_hash_hex
             FROM security_audit_log ORDER BY seq ASC",
        )?;
        let iter = stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?;
        iter.collect::<std::result::Result<Vec<_>, _>>()?
    };

    let mut last_seq = 0i64;
    for (seq, ts, event_type, severity, detail_enc, old_prev) in rows {
        let new_detail_enc = if detail_enc.starts_with("unsealed:") {
            detail_enc
        } else {
            let old_aad = detail_aad(seq, &old_prev);
            let new_aad = detail_aad(seq, &prev_hash_hex);
            let plain =
                decrypt_v3_field_b64(&detail_enc, old_dek, CTX_AUDIT_CHAIN, old_aad.as_bytes())
                    .unwrap_or_else(|_| {
                        Zeroizing::new("<unreadable prior audit detail>".to_string())
                    });
            encrypt_v3_field_b64(&plain, new_dek, CTX_AUDIT_CHAIN, new_aad.as_bytes())?
        };
        let entry_hash_hex = compute_entry_hash_hex(
            seq,
            &ts,
            &event_type,
            &severity,
            &new_detail_enc,
            &prev_hash_hex,
        );
        let mac_hex = hex::encode(hmac_sha3_256(
            new_mac_key.as_ref(),
            entry_hash_hex.as_bytes(),
        )?);
        conn.execute(
            "UPDATE security_audit_log
             SET detail_enc = ?1, prev_hash_hex = ?2, entry_hash_hex = ?3, mac_hex = ?4
             WHERE seq = ?5",
            params![new_detail_enc, prev_hash_hex, entry_hash_hex, mac_hex, seq],
        )?;
        prev_hash_hex = entry_hash_hex;
        last_seq = seq;
    }

    // Re-MAC acknowledgment watermark if present.
    let ack_raw: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [SETTING_AUDIT_ACK_SEQ],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(ack_seq) = ack_raw.and_then(|s| s.trim().trim_matches('"').parse::<i64>().ok())
        && ack_seq > 0
    {
        let msg = format!("ack_seq:{ack_seq}");
        let ack_mac = hex::encode(hmac_sha3_256(new_mac_key.as_ref(), msg.as_bytes())?);
        let json = serde_json::to_string(&ack_mac)
            .map_err(|e| VaultError::Storage(format!("serialize rekeyed ack mac: {e}")))?;
        conn.execute(
            "INSERT INTO settings (key, value, updated_at)
             VALUES (?1, ?2, CURRENT_TIMESTAMP)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
            params![SETTING_AUDIT_ACK_MAC, json],
        )?;
    }
    Ok((last_seq, prev_hash_hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn audit_chain_seals_pre_unlock_events_and_detects_deletion_or_mutation() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("vault.db")).unwrap();
        let dek = [15u8; 32];

        append_unsealed_audit_event(&db, "AUTH_FAILED", "warn", "Wrong master password (#1)")
            .unwrap();
        append_unsealed_audit_event(&db, "AUTH_FAILED", "critical", "Wrong master password (#2)")
            .unwrap();
        append_sealed_audit_event(&db, &dek, "AUTH_SUCCESS", "info", "Vault unlocked").unwrap();

        let report = seal_pending_and_verify(&db, &dek).unwrap();
        assert!(!report.tamper_detected);
        assert_eq!(report.total_events, 3);
        assert_eq!(report.unseen_alert_count, 2);

        let (_, events) = list_audit_events(&db, &dek, false, 50).unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.sealed));

        acknowledge_audit_alerts_sealed(&db, &dek, report.last_seq).unwrap();
        let report_acked = seal_pending_and_verify(&db, &dek).unwrap();
        assert_eq!(report_acked.unseen_alert_count, 0);

        // Tamper test 1: mutate middle event type
        {
            let conn = db.lock_conn().unwrap();
            conn.execute(
                "UPDATE security_audit_log SET event_type = 'TAMPERED' WHERE seq = 2",
                [],
            )
            .unwrap();
        }
        let tampered = seal_pending_and_verify(&db, &dek).unwrap();
        assert!(tampered.tamper_detected);
        assert_eq!(tampered.broken_at_seq, Some(2));

        // Tamper test 2: delete row breaks seq continuity
        let dir2 = TempDir::new().unwrap();
        let db2 = Database::open(dir2.path().join("vault2.db")).unwrap();
        append_sealed_audit_event(&db2, &dek, "VAULT_CREATED", "info", "init").unwrap();
        append_sealed_audit_event(&db2, &dek, "EXPORT_CREATED", "warn", "pqvault").unwrap();
        append_sealed_audit_event(&db2, &dek, "AUTH_SUCCESS", "info", "login").unwrap();
        {
            let conn = db2.lock_conn().unwrap();
            conn.execute("DELETE FROM security_audit_log WHERE seq = 2", [])
                .unwrap();
        }
        let deleted = seal_pending_and_verify(&db2, &dek).unwrap();
        assert!(deleted.tamper_detected);
        assert_eq!(deleted.broken_at_seq, Some(2));

        // Tamper test 3: corrupt anchor JSON or forged null mac_hex must set tamper_detected (BUG-008)
        let dir3 = TempDir::new().unwrap();
        let db3 = Database::open(dir3.path().join("vault3.db")).unwrap();
        append_sealed_audit_event(&db3, &dek, "VAULT_CREATED", "info", "init").unwrap();
        db3.save_setting(
            SETTING_AUDIT_ANCHOR,
            &serde_json::json!({ "cutoff_seq": 1, "mac_hex": null }),
        )
        .unwrap();
        let forged_anchor = seal_pending_and_verify(&db3, &dek).unwrap();
        assert!(forged_anchor.tamper_detected);

        db3.save_setting(SETTING_AUDIT_ANCHOR, &"{broken-json")
            .unwrap();
        let corrupt_anchor = seal_pending_and_verify(&db3, &dek).unwrap();
        assert!(corrupt_anchor.tamper_detected);
    }

    #[test]
    fn external_audit_anchor_detects_full_db_rollback_and_mac_tampering() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("vault.db");
        let backup_path = dir.path().join("old_snapshot.db");
        let dek = [21u8; 32];

        {
            let db = Database::open(&db_path).unwrap();
            append_sealed_audit_event(&db, &dek, "VAULT_CREATED", "info", "init").unwrap();
            let rep1 = seal_pending_and_verify(&db, &dek).unwrap();
            assert!(!rep1.tamper_detected);
            db.lock_conn()
                .unwrap()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
            std::fs::copy(&db_path, &backup_path).unwrap();

            // Advance the live DB (and external sidecar anchor) past the backup snapshot.
            append_sealed_audit_event(&db, &dek, "AUTH_SUCCESS", "info", "later login").unwrap();
            let rep2 = seal_pending_and_verify(&db, &dek).unwrap();
            assert!(!rep2.tamper_detected);
            assert_eq!(rep2.last_seq, 2);
        }

        // Simulate an attacker replacing vault.db with the older snapshot while sidecar remains.
        std::fs::copy(&backup_path, &db_path).unwrap();
        let _ = std::fs::remove_file(dir.path().join("vault.db-wal"));
        let _ = std::fs::remove_file(dir.path().join("vault.db-shm"));

        let rolled_back_db = Database::open(&db_path).unwrap();
        let rep_after = seal_pending_and_verify(&rolled_back_db, &dek).unwrap();
        assert!(rep_after.tamper_detected);
        assert_eq!(rep_after.last_seq, 1);

        // Tampering the external anchor file itself must also flag tamper_detected.
        let anchor_file = external_anchor_path(&rolled_back_db).unwrap();
        std::fs::write(&anchor_file, b"{corrupt").unwrap();
        let rep_bad_file = seal_pending_and_verify(&rolled_back_db, &dek).unwrap();
        assert!(rep_bad_file.tamper_detected);
    }
}
