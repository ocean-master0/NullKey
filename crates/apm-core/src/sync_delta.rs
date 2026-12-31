//! Shared `user_version = 3` Sync Engine: Fixed-Width Hex HLC, AAD v4, 12-Step Migration,
//! `KeyRotationCert`, Trash/Resurrection, and Monotonic Latches (`M0b / Phase 0`).

use std::collections::HashMap;
use std::path::PathBuf;

use apm_crypto::aead::domains::{CTX_CUSTOM_FIELDS, CTX_PASSWORD_HISTORY};
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::pqc::{
    HybridSigningKeypair, HybridVerifyingKey, push_length_prefixed, signing_fingerprint_v2,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::Database;
use crate::error::{Result, VaultError};

pub const SYNC_SCHEMA_VERSION: u32 = 3;
pub const ZERO_HLC: &str = "0000000000000000:00000000:00000000";
pub const HLC_MAX_FUTURE_SKEW_MS: u64 = 86_400_000; // +24h
pub const TRASH_RETENTION_SECS: i64 = 30 * 86_400; // 30 days
pub const TOMBSTONE_GC_SECS: i64 = 180 * 86_400; // 180 days

const CTX_BACKUP_CODE: &[u8] = b"backup-code";
const LEGACY_AAD_BACKUP_CODE: &[u8] = b"backup_codes:encrypted_code:3";

// ==================== AAD v4 HELPERS ====================

pub fn aad_v4_history(password_sync_uuid: &str, hist_sync_uuid: &str) -> Vec<u8> {
    format!("pwd_history:{password_sync_uuid}:{hist_sync_uuid}:4").into_bytes()
}

pub fn aad_v4_custom_field(
    parent_kind: &str,
    parent_sync_uuid: &str,
    field_sync_uuid: &str,
    col: &str,
) -> Vec<u8> {
    format!("custom_fields:{parent_kind}:{parent_sync_uuid}:{field_sync_uuid}:{col}:4").into_bytes()
}

pub fn aad_v4_backup_code(code_sync_uuid: &str) -> Vec<u8> {
    format!("backup_codes:{code_sync_uuid}:4").into_bytes()
}

pub fn aad_v4_totp_secret(totp_epoch: u64) -> Vec<u8> {
    format!("login_2fa_state:totp_secret:{totp_epoch}:4").into_bytes()
}

pub(crate) fn is_v3_conn(conn: &Connection) -> bool {
    conn.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
        .unwrap_or(2)
        >= SYNC_SCHEMA_VERSION
}

pub(crate) fn fallback_hlc_now() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    format!("{ms:016x}:00000000:local")
}

// ==================== FIXED-WIDTH HEX HLC ====================

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Hlc {
    pub wall_ms: u64,
    pub counter: u32,
    pub device_id: String,
}

impl Hlc {
    pub fn to_wire(&self) -> String {
        format!(
            "{:016x}:{:08x}:{}",
            self.wall_ms, self.counter, self.device_id
        )
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let mut parts = raw.splitn(3, ':');
        let (Some(w), Some(c), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(VaultError::Validation(format!("malformed HLC '{raw}'")));
        };
        if w.len() != 16 || c.len() != 8 || d.is_empty() {
            return Err(VaultError::Validation(format!("HLC width invalid '{raw}'")));
        }
        let wall_ms = u64::from_str_radix(w, 16)
            .map_err(|_| VaultError::Validation("invalid HLC wall_ms hex".into()))?;
        let counter = u32::from_str_radix(c, 16)
            .map_err(|_| VaultError::Validation("invalid HLC counter hex".into()))?;
        Ok(Self {
            wall_ms,
            counter,
            device_id: d.to_string(),
        })
    }

    /// Generate the next local HLC given physical UTC millis `now_ms`.
    pub fn tick_local(prev: Option<&Hlc>, now_ms: u64, device_id: &str) -> Result<Self> {
        let (wall_ms, counter) = match prev {
            Some(p) if now_ms <= p.wall_ms => (
                p.wall_ms,
                p.counter
                    .checked_add(1)
                    .ok_or_else(|| VaultError::Storage("HLC counter overflow".into()))?,
            ),
            _ => (now_ms, 0),
        };
        Ok(Self {
            wall_ms,
            counter,
            device_id: device_id.to_string(),
        })
    }

    /// Observe a remote HLC with strict `+24h` future clock-skew rejection.
    pub fn observe_remote(
        local: Option<&Hlc>,
        remote: &Hlc,
        now_ms: u64,
        self_device_id: &str,
    ) -> Result<Self> {
        if remote.wall_ms > now_ms.saturating_add(HLC_MAX_FUTURE_SKEW_MS) {
            return Err(VaultError::Validation(
                "Peer clock is more than 24 hours ahead — fix device time before syncing".into(),
            ));
        }
        let l_wall = local.map(|x| x.wall_ms).unwrap_or(0);
        let l_ctr = local.map(|x| x.counter).unwrap_or(0);
        let next_wall = l_wall.max(remote.wall_ms).max(now_ms);
        let next_ctr = if next_wall == l_wall && next_wall == remote.wall_ms {
            l_ctr.max(remote.counter).saturating_add(1)
        } else if next_wall == l_wall {
            l_ctr.saturating_add(1)
        } else if next_wall == remote.wall_ms {
            remote.counter.saturating_add(1)
        } else {
            0
        };
        Ok(Self {
            wall_ms: next_wall,
            counter: next_ctr,
            device_id: self_device_id.to_string(),
        })
    }
}

// ==================== FROZEN `base_hlc` DIVERGENCE ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DivergenceKind {
    NoOp,
    FastForwardRemote,
    KeepLocal,
    Conflict,
}

/// Evaluate causal divergence using Rust `Option` (never SQL `NULL == NULL`!).
pub fn classify_divergence(
    local_updated: &str,
    local_base: Option<&str>,
    remote_updated: &str,
    remote_base: Option<&str>,
) -> DivergenceKind {
    if local_updated == remote_updated {
        return DivergenceKind::NoOp;
    }
    if remote_base == Some(local_updated) {
        return DivergenceKind::FastForwardRemote;
    }
    if local_base == Some(remote_updated) {
        return DivergenceKind::KeepLocal;
    }
    DivergenceKind::Conflict
}

// ==================== SPLIT EPOCHS & `KeyRotationCert` ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyEpochs {
    pub pwd_wrap_epoch: u64,
    pub dek_epoch: u64,
}

/// Old-key-signed certificate proving a legitimate `FullKeyRotation` transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationCert {
    pub profile_id: String,
    pub old_dek_epoch: u64,
    pub new_dek_epoch: u64,
    pub old_mldsa65_vk: Vec<u8>,
    pub old_ed25519_vk: [u8; 32],
    pub new_mldsa65_vk: Vec<u8>,
    pub new_ed25519_vk: [u8; 32],
    pub new_mlkem1024_pk: Vec<u8>,
    pub new_x25519_pk: [u8; 32],
    pub issued_at_unix: i64,
    pub sig_mldsa65: Vec<u8>,
    pub sig_ed25519: Vec<u8>,
}

impl KeyRotationCert {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(6000);
        push_length_prefixed(&mut buf, b"nullkey/key-rotation-cert/v1");
        push_length_prefixed(&mut buf, self.profile_id.as_bytes());
        buf.extend_from_slice(&self.old_dek_epoch.to_be_bytes());
        buf.extend_from_slice(&self.new_dek_epoch.to_be_bytes());
        push_length_prefixed(&mut buf, &self.old_mldsa65_vk);
        push_length_prefixed(&mut buf, &self.old_ed25519_vk);
        push_length_prefixed(&mut buf, &self.new_mldsa65_vk);
        push_length_prefixed(&mut buf, &self.new_ed25519_vk);
        push_length_prefixed(&mut buf, &self.new_mlkem1024_pk);
        push_length_prefixed(&mut buf, &self.new_x25519_pk);
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        profile_id: &str,
        old_dek_epoch: u64,
        new_dek_epoch: u64,
        old_signer: &HybridSigningKeypair,
        new_vk: &HybridVerifyingKey,
        new_mlkem1024_pk: &[u8],
        new_x25519_pk: [u8; 32],
        issued_at_unix: i64,
    ) -> Result<Self> {
        if new_dek_epoch <= old_dek_epoch {
            return Err(VaultError::Validation(
                "new_dek_epoch must exceed old_dek_epoch".into(),
            ));
        }
        let mut cert = Self {
            profile_id: profile_id.to_string(),
            old_dek_epoch,
            new_dek_epoch,
            old_mldsa65_vk: old_signer.verifying_key().mldsa65_vk.clone(),
            old_ed25519_vk: old_signer.verifying_key().ed25519_vk,
            new_mldsa65_vk: new_vk.mldsa65_vk.clone(),
            new_ed25519_vk: new_vk.ed25519_vk,
            new_mlkem1024_pk: new_mlkem1024_pk.to_vec(),
            new_x25519_pk,
            issued_at_unix,
            sig_mldsa65: Vec::new(),
            sig_ed25519: Vec::new(),
        };
        let sig = old_signer.sign(&cert.canonical_bytes())?;
        cert.sig_mldsa65 = sig.mldsa65_sig;
        cert.sig_ed25519 = sig.ed25519_sig;
        Ok(cert)
    }

    pub fn verify_chained_from(&self, expected_old_vk: &HybridVerifyingKey) -> Result<()> {
        if self.new_dek_epoch <= self.old_dek_epoch {
            return Err(VaultError::Authentication(
                "rotation cert epoch did not advance".into(),
            ));
        }
        if self.old_mldsa65_vk != expected_old_vk.mldsa65_vk
            || self.old_ed25519_vk != expected_old_vk.ed25519_vk
        {
            return Err(VaultError::Authentication(
                "rotation cert old key does not match pinned key".into(),
            ));
        }
        let sig = apm_crypto::pqc::HybridSignature {
            mldsa65_sig: self.sig_mldsa65.clone(),
            ed25519_sig: self.sig_ed25519.clone(),
        };
        expected_old_vk
            .verify(&self.canonical_bytes(), &sig)
            .map_err(|_| VaultError::Authentication("rotation cert signature invalid".into()))
    }

    pub fn new_signing_fingerprint_v2(&self) -> String {
        signing_fingerprint_v2(&self.new_mldsa65_vk, &self.new_ed25519_vk)
    }
}

pub fn get_vault_key_epochs(db: &Database) -> Result<VaultKeyEpochs> {
    let conn = db.lock_conn()?;
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT pwd_wrap_epoch, dek_epoch FROM vault_keys WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        Some((p, d)) => VaultKeyEpochs {
            pwd_wrap_epoch: p.max(1) as u64,
            dek_epoch: d.max(1) as u64,
        },
        None => VaultKeyEpochs {
            pwd_wrap_epoch: 1,
            dek_epoch: 1,
        },
    })
}

pub fn bump_pwd_wrap_epoch(db: &Database) -> Result<u64> {
    let conn = db.lock_conn()?;
    conn.execute(
        "UPDATE vault_keys SET pwd_wrap_epoch = pwd_wrap_epoch + 1 WHERE id = 1",
        [],
    )?;
    let next: i64 = conn.query_row(
        "SELECT pwd_wrap_epoch FROM vault_keys WHERE id = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(next.max(1) as u64)
}

// ==================== `qsafe_anchors` (64-char hex TEXT + Fork Fail-Closed) ====================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QsafeAnchorRow {
    pub safe_id: String,
    pub manifest_seq: u64,
    pub manifest_sha256: String, // 64-char lowercase hex matching quantum_safe.rs!
    pub updated_hlc: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorMergeOutcome {
    Accepted(QsafeAnchorRow),
    KeptLocal,
    ManifestFork {
        safe_id: String,
        seq: u64,
        local_sha256: String,
        remote_sha256: String,
    },
}

pub fn merge_qsafe_anchor(db: &Database, remote: &QsafeAnchorRow) -> Result<AnchorMergeOutcome> {
    if remote.manifest_sha256.len() != 64
        || !remote
            .manifest_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(VaultError::Validation(
            "qsafe anchor manifest_sha256 must be 64-char hex".into(),
        ));
    }
    let conn = db.lock_conn()?;
    let existing: Option<(i64, String)> = conn
        .query_row(
            "SELECT manifest_seq, manifest_sha256 FROM qsafe_anchors WHERE safe_id = ?1",
            [&remote.safe_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match existing {
        Some((seq, _hash)) if (seq as u64) > remote.manifest_seq => {
            Ok(AnchorMergeOutcome::KeptLocal)
        }
        Some((seq, hash))
            if (seq as u64) == remote.manifest_seq
                && !hash.eq_ignore_ascii_case(&remote.manifest_sha256) =>
        {
            Ok(AnchorMergeOutcome::ManifestFork {
                safe_id: remote.safe_id.clone(),
                seq: seq as u64,
                local_sha256: hash,
                remote_sha256: remote.manifest_sha256.clone(),
            })
        }
        Some((seq, _)) if (seq as u64) == remote.manifest_seq => Ok(AnchorMergeOutcome::KeptLocal),
        _ => {
            let norm_hash = remote.manifest_sha256.to_ascii_lowercase();
            conn.execute(
                "INSERT INTO qsafe_anchors (safe_id, manifest_seq, manifest_sha256, updated_hlc)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(safe_id) DO UPDATE SET
                     manifest_seq = excluded.manifest_seq,
                     manifest_sha256 = excluded.manifest_sha256,
                     updated_hlc = excluded.updated_hlc",
                params![
                    remote.safe_id,
                    remote.manifest_seq as i64,
                    norm_hash,
                    remote.updated_hlc
                ],
            )?;
            Ok(AnchorMergeOutcome::Accepted(QsafeAnchorRow {
                safe_id: remote.safe_id.clone(),
                manifest_seq: remote.manifest_seq,
                manifest_sha256: norm_hash,
                updated_hlc: remote.updated_hlc.clone(),
            }))
        }
    }
}

pub fn get_qsafe_anchor(db: &Database, safe_id: &str) -> Result<Option<QsafeAnchorRow>> {
    let conn = db.lock_conn()?;
    let row = conn
        .query_row(
            "SELECT safe_id, manifest_seq, manifest_sha256, updated_hlc
             FROM qsafe_anchors WHERE safe_id = ?1",
            [safe_id],
            |r| {
                Ok(QsafeAnchorRow {
                    safe_id: r.get(0)?,
                    manifest_seq: r.get::<_, i64>(1)?.max(0) as u64,
                    manifest_sha256: r.get(2)?,
                    updated_hlc: r.get(3)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

pub fn list_qsafe_anchors(db: &Database) -> Result<Vec<QsafeAnchorRow>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT safe_id, manifest_seq, manifest_sha256, updated_hlc
         FROM qsafe_anchors ORDER BY safe_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(QsafeAnchorRow {
            safe_id: r.get(0)?,
            manifest_seq: r.get::<_, i64>(1)?.max(0) as u64,
            manifest_sha256: r.get(2)?,
            updated_hlc: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

// ==================== 12-STEP SQLITE REBUILD (`user_version 2 -> 3`) ====================

#[derive(Debug, Clone, Default)]
pub struct V3MigrationReport {
    pub backup_path: Option<PathBuf>,
    pub dropped_orphan_custom_fields: usize,
    pub reencrypted_history_rows: usize,
    pub reencrypted_custom_field_rows: usize,
    pub reencrypted_backup_code_rows: usize,
    pub skipped_quarantined_rows: usize,
}

/// Idempotently upgrade a V2 database (`passwords.db` or `decoy.db`) to the shared `user_version = 3`
/// sync-ready schema with AAD v4, partial unique blind indexes, Trash, Favorites, and `login_2fa_state`.
pub fn migrate_db_to_v3_sync_schema(
    db: &Database,
    vault_dek: &[u8; 32],
    _local_device_id: &str,
) -> Result<V3MigrationReport> {
    let cur_ver = db.schema_version()?;
    if cur_ver >= SYNC_SCHEMA_VERSION {
        return Ok(V3MigrationReport::default());
    }
    if cur_ver < 2 {
        return Err(VaultError::Migration(
            "V1 database must migrate to V2 before V3 sync rebuild".into(),
        ));
    }

    let mut report = V3MigrationReport::default();

    // Step 1: Atomic online pre-migration snapshot beside the DB file (`<stem>.pre_aad_v4.db`).
    if let Some(db_file) = db.db_file_path()?
        && let (Some(parent), Some(stem)) = (db_file.parent(), db_file.file_stem())
    {
        let snap = parent.join(format!("{}.pre_aad_v4.db", stem.to_string_lossy()));
        let _ = db.create_vault_backup(&snap)?;
        report.backup_path = Some(snap);
    }

    db.ensure_v3_schema_columns()?;
    let mut conn = db.lock_conn()?;

    // Step 2: Disable FKs temporarily during atomic 12-step table rebuild.
    conn.execute_batch("PRAGMA foreign_keys = OFF; BEGIN EXCLUSIVE;")?;
    let res = rebuild_tables_to_v3(&mut conn, vault_dek, &mut report);
    match res {
        Ok(()) => {
            conn.execute_batch("PRAGMA foreign_key_check; PRAGMA user_version = 3; COMMIT; PRAGMA foreign_keys = ON;")?;
            Ok(report)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK; PRAGMA foreign_keys = ON;");
            Err(e)
        }
    }
}

fn rebuild_tables_to_v3(
    conn: &mut Connection,
    vault_dek: &[u8; 32],
    report: &mut V3MigrationReport,
) -> Result<()> {
    // --- Rebuild `passwords` ---
    conn.execute_batch(
        "CREATE TABLE passwords_v4 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sync_uuid TEXT NOT NULL UNIQUE,
            website TEXT NOT NULL,
            website_blind_idx TEXT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            notes TEXT NULL,
            totp_secret TEXT NULL,
            totp_meta TEXT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            password_updated_at TIMESTAMP NULL,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000',
            trashed_at_hlc TEXT NULL,
            deleted_at_hlc TEXT NULL,
            base_hlc TEXT NULL,
            sync_rev INTEGER NOT NULL DEFAULT 0
        );",
    )?;
    let mut pwd_uuid_map: HashMap<i64, String> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, website, website_blind_idx, username, password, notes,
                    totp_secret, totp_meta, crypto_version, password_updated_at,
                    created_at, updated_at FROM passwords",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
            ))
        })?;
        let collected: Vec<_> = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, site, blind, user, pwd, notes, totp, tmeta, cv, p_upd, c_at, u_at) in collected {
            let sync_uuid = Uuid::new_v4().to_string();
            if cv == 0 {
                report.skipped_quarantined_rows += 1;
            }
            conn.execute(
                "INSERT INTO passwords_v4 (
                    id, sync_uuid, website, website_blind_idx, username, password, notes,
                    totp_secret, totp_meta, crypto_version, password_updated_at,
                    is_favorite, created_at, updated_at, updated_hlc
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,0,?12,?13,?14)",
                params![
                    id, sync_uuid, site, blind, user, pwd, notes, totp, tmeta, cv, p_upd, c_at,
                    u_at, ZERO_HLC
                ],
            )?;
            pwd_uuid_map.insert(id, sync_uuid);
        }
    }

    // --- Rebuild `secure_notes` ---
    conn.execute_batch(
        "CREATE TABLE secure_notes_v4 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sync_uuid TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            title_blind_idx TEXT NULL,
            content TEXT NOT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000',
            trashed_at_hlc TEXT NULL,
            deleted_at_hlc TEXT NULL,
            base_hlc TEXT NULL,
            sync_rev INTEGER NOT NULL DEFAULT 0
        );",
    )?;
    let mut note_uuid_map: HashMap<i64, String> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, title, title_blind_idx, content, crypto_version, created_at, updated_at
             FROM secure_notes",
        )?;
        let collected: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, title, blind, content, cv, c_at, u_at) in collected {
            let sync_uuid = Uuid::new_v4().to_string();
            conn.execute(
                "INSERT INTO secure_notes_v4 (
                    id, sync_uuid, title, title_blind_idx, content, crypto_version,
                    is_favorite, created_at, updated_at, updated_hlc
                 ) VALUES (?1,?2,?3,?4,?5,?6,0,?7,?8,?9)",
                params![
                    id, sync_uuid, title, blind, content, cv, c_at, u_at, ZERO_HLC
                ],
            )?;
            note_uuid_map.insert(id, sync_uuid);
        }
    }

    // --- Rebuild `vault_cards` (`sync_uuid := id`) ---
    conn.execute_batch(
        "CREATE TABLE vault_cards_v4 (
            id TEXT PRIMARY KEY,
            sync_uuid TEXT NOT NULL UNIQUE,
            enc_title TEXT NOT NULL,
            title_blind_idx TEXT NULL,
            enc_brand TEXT NOT NULL,
            enc_last4 TEXT NOT NULL,
            enc_cardholder TEXT NOT NULL,
            enc_number TEXT NOT NULL,
            enc_exp_month TEXT NOT NULL,
            enc_exp_year TEXT NOT NULL,
            enc_cvv TEXT NOT NULL,
            enc_pin TEXT NOT NULL,
            enc_notes TEXT NOT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000',
            trashed_at_hlc TEXT NULL,
            deleted_at_hlc TEXT NULL,
            base_hlc TEXT NULL,
            sync_rev INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO vault_cards_v4 (
            id, sync_uuid, enc_title, title_blind_idx, enc_brand, enc_last4, enc_cardholder,
            enc_number, enc_exp_month, enc_exp_year, enc_cvv, enc_pin, enc_notes,
            crypto_version, is_favorite, created_at, updated_at, updated_hlc
        )
        SELECT id, id, enc_title, title_blind_idx, enc_brand, enc_last4, enc_cardholder,
               enc_number, enc_exp_month, enc_exp_year, enc_cvv, enc_pin, enc_notes,
               crypto_version, 0, created_at, updated_at, '0000000000000000:00000000:00000000'
        FROM vault_cards;",
    )?;

    // --- Rebuild `vault_identities` (`sync_uuid := id`) ---
    conn.execute_batch(
        "CREATE TABLE vault_identities_v4 (
            id TEXT PRIMARY KEY,
            sync_uuid TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            enc_title TEXT NOT NULL,
            title_blind_idx TEXT NULL,
            enc_subtitle TEXT NOT NULL,
            enc_payload_json TEXT NOT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000',
            trashed_at_hlc TEXT NULL,
            deleted_at_hlc TEXT NULL,
            base_hlc TEXT NULL,
            sync_rev INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO vault_identities_v4 (
            id, sync_uuid, kind, enc_title, title_blind_idx, enc_subtitle, enc_payload_json,
            crypto_version, is_favorite, created_at, updated_at, updated_hlc
        )
        SELECT id, id, kind, enc_title, title_blind_idx, enc_subtitle, enc_payload_json,
               crypto_version, 0, created_at, updated_at, '0000000000000000:00000000:00000000'
        FROM vault_identities;",
    )?;

    // --- Rebuild `password_history` (AAD v3 -> v4) ---
    conn.execute_batch(
        "CREATE TABLE password_history_v4 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sync_uuid TEXT NOT NULL UNIQUE,
            password_id INTEGER NOT NULL,
            password_sync_uuid TEXT NOT NULL,
            seq INTEGER NOT NULL,
            encrypted_password TEXT NOT NULL,
            is_conflict_archive INTEGER NOT NULL DEFAULT 0,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            replaced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000',
            deleted_at_hlc TEXT NULL,
            base_hlc TEXT NULL,
            sync_rev INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(password_id) REFERENCES passwords(id) ON DELETE CASCADE
        );",
    )?;
    {
        let mut stmt = conn.prepare(
            "SELECT id, password_id, seq, encrypted_password, crypto_version, replaced_at
             FROM password_history",
        )?;
        let collected: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, pid, seq, enc_pwd, cv, r_at) in collected {
            let Some(p_uuid) = pwd_uuid_map.get(&pid) else {
                continue;
            };
            let sync_uuid = Uuid::new_v4().to_string();
            let old_aad = format!("pwd_history:{pid}:{seq}");
            let (new_enc, new_cv) = if cv == 0 {
                report.skipped_quarantined_rows += 1;
                (enc_pwd, 0)
            } else if let Ok(pt) = decrypt_v3_field_b64(
                &enc_pwd,
                vault_dek,
                CTX_PASSWORD_HISTORY,
                old_aad.as_bytes(),
            ) {
                let aad4 = aad_v4_history(p_uuid, &sync_uuid);
                report.reencrypted_history_rows += 1;
                (
                    encrypt_v3_field_b64(&pt, vault_dek, CTX_PASSWORD_HISTORY, &aad4)?,
                    4,
                )
            } else {
                (enc_pwd, cv)
            };
            conn.execute(
                "INSERT INTO password_history_v4 (
                    id, sync_uuid, password_id, password_sync_uuid, seq, encrypted_password,
                    is_conflict_archive, crypto_version, replaced_at, updated_hlc
                 ) VALUES (?1,?2,?3,?4,?5,?6,0,?7,?8,?9)",
                params![
                    id, sync_uuid, pid, p_uuid, seq, new_enc, new_cv, r_at, ZERO_HLC
                ],
            )?;
        }
    }

    // --- Rebuild `entry_custom_fields` (AAD v3 -> v4, drop orphans cleanly!) ---
    conn.execute_batch(
        "CREATE TABLE entry_custom_fields_v4 (
            id TEXT PRIMARY KEY,
            sync_uuid TEXT NOT NULL UNIQUE,
            parent_kind TEXT NOT NULL,
            parent_id TEXT NOT NULL,
            parent_sync_uuid TEXT NOT NULL,
            seq INTEGER NOT NULL,
            field_type TEXT NOT NULL,
            enc_label TEXT NOT NULL,
            enc_value TEXT NOT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000',
            deleted_at_hlc TEXT NULL,
            base_hlc TEXT NULL,
            sync_rev INTEGER NOT NULL DEFAULT 0
        );",
    )?;
    {
        let mut stmt = conn.prepare(
            "SELECT id, parent_kind, parent_id, seq, field_type, enc_label, enc_value, crypto_version, created_at
             FROM entry_custom_fields",
        )?;
        let collected: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Option<String>>(8)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, pkind, pid, seq, ftype, elabel, evalue, cv, c_at) in collected {
            let parent_sync = match pkind.as_str() {
                "password" => pid
                    .parse::<i64>()
                    .ok()
                    .and_then(|n| pwd_uuid_map.get(&n).cloned()),
                "note" => pid
                    .parse::<i64>()
                    .ok()
                    .and_then(|n| note_uuid_map.get(&n).cloned()),
                "card" | "identity" => Some(pid.clone()),
                _ => None,
            };
            let Some(p_uuid) = parent_sync else {
                report.dropped_orphan_custom_fields += 1;
                continue;
            };
            let old_lbl_aad = format!("custom_fields:{pkind}:{pid}:label:3");
            let old_val_aad = format!("custom_fields:{pkind}:{pid}:value:3");
            let (new_lbl, new_val, new_cv) = if cv == 0 {
                report.skipped_quarantined_rows += 1;
                (elabel, evalue, 0)
            } else if let (Ok(pl), Ok(pv)) = (
                decrypt_v3_field_b64(
                    &elabel,
                    vault_dek,
                    CTX_CUSTOM_FIELDS,
                    old_lbl_aad.as_bytes(),
                ),
                decrypt_v3_field_b64(
                    &evalue,
                    vault_dek,
                    CTX_CUSTOM_FIELDS,
                    old_val_aad.as_bytes(),
                ),
            ) {
                let nl = encrypt_v3_field_b64(
                    &pl,
                    vault_dek,
                    CTX_CUSTOM_FIELDS,
                    &aad_v4_custom_field(&pkind, &p_uuid, &id, "label"),
                )?;
                let nv = encrypt_v3_field_b64(
                    &pv,
                    vault_dek,
                    CTX_CUSTOM_FIELDS,
                    &aad_v4_custom_field(&pkind, &p_uuid, &id, "value"),
                )?;
                report.reencrypted_custom_field_rows += 1;
                (nl, nv, 4)
            } else {
                (elabel, evalue, cv)
            };
            conn.execute(
                "INSERT INTO entry_custom_fields_v4 (
                    id, sync_uuid, parent_kind, parent_id, parent_sync_uuid, seq, field_type,
                    enc_label, enc_value, crypto_version, created_at, updated_hlc
                 ) VALUES (?1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    id, pkind, pid, p_uuid, seq, ftype, new_lbl, new_val, new_cv, c_at, ZERO_HLC
                ],
            )?;
        }
    }

    // --- Rebuild `backup_codes` (AAD v3 -> v4 row-bound) ---
    conn.execute_batch(
        "CREATE TABLE backup_codes_v4 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sync_uuid TEXT NOT NULL UNIQUE,
            platform_id TEXT NOT NULL,
            platform_name TEXT NOT NULL,
            password_id INTEGER NULL,
            password_sync_uuid TEXT NULL,
            encrypted_code TEXT NOT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            is_used INTEGER NOT NULL DEFAULT 0,
            used_at TIMESTAMP NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000',
            deleted_at_hlc TEXT NULL,
            base_hlc TEXT NULL,
            sync_rev INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(password_id) REFERENCES passwords(id) ON DELETE SET NULL
        );",
    )?;
    {
        let mut stmt = conn.prepare(
            "SELECT id, platform_id, platform_name, password_id, encrypted_code,
                    crypto_version, is_used, used_at, created_at, updated_at
             FROM backup_codes",
        )?;
        let collected: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, plat_id, plat_name, pid, enc_code, cv, is_used, used_at, c_at, u_at) in collected {
            let sync_uuid = Uuid::new_v4().to_string();
            let p_uuid = pid.and_then(|n| pwd_uuid_map.get(&n).cloned());
            let (new_enc, new_cv) = if cv == 0 {
                report.skipped_quarantined_rows += 1;
                (enc_code, 0)
            } else if let Ok(pt) = decrypt_v3_field_b64(
                &enc_code,
                vault_dek,
                CTX_BACKUP_CODE,
                LEGACY_AAD_BACKUP_CODE,
            ) {
                report.reencrypted_backup_code_rows += 1;
                (
                    encrypt_v3_field_b64(
                        &pt,
                        vault_dek,
                        CTX_BACKUP_CODE,
                        &aad_v4_backup_code(&sync_uuid),
                    )?,
                    4,
                )
            } else {
                (enc_code, cv)
            };
            conn.execute(
                "INSERT INTO backup_codes_v4 (
                    id, sync_uuid, platform_id, platform_name, password_id, password_sync_uuid,
                    encrypted_code, crypto_version, is_used, used_at, created_at, updated_at, updated_hlc
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                params![
                    id, sync_uuid, plat_id, plat_name, pid, p_uuid, new_enc, new_cv, is_used, used_at, c_at, u_at, ZERO_HLC
                ],
            )?;
        }
    }

    // Swap all 7 tables atomically.
    conn.execute_batch(
        "DROP TABLE entry_custom_fields;
         DROP TABLE password_history;
         DROP TABLE backup_codes;
         DROP TABLE vault_identities;
         DROP TABLE vault_cards;
         DROP TABLE secure_notes;
         DROP TABLE passwords;

         ALTER TABLE passwords_v4 RENAME TO passwords;
         ALTER TABLE secure_notes_v4 RENAME TO secure_notes;
         ALTER TABLE vault_cards_v4 RENAME TO vault_cards;
         ALTER TABLE vault_identities_v4 RENAME TO vault_identities;
         ALTER TABLE password_history_v4 RENAME TO password_history;
         ALTER TABLE entry_custom_fields_v4 RENAME TO entry_custom_fields;
         ALTER TABLE backup_codes_v4 RENAME TO backup_codes;

         -- All 9 original non-unique indexes + 4 partial unique blind indexes + parent_sync index
         CREATE INDEX idx_passwords_website ON passwords(website);
         CREATE INDEX idx_passwords_created_at ON passwords(created_at);
         CREATE INDEX idx_passwords_updated_at ON passwords(updated_at);
         CREATE INDEX idx_notes_title ON secure_notes(title);
         CREATE INDEX idx_notes_created_at ON secure_notes(created_at);
         CREATE INDEX idx_backup_codes_platform ON backup_codes(platform_id);
         CREATE INDEX idx_backup_codes_password_id ON backup_codes(password_id);
         CREATE INDEX idx_pwd_history_pid ON password_history(password_id, seq DESC, updated_hlc DESC);
         CREATE INDEX idx_custom_fields_parent ON entry_custom_fields(parent_kind, parent_id, seq ASC);
         CREATE INDEX idx_custom_fields_parent_sync ON entry_custom_fields(parent_kind, parent_sync_uuid, seq ASC);

         CREATE UNIQUE INDEX idx_passwords_blind_idx ON passwords(website_blind_idx) WHERE deleted_at_hlc IS NULL;
         CREATE UNIQUE INDEX idx_notes_blind_idx ON secure_notes(title_blind_idx) WHERE deleted_at_hlc IS NULL;
         CREATE UNIQUE INDEX idx_cards_blind_idx ON vault_cards(title_blind_idx) WHERE deleted_at_hlc IS NULL;
         CREATE UNIQUE INDEX idx_ids_blind_idx ON vault_identities(title_blind_idx) WHERE deleted_at_hlc IS NULL;",
    )?;

    // Split epochs on `vault_keys` + new synced `v3` tables.
    Database::add_col_if_missing(
        conn,
        "vault_keys",
        "pwd_wrap_epoch",
        "ALTER TABLE vault_keys ADD COLUMN pwd_wrap_epoch INTEGER NOT NULL DEFAULT 1;",
    )?;
    Database::add_col_if_missing(
        conn,
        "vault_keys",
        "dek_epoch",
        "ALTER TABLE vault_keys ADD COLUMN dek_epoch INTEGER NOT NULL DEFAULT 1;",
    )?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS login_2fa_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            totp_username TEXT NULL,
            totp_secret_enc TEXT NULL,
            totp_epoch INTEGER NOT NULL DEFAULT 0,
            recovery_batch_epoch INTEGER NOT NULL DEFAULT 0,
            updated_hlc TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_2fa_recovery_codes (
            sync_uuid TEXT PRIMARY KEY,
            batch_id TEXT NOT NULL,
            batch_epoch INTEGER NOT NULL,
            code_hmac_sha3 BLOB NOT NULL,
            used_at_unix INTEGER NULL,
            updated_hlc TEXT NOT NULL,
            deleted_at_hlc TEXT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_2fa_recovery_batch ON login_2fa_recovery_codes(batch_id);
        CREATE TABLE IF NOT EXISTS qsafe_anchors (
            safe_id TEXT PRIMARY KEY,
            manifest_seq INTEGER NOT NULL,
            manifest_sha256 TEXT NOT NULL,
            updated_hlc TEXT NOT NULL
        );",
    )?;

    // Migrate existing `settings["twofa_*"]` into `login_2fa_state` if present.
    let twofa_enabled: bool = conn
        .query_row(
            "SELECT value FROM settings WHERE key = 'twofa_enabled'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| serde_json::from_str::<bool>(&s).ok())
        .unwrap_or(false);
    let twofa_user: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = 'twofa_username'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| serde_json::from_str::<String>(&s).ok());
    let twofa_secret_legacy: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = 'twofa_secret_key'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| serde_json::from_str::<String>(&s).ok());
    let totp_epoch: u64 = u64::from(twofa_enabled);
    let rewrapped_secret = match twofa_secret_legacy {
        Some(enc) => {
            if let Ok(pt) =
                decrypt_v3_field_b64(&enc, vault_dek, b"twofa", b"settings:twofa_secret_key:3")
            {
                Some(encrypt_v3_field_b64(
                    &pt,
                    vault_dek,
                    b"twofa",
                    &aad_v4_totp_secret(totp_epoch),
                )?)
            } else {
                Some(enc)
            }
        }
        None => None,
    };
    conn.execute(
        "INSERT OR IGNORE INTO login_2fa_state (
            id, totp_enabled, totp_username, totp_secret_enc, totp_epoch, recovery_batch_epoch, updated_hlc
         ) VALUES (1, ?1, ?2, ?3, ?4, 0, ?5)",
        params![
            i64::from(twofa_enabled),
            twofa_user,
            rewrapped_secret,
            totp_epoch as i64,
            ZERO_HLC
        ],
    )?;

    Ok(())
}

// ==================== 30-DAY TRASH -> 180-DAY TOMBSTONE GC ====================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashItemMeta {
    pub category: String,
    pub row_id: String,
    pub sync_uuid: String,
    pub trashed_at_hlc: String,
}

fn category_table_and_pk(category: &str) -> Result<(&'static str, &'static str, &'static str)> {
    match category.trim().to_ascii_lowercase().as_str() {
        "password" | "passwords" | "login" => Ok(("passwords", "id", "website_blind_idx")),
        "note" | "notes" => Ok(("secure_notes", "id", "title_blind_idx")),
        "card" | "cards" => Ok(("vault_cards", "id", "title_blind_idx")),
        "identity" | "identities" => Ok(("vault_identities", "id", "title_blind_idx")),
        other => Err(VaultError::Validation(format!(
            "unsupported vault category '{other}'"
        ))),
    }
}

/// Return `(row_id_str -> (sync_uuid, is_favorite, is_hidden_in_trash_or_deleted))`.
pub fn load_sync_flags_map(
    db: &Database,
    category: &str,
) -> Result<HashMap<String, (String, bool, bool)>> {
    let (table, pk_col, _) = category_table_and_pk(category)?;
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(&format!(
        "SELECT CAST({pk_col} AS TEXT), sync_uuid, is_favorite, trashed_at_hlc, deleted_at_hlc
         FROM {table}"
    ))?;
    let rows = stmt.query_map([], |r| {
        let id: String = r.get(0)?;
        let uuid: String = r.get(1)?;
        let fav: i64 = r.get(2)?;
        let trashed: Option<String> = r.get(3)?;
        let deleted: Option<String> = r.get(4)?;
        Ok((id, (uuid, fav != 0, trashed.is_some() || deleted.is_some())))
    })?;
    let mut map = HashMap::new();
    for r in rows {
        let (k, v) = r?;
        map.insert(k, v);
    }
    Ok(map)
}

pub fn set_entry_favorite(
    db: &Database,
    category: &str,
    row_id: &str,
    favorite: bool,
    hlc_now: &str,
) -> Result<bool> {
    let (table, pk_col, _) = category_table_and_pk(category)?;
    let conn = db.lock_conn()?;
    let n = conn.execute(
        &format!(
            "UPDATE {table} SET is_favorite = ?1, updated_hlc = ?2
             WHERE CAST({pk_col} AS TEXT) = ?3 AND deleted_at_hlc IS NULL"
        ),
        params![i64::from(favorite), hlc_now, row_id],
    )?;
    Ok(n > 0)
}

/// Move a record into 30-day Trash (`trashed_at_hlc`). Never hard-deletes immediately.
pub fn trash_entry(db: &Database, category: &str, row_id: &str, hlc_now: &str) -> Result<bool> {
    let (table, pk_col, _) = category_table_and_pk(category)?;
    let conn = db.lock_conn()?;
    let n = conn.execute(
        &format!(
            "UPDATE {table} SET trashed_at_hlc = ?1, updated_hlc = ?1
             WHERE CAST({pk_col} AS TEXT) = ?2 AND deleted_at_hlc IS NULL"
        ),
        params![hlc_now, row_id],
    )?;
    Ok(n > 0)
}

pub fn restore_trashed_entry(
    db: &Database,
    category: &str,
    sync_uuid: &str,
    hlc_now: &str,
) -> Result<bool> {
    let (table, _, _) = category_table_and_pk(category)?;
    let conn = db.lock_conn()?;
    let n = conn.execute(
        &format!(
            "UPDATE {table} SET trashed_at_hlc = NULL, updated_hlc = ?1
             WHERE sync_uuid = ?2 AND deleted_at_hlc IS NULL"
        ),
        params![hlc_now, sync_uuid],
    )?;
    Ok(n > 0)
}

/// Convert a trashed record into a sync tombstone (`deleted_at_hlc`), clearing its blind index.
pub fn purge_trashed_entry(
    db: &Database,
    category: &str,
    sync_uuid: &str,
    hlc_now: &str,
) -> Result<bool> {
    let (table, _, blind_col) = category_table_and_pk(category)?;
    let conn = db.lock_conn()?;
    let n = conn.execute(
        &format!(
            "UPDATE {table} SET deleted_at_hlc = ?1, updated_hlc = ?1, {blind_col} = NULL
             WHERE sync_uuid = ?2 AND deleted_at_hlc IS NULL"
        ),
        params![hlc_now, sync_uuid],
    )?;
    Ok(n > 0)
}

pub fn list_trashed_entries(db: &Database) -> Result<Vec<TrashItemMeta>> {
    let conn = db.lock_conn()?;
    let mut out = Vec::new();
    for (cat, table) in [
        ("password", "passwords"),
        ("note", "secure_notes"),
        ("card", "vault_cards"),
        ("identity", "vault_identities"),
    ] {
        let mut stmt = conn.prepare(&format!(
            "SELECT CAST(id AS TEXT), sync_uuid, trashed_at_hlc
             FROM {table}
             WHERE trashed_at_hlc IS NOT NULL AND deleted_at_hlc IS NULL
             ORDER BY trashed_at_hlc DESC"
        ))?;
        let rows = stmt.query_map([], |r| {
            Ok(TrashItemMeta {
                category: cat.to_string(),
                row_id: r.get(0)?,
                sync_uuid: r.get(1)?,
                trashed_at_hlc: r.get(2)?,
            })
        })?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

/// Expire >30-day Trash rows into tombstones (`deleted_at_hlc`) and physically prune >180-day
/// tombstones while clearing dangling `backup_codes.password_sync_uuid`.
pub fn run_trash_and_tombstone_gc(db: &Database, now_unix: i64, hlc_now: &str) -> Result<usize> {
    let trash_cutoff_ms = (now_unix.saturating_sub(TRASH_RETENTION_SECS)).max(0) as u64 * 1000;
    let trash_cutoff_hlc = format!("{trash_cutoff_ms:016x}:00000000:");
    let gc_cutoff_ms = (now_unix.saturating_sub(TOMBSTONE_GC_SECS)).max(0) as u64 * 1000;
    let gc_cutoff_hlc = format!("{gc_cutoff_ms:016x}:00000000:");

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let mut touched = 0usize;

    for (table, blind_col) in [
        ("passwords", "website_blind_idx"),
        ("secure_notes", "title_blind_idx"),
        ("vault_cards", "title_blind_idx"),
        ("vault_identities", "title_blind_idx"),
    ] {
        touched += tx.execute(
            &format!(
                "UPDATE {table}
                 SET deleted_at_hlc = ?1, updated_hlc = ?1, {blind_col} = NULL
                 WHERE trashed_at_hlc IS NOT NULL AND trashed_at_hlc < ?2 AND deleted_at_hlc IS NULL"
            ),
            params![hlc_now, trash_cutoff_hlc],
        )?;
    }

    // Clear dangling `backup_codes.password_sync_uuid` before removing old password tombstones.
    tx.execute(
        "UPDATE backup_codes
         SET password_sync_uuid = NULL, password_id = NULL
         WHERE password_sync_uuid IN (
             SELECT sync_uuid FROM passwords
             WHERE deleted_at_hlc IS NOT NULL AND deleted_at_hlc < ?1
         )",
        [&gc_cutoff_hlc],
    )?;

    for table in [
        "password_history",
        "entry_custom_fields",
        "backup_codes",
        "passwords",
        "secure_notes",
        "vault_cards",
        "vault_identities",
    ] {
        touched += tx.execute(
            &format!(
                "DELETE FROM {table} WHERE deleted_at_hlc IS NOT NULL AND deleted_at_hlc < ?1"
            ),
            [&gc_cutoff_hlc],
        )?;
    }

    tx.commit()?;
    Ok(touched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hlc_format_sort_and_clock_skew_guard() {
        let a = Hlc::tick_local(None, 1_000, "dev1").unwrap();
        let b = Hlc::tick_local(Some(&a), 1_000, "dev1").unwrap();
        assert!(b.to_wire() > a.to_wire());

        let too_far = Hlc {
            wall_ms: 1_000 + HLC_MAX_FUTURE_SKEW_MS + 10,
            counter: 0,
            device_id: "dev2".into(),
        };
        assert!(Hlc::observe_remote(Some(&b), &too_far, 1_000, "dev1").is_err());
    }

    #[test]
    fn frozen_base_hlc_detects_repeated_offline_divergence() {
        assert_eq!(
            classify_divergence("H1", Some("H0"), "H2", Some("H0")),
            DivergenceKind::Conflict
        );
        assert_eq!(
            classify_divergence("H0", None, "H1", Some("H0")),
            DivergenceKind::FastForwardRemote
        );
        assert_eq!(
            classify_divergence("H2", Some("H0"), "H0", None),
            DivergenceKind::KeepLocal
        );
        assert_eq!(
            classify_divergence("H1", Some("H0"), "H1", Some("H0")),
            DivergenceKind::NoOp
        );
    }

    #[test]
    fn key_rotation_cert_verifies_and_rejects_wrong_old_key() {
        let old = HybridSigningKeypair::generate();
        let new = HybridSigningKeypair::generate();
        let wrong = HybridSigningKeypair::generate();
        let cert = KeyRotationCert::sign(
            "default",
            1,
            2,
            &old,
            new.verifying_key(),
            &[1u8; 1568],
            [2u8; 32],
            1_798_000_000,
        )
        .unwrap();
        assert!(cert.verify_chained_from(old.verifying_key()).is_ok());
        assert!(cert.verify_chained_from(wrong.verifying_key()).is_err());
    }
}
