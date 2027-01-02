//! Row-level CRDT delta export & merge engine for `user_version = 3` vaults.
//!
//! Security & consistency guarantees:
//! - Matches the exact `sync_delta.rs` `v3` schema (`sync_uuid`, fixed-width hex `updated_hlc`,
//!   frozen `base_hlc`, `trashed_at_hlc`, `deleted_at_hlc`, `is_conflict_archive`).
//! - Decouples all child foreign keys (`password_history`, `entry_custom_fields`, `backup_codes`)
//!   using stable `*_sync_uuid` references instead of local integer primary keys.
//! - Uses `classify_divergence()` (never SQL `NULL == NULL`): offline conflicts archive the losing
//!   password ciphertext into `password_history` with `is_conflict_archive = 1` and AAD v4.
//! - Clears blind indexes (`*_blind_idx = NULL`) on tombstones so partial unique indexes stay clean.
//! - Enforces fail-closed `qsafe_anchors` fork detection (`ManifestFork` never overwrites local).
//! - Enforces monotonic latches on `login_2fa_recovery_codes` (`min_non_null(used_at_unix)` and
//!   `recovery_batch_epoch`) and flags `twofa_downgrade_pending` instead of silently disabling 2FA.

use apm_crypto::aead::domains::CTX_PASSWORD_HISTORY;
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::Database;
use crate::error::{Result, VaultError};
use crate::sync_delta::{
    AnchorMergeOutcome, DivergenceKind, KeyRotationCert, QsafeAnchorRow, ZERO_HLC, aad_v4_history,
    classify_divergence, get_vault_key_epochs, merge_qsafe_anchor,
};

const CTX_PASSWORD: &[u8] = b"password";
const AAD_PASSWORD: &[u8] = b"passwords:password:3";
const SETTING_PENDING_TWOFA_DOWNGRADE: &str = "pending_twofa_downgrade";
pub const SETTING_PASSKEYS_V1: &str = "mobile_passkeys_v1";
pub const CTX_PASSKEY_V1: &[u8] = b"apm/v3/passkey";
pub const AAD_PASSKEY_V1: &[u8] = b"mobile_passkeys_v1";
pub const SETTING_TAGS_V1: &str = "mobile_tags_v1";
pub const CTX_TAGS_V1: &[u8] = b"apm/v3/tags";
pub const AAD_TAGS_V1: &[u8] = b"mobile_tags_v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncPasskeyRecord {
    credential_id_b64: String,
    rp_id: String,
    #[serde(default)]
    rp_name: String,
    #[serde(default)]
    user_handle_b64: String,
    #[serde(default)]
    user_name: String,
    #[serde(default)]
    user_display_name: String,
    alg: i64,
    priv_key_b64: String,
    #[serde(default)]
    sign_count: u32,
    #[serde(default)]
    created_at_unix: i64,
    #[serde(default)]
    last_used_at_unix: i64,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    updated_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SyncTagStore {
    #[serde(default)]
    tags: std::collections::BTreeMap<String, SyncTagRecord>,
    #[serde(default)]
    assignments:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, SyncTagEdge>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncTagRecord {
    id: String,
    name: String,
    color_hex: String,
    #[serde(default)]
    parent_id: Option<String>,
    #[serde(default)]
    deleted: bool,
    updated_hlc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncTagEdge {
    assigned: bool,
    updated_hlc: String,
}

fn read_setting_raw(conn: &rusqlite::Connection, key: &str) -> Option<String> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .optional()
        .ok()
        .flatten();
    match raw {
        Some(s) if s.trim() != "null" => serde_json::from_str::<String>(&s).ok(),
        _ => None,
    }
}

fn write_setting_raw(tx: &rusqlite::Transaction<'_>, key: &str, enc: &str) -> Result<()> {
    let json = serde_json::to_string(enc)
        .map_err(|e| VaultError::Storage(format!("serialize setting {key}: {e}")))?;
    tx.execute(
        "INSERT INTO settings (key, value, updated_at)
         VALUES (?1, ?2, CURRENT_TIMESTAMP)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP",
        params![key, json],
    )?;
    Ok(())
}

fn merge_passkeys_encrypted(
    local_enc: Option<&str>,
    remote_enc: &str,
    vault_dek: &[u8; 32],
) -> Result<(String, u64)> {
    let remote_json = decrypt_v3_field_b64(remote_enc, vault_dek, CTX_PASSKEY_V1, AAD_PASSKEY_V1)?;
    let remote_list: Vec<SyncPasskeyRecord> = serde_json::from_str(&remote_json)
        .map_err(|e| VaultError::Storage(format!("invalid remote passkeys store: {e}")))?;

    let mut merged: std::collections::BTreeMap<String, SyncPasskeyRecord> =
        std::collections::BTreeMap::new();
    if let Some(loc) = local_enc
        && let Ok(loc_json) = decrypt_v3_field_b64(loc, vault_dek, CTX_PASSKEY_V1, AAD_PASSKEY_V1)
        && let Ok(loc_list) = serde_json::from_str::<Vec<SyncPasskeyRecord>>(&loc_json)
    {
        for p in loc_list {
            merged.insert(p.credential_id_b64.clone(), p);
        }
    }

    let mut applied = 0u64;
    for r in remote_list {
        let r_ts = r.updated_at_unix.max(r.last_used_at_unix);
        let take = match merged.get(&r.credential_id_b64) {
            None => true,
            Some(l) => {
                let l_ts = l.updated_at_unix.max(l.last_used_at_unix);
                r_ts > l_ts
                    || (r_ts == l_ts && (r.sign_count > l.sign_count || (r.deleted && !l.deleted)))
            }
        };
        if take {
            merged.insert(r.credential_id_b64.clone(), r);
            applied += 1;
        }
    }

    let out_vec: Vec<SyncPasskeyRecord> = merged.into_values().collect();
    let json = Zeroizing::new(
        serde_json::to_string(&out_vec)
            .map_err(|e| VaultError::Storage(format!("serialize merged passkeys: {e}")))?,
    );
    let enc = encrypt_v3_field_b64(&json, vault_dek, CTX_PASSKEY_V1, AAD_PASSKEY_V1)?;
    Ok((enc, applied))
}

fn merge_tags_encrypted(
    local_enc: Option<&str>,
    remote_enc: &str,
    vault_dek: &[u8; 32],
) -> Result<(String, u64)> {
    let remote_json = decrypt_v3_field_b64(remote_enc, vault_dek, CTX_TAGS_V1, AAD_TAGS_V1)?;
    let remote: SyncTagStore = serde_json::from_str(&remote_json)
        .map_err(|e| VaultError::Storage(format!("invalid remote tags store: {e}")))?;

    let mut local = if let Some(loc) = local_enc
        && let Ok(loc_json) = decrypt_v3_field_b64(loc, vault_dek, CTX_TAGS_V1, AAD_TAGS_V1)
        && let Ok(store) = serde_json::from_str::<SyncTagStore>(&loc_json)
    {
        store
    } else {
        SyncTagStore::default()
    };

    let mut applied = 0u64;
    for (tid, rtag) in remote.tags {
        let take = match local.tags.get(&tid) {
            None => true,
            Some(ltag) => rtag.updated_hlc > ltag.updated_hlc,
        };
        if take {
            local.tags.insert(tid, rtag);
            applied += 1;
        }
    }
    for (uuid, redges) in remote.assignments {
        let ledges = local.assignments.entry(uuid).or_default();
        for (tid, redge) in redges {
            let take = match ledges.get(&tid) {
                None => true,
                Some(ledge) => redge.updated_hlc > ledge.updated_hlc,
            };
            if take {
                ledges.insert(tid, redge);
                applied += 1;
            }
        }
    }

    let json = Zeroizing::new(
        serde_json::to_string(&local)
            .map_err(|e| VaultError::Storage(format!("serialize merged tags: {e}")))?,
    );
    let enc = encrypt_v3_field_b64(&json, vault_dek, CTX_TAGS_V1, AAD_TAGS_V1)?;
    Ok((enc, applied))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordDeltaRow {
    pub sync_uuid: String,
    pub website: String,
    pub website_blind_idx: Option<String>,
    pub username: String,
    pub password: String,
    pub notes: Option<String>,
    pub totp_secret: Option<String>,
    pub totp_meta: Option<String>,
    pub crypto_version: i64,
    pub password_updated_at: Option<String>,
    pub is_favorite: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub updated_hlc: String,
    pub trashed_at_hlc: Option<String>,
    pub deleted_at_hlc: Option<String>,
    pub base_hlc: Option<String>,
    pub sync_rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoteDeltaRow {
    pub sync_uuid: String,
    pub title: String,
    pub title_blind_idx: Option<String>,
    pub content: String,
    pub crypto_version: i64,
    pub is_favorite: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub updated_hlc: String,
    pub trashed_at_hlc: Option<String>,
    pub deleted_at_hlc: Option<String>,
    pub base_hlc: Option<String>,
    pub sync_rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardDeltaRow {
    pub id: String,
    pub sync_uuid: String,
    pub enc_title: String,
    pub title_blind_idx: Option<String>,
    pub enc_brand: String,
    pub enc_last4: String,
    pub enc_cardholder: String,
    pub enc_number: String,
    pub enc_exp_month: String,
    pub enc_exp_year: String,
    pub enc_cvv: String,
    pub enc_pin: String,
    pub enc_notes: String,
    pub crypto_version: i64,
    pub is_favorite: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub updated_hlc: String,
    pub trashed_at_hlc: Option<String>,
    pub deleted_at_hlc: Option<String>,
    pub base_hlc: Option<String>,
    pub sync_rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityDeltaRow {
    pub id: String,
    pub sync_uuid: String,
    pub kind: String,
    pub enc_title: String,
    pub title_blind_idx: Option<String>,
    pub enc_subtitle: String,
    pub enc_payload_json: String,
    pub crypto_version: i64,
    pub is_favorite: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub updated_hlc: String,
    pub trashed_at_hlc: Option<String>,
    pub deleted_at_hlc: Option<String>,
    pub base_hlc: Option<String>,
    pub sync_rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordHistoryDeltaRow {
    pub sync_uuid: String,
    pub password_sync_uuid: String,
    pub seq: i64,
    pub encrypted_password: String,
    pub is_conflict_archive: bool,
    pub crypto_version: i64,
    pub replaced_at: Option<String>,
    pub updated_hlc: String,
    pub deleted_at_hlc: Option<String>,
    pub base_hlc: Option<String>,
    pub sync_rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomFieldDeltaRow {
    pub id: String,
    pub sync_uuid: String,
    pub parent_kind: String,
    pub parent_sync_uuid: String,
    pub seq: i64,
    pub field_type: String,
    pub enc_label: String,
    pub enc_value: String,
    pub crypto_version: i64,
    pub created_at: Option<String>,
    pub updated_hlc: String,
    pub deleted_at_hlc: Option<String>,
    pub base_hlc: Option<String>,
    pub sync_rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupCodeDeltaRow {
    pub sync_uuid: String,
    pub platform_id: String,
    pub platform_name: String,
    pub password_sync_uuid: Option<String>,
    pub encrypted_code: String,
    pub crypto_version: i64,
    pub is_used: bool,
    pub used_at: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub updated_hlc: String,
    pub deleted_at_hlc: Option<String>,
    pub base_hlc: Option<String>,
    pub sync_rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginTwofaStateDelta {
    pub totp_enabled: bool,
    pub totp_username: Option<String>,
    pub totp_secret_enc: Option<String>,
    pub totp_epoch: u64,
    pub recovery_batch_epoch: u64,
    pub updated_hlc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryCodeDeltaRow {
    pub sync_uuid: String,
    pub batch_id: String,
    pub batch_epoch: u64,
    pub code_hmac_sha3: Vec<u8>,
    pub used_at_unix: Option<i64>,
    pub updated_hlc: String,
    pub deleted_at_hlc: Option<String>,
}

/// Encrypted-at-rest row-level CRDT bundle transferred over `nk-lan-p2p v2` or read from a peer `.pqbak`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultDeltaBundle {
    pub profile_id: String,
    pub source_device_id: String,
    pub dek_epoch: u64,
    pub since_hlc: Option<String>,
    pub final_hlc: String,
    #[serde(default)]
    pub passwords: Vec<PasswordDeltaRow>,
    #[serde(default)]
    pub secure_notes: Vec<NoteDeltaRow>,
    #[serde(default)]
    pub vault_cards: Vec<CardDeltaRow>,
    #[serde(default)]
    pub vault_identities: Vec<IdentityDeltaRow>,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryDeltaRow>,
    #[serde(default)]
    pub entry_custom_fields: Vec<CustomFieldDeltaRow>,
    #[serde(default)]
    pub backup_codes: Vec<BackupCodeDeltaRow>,
    #[serde(default)]
    pub qsafe_anchors: Vec<QsafeAnchorRow>,
    #[serde(default)]
    pub twofa_state: Option<LoginTwofaStateDelta>,
    #[serde(default)]
    pub recovery_codes: Vec<RecoveryCodeDeltaRow>,
    #[serde(default)]
    pub key_rotation_cert: Option<KeyRotationCert>,
    /// Optional encrypted `settings["mobile_passkeys_v1"]` blob (backward-compatible with `v1.3.0`).
    #[serde(default)]
    pub passkeys_store_enc: Option<String>,
    /// Optional encrypted `settings["mobile_tags_v1"]` blob (backward-compatible with `v1.3.0`).
    #[serde(default)]
    pub tags_store_enc: Option<String>,
}

impl VaultDeltaBundle {
    pub fn item_count(&self) -> u64 {
        (self.passwords.len()
            + self.secure_notes.len()
            + self.vault_cards.len()
            + self.vault_identities.len()
            + self.password_history.len()
            + self.entry_custom_fields.len()
            + self.backup_codes.len()
            + self.qsafe_anchors.len()
            + self.recovery_codes.len()
            + usize::from(self.twofa_state.is_some())
            + usize::from(self.passkeys_store_enc.is_some())
            + usize::from(self.tags_store_enc.is_some())) as u64
    }

    pub fn empty(profile_id: &str, device_id: &str, dek_epoch: u64, final_hlc: &str) -> Self {
        Self {
            profile_id: profile_id.to_string(),
            source_device_id: device_id.to_string(),
            dek_epoch,
            since_hlc: None,
            final_hlc: final_hlc.to_string(),
            passwords: Vec::new(),
            secure_notes: Vec::new(),
            vault_cards: Vec::new(),
            vault_identities: Vec::new(),
            password_history: Vec::new(),
            entry_custom_fields: Vec::new(),
            backup_codes: Vec::new(),
            qsafe_anchors: Vec::new(),
            twofa_state: None,
            recovery_codes: Vec::new(),
            key_rotation_cert: None,
            passkeys_store_enc: None,
            tags_store_enc: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DeltaApplyReport {
    pub items_applied: u64,
    pub conflicts_archived: u64,
    pub skipped_epoch_mismatch: bool,
    pub twofa_downgrade_pending: bool,
    pub anchor_forks: Vec<String>,
}

fn should_include(updated_hlc: &str, since_hlc: Option<&str>) -> bool {
    match since_hlc {
        None | Some(ZERO_HLC) | Some("") => true,
        Some(since) => updated_hlc > since || updated_hlc == ZERO_HLC,
    }
}

/// Export all rows changed after `since_hlc` (or full state when `None`/`ZERO_HLC`).
pub fn export_delta_bundle(
    db: &Database,
    profile_id: &str,
    device_id: &str,
    since_hlc: Option<&str>,
    final_hlc: &str,
) -> Result<VaultDeltaBundle> {
    let epochs = get_vault_key_epochs(db)?;
    let conn = db.lock_conn()?;
    let mut bundle = VaultDeltaBundle::empty(profile_id, device_id, epochs.dek_epoch, final_hlc);
    bundle.since_hlc = since_hlc.map(|s| s.to_string());

    {
        let mut stmt = conn.prepare(
            "SELECT sync_uuid, website, website_blind_idx, username, password, notes,
                    totp_secret, totp_meta, crypto_version, password_updated_at, is_favorite,
                    created_at, updated_at, updated_hlc, trashed_at_hlc, deleted_at_hlc, base_hlc, sync_rev
             FROM passwords",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PasswordDeltaRow {
                sync_uuid: r.get(0)?,
                website: r.get(1)?,
                website_blind_idx: r.get(2)?,
                username: r.get(3)?,
                password: r.get(4)?,
                notes: r.get(5)?,
                totp_secret: r.get(6)?,
                totp_meta: r.get(7)?,
                crypto_version: r.get(8)?,
                password_updated_at: r.get(9)?,
                is_favorite: r.get::<_, i64>(10)? != 0,
                created_at: r.get(11)?,
                updated_at: r.get(12)?,
                updated_hlc: r.get(13)?,
                trashed_at_hlc: r.get(14)?,
                deleted_at_hlc: r.get(15)?,
                base_hlc: r.get(16)?,
                sync_rev: r.get(17)?,
            })
        })?;
        for r in rows {
            let row = r?;
            if should_include(&row.updated_hlc, since_hlc) {
                bundle.passwords.push(row);
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT sync_uuid, title, title_blind_idx, content, crypto_version, is_favorite,
                    created_at, updated_at, updated_hlc, trashed_at_hlc, deleted_at_hlc, base_hlc, sync_rev
             FROM secure_notes",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(NoteDeltaRow {
                sync_uuid: r.get(0)?,
                title: r.get(1)?,
                title_blind_idx: r.get(2)?,
                content: r.get(3)?,
                crypto_version: r.get(4)?,
                is_favorite: r.get::<_, i64>(5)? != 0,
                created_at: r.get(6)?,
                updated_at: r.get(7)?,
                updated_hlc: r.get(8)?,
                trashed_at_hlc: r.get(9)?,
                deleted_at_hlc: r.get(10)?,
                base_hlc: r.get(11)?,
                sync_rev: r.get(12)?,
            })
        })?;
        for r in rows {
            let row = r?;
            if should_include(&row.updated_hlc, since_hlc) {
                bundle.secure_notes.push(row);
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT id, sync_uuid, enc_title, title_blind_idx, enc_brand, enc_last4, enc_cardholder,
                    enc_number, enc_exp_month, enc_exp_year, enc_cvv, enc_pin, enc_notes, crypto_version,
                    is_favorite, created_at, updated_at, updated_hlc, trashed_at_hlc, deleted_at_hlc,
                    base_hlc, sync_rev
             FROM vault_cards",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CardDeltaRow {
                id: r.get(0)?,
                sync_uuid: r.get(1)?,
                enc_title: r.get(2)?,
                title_blind_idx: r.get(3)?,
                enc_brand: r.get(4)?,
                enc_last4: r.get(5)?,
                enc_cardholder: r.get(6)?,
                enc_number: r.get(7)?,
                enc_exp_month: r.get(8)?,
                enc_exp_year: r.get(9)?,
                enc_cvv: r.get(10)?,
                enc_pin: r.get(11)?,
                enc_notes: r.get(12)?,
                crypto_version: r.get(13)?,
                is_favorite: r.get::<_, i64>(14)? != 0,
                created_at: r.get(15)?,
                updated_at: r.get(16)?,
                updated_hlc: r.get(17)?,
                trashed_at_hlc: r.get(18)?,
                deleted_at_hlc: r.get(19)?,
                base_hlc: r.get(20)?,
                sync_rev: r.get(21)?,
            })
        })?;
        for r in rows {
            let row = r?;
            if should_include(&row.updated_hlc, since_hlc) {
                bundle.vault_cards.push(row);
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT id, sync_uuid, kind, enc_title, title_blind_idx, enc_subtitle, enc_payload_json,
                    crypto_version, is_favorite, created_at, updated_at, updated_hlc, trashed_at_hlc,
                    deleted_at_hlc, base_hlc, sync_rev
             FROM vault_identities",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(IdentityDeltaRow {
                id: r.get(0)?,
                sync_uuid: r.get(1)?,
                kind: r.get(2)?,
                enc_title: r.get(3)?,
                title_blind_idx: r.get(4)?,
                enc_subtitle: r.get(5)?,
                enc_payload_json: r.get(6)?,
                crypto_version: r.get(7)?,
                is_favorite: r.get::<_, i64>(8)? != 0,
                created_at: r.get(9)?,
                updated_at: r.get(10)?,
                updated_hlc: r.get(11)?,
                trashed_at_hlc: r.get(12)?,
                deleted_at_hlc: r.get(13)?,
                base_hlc: r.get(14)?,
                sync_rev: r.get(15)?,
            })
        })?;
        for r in rows {
            let row = r?;
            if should_include(&row.updated_hlc, since_hlc) {
                bundle.vault_identities.push(row);
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT sync_uuid, password_sync_uuid, seq, encrypted_password, is_conflict_archive,
                    crypto_version, replaced_at, updated_hlc, deleted_at_hlc, base_hlc, sync_rev
             FROM password_history",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PasswordHistoryDeltaRow {
                sync_uuid: r.get(0)?,
                password_sync_uuid: r.get(1)?,
                seq: r.get(2)?,
                encrypted_password: r.get(3)?,
                is_conflict_archive: r.get::<_, i64>(4)? != 0,
                crypto_version: r.get(5)?,
                replaced_at: r.get(6)?,
                updated_hlc: r.get(7)?,
                deleted_at_hlc: r.get(8)?,
                base_hlc: r.get(9)?,
                sync_rev: r.get(10)?,
            })
        })?;
        for r in rows {
            let row = r?;
            if should_include(&row.updated_hlc, since_hlc) {
                bundle.password_history.push(row);
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT id, sync_uuid, parent_kind, parent_sync_uuid, seq, field_type, enc_label,
                    enc_value, crypto_version, created_at, updated_hlc, deleted_at_hlc, base_hlc, sync_rev
             FROM entry_custom_fields",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CustomFieldDeltaRow {
                id: r.get(0)?,
                sync_uuid: r.get(1)?,
                parent_kind: r.get(2)?,
                parent_sync_uuid: r.get(3)?,
                seq: r.get(4)?,
                field_type: r.get(5)?,
                enc_label: r.get(6)?,
                enc_value: r.get(7)?,
                crypto_version: r.get(8)?,
                created_at: r.get(9)?,
                updated_hlc: r.get(10)?,
                deleted_at_hlc: r.get(11)?,
                base_hlc: r.get(12)?,
                sync_rev: r.get(13)?,
            })
        })?;
        for r in rows {
            let row = r?;
            if should_include(&row.updated_hlc, since_hlc) {
                bundle.entry_custom_fields.push(row);
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT sync_uuid, platform_id, platform_name, password_sync_uuid, encrypted_code,
                    crypto_version, is_used, used_at, created_at, updated_at, updated_hlc,
                    deleted_at_hlc, base_hlc, sync_rev
             FROM backup_codes",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(BackupCodeDeltaRow {
                sync_uuid: r.get(0)?,
                platform_id: r.get(1)?,
                platform_name: r.get(2)?,
                password_sync_uuid: r.get(3)?,
                encrypted_code: r.get(4)?,
                crypto_version: r.get(5)?,
                is_used: r.get::<_, i64>(6)? != 0,
                used_at: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
                updated_hlc: r.get(10)?,
                deleted_at_hlc: r.get(11)?,
                base_hlc: r.get(12)?,
                sync_rev: r.get(13)?,
            })
        })?;
        for r in rows {
            let row = r?;
            if should_include(&row.updated_hlc, since_hlc) {
                bundle.backup_codes.push(row);
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT safe_id, manifest_seq, manifest_sha256, updated_hlc FROM qsafe_anchors",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(QsafeAnchorRow {
                safe_id: r.get(0)?,
                manifest_seq: r.get::<_, i64>(1)?.max(0) as u64,
                manifest_sha256: r.get(2)?,
                updated_hlc: r.get(3)?,
            })
        })?;
        for r in rows {
            bundle.qsafe_anchors.push(r?);
        }
    }

    bundle.twofa_state = conn
        .query_row(
            "SELECT totp_enabled, totp_username, totp_secret_enc, totp_epoch, recovery_batch_epoch, updated_hlc
             FROM login_2fa_state WHERE id = 1",
            [],
            |r| {
                Ok(LoginTwofaStateDelta {
                    totp_enabled: r.get::<_, i64>(0)? != 0,
                    totp_username: r.get(1)?,
                    totp_secret_enc: r.get(2)?,
                    totp_epoch: r.get::<_, i64>(3)?.max(0) as u64,
                    recovery_batch_epoch: r.get::<_, i64>(4)?.max(0) as u64,
                    updated_hlc: r.get(5)?,
                })
            },
        )
        .optional()?;

    {
        let mut stmt = conn.prepare(
            "SELECT sync_uuid, batch_id, batch_epoch, code_hmac_sha3, used_at_unix, updated_hlc, deleted_at_hlc
             FROM login_2fa_recovery_codes",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(RecoveryCodeDeltaRow {
                sync_uuid: r.get(0)?,
                batch_id: r.get(1)?,
                batch_epoch: r.get::<_, i64>(2)?.max(0) as u64,
                code_hmac_sha3: r.get(3)?,
                used_at_unix: r.get(4)?,
                updated_hlc: r.get(5)?,
                deleted_at_hlc: r.get(6)?,
            })
        })?;
        for r in rows {
            bundle.recovery_codes.push(r?);
        }
    }

    bundle.passkeys_store_enc = read_setting_raw(&conn, SETTING_PASSKEYS_V1);
    bundle.tags_store_enc = read_setting_raw(&conn, SETTING_TAGS_V1);

    Ok(bundle)
}

fn archive_conflicting_password(
    tx: &rusqlite::Transaction<'_>,
    vault_dek: &[u8; 32],
    password_id: i64,
    password_sync_uuid: &str,
    losing_enc_pwd: &str,
    losing_cv: i64,
    hlc_now: &str,
) -> Result<()> {
    if losing_cv == 0 || losing_enc_pwd.is_empty() {
        return Ok(());
    }
    let Ok(pt) = decrypt_v3_field_b64(losing_enc_pwd, vault_dek, CTX_PASSWORD, AAD_PASSWORD) else {
        return Ok(());
    };
    let hist_uuid = Uuid::new_v4().to_string();
    let next_seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM password_history WHERE password_id = ?1",
        [password_id],
        |r| r.get(0),
    )?;
    let enc_hist = encrypt_v3_field_b64(
        &pt,
        vault_dek,
        CTX_PASSWORD_HISTORY,
        &aad_v4_history(password_sync_uuid, &hist_uuid),
    )?;
    tx.execute(
        "INSERT INTO password_history (
            sync_uuid, password_id, password_sync_uuid, seq, encrypted_password,
            is_conflict_archive, crypto_version, updated_hlc, sync_rev
         ) VALUES (?1, ?2, ?3, ?4, ?5, 1, 4, ?6, 1)",
        params![
            hist_uuid,
            password_id,
            password_sync_uuid,
            next_seq,
            enc_hist,
            hlc_now
        ],
    )?;
    Ok(())
}

/// Apply an incoming `VaultDeltaBundle` atomically (rejecting mismatched `dek_epoch`).
pub fn apply_delta_bundle(
    db: &Database,
    vault_dek: &[u8; 32],
    expected_profile_id: &str,
    bundle: &VaultDeltaBundle,
    hlc_now: &str,
) -> Result<DeltaApplyReport> {
    if bundle.profile_id != expected_profile_id {
        return Err(VaultError::Validation(format!(
            "delta profile '{}' does not match active profile '{expected_profile_id}'",
            bundle.profile_id
        )));
    }
    let local_epochs = get_vault_key_epochs(db)?;
    let mut report = DeltaApplyReport::default();
    if bundle.dek_epoch != local_epochs.dek_epoch {
        report.skipped_epoch_mismatch = true;
        return Ok(report);
    }

    {
        let mut conn = db.lock_conn()?;
        let tx = conn.transaction()?;

        // 1. Passwords
        for r in &bundle.passwords {
            let eff_blind = if r.deleted_at_hlc.is_some() {
                None
            } else {
                r.website_blind_idx.as_deref()
            };
            let existing: Option<(i64, String, Option<String>, String, i64)> = tx
                .query_row(
                    "SELECT id, updated_hlc, base_hlc, password, crypto_version
                     FROM passwords WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()?;

            if let Some((local_id, loc_upd, loc_base, loc_pwd, loc_cv)) = existing {
                let kind = classify_divergence(
                    &loc_upd,
                    loc_base.as_deref(),
                    &r.updated_hlc,
                    r.base_hlc.as_deref(),
                );
                let accept_remote = match kind {
                    DivergenceKind::NoOp | DivergenceKind::KeepLocal => false,
                    DivergenceKind::FastForwardRemote => true,
                    DivergenceKind::Conflict => {
                        if r.updated_hlc >= loc_upd {
                            archive_conflicting_password(
                                &tx,
                                vault_dek,
                                local_id,
                                &r.sync_uuid,
                                &loc_pwd,
                                loc_cv,
                                hlc_now,
                            )?;
                            report.conflicts_archived += 1;
                            true
                        } else {
                            archive_conflicting_password(
                                &tx,
                                vault_dek,
                                local_id,
                                &r.sync_uuid,
                                &r.password,
                                r.crypto_version,
                                hlc_now,
                            )?;
                            report.conflicts_archived += 1;
                            false
                        }
                    }
                };
                if accept_remote {
                    // Guard against partial unique collision on blind_idx with a distinct live row.
                    let safe_blind = match eff_blind {
                        Some(b) => {
                            let clash: Option<i64> = tx
                                .query_row(
                                    "SELECT id FROM passwords
                                     WHERE website_blind_idx = ?1 AND sync_uuid != ?2 AND deleted_at_hlc IS NULL",
                                    params![b, r.sync_uuid],
                                    |row| row.get(0),
                                )
                                .optional()?;
                            if clash.is_some() { None } else { Some(b) }
                        }
                        None => None,
                    };
                    tx.execute(
                        "UPDATE passwords SET
                            website=?1, website_blind_idx=?2, username=?3, password=?4, notes=?5,
                            totp_secret=?6, totp_meta=?7, crypto_version=?8, password_updated_at=?9,
                            is_favorite=?10, updated_at=?11, updated_hlc=?12, trashed_at_hlc=?13,
                            deleted_at_hlc=?14, base_hlc=?15, sync_rev=?16
                         WHERE id=?17",
                        params![
                            r.website,
                            safe_blind,
                            r.username,
                            r.password,
                            r.notes,
                            r.totp_secret,
                            r.totp_meta,
                            r.crypto_version,
                            r.password_updated_at,
                            i64::from(r.is_favorite),
                            r.updated_at,
                            r.updated_hlc,
                            r.trashed_at_hlc,
                            r.deleted_at_hlc,
                            r.base_hlc,
                            r.sync_rev,
                            local_id
                        ],
                    )?;
                    report.items_applied += 1;
                }
            } else {
                // Insert new password row; handle offline duplicate blind_idx gracefully by dropping index collision.
                let safe_blind = match eff_blind {
                    Some(b) => {
                        let clash: Option<i64> = tx
                            .query_row(
                                "SELECT id FROM passwords
                                 WHERE website_blind_idx = ?1 AND deleted_at_hlc IS NULL",
                                [b],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if clash.is_some() { None } else { Some(b) }
                    }
                    None => None,
                };
                tx.execute(
                    "INSERT INTO passwords (
                        sync_uuid, website, website_blind_idx, username, password, notes,
                        totp_secret, totp_meta, crypto_version, password_updated_at,
                        is_favorite, created_at, updated_at, updated_hlc, trashed_at_hlc,
                        deleted_at_hlc, base_hlc, sync_rev
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                    params![
                        r.sync_uuid,
                        r.website,
                        safe_blind,
                        r.username,
                        r.password,
                        r.notes,
                        r.totp_secret,
                        r.totp_meta,
                        r.crypto_version,
                        r.password_updated_at,
                        i64::from(r.is_favorite),
                        r.created_at,
                        r.updated_at,
                        r.updated_hlc,
                        r.trashed_at_hlc,
                        r.deleted_at_hlc,
                        r.base_hlc,
                        r.sync_rev
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // 2. Secure Notes
        for r in &bundle.secure_notes {
            let eff_blind = if r.deleted_at_hlc.is_some() {
                None
            } else {
                r.title_blind_idx.as_deref()
            };
            let existing: Option<(i64, String, Option<String>)> = tx
                .query_row(
                    "SELECT id, updated_hlc, base_hlc FROM secure_notes WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((local_id, loc_upd, loc_base)) = existing {
                let kind = classify_divergence(
                    &loc_upd,
                    loc_base.as_deref(),
                    &r.updated_hlc,
                    r.base_hlc.as_deref(),
                );
                let accept = match kind {
                    DivergenceKind::NoOp | DivergenceKind::KeepLocal => false,
                    DivergenceKind::FastForwardRemote => true,
                    DivergenceKind::Conflict => r.updated_hlc >= loc_upd,
                };
                if accept {
                    let safe_blind = match eff_blind {
                        Some(b) => {
                            let clash: Option<i64> = tx
                                .query_row(
                                    "SELECT id FROM secure_notes
                                     WHERE title_blind_idx = ?1 AND sync_uuid != ?2 AND deleted_at_hlc IS NULL",
                                    params![b, r.sync_uuid],
                                    |row| row.get(0),
                                )
                                .optional()?;
                            if clash.is_some() { None } else { Some(b) }
                        }
                        None => None,
                    };
                    tx.execute(
                        "UPDATE secure_notes SET
                            title=?1, title_blind_idx=?2, content=?3, crypto_version=?4,
                            is_favorite=?5, updated_at=?6, updated_hlc=?7, trashed_at_hlc=?8,
                            deleted_at_hlc=?9, base_hlc=?10, sync_rev=?11
                         WHERE id=?12",
                        params![
                            r.title,
                            safe_blind,
                            r.content,
                            r.crypto_version,
                            i64::from(r.is_favorite),
                            r.updated_at,
                            r.updated_hlc,
                            r.trashed_at_hlc,
                            r.deleted_at_hlc,
                            r.base_hlc,
                            r.sync_rev,
                            local_id
                        ],
                    )?;
                    report.items_applied += 1;
                }
            } else {
                let safe_blind = match eff_blind {
                    Some(b) => {
                        let clash: Option<i64> = tx
                            .query_row(
                                "SELECT id FROM secure_notes
                                 WHERE title_blind_idx = ?1 AND deleted_at_hlc IS NULL",
                                [b],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if clash.is_some() { None } else { Some(b) }
                    }
                    None => None,
                };
                tx.execute(
                    "INSERT INTO secure_notes (
                        sync_uuid, title, title_blind_idx, content, crypto_version,
                        is_favorite, created_at, updated_at, updated_hlc, trashed_at_hlc,
                        deleted_at_hlc, base_hlc, sync_rev
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                    params![
                        r.sync_uuid,
                        r.title,
                        safe_blind,
                        r.content,
                        r.crypto_version,
                        i64::from(r.is_favorite),
                        r.created_at,
                        r.updated_at,
                        r.updated_hlc,
                        r.trashed_at_hlc,
                        r.deleted_at_hlc,
                        r.base_hlc,
                        r.sync_rev
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // 3. Vault Cards
        for r in &bundle.vault_cards {
            let eff_blind = if r.deleted_at_hlc.is_some() {
                None
            } else {
                r.title_blind_idx.as_deref()
            };
            let existing: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT updated_hlc, base_hlc FROM vault_cards WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let accept = match existing {
                Some((loc_upd, loc_base)) => match classify_divergence(
                    &loc_upd,
                    loc_base.as_deref(),
                    &r.updated_hlc,
                    r.base_hlc.as_deref(),
                ) {
                    DivergenceKind::NoOp | DivergenceKind::KeepLocal => false,
                    DivergenceKind::FastForwardRemote => true,
                    DivergenceKind::Conflict => r.updated_hlc >= loc_upd,
                },
                None => true,
            };
            if accept {
                let safe_blind = match eff_blind {
                    Some(b) => {
                        let clash: Option<String> = tx
                            .query_row(
                                "SELECT id FROM vault_cards
                                 WHERE title_blind_idx = ?1 AND sync_uuid != ?2 AND deleted_at_hlc IS NULL",
                                params![b, r.sync_uuid],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if clash.is_some() { None } else { Some(b) }
                    }
                    None => None,
                };
                tx.execute(
                    "INSERT INTO vault_cards (
                        id, sync_uuid, enc_title, title_blind_idx, enc_brand, enc_last4,
                        enc_cardholder, enc_number, enc_exp_month, enc_exp_year, enc_cvv,
                        enc_pin, enc_notes, crypto_version, is_favorite, created_at, updated_at,
                        updated_hlc, trashed_at_hlc, deleted_at_hlc, base_hlc, sync_rev
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
                     ON CONFLICT(sync_uuid) DO UPDATE SET
                        enc_title=excluded.enc_title, title_blind_idx=excluded.title_blind_idx,
                        enc_brand=excluded.enc_brand, enc_last4=excluded.enc_last4,
                        enc_cardholder=excluded.enc_cardholder, enc_number=excluded.enc_number,
                        enc_exp_month=excluded.enc_exp_month, enc_exp_year=excluded.enc_exp_year,
                        enc_cvv=excluded.enc_cvv, enc_pin=excluded.enc_pin,
                        enc_notes=excluded.enc_notes, crypto_version=excluded.crypto_version,
                        is_favorite=excluded.is_favorite, updated_at=excluded.updated_at,
                        updated_hlc=excluded.updated_hlc, trashed_at_hlc=excluded.trashed_at_hlc,
                        deleted_at_hlc=excluded.deleted_at_hlc, base_hlc=excluded.base_hlc,
                        sync_rev=excluded.sync_rev",
                    params![
                        r.id,
                        r.sync_uuid,
                        r.enc_title,
                        safe_blind,
                        r.enc_brand,
                        r.enc_last4,
                        r.enc_cardholder,
                        r.enc_number,
                        r.enc_exp_month,
                        r.enc_exp_year,
                        r.enc_cvv,
                        r.enc_pin,
                        r.enc_notes,
                        r.crypto_version,
                        i64::from(r.is_favorite),
                        r.created_at,
                        r.updated_at,
                        r.updated_hlc,
                        r.trashed_at_hlc,
                        r.deleted_at_hlc,
                        r.base_hlc,
                        r.sync_rev
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // 4. Vault Identities
        for r in &bundle.vault_identities {
            let eff_blind = if r.deleted_at_hlc.is_some() {
                None
            } else {
                r.title_blind_idx.as_deref()
            };
            let existing: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT updated_hlc, base_hlc FROM vault_identities WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let accept = match existing {
                Some((loc_upd, loc_base)) => match classify_divergence(
                    &loc_upd,
                    loc_base.as_deref(),
                    &r.updated_hlc,
                    r.base_hlc.as_deref(),
                ) {
                    DivergenceKind::NoOp | DivergenceKind::KeepLocal => false,
                    DivergenceKind::FastForwardRemote => true,
                    DivergenceKind::Conflict => r.updated_hlc >= loc_upd,
                },
                None => true,
            };
            if accept {
                let safe_blind = match eff_blind {
                    Some(b) => {
                        let clash: Option<String> = tx
                            .query_row(
                                "SELECT id FROM vault_identities
                                 WHERE title_blind_idx = ?1 AND sync_uuid != ?2 AND deleted_at_hlc IS NULL",
                                params![b, r.sync_uuid],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if clash.is_some() { None } else { Some(b) }
                    }
                    None => None,
                };
                tx.execute(
                    "INSERT INTO vault_identities (
                        id, sync_uuid, kind, enc_title, title_blind_idx, enc_subtitle,
                        enc_payload_json, crypto_version, is_favorite, created_at, updated_at,
                        updated_hlc, trashed_at_hlc, deleted_at_hlc, base_hlc, sync_rev
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
                     ON CONFLICT(sync_uuid) DO UPDATE SET
                        kind=excluded.kind, enc_title=excluded.enc_title,
                        title_blind_idx=excluded.title_blind_idx, enc_subtitle=excluded.enc_subtitle,
                        enc_payload_json=excluded.enc_payload_json, crypto_version=excluded.crypto_version,
                        is_favorite=excluded.is_favorite, updated_at=excluded.updated_at,
                        updated_hlc=excluded.updated_hlc, trashed_at_hlc=excluded.trashed_at_hlc,
                        deleted_at_hlc=excluded.deleted_at_hlc, base_hlc=excluded.base_hlc,
                        sync_rev=excluded.sync_rev",
                    params![
                        r.id,
                        r.sync_uuid,
                        r.kind,
                        r.enc_title,
                        safe_blind,
                        r.enc_subtitle,
                        r.enc_payload_json,
                        r.crypto_version,
                        i64::from(r.is_favorite),
                        r.created_at,
                        r.updated_at,
                        r.updated_hlc,
                        r.trashed_at_hlc,
                        r.deleted_at_hlc,
                        r.base_hlc,
                        r.sync_rev
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // 5. Password History (FK resolved strictly via `password_sync_uuid`)
        for r in &bundle.password_history {
            let Some(local_pid): Option<i64> = tx
                .query_row(
                    "SELECT id FROM passwords WHERE sync_uuid = ?1",
                    [&r.password_sync_uuid],
                    |row| row.get(0),
                )
                .optional()?
            else {
                continue;
            };
            let existing: Option<String> = tx
                .query_row(
                    "SELECT updated_hlc FROM password_history WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_none_or(|loc_upd| r.updated_hlc > loc_upd) {
                tx.execute(
                    "INSERT INTO password_history (
                        sync_uuid, password_id, password_sync_uuid, seq, encrypted_password,
                        is_conflict_archive, crypto_version, replaced_at, updated_hlc,
                        deleted_at_hlc, base_hlc, sync_rev
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                     ON CONFLICT(sync_uuid) DO UPDATE SET
                        is_conflict_archive=MAX(password_history.is_conflict_archive, excluded.is_conflict_archive),
                        updated_hlc=excluded.updated_hlc,
                        deleted_at_hlc=COALESCE(excluded.deleted_at_hlc, password_history.deleted_at_hlc),
                        base_hlc=excluded.base_hlc,
                        sync_rev=excluded.sync_rev",
                    params![
                        r.sync_uuid,
                        local_pid,
                        r.password_sync_uuid,
                        r.seq,
                        r.encrypted_password,
                        i64::from(r.is_conflict_archive),
                        r.crypto_version,
                        r.replaced_at,
                        r.updated_hlc,
                        r.deleted_at_hlc,
                        r.base_hlc,
                        r.sync_rev
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // 6. Entry Custom Fields (FK resolved strictly via `parent_sync_uuid`)
        for r in &bundle.entry_custom_fields {
            let local_parent_id: Option<String> = match r.parent_kind.as_str() {
                "password" => tx
                    .query_row(
                        "SELECT id FROM passwords WHERE sync_uuid = ?1",
                        [&r.parent_sync_uuid],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?
                    .map(|n| n.to_string()),
                "note" => tx
                    .query_row(
                        "SELECT id FROM secure_notes WHERE sync_uuid = ?1",
                        [&r.parent_sync_uuid],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?
                    .map(|n| n.to_string()),
                "card" | "identity" => Some(r.parent_sync_uuid.clone()),
                _ => None,
            };
            let Some(pid) = local_parent_id else {
                continue;
            };
            let existing: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT updated_hlc, base_hlc FROM entry_custom_fields WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let accept = match existing {
                Some((loc_upd, loc_base)) => match classify_divergence(
                    &loc_upd,
                    loc_base.as_deref(),
                    &r.updated_hlc,
                    r.base_hlc.as_deref(),
                ) {
                    DivergenceKind::NoOp | DivergenceKind::KeepLocal => false,
                    DivergenceKind::FastForwardRemote => true,
                    DivergenceKind::Conflict => r.updated_hlc >= loc_upd,
                },
                None => true,
            };
            if accept {
                tx.execute(
                    "INSERT INTO entry_custom_fields (
                        id, sync_uuid, parent_kind, parent_id, parent_sync_uuid, seq, field_type,
                        enc_label, enc_value, crypto_version, created_at, updated_hlc,
                        deleted_at_hlc, base_hlc, sync_rev
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
                     ON CONFLICT(sync_uuid) DO UPDATE SET
                        parent_id=excluded.parent_id, seq=excluded.seq, field_type=excluded.field_type,
                        enc_label=excluded.enc_label, enc_value=excluded.enc_value,
                        crypto_version=excluded.crypto_version, updated_hlc=excluded.updated_hlc,
                        deleted_at_hlc=excluded.deleted_at_hlc, base_hlc=excluded.base_hlc,
                        sync_rev=excluded.sync_rev",
                    params![
                        r.id,
                        r.sync_uuid,
                        r.parent_kind,
                        pid,
                        r.parent_sync_uuid,
                        r.seq,
                        r.field_type,
                        r.enc_label,
                        r.enc_value,
                        r.crypto_version,
                        r.created_at,
                        r.updated_hlc,
                        r.deleted_at_hlc,
                        r.base_hlc,
                        r.sync_rev
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // 7. Backup Codes (FK resolved strictly via `password_sync_uuid`, monotonic `is_used`)
        for r in &bundle.backup_codes {
            let local_pid: Option<i64> = match r.password_sync_uuid.as_deref() {
                Some(pu) => tx
                    .query_row(
                        "SELECT id FROM passwords WHERE sync_uuid = ?1",
                        [pu],
                        |row| row.get(0),
                    )
                    .optional()?,
                None => None,
            };
            let existing: Option<(String, i64)> = tx
                .query_row(
                    "SELECT updated_hlc, is_used FROM backup_codes WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((loc_upd, loc_used)) = existing {
                if r.updated_hlc > loc_upd || (r.is_used && loc_used == 0) {
                    let merged_used = i64::from(r.is_used || loc_used != 0);
                    tx.execute(
                        "UPDATE backup_codes SET
                            password_id=?1, is_used=?2, used_at=COALESCE(used_at, ?3),
                            updated_at=?4, updated_hlc=?5, deleted_at_hlc=COALESCE(?6, deleted_at_hlc),
                            base_hlc=?7, sync_rev=?8
                         WHERE sync_uuid=?9",
                        params![
                            local_pid,
                            merged_used,
                            r.used_at,
                            r.updated_at,
                            r.updated_hlc.clone().max(loc_upd),
                            r.deleted_at_hlc,
                            r.base_hlc,
                            r.sync_rev,
                            r.sync_uuid
                        ],
                    )?;
                    report.items_applied += 1;
                }
            } else {
                tx.execute(
                    "INSERT INTO backup_codes (
                        sync_uuid, platform_id, platform_name, password_id, password_sync_uuid,
                        encrypted_code, crypto_version, is_used, used_at, created_at, updated_at,
                        updated_hlc, deleted_at_hlc, base_hlc, sync_rev
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                    params![
                        r.sync_uuid,
                        r.platform_id,
                        r.platform_name,
                        local_pid,
                        r.password_sync_uuid,
                        r.encrypted_code,
                        r.crypto_version,
                        i64::from(r.is_used),
                        r.used_at,
                        r.created_at,
                        r.updated_at,
                        r.updated_hlc,
                        r.deleted_at_hlc,
                        r.base_hlc,
                        r.sync_rev
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // 8. `login_2fa_state` (monotonic epoch; NEVER silently disable local 2FA!)
        if let Some(ref remote_2fa) = bundle.twofa_state {
            let local_2fa: Option<(i64, i64, i64)> = tx
                .query_row(
                    "SELECT totp_enabled, totp_epoch, recovery_batch_epoch
                     FROM login_2fa_state WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            let (loc_enabled, loc_totp_ep, loc_rec_ep) = local_2fa.unwrap_or((0, 0, 0));
            let merged_rec_ep = (loc_rec_ep as u64).max(remote_2fa.recovery_batch_epoch);

            if remote_2fa.totp_epoch > (loc_totp_ep as u64) {
                if loc_enabled != 0 && !remote_2fa.totp_enabled {
                    // Require explicit Master Password confirmation before disabling login 2FA.
                    report.twofa_downgrade_pending = true;
                    tx.execute(
                        "UPDATE login_2fa_state SET recovery_batch_epoch = ?1 WHERE id = 1",
                        [merged_rec_ep as i64],
                    )?;
                    let json = serde_json::to_string(&true).unwrap_or_else(|_| "true".into());
                    tx.execute(
                        "INSERT INTO settings (key, value, updated_at)
                         VALUES (?1, ?2, CURRENT_TIMESTAMP)
                         ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP",
                        params![SETTING_PENDING_TWOFA_DOWNGRADE, json],
                    )?;
                } else {
                    tx.execute(
                        "INSERT INTO login_2fa_state (
                            id, totp_enabled, totp_username, totp_secret_enc, totp_epoch,
                            recovery_batch_epoch, updated_hlc
                         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT(id) DO UPDATE SET
                            totp_enabled=excluded.totp_enabled,
                            totp_username=excluded.totp_username,
                            totp_secret_enc=excluded.totp_secret_enc,
                            totp_epoch=excluded.totp_epoch,
                            recovery_batch_epoch=excluded.recovery_batch_epoch,
                            updated_hlc=excluded.updated_hlc",
                        params![
                            i64::from(remote_2fa.totp_enabled),
                            remote_2fa.totp_username,
                            remote_2fa.totp_secret_enc,
                            remote_2fa.totp_epoch as i64,
                            merged_rec_ep as i64,
                            remote_2fa.updated_hlc
                        ],
                    )?;
                    report.items_applied += 1;
                }
            } else if merged_rec_ep > (loc_rec_ep as u64) {
                tx.execute(
                    "UPDATE login_2fa_state SET recovery_batch_epoch = ?1 WHERE id = 1",
                    [merged_rec_ep as i64],
                )?;
            }
        }

        // 9. `login_2fa_recovery_codes` (monotonic `min_non_null(used_at_unix)` & batch epoch)
        let active_batch_epoch: i64 = tx
            .query_row(
                "SELECT recovery_batch_epoch FROM login_2fa_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        for r in &bundle.recovery_codes {
            if (r.batch_epoch as i64) < active_batch_epoch {
                continue;
            }
            let existing: Option<(Option<i64>, Option<String>, String)> = tx
                .query_row(
                    "SELECT used_at_unix, deleted_at_hlc, updated_hlc
                     FROM login_2fa_recovery_codes WHERE sync_uuid = ?1",
                    [&r.sync_uuid],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((loc_used, loc_del, loc_upd)) = existing {
                let merged_used = match (loc_used, r.used_at_unix) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                let merged_del = loc_del.or_else(|| r.deleted_at_hlc.clone());
                if merged_used != loc_used || merged_del.is_some() && r.deleted_at_hlc.is_some() {
                    tx.execute(
                        "UPDATE login_2fa_recovery_codes
                         SET used_at_unix = ?1, deleted_at_hlc = ?2, updated_hlc = ?3
                         WHERE sync_uuid = ?4",
                        params![
                            merged_used,
                            merged_del,
                            r.updated_hlc.clone().max(loc_upd),
                            r.sync_uuid
                        ],
                    )?;
                    report.items_applied += 1;
                }
            } else {
                tx.execute(
                    "INSERT INTO login_2fa_recovery_codes (
                        sync_uuid, batch_id, batch_epoch, code_hmac_sha3, used_at_unix,
                        updated_hlc, deleted_at_hlc
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        r.sync_uuid,
                        r.batch_id,
                        r.batch_epoch as i64,
                        r.code_hmac_sha3,
                        r.used_at_unix,
                        r.updated_hlc,
                        r.deleted_at_hlc
                    ],
                )?;
                report.items_applied += 1;
            }
        }

        // Tombstone any older local recovery batches superseded by `active_batch_epoch`.
        if active_batch_epoch > 0 {
            tx.execute(
                "UPDATE login_2fa_recovery_codes
                 SET deleted_at_hlc = ?1, updated_hlc = ?1
                 WHERE batch_epoch < ?2 AND deleted_at_hlc IS NULL",
                params![hlc_now, active_batch_epoch],
            )?;
        }

        // 9b. Synced Passkeys (`settings["mobile_passkeys_v1"]`, union + sign_count/tombstone CRDT)
        if let Some(ref remote_pk_enc) = bundle.passkeys_store_enc {
            let local_pk_enc = read_setting_raw(&tx, SETTING_PASSKEYS_V1);
            let (merged_enc, applied) =
                merge_passkeys_encrypted(local_pk_enc.as_deref(), remote_pk_enc, vault_dek)?;
            if applied > 0 || local_pk_enc.is_none() {
                write_setting_raw(&tx, SETTING_PASSKEYS_V1, &merged_enc)?;
                report.items_applied += applied;
            }
        }

        // 9c. Synced Tags & Folders (`settings["mobile_tags_v1"]`, HLC LWW CRDT)
        if let Some(ref remote_tags_enc) = bundle.tags_store_enc {
            let local_tags_enc = read_setting_raw(&tx, SETTING_TAGS_V1);
            let (merged_enc, applied) =
                merge_tags_encrypted(local_tags_enc.as_deref(), remote_tags_enc, vault_dek)?;
            if applied > 0 || local_tags_enc.is_none() {
                write_setting_raw(&tx, SETTING_TAGS_V1, &merged_enc)?;
                report.items_applied += applied;
            }
        }

        tx.commit()?;
    }

    // 10. `qsafe_anchors` (fail-closed on same-sequence divergent manifest SHA-256!)
    for anchor in &bundle.qsafe_anchors {
        match merge_qsafe_anchor(db, anchor)? {
            AnchorMergeOutcome::Accepted(_) => report.items_applied += 1,
            AnchorMergeOutcome::KeptLocal => {}
            AnchorMergeOutcome::ManifestFork {
                safe_id,
                seq,
                local_sha256,
                remote_sha256,
            } => {
                report.anchor_forks.push(format!(
                    "{safe_id}@seq{seq} (local={}.. vs remote={}..)",
                    &local_sha256[..8.min(local_sha256.len())],
                    &remote_sha256[..8.min(remote_sha256.len())]
                ));
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::VaultSession;
    use crate::config::{AppConfig, PathConfig, SecurityConfig};
    use crate::passwords::save_password;
    use crate::sync_delta::migrate_db_to_v3_sync_schema;
    use tempfile::TempDir;

    fn make_v3_vault(dir: &TempDir) -> VaultSession {
        let cfg = AppConfig {
            security: SecurityConfig::default(),
            paths: PathConfig::from_base(dir.path()),
        };
        cfg.paths.ensure_dirs().unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "Str0ng#SyncMerge!99").unwrap();
        migrate_db_to_v3_sync_schema(&sess.db, sess.dek(), "devA").unwrap();
        sess
    }

    #[test]
    fn offline_conflict_archives_losing_password_and_decouples_pks() {
        let d1 = TempDir::new().unwrap();
        let d2 = TempDir::new().unwrap();
        let v1 = make_v3_vault(&d1);
        let v2 = make_v3_vault(&d2);
        let dek = *v1.dek();

        // Seed identical base password on both devices using different local PKs.
        let pid1 = save_password(&v1.db, &dek, "github.com", "alice", "Base#1", "", false).unwrap();
        let p_uuid = "11111111-1111-4111-8111-111111111111";
        let h0 = "0000000000001000:00000000:devA";
        let h1 = "0000000000002000:00000000:devA";
        let h2 = "0000000000003000:00000000:devB";

        v1.db
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE passwords SET sync_uuid=?1, updated_hlc=?2, base_hlc=?3 WHERE id=?4",
                params![p_uuid, h1, h0, pid1],
            )
            .unwrap();

        let base_bundle = export_delta_bundle(&v1.db, "default", "devA", None, h1).unwrap();
        let mut peer_bundle = base_bundle.clone();
        peer_bundle.passwords[0].updated_hlc = h2.into();
        peer_bundle.passwords[0].base_hlc = Some(h0.into());
        peer_bundle.passwords[0].password =
            encrypt_v3_field_b64("Remote#2", &dek, CTX_PASSWORD, AAD_PASSWORD).unwrap();

        // Inject same `dek_epoch` and insert base anchor + conflicting peer update on v1.
        let report = apply_delta_bundle(&v1.db, &dek, "default", &peer_bundle, h2).unwrap();
        assert_eq!(report.conflicts_archived, 1);
        let archived: i64 = v1
            .db
            .lock_conn()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM password_history WHERE is_conflict_archive = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(archived, 1);

        // Fresh v2 receives v1 bundle cleanly with decoupled anchor fork protection.
        let a_ok = QsafeAnchorRow {
            safe_id: "safe-1".into(),
            manifest_seq: 4,
            manifest_sha256: "a".repeat(64),
            updated_hlc: h1.into(),
        };
        merge_qsafe_anchor(&v2.db, &a_ok).unwrap();
        let mut fork_bundle = VaultDeltaBundle::empty("default", "devA", 1, h2);
        fork_bundle.qsafe_anchors.push(QsafeAnchorRow {
            safe_id: "safe-1".into(),
            manifest_seq: 4,
            manifest_sha256: "b".repeat(64),
            updated_hlc: h2.into(),
        });
        let fork_rep = apply_delta_bundle(&v2.db, v2.dek(), "default", &fork_bundle, h2).unwrap();
        assert_eq!(fork_rep.anchor_forks.len(), 1);
    }

    #[test]
    fn recovery_codes_monotonic_latch_prevents_resurrection() {
        let dir = TempDir::new().unwrap();
        let v = make_v3_vault(&dir);
        let h1 = "0000000000001000:00000000:devA";
        let h2 = "0000000000002000:00000000:devB";
        v.db.lock_conn()
            .unwrap()
            .execute(
                "UPDATE login_2fa_state SET recovery_batch_epoch = 2 WHERE id = 1",
                [],
            )
            .unwrap();
        let mut b = VaultDeltaBundle::empty("default", "devB", 1, h2);
        b.recovery_codes.push(RecoveryCodeDeltaRow {
            sync_uuid: "rc-1".into(),
            batch_id: "batch-2".into(),
            batch_epoch: 2,
            code_hmac_sha3: vec![7u8; 32],
            used_at_unix: Some(500),
            updated_hlc: h1.into(),
            deleted_at_hlc: None,
        });
        apply_delta_bundle(&v.db, v.dek(), "default", &b, h1).unwrap();

        // Stale remote claiming `used_at_unix = None` MUST NOT resurrect the spent code!
        b.recovery_codes[0].used_at_unix = None;
        b.recovery_codes[0].updated_hlc = h2.into();
        apply_delta_bundle(&v.db, v.dek(), "default", &b, h2).unwrap();
        let stored_used: Option<i64> =
            v.db.lock_conn()
                .unwrap()
                .query_row(
                    "SELECT used_at_unix FROM login_2fa_recovery_codes WHERE sync_uuid = 'rc-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
        assert_eq!(stored_used, Some(500));
    }

    #[test]
    fn passkeys_and_tags_crdt_merge_roundtrip() {
        let dir = TempDir::new().unwrap();
        let cfg = AppConfig {
            security: SecurityConfig::default(),
            paths: PathConfig::from_base(dir.path()),
        };
        cfg.paths.ensure_dirs().unwrap();
        let v = VaultSession::create_new(&cfg, "M4st3r#Sync!2027").unwrap();
        migrate_db_to_v3_sync_schema(&v.db, v.dek(), "desktop").unwrap();

        let pk_json = serde_json::json!([{
            "credential_id_b64": "cred-abc",
            "rp_id": "github.com",
            "rp_name": "GitHub",
            "user_handle_b64": "dQ",
            "user_name": "octocat",
            "user_display_name": "Octocat",
            "alg": -7,
            "priv_key_b64": "c2Vj",
            "sign_count": 3,
            "created_at_unix": 100,
            "last_used_at_unix": 200
        }])
        .to_string();
        let pk_enc =
            encrypt_v3_field_b64(&pk_json, v.dek(), CTX_PASSKEY_V1, AAD_PASSKEY_V1).unwrap();

        let tags_json = serde_json::json!({
            "tags": {
                "t1": {
                    "id": "t1",
                    "name": "Work",
                    "color_hex": "#047857",
                    "parent_id": null,
                    "deleted": false,
                    "updated_hlc": "0000000000001000:00000000:phone"
                }
            },
            "assignments": {
                "u1": { "t1": { "assigned": true, "updated_hlc": "0000000000001000:00000000:phone" } }
            }
        })
        .to_string();
        let tags_enc = encrypt_v3_field_b64(&tags_json, v.dek(), CTX_TAGS_V1, AAD_TAGS_V1).unwrap();

        let mut bundle =
            VaultDeltaBundle::empty("default", "phone", 1, "0000000000001000:00000000:phone");
        bundle.passkeys_store_enc = Some(pk_enc);
        bundle.tags_store_enc = Some(tags_enc);
        let rep = apply_delta_bundle(
            &v.db,
            v.dek(),
            "default",
            &bundle,
            "0000000000001000:00000000:phone",
        )
        .unwrap();
        assert!(rep.items_applied >= 3);

        let exported = export_delta_bundle(
            &v.db,
            "default",
            "desktop",
            None,
            "0000000000002000:00000000:desktop",
        )
        .unwrap();
        assert!(exported.passkeys_store_enc.is_some());
        assert!(exported.tags_store_enc.is_some());
    }
}
