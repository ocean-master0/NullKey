//! `Phase 5A` Quantum Safe (`.nksafe`) mobile operations.
//!
//! Security properties (`AC-18.1`, `AC-18.2`):
//! - Registry lives inside the encrypted vault (`settings` key `mobile_qsafe_registry_v1`) so
//!   duress sessions never leak Safe existence or paths.
//! - Unlock uses `unlock_safe_strict` with `ARGON2_MOBILE_MAX_M_COST_KIB` (`256 MiB`) cap and
//!   **fails closed** on rollback or divergent same-sequence `qsafe_anchors`.
//! - Streaming reads (`qsafe_read_range`) route through `SafeStorage` with zero temp plaintext
//!   files on disk and cap single RPC chunks at `4 MiB`.
//! - `no_copy` is enforced inside Rust (`export_safe_entries` rejects `no_copy == true`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::local_state::LocalStateDb;
use apm_core::sync_delta::{
    AnchorMergeOutcome, Hlc, QsafeAnchorRow, get_qsafe_anchor, merge_qsafe_anchor,
};
use apm_crypto::kdf::ARGON2_MOBILE_MAX_M_COST_KIB;
use apm_services::quantum_safe::{
    ExportCollisionPolicy, FdSafeStorage, LocalFsSafeStorage, SAFE_HEADER_FILE, SafeAnchor,
    SafeEntryKind, SafeProtectionMode, SafeStorage, SourceDeleteMode, UnlockedSafe, create_safe,
    encrypt_paths_into_safe, export_safe_entries, read_entry_hex_peek,
    read_entry_range_with_storage, read_entry_text_preview, read_safe_header, set_entry_no_copy,
    unlock_safe_strict, unlock_safe_with_storage, verify_safe_integrity,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::types::{
    MobileError, QsafeBinaryPeekView, QsafeEntryView, QsafeIntegrityView, QsafeSummaryView,
    QsafeTextPreviewView, QsafeUnlockOutcome, SafeFdEntry,
};

/// Active unlocked Safe paired with its backing random-access storage (`LocalFs` or SAF `Fd`).
pub struct MobileSafeHandle {
    pub safe: UnlockedSafe,
    pub storage: Arc<dyn SafeStorage>,
}

const SETTING_QSAFE_REGISTRY: &str = "mobile_qsafe_registry_v1";
pub const MAX_SAFE_READ_RANGE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per UniFFI read

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MobileQsafeRecord {
    safe_id: String,
    label: String,
    root_path: String,
    mode: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_hlc(local_state: &LocalStateDb) -> Result<String, MobileError> {
    let dev = local_state.get_or_create_device_id()?;
    Ok(Hlc::tick_local(None, now_ms(), &dev)?.to_wire())
}

fn secret_utf8(bytes: Vec<u8>) -> Result<Zeroizing<String>, MobileError> {
    let raw = Zeroizing::new(bytes);
    let s = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: "secret bytes must be valid UTF-8".into(),
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn mode_str(mode: SafeProtectionMode) -> &'static str {
    match mode {
        SafeProtectionMode::PortablePassword => "portable_password",
        SafeProtectionMode::DualLock => "dual_lock",
        SafeProtectionMode::VaultBound => "vault_bound",
    }
}

fn parse_mode(raw: &str) -> Result<SafeProtectionMode, MobileError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "portable_password" | "portable" => Ok(SafeProtectionMode::PortablePassword),
        "dual_lock" | "dual" => Ok(SafeProtectionMode::DualLock),
        "vault_bound" | "vault" => Ok(SafeProtectionMode::VaultBound),
        other => Err(MobileError::InvalidInput {
            msg: format!("unknown Safe protection mode '{other}'"),
        }),
    }
}

fn load_registry(session: &VaultSession) -> Result<Vec<MobileQsafeRecord>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    Ok(session
        .db
        .get_setting::<Vec<MobileQsafeRecord>>(SETTING_QSAFE_REGISTRY)?
        .unwrap_or_default())
}

fn save_registry(session: &VaultSession, records: &[MobileQsafeRecord]) -> Result<(), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Quantum Safe is unavailable in decoy session".into(),
        });
    }
    session
        .db
        .save_setting(SETTING_QSAFE_REGISTRY, &records.to_vec())?;
    Ok(())
}

fn row_to_safe_anchor(row: &QsafeAnchorRow) -> SafeAnchor {
    SafeAnchor {
        safe_id: row.safe_id.clone(),
        manifest_seq: row.manifest_seq,
        manifest_sha256: row.manifest_sha256.clone(),
        blob_count: 0,
        total_plain_bytes: 0,
        last_verified_unix: 0,
    }
}

fn persist_anchor(
    session: &VaultSession,
    local_state: &LocalStateDb,
    safe_id: &str,
    manifest_seq: u64,
    manifest_sha256: &str,
) -> Result<(), MobileError> {
    let row = QsafeAnchorRow {
        safe_id: safe_id.to_string(),
        manifest_seq,
        manifest_sha256: manifest_sha256.to_ascii_lowercase(),
        updated_hlc: next_hlc(local_state)?,
    };
    match merge_qsafe_anchor(&session.db, &row)? {
        AnchorMergeOutcome::ManifestFork {
            safe_id,
            seq,
            local_sha256,
            remote_sha256,
        } => Err(MobileError::AuthFailed {
            msg: format!(
                "Quantum Safe manifest fork detected for '{safe_id}' at seq {seq} (local={}…, found={}…)",
                &local_sha256[..12.min(local_sha256.len())],
                &remote_sha256[..12.min(remote_sha256.len())],
            ),
        }),
        AnchorMergeOutcome::Accepted(_) | AnchorMergeOutcome::KeptLocal => Ok(()),
    }
}

pub fn list_registered(
    session: &VaultSession,
    unlocked: &HashMap<String, Arc<Mutex<MobileSafeHandle>>>,
) -> Result<Vec<QsafeSummaryView>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let recs = load_registry(session)?;
    let mut out = Vec::with_capacity(recs.len());
    for r in recs {
        let anc = get_qsafe_anchor(&session.db, &r.safe_id)?;
        out.push(QsafeSummaryView {
            is_unlocked: unlocked.contains_key(&r.safe_id),
            anchor_seq: anc.as_ref().map(|a| a.manifest_seq),
            anchor_sha256: anc.map(|a| a.manifest_sha256),
            safe_id: r.safe_id,
            label: r.label,
            root_path: r.root_path,
            mode: r.mode,
        });
    }
    Ok(out)
}

pub fn register_local(
    session: &VaultSession,
    root_path: &str,
    label_override: Option<String>,
) -> Result<QsafeSummaryView, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Quantum Safe is unavailable in decoy session".into(),
        });
    }
    let root = PathBuf::from(root_path.trim());
    let hdr = read_safe_header(&root)?;
    let label = label_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(hdr.label);
    let mut recs = load_registry(session)?;
    let rec = MobileQsafeRecord {
        safe_id: hdr.safe_id.clone(),
        label: label.clone(),
        root_path: root.to_string_lossy().into_owned(),
        mode: mode_str(hdr.mode).to_string(),
    };
    if let Some(existing) = recs.iter_mut().find(|r| r.safe_id == hdr.safe_id) {
        *existing = rec.clone();
    } else {
        recs.push(rec.clone());
    }
    save_registry(session, &recs)?;
    let anc = get_qsafe_anchor(&session.db, &rec.safe_id)?;
    Ok(QsafeSummaryView {
        safe_id: rec.safe_id,
        label: rec.label,
        root_path: rec.root_path,
        mode: rec.mode,
        is_unlocked: false,
        anchor_seq: anc.as_ref().map(|a| a.manifest_seq),
        anchor_sha256: anc.map(|a| a.manifest_sha256),
    })
}

pub fn remove_registered(session: &VaultSession, safe_id: &str) -> Result<bool, MobileError> {
    let mut recs = load_registry(session)?;
    let before = recs.len();
    recs.retain(|r| r.safe_id != safe_id.trim());
    if recs.len() != before {
        save_registry(session, &recs)?;
        return Ok(true);
    }
    Ok(false)
}

pub fn create_local(
    session: &VaultSession,
    local_state: &LocalStateDb,
    root_path: &str,
    label: &str,
    safe_password_bytes: Vec<u8>,
    mode: &str,
    pad_small_files: bool,
) -> Result<(MobileSafeHandle, QsafeUnlockOutcome), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Quantum Safe is unavailable in decoy session".into(),
        });
    }
    let pw = secret_utf8(safe_password_bytes)?;
    let prot_mode = parse_mode(mode)?;
    let root = PathBuf::from(root_path.trim());
    let (kem, signer) = if prot_mode == SafeProtectionMode::PortablePassword {
        (None, None)
    } else {
        (
            Some(&session.keys().kem_keypair),
            Some(&session.keys().signing_keypair),
        )
    };
    let safe = create_safe(&root, label, &pw, prot_mode, pad_small_files, kem, signer)?;
    persist_anchor(
        session,
        local_state,
        &safe.safe_id,
        safe.manifest.manifest_seq,
        &safe.manifest_sha256,
    )?;
    let mut recs = load_registry(session)?;
    recs.retain(|r| r.safe_id != safe.safe_id);
    recs.push(MobileQsafeRecord {
        safe_id: safe.safe_id.clone(),
        label: safe.header.label.clone(),
        root_path: root.to_string_lossy().into_owned(),
        mode: mode_str(prot_mode).to_string(),
    });
    save_registry(session, &recs)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "QSAFE_CREATED",
        "info",
        &format!(
            "Created Quantum Safe '{}' ({})",
            safe.header.label, safe.safe_id
        ),
    );
    let outcome = QsafeUnlockOutcome {
        safe_id: safe.safe_id.clone(),
        label: safe.header.label.clone(),
        mode: mode_str(safe.header.mode).to_string(),
        manifest_seq: safe.manifest.manifest_seq,
        manifest_sha256: safe.manifest_sha256.clone(),
        entry_count: safe.manifest.entries.len() as u32,
    };
    let storage: Arc<dyn SafeStorage> = Arc::new(LocalFsSafeStorage::new(&safe.root_dir));
    Ok((MobileSafeHandle { safe, storage }, outcome))
}

pub fn unlock_registered(
    session: &VaultSession,
    local_state: &LocalStateDb,
    safe_id: &str,
    safe_password_bytes: Vec<u8>,
) -> Result<(MobileSafeHandle, QsafeUnlockOutcome), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Quantum Safe is unavailable in decoy session".into(),
        });
    }
    let pw = secret_utf8(safe_password_bytes)?;
    let recs = load_registry(session)?;
    let rec = recs
        .into_iter()
        .find(|r| r.safe_id == safe_id.trim())
        .ok_or_else(|| MobileError::NotFound {
            msg: "Quantum Safe not registered".into(),
        })?;
    let anc_row = get_qsafe_anchor(&session.db, &rec.safe_id)?;
    let anc = anc_row.as_ref().map(row_to_safe_anchor);

    let safe = unlock_safe_strict(
        &PathBuf::from(&rec.root_path),
        &pw,
        Some(&session.keys().kem_keypair),
        Some(&session.keys().signing_keypair),
        anc.as_ref(),
        ARGON2_MOBILE_MAX_M_COST_KIB,
    )?;
    persist_anchor(
        session,
        local_state,
        &safe.safe_id,
        safe.manifest.manifest_seq,
        &safe.manifest_sha256,
    )?;
    let outcome = QsafeUnlockOutcome {
        safe_id: safe.safe_id.clone(),
        label: safe.header.label.clone(),
        mode: mode_str(safe.header.mode).to_string(),
        manifest_seq: safe.manifest.manifest_seq,
        manifest_sha256: safe.manifest_sha256.clone(),
        entry_count: safe.manifest.entries.len() as u32,
    };
    let storage: Arc<dyn SafeStorage> = Arc::new(LocalFsSafeStorage::new(&safe.root_dir));
    Ok((MobileSafeHandle { safe, storage }, outcome))
}

/// Unlock a read-only USB-C OTG / SD card `.nksafe` container from Android SAF detached FDs.
pub fn unlock_from_saf(
    session: &VaultSession,
    local_state: &LocalStateDb,
    tree_uri: &str,
    fds: Vec<SafeFdEntry>,
    safe_password_bytes: Vec<u8>,
) -> Result<(MobileSafeHandle, QsafeUnlockOutcome), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Quantum Safe is unavailable in decoy session".into(),
        });
    }
    let clean_uri = tree_uri.trim();
    if clean_uri.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "SAF tree URI cannot be empty".into(),
        });
    }
    let fd_storage = Arc::new(FdSafeStorage::new());
    #[cfg(unix)]
    {
        for entry in fds {
            if entry.raw_fd < 0 {
                continue;
            }
            // SAFETY: Kotlin transferred unique ownership of each detached read-only seekable FD.
            #[allow(unsafe_code)]
            unsafe {
                fd_storage.insert_raw_fd(&entry.rel_path, entry.raw_fd)?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fds;
        return Err(MobileError::InvalidInput {
            msg: "SAF raw file descriptor unlock is supported on Android/Unix only".into(),
        });
    }
    if !fd_storage.exists(SAFE_HEADER_FILE) {
        return Err(MobileError::NotFound {
            msg: "Selected SAF folder is missing safe.header.json".into(),
        });
    }
    let hdr_bytes = fd_storage.read_all(SAFE_HEADER_FILE)?;
    let hdr_preview: serde_json::Value =
        serde_json::from_slice(&hdr_bytes).map_err(|e| MobileError::InvalidInput {
            msg: format!("corrupt safe.header.json: {e}"),
        })?;
    let safe_id_hint = hdr_preview["safe_id"].as_str().unwrap_or("");
    let anc_row = if !safe_id_hint.is_empty() {
        get_qsafe_anchor(&session.db, safe_id_hint)?
    } else {
        None
    };
    let anc = anc_row.as_ref().map(row_to_safe_anchor);
    let pw = secret_utf8(safe_password_bytes)?;
    let safe = unlock_safe_with_storage(
        fd_storage.as_ref(),
        &PathBuf::from(clean_uri),
        &pw,
        Some(&session.keys().kem_keypair),
        Some(&session.keys().signing_keypair),
        anc.as_ref(),
        ARGON2_MOBILE_MAX_M_COST_KIB,
    )?;
    persist_anchor(
        session,
        local_state,
        &safe.safe_id,
        safe.manifest.manifest_seq,
        &safe.manifest_sha256,
    )?;
    let mut recs = load_registry(session)?;
    recs.retain(|r| r.safe_id != safe.safe_id);
    recs.push(MobileQsafeRecord {
        safe_id: safe.safe_id.clone(),
        label: safe.header.label.clone(),
        root_path: clean_uri.to_string(),
        mode: mode_str(safe.header.mode).to_string(),
    });
    save_registry(session, &recs)?;
    let outcome = QsafeUnlockOutcome {
        safe_id: safe.safe_id.clone(),
        label: safe.header.label.clone(),
        mode: mode_str(safe.header.mode).to_string(),
        manifest_seq: safe.manifest.manifest_seq,
        manifest_sha256: safe.manifest_sha256.clone(),
        entry_count: safe.manifest.entries.len() as u32,
    };
    Ok((
        MobileSafeHandle {
            safe,
            storage: fd_storage,
        },
        outcome,
    ))
}

pub fn list_entries(safe: &UnlockedSafe, parent_id: Option<String>) -> Vec<QsafeEntryView> {
    let parent_norm = parent_id.filter(|s| !s.trim().is_empty());
    let mut out: Vec<QsafeEntryView> = safe
        .manifest
        .entries
        .iter()
        .filter(|e| e.parent_id == parent_norm)
        .map(|e| QsafeEntryView {
            id: e.id.clone(),
            parent_id: e.parent_id.clone(),
            kind: match e.kind {
                SafeEntryKind::File => "file".into(),
                SafeEntryKind::Folder => "folder".into(),
            },
            name: e.name.clone(),
            content_type: e.content_type.clone(),
            category: e.category.clone(),
            plain_size: e.plain_size,
            no_copy: e.no_copy,
            modified_at_unix: e.modified_at_unix,
        })
        .collect();
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    out
}

pub fn read_range(
    handle: &MobileSafeHandle,
    entry_id: &str,
    start: u64,
    end_inclusive: u64,
) -> Result<Vec<u8>, MobileError> {
    if end_inclusive < start {
        return Err(MobileError::InvalidInput {
            msg: "invalid byte range".into(),
        });
    }
    let span = end_inclusive.saturating_sub(start).saturating_add(1);
    if span > MAX_SAFE_READ_RANGE_BYTES {
        return Err(MobileError::InvalidInput {
            msg: format!("range exceeds {MAX_SAFE_READ_RANGE_BYTES} byte RPC cap"),
        });
    }
    let data = read_entry_range_with_storage(
        handle.storage.as_ref(),
        &handle.safe,
        entry_id,
        start,
        end_inclusive,
    )?;
    Ok(data.to_vec())
}

pub fn preview_text(
    safe: &UnlockedSafe,
    entry_id: &str,
) -> Result<QsafeTextPreviewView, MobileError> {
    let p = read_entry_text_preview(safe, entry_id)?;
    Ok(QsafeTextPreviewView {
        entry_id: p.entry_id,
        name: p.name,
        content_utf8: p.content.into_bytes(),
        truncated: p.truncated,
        no_copy: p.no_copy,
    })
}

pub fn preview_hex(
    safe: &UnlockedSafe,
    entry_id: &str,
) -> Result<QsafeBinaryPeekView, MobileError> {
    let p = read_entry_hex_peek(safe, entry_id)?;
    Ok(QsafeBinaryPeekView {
        entry_id: p.entry_id,
        name: p.name,
        hex_dump: p.hex_preview,
        plain_size: p.plain_size,
        no_copy: p.no_copy,
    })
}

pub fn encrypt_single_file(
    session: &VaultSession,
    local_state: &LocalStateDb,
    safe: &mut UnlockedSafe,
    src_path: &str,
    parent_id: Option<String>,
    no_copy: bool,
) -> Result<u32, MobileError> {
    let cancel = AtomicBool::new(false);
    let res = encrypt_paths_into_safe(
        safe,
        parent_id.filter(|s| !s.trim().is_empty()),
        &[PathBuf::from(src_path.trim())],
        SourceDeleteMode::Keep,
        &[],
        None,
        no_copy,
        "mobile-enc",
        &cancel,
        |_| {},
    )?;
    persist_anchor(
        session,
        local_state,
        &safe.safe_id,
        res.anchor.manifest_seq,
        &res.anchor.manifest_sha256,
    )?;
    Ok(res.added_files as u32)
}

pub fn export_single_entry(
    safe: &UnlockedSafe,
    entry_id: &str,
    dest_dir: &str,
) -> Result<u32, MobileError> {
    let cancel = AtomicBool::new(false);
    let res = export_safe_entries(
        safe,
        &[entry_id.to_string()],
        &PathBuf::from(dest_dir.trim()),
        ExportCollisionPolicy::Rename,
        "mobile-exp",
        &cancel,
        |_| {},
    )?;
    Ok(res.exported_files as u32)
}

pub fn update_entry_no_copy(
    session: &VaultSession,
    local_state: &LocalStateDb,
    safe: &mut UnlockedSafe,
    entry_id: &str,
    no_copy: bool,
) -> Result<(), MobileError> {
    let anc = set_entry_no_copy(safe, entry_id, no_copy, None)?;
    persist_anchor(
        session,
        local_state,
        &safe.safe_id,
        anc.manifest_seq,
        &anc.manifest_sha256,
    )
}

pub fn check_integrity(
    session: &VaultSession,
    safe: &UnlockedSafe,
    deep_chunk_check: bool,
) -> Result<QsafeIntegrityView, MobileError> {
    let anc = get_qsafe_anchor(&session.db, &safe.safe_id)?.map(|r| row_to_safe_anchor(&r));
    let rep = verify_safe_integrity(safe, anc.as_ref(), deep_chunk_check);
    Ok(QsafeIntegrityView {
        safe_id: rep.safe_id,
        ok: rep.ok,
        manifest_seq: rep.manifest_seq,
        anchor_rollback_detected: rep.anchor_rollback_detected,
        manifest_hash_mismatch: rep.manifest_hash_mismatch,
        missing_blobs_count: rep.missing_blobs.len() as u32,
        unexpected_files_count: rep.unexpected_files.len() as u32,
        corrupted_blobs_count: rep.corrupted_blobs.len() as u32,
        checked_entries: rep.checked_entries as u32,
    })
}
