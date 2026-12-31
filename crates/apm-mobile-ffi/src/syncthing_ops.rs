//! `Phase 5C` write-once Syncthing FFI operations (`nk_<profile_id>_<device_id>_<hlc_hex>.pqbak`).

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_core::fs_security::restrict_file_to_owner;
use apm_core::local_state::LocalStateDb;
use apm_core::sync_delta::{Hlc, SYNC_SCHEMA_VERSION};
use apm_core::sync_merge::{apply_delta_bundle, export_delta_bundle};
use apm_services::gdrive::create_pqbak_bytes;
use apm_services::syncthing_sync::{
    STIGNORE_REQUIRED_LINE, SYNCTHING_MAX_OWN_FILES, ensure_stignore, list_peer_pqbak_files,
    open_peer_pqbak_checked, parse_syncthing_filename, prune_own_pqbak_files,
    write_own_pqbak_atomic,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::{MobileError, PqbakMergeResult, SyncthingStatusView, SyncthingSyncResult};

const SETTING_SYNCTHING_DIR: &str = "mobile_syncthing_dir";
const SETTING_SYNCTHING_LAST_HLC: &str = "mobile_syncthing_last_hlc";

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

pub fn set_dir(session: &VaultSession, dir_path: &str) -> Result<String, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Syncthing sync is unavailable in decoy session".into(),
        });
    }
    let clean = dir_path.trim();
    if clean.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "Syncthing folder path cannot be empty".into(),
        });
    }
    let p = PathBuf::from(clean);
    ensure_stignore(&p)?;
    session
        .db
        .save_setting(SETTING_SYNCTHING_DIR, &clean.to_string())?;
    Ok(clean.to_string())
}

pub fn get_status(
    session: &VaultSession,
    local_state: &LocalStateDb,
    profile_id: &str,
) -> Result<SyncthingStatusView, MobileError> {
    let local_dev = local_state.get_or_create_device_id()?;
    if session.is_duress {
        return Ok(SyncthingStatusView {
            dir_path: String::new(),
            local_device_id: local_dev,
            stignore_ready: false,
            own_files_count: 0,
            peer_files_count: 0,
            last_sync_hlc: None,
        });
    }
    let dir_path = session
        .db
        .get_setting::<String>(SETTING_SYNCTHING_DIR)?
        .unwrap_or_default();
    let last_sync_hlc = session
        .db
        .get_setting::<String>(SETTING_SYNCTHING_LAST_HLC)?;
    if dir_path.is_empty() {
        return Ok(SyncthingStatusView {
            dir_path,
            local_device_id: local_dev,
            stignore_ready: false,
            own_files_count: 0,
            peer_files_count: 0,
            last_sync_hlc,
        });
    }
    let p = PathBuf::from(&dir_path);
    let stignore_ready = std::fs::read_to_string(p.join(".stignore"))
        .map(|s| s.lines().any(|l| l.trim() == STIGNORE_REQUIRED_LINE))
        .unwrap_or(false);
    let mut own_files_count = 0u32;
    let mut peer_files_count = 0u32;
    if let Ok(entries) = std::fs::read_dir(&p) {
        for e in entries.flatten() {
            if let Some(name) = e.file_name().to_str()
                && let Some(parsed) = parse_syncthing_filename(name)
                && parsed.profile_id == profile_id
            {
                if parsed.device_id == local_dev {
                    own_files_count += 1;
                } else {
                    peer_files_count += 1;
                }
            }
        }
    }
    Ok(SyncthingStatusView {
        dir_path,
        local_device_id: local_dev,
        stignore_ready,
        own_files_count,
        peer_files_count,
        last_sync_hlc,
    })
}

pub fn sync_now(
    cfg: &AppConfig,
    session: &VaultSession,
    local_state: &LocalStateDb,
    profile_id: &str,
) -> Result<SyncthingSyncResult, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Syncthing sync is unavailable in decoy session".into(),
        });
    }
    let dir_path = session
        .db
        .get_setting::<String>(SETTING_SYNCTHING_DIR)?
        .unwrap_or_default();
    if dir_path.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "Configure a Syncthing folder path first".into(),
        });
    }
    let dir = PathBuf::from(&dir_path);
    let dev_id = local_state.get_or_create_device_id()?;
    let hlc_wire = next_hlc(local_state)?;
    let pqbak_bytes = Zeroizing::new(create_pqbak_bytes(&session.db, session.keys())?);
    let (exported_file, _) =
        write_own_pqbak_atomic(&dir, profile_id, &dev_id, &hlc_wire, pqbak_bytes.as_slice())?;
    let pruned = prune_own_pqbak_files(&dir, profile_id, &dev_id, SYNCTHING_MAX_OWN_FILES)?;

    let peer_files = list_peer_pqbak_files(&dir, profile_id, &dev_id)?;
    let mut validated = 0u32;
    for (_, peer_path) in &peer_files {
        if merge_peer_pqbak_path(cfg, session, profile_id, &peer_path.to_string_lossy(), true)
            .is_ok()
        {
            validated += 1;
        }
    }
    session
        .db
        .save_setting(SETTING_SYNCTHING_LAST_HLC, &hlc_wire)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SYNCTHING_SYNC_COMPLETED",
        "info",
        &format!(
            "Write-once Syncthing export={exported_file}, pruned={pruned}, peers_validated={validated}"
        ),
    );
    Ok(SyncthingSyncResult {
        exported_file,
        pruned_own_count: pruned as u32,
        peer_files_found: peer_files.len() as u32,
        peer_files_validated: validated,
        final_hlc: hlc_wire,
    })
}

/// Validate (and optionally restore) a peer write-once `.pqbak` file (`06-api-contracts.md` §F).
pub fn merge_peer_pqbak_path(
    cfg: &AppConfig,
    session: &VaultSession,
    expected_profile_id: &str,
    peer_file_path: &str,
    apply_restore: bool,
) -> Result<PqbakMergeResult, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Syncthing sync is unavailable in decoy session".into(),
        });
    }
    let path = PathBuf::from(peer_file_path.trim());
    let (_meta, sqlite_bytes) =
        open_peer_pqbak_checked(&path, session.keys(), expected_profile_id)?;

    let stage_dir = cfg.paths.backups_dir();
    std::fs::create_dir_all(&stage_dir).map_err(|e| MobileError::Internal {
        msg: format!("cannot create staging dir: {e}"),
    })?;
    let tmp = stage_dir.join(format!("syncthing_peer_{}.db", Uuid::new_v4()));
    std::fs::write(&tmp, sqlite_bytes.as_slice()).map_err(|e| MobileError::Internal {
        msg: format!("failed staging peer DB: {e}"),
    })?;
    let _ = restrict_file_to_owner(&tmp);
    let stats_res = Database::validate_vault_backup(&tmp);
    let stats = match stats_res {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
    };
    let (source_kind, snapshot_opt) = if apply_restore {
        if stats.schema_version >= SYNC_SCHEMA_VERSION {
            // Row-level CRDT merge preserves concurrent offline edits on both sides (zero blunt overwrite!).
            let merge_res = (|| -> Result<Option<String>, MobileError> {
                let peer_db = Database::open_readonly(&tmp)?;
                let hlc_now = Hlc::tick_local(None, now_ms(), "syncthing")?.to_wire();
                let bundle = export_delta_bundle(
                    &peer_db,
                    expected_profile_id,
                    "syncthing_peer",
                    None,
                    &hlc_now,
                )?;
                let rep = apply_delta_bundle(
                    &session.db,
                    session.dek(),
                    expected_profile_id,
                    &bundle,
                    &hlc_now,
                )?;
                if rep.skipped_epoch_mismatch {
                    return Err(MobileError::RotationConflict {
                        msg: "Syncthing peer dek_epoch differs from local vault; re-pair or confirm restore.".into(),
                    });
                }
                if !rep.anchor_forks.is_empty() {
                    let _ = append_sealed_audit_event(
                        &session.db,
                        session.dek(),
                        "QSAFE_ANCHOR_FORK_BLOCKED",
                        "critical",
                        &format!(
                            "Blocked forked qsafe_anchors from Syncthing peer: {}",
                            rep.anchor_forks.join(", ")
                        ),
                    );
                }
                Ok(None)
            })();
            let _ = std::fs::remove_file(&tmp);
            ("syncthing_crdt_merge".into(), merge_res?)
        } else {
            let snap = stage_dir.join(format!(
                "passwords.pre_syncthing.{}.db",
                chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
            ));
            let restore_res = session.db.restore_vault_backup(&tmp, Some(&snap));
            let _ = std::fs::remove_file(&tmp);
            restore_res?;
            (
                "syncthing_pqbak".into(),
                Some(snap.to_string_lossy().into_owned()),
            )
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
        ("syncthing_pqbak".into(), None)
    };

    Ok(PqbakMergeResult {
        source_kind,
        schema_version: stats.schema_version,
        passwords: stats.passwords as u32,
        notes: stats.notes as u32,
        backup_codes: stats.backup_codes as u32,
        settings: stats.settings as u32,
        pre_restore_snapshot: snapshot_opt,
    })
}
