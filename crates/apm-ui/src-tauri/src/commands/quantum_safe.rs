use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_crypto::aead::domains::CTX_VAULT_FILE;
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::quantum_safe::{
    ExportCollisionPolicy, PreviewTokenMeta, SafeAnchor, SafeBinaryPeek, SafeEncryptResult,
    SafeEntry, SafeExportResult, SafeIntegrityReport, SafeProtectionMode, SafeRegistryEntry,
    SafeTextPreview, SourceDeleteMode, UnlockedSafe, check_disk_space_preflight, create_safe,
    create_virtual_folder, delete_safe_entries, encrypt_paths_into_safe, estimate_export_bytes,
    estimate_sources_bytes, export_safe_entries, read_entry_hex_peek, read_entry_text_preview,
    read_safe_header, rename_safe_entry, required_disk_bytes, restore_from_mirror_dir_checked,
    set_entry_no_copy, sync_mirror_dir, unlock_safe, verify_safe_integrity,
};
use apm_services::safe_shield::{SafeTamperEvent, set_ntfs_delete_shield};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::platform;
use crate::state::{AppState, ManagedState, SharedState};

const SETTING_QSAFE_REGISTRY: &str = "quantum_safe_registry_enc";
const AAD_QSAFE_REGISTRY: &[u8] = b"settings:quantum_safe_registry_v1";

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct SafeRegistryItemView {
    #[serde(flatten)]
    pub entry: SafeRegistryEntry,
    pub unlocked: bool,
    pub entry_count: usize,
    pub total_plain_bytes: u64,
    pub disk_accessible: bool,
    pub tamper_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SafePreviewTokenView {
    pub token: String,
    pub url: String,
    pub content_type: String,
    pub plain_size: u64,
    pub no_copy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SafeUnlockResponse {
    pub safe_id: String,
    pub label: String,
    pub mode: SafeProtectionMode,
    pub entries: Vec<SafeEntry>,
    pub anchor: SafeAnchor,
    pub warning: Option<String>,
}

fn load_registry(st: &AppState) -> IpcResult<Vec<SafeRegistryEntry>> {
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(Vec::new()); // Real Safes stay completely hidden in Duress mode.
    }
    let raw_opt: Option<String> = session
        .db
        .get_setting(SETTING_QSAFE_REGISTRY)
        .map_err(IpcError::from)?;
    let Some(enc) = raw_opt else {
        return Ok(Vec::new());
    };
    let json = decrypt_v3_field_b64(&enc, session.dek(), CTX_VAULT_FILE, AAD_QSAFE_REGISTRY)
        .map_err(IpcError::from)?;
    let parsed: Vec<SafeRegistryEntry> = serde_json::from_str(&json)
        .map_err(|e| IpcError::new("STORAGE_ERROR", format!("Corrupt Safe registry: {e}")))?;
    Ok(parsed)
}

fn save_registry(st: &AppState, items: &[SafeRegistryEntry]) -> IpcResult<()> {
    let session = st.require_session()?;
    if session.is_duress {
        return Err(IpcError::new(
            "DURESS_BLOCKED",
            "Quantum Safe registry cannot be modified in Duress mode.",
        ));
    }
    let json = serde_json::to_string(items)
        .map_err(|e| IpcError::new("STORAGE_ERROR", format!("Serialize registry error: {e}")))?;
    let enc = encrypt_v3_field_b64(&json, session.dek(), CTX_VAULT_FILE, AAD_QSAFE_REGISTRY)
        .map_err(IpcError::from)?;
    session
        .db
        .save_setting(SETTING_QSAFE_REGISTRY, &enc)
        .map_err(IpcError::from)?;
    Ok(())
}

/// Monotonically updates the Vault anchor for a Safe — never downgrades `manifest_seq`.
fn update_anchor_in_registry(st: &AppState, anchor: SafeAnchor) {
    if let Ok(mut items) = load_registry(st)
        && let Some(item) = items.iter_mut().find(|r| r.safe_id == anchor.safe_id)
    {
        let allow = match &item.anchor {
            None => true,
            Some(prev) => {
                anchor.manifest_seq > prev.manifest_seq
                    || (anchor.manifest_seq == prev.manifest_seq
                        && anchor.manifest_sha256 == prev.manifest_sha256)
            }
        };
        if allow {
            item.anchor = Some(anchor);
            item.last_opened_unix = Some(unix_now());
            let _ = save_registry(st, &items);
        }
    }
}

/// Runs a manifest-mutating Safe operation (ACL lift, handle-lock release, manifest seal, mirror sync)
/// inside `spawn_blocking` outside the global `AppState` write lock, serialized per Safe via `safe_write_busy`.
async fn run_safe_manifest_mutation<T, F>(
    state: &State<'_, ManagedState>,
    safe_id: &str,
    op: F,
) -> IpcResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut UnlockedSafe, Option<&Path>) -> apm_services::error::Result<(T, SafeAnchor)>
        + Send
        + 'static,
{
    let (mut safe_copy, reg, shield, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        if st.safe_write_busy.contains(safe_id) {
            return Err(IpcError::new(
                "SAFE_BUSY",
                "Wait for the active write operation on this Safe to finish.",
            ));
        }
        let reg = load_registry(&st)?
            .into_iter()
            .find(|r| r.safe_id == safe_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Safe not registered."))?;
        let cloned = st
            .unlocked_safes
            .get(safe_id)
            .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?
            .snapshot_clone()?;
        st.safe_write_busy.insert(safe_id.to_string());
        (cloned, reg, st.safe_shield.clone(), st.lock_epoch)
    };

    let sid = safe_id.to_string();
    let sid_job = sid.clone();
    let mirror = reg.mirror_path.as_deref().map(PathBuf::from);
    let root = safe_copy.root_dir.clone();
    let acl_on = reg.ntfs_acl_shield;
    let reacquire_lock = reg.handle_lock_enabled;

    let joined = tokio::task::spawn_blocking(move || {
        let _acl_guard = AclLiftGuard::lift(&root, acl_on);
        let res = shield.run_authorized_write(&sid_job, &root, reacquire_lock, || {
            op(&mut safe_copy, mirror.as_deref())
        });
        (safe_copy, res)
    })
    .await;

    let (safe_back, inner_res) = match joined {
        Ok(pair) => pair,
        Err(e) => {
            let mut st = state.0.write().await;
            st.safe_write_busy.remove(&sid);
            return Err(IpcError::new(
                "INTERNAL",
                format!("Safe mutation task error: {e}"),
            ));
        }
    };

    let mut st = state.0.write().await;
    st.safe_write_busy.remove(&sid);
    let (value, anchor) = inner_res?;
    if st.lock_epoch != start_epoch || !st.unlocked_safes.contains_key(&sid) {
        return Err(IpcError::vault_locked());
    }
    st.unlocked_safes.insert(sid, Arc::new(safe_back));
    update_anchor_in_registry(&st, anchor);
    Ok(value)
}

/// RAII guard that temporarily lifts the NTFS delete shield during an authorized write and
/// guarantees re-application when dropped (even on error or early return).
struct AclLiftGuard {
    root: PathBuf,
    active: bool,
}

impl AclLiftGuard {
    fn lift(root: &Path, acl_enabled: bool) -> Self {
        if acl_enabled {
            let _ = set_ntfs_delete_shield(root, false);
        }
        Self {
            root: root.to_path_buf(),
            active: acl_enabled,
        }
    }
}

impl Drop for AclLiftGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = set_ntfs_delete_shield(&self.root, true);
        }
    }
}

fn cancel_ops_for_safe(st: &mut AppState, safe_id: &str) {
    for (owner_id, flag) in st.safe_cancel_flags.values() {
        if owner_id == safe_id {
            flag.store(true, Ordering::Release);
        }
    }
}

/// Registers tamper monitors and handle locks for all registered Safes after the main vault unlocks.
/// Real Safes stay completely untouched in Duress mode.
pub fn restore_safe_monitors_for_session(st: &AppState) {
    let Ok(items) = load_registry(st) else {
        return;
    };
    for reg in items {
        if reg.monitor_enabled {
            let root = PathBuf::from(&reg.path);
            if root.is_dir() {
                st.safe_shield
                    .register_monitor(&reg.safe_id, &root, reg.handle_lock_enabled);
            }
        }
    }
}

fn protected_nullkey_paths(st: &AppState) -> Vec<PathBuf> {
    let mut list = vec![
        st.config.paths.db_path(),
        st.config.paths.pepper_file(),
        st.config.paths.base_dir.clone(),
    ];
    if let Ok(exe) = std::env::current_exe() {
        list.push(exe);
    }
    list
}

/// Spawns a lightweight 2-second tamper monitor covering all registered Quantum Safe folders.
pub fn spawn_safe_tamper_monitor(shared: SharedState, app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            let shield = {
                let st = shared.read().await;
                if st.session.is_none() {
                    continue;
                }
                st.safe_shield.clone()
            };
            let now = unix_now();
            let events = tokio::task::spawn_blocking(move || shield.poll_tamper_events(now))
                .await
                .unwrap_or_default();
            if events.is_empty() {
                continue;
            }
            let mut st = shared.write().await;
            for ev in events {
                // Fail-closed: immediately cancel in-flight ops, revoke preview tokens & lock tampered Safe.
                cancel_ops_for_safe(&mut st, &ev.safe_id);
                st.safe_preview_tokens.revoke_safe(&ev.safe_id);
                st.unlocked_safes.remove(&ev.safe_id);
                st.safe_write_busy.remove(&ev.safe_id);
                if st.safe_tamper_events.len() >= 100 {
                    st.safe_tamper_events.remove(0);
                }
                st.safe_tamper_events.push(ev.clone());
                if let Some(ref session) = st.session
                    && !session.is_duress
                {
                    let _ = append_sealed_audit_event(
                        &session.db,
                        session.dek(),
                        "SAFE_TAMPER_DETECTED",
                        "critical",
                        &format!("Safe {}: {} on {}", ev.safe_id, ev.kind, ev.target),
                    );
                }
                let _ = app.emit("qsafe-tamper-alert", ev);
            }
        }
    });
}

#[tauri::command]
pub async fn qsafe_list_registry(
    state: State<'_, ManagedState>,
) -> IpcResult<Vec<SafeRegistryItemView>> {
    let st = state.0.read().await;
    let items = load_registry(&st)?;
    let out = items
        .into_iter()
        .map(|entry| {
            let unlocked_opt = st.unlocked_safes.get(&entry.safe_id);
            let disk_accessible = PathBuf::from(&entry.path).is_dir();
            let entry_count = unlocked_opt
                .map(|s| s.manifest.entries.len())
                .or_else(|| entry.anchor.as_ref().map(|a| a.blob_count))
                .unwrap_or(0);
            let total_plain_bytes = unlocked_opt
                .map(|s| {
                    s.manifest
                        .entries
                        .iter()
                        .map(|e| e.plain_size)
                        .fold(0u64, u64::saturating_add)
                })
                .or_else(|| entry.anchor.as_ref().map(|a| a.total_plain_bytes))
                .unwrap_or(0);
            let tamper_count = st
                .safe_tamper_events
                .iter()
                .filter(|e| e.safe_id == entry.safe_id)
                .count();
            SafeRegistryItemView {
                unlocked: unlocked_opt.is_some(),
                entry_count,
                total_plain_bytes,
                disk_accessible,
                tamper_count,
                entry,
            }
        })
        .collect();
    Ok(out)
}

#[tauri::command]
pub async fn qsafe_free_space(path: String) -> IpcResult<u64> {
    let p = PathBuf::from(path.trim());
    Ok(platform::available_disk_bytes(&p).unwrap_or(0))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn qsafe_create(
    state: State<'_, ManagedState>,
    path: String,
    label: String,
    safe_password: String,
    mode: SafeProtectionMode,
    pad_small_files: bool,
    mirror_path: Option<String>,
    handle_lock: Option<bool>,
    ntfs_acl_shield: Option<bool>,
) -> IpcResult<SafeUnlockResponse> {
    let pwd = Zeroizing::new(safe_password);
    let root = PathBuf::from(path.trim());
    let (keys_clone, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "DURESS_BLOCKED",
                "Quantum Safe cannot be created in Duress mode.",
            ));
        }
        (
            session.keys().clone_keys().map_err(IpcError::from)?,
            st.lock_epoch,
        )
    };

    let root_job = root.clone();
    let label_job = label.clone();
    let pwd_job = pwd.clone();
    let unlocked = tokio::task::spawn_blocking(move || {
        create_safe(
            &root_job,
            &label_job,
            &pwd_job,
            mode,
            pad_small_files,
            Some(&keys_clone.kem_keypair),
            Some(&keys_clone.signing_keypair),
        )
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("Create Safe task error: {e}")))??;

    let mut st = state.0.write().await;
    if st.lock_epoch != start_epoch {
        return Err(IpcError::vault_locked());
    }
    let anchor = unlocked.to_anchor();
    let safe_id = unlocked.safe_id.clone();
    let enable_lock = handle_lock.unwrap_or(true);
    let enable_acl = ntfs_acl_shield.unwrap_or(false);

    if enable_acl {
        let _ = set_ntfs_delete_shield(&root, true);
    }
    if let Some(ref mp) = mirror_path
        && !mp.trim().is_empty()
    {
        let _ = sync_mirror_dir(&root, PathBuf::from(mp.trim()).as_path());
    }

    let mut items = load_registry(&st)?;
    items.retain(|r| r.safe_id != safe_id && r.path != path.trim());
    items.push(SafeRegistryEntry {
        safe_id: safe_id.clone(),
        label: unlocked.header.label.clone(),
        path: path.trim().to_string(),
        mode: unlocked.header.mode,
        created_at_unix: unlocked.header.created_at_unix,
        last_opened_unix: Some(unix_now()),
        mirror_path: mirror_path.filter(|m| !m.trim().is_empty()),
        monitor_enabled: true,
        handle_lock_enabled: enable_lock,
        ntfs_acl_shield: enable_acl,
        protected_view_default: false,
        anchor: Some(anchor.clone()),
    });
    save_registry(&st, &items)?;
    st.safe_shield
        .register_monitor(&safe_id, &root, enable_lock);

    if let Some(ref session) = st.session {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SAFE_CREATED",
            "info",
            &format!(
                "Created Quantum Safe '{}' at {}",
                unlocked.header.label,
                path.trim()
            ),
        );
    }

    let resp = SafeUnlockResponse {
        safe_id: safe_id.clone(),
        label: unlocked.header.label.clone(),
        mode: unlocked.header.mode,
        entries: unlocked.manifest.entries.clone(),
        anchor,
        warning: None,
    };
    st.unlocked_safes.insert(safe_id, Arc::new(unlocked));
    Ok(resp)
}

#[tauri::command]
pub async fn qsafe_open_existing(
    state: State<'_, ManagedState>,
    path: String,
) -> IpcResult<SafeRegistryEntry> {
    let root = PathBuf::from(path.trim());
    let hdr = read_safe_header(&root)?;
    let mut st = state.0.write().await;
    st.touch_activity();
    let mut items = load_registry(&st)?;
    if let Some(existing) = items.iter().find(|r| r.safe_id == hdr.safe_id) {
        return Ok(existing.clone());
    }
    let entry = SafeRegistryEntry {
        safe_id: hdr.safe_id,
        label: hdr.label,
        path: path.trim().to_string(),
        mode: hdr.mode,
        created_at_unix: hdr.created_at_unix,
        last_opened_unix: None,
        mirror_path: None,
        monitor_enabled: true,
        handle_lock_enabled: true,
        ntfs_acl_shield: false,
        protected_view_default: false,
        anchor: None,
    };
    items.push(entry.clone());
    save_registry(&st, &items)?;
    st.safe_shield
        .register_monitor(&entry.safe_id, &root, entry.handle_lock_enabled);
    Ok(entry)
}

#[tauri::command]
pub async fn qsafe_remove_from_registry(
    state: State<'_, ManagedState>,
    safe_id: String,
) -> IpcResult<()> {
    let mut st = state.0.write().await;
    st.touch_activity();
    cancel_ops_for_safe(&mut st, &safe_id);
    st.safe_preview_tokens.revoke_safe(&safe_id);
    st.unlocked_safes.remove(&safe_id);
    st.safe_write_busy.remove(&safe_id);
    st.safe_shield.unregister(&safe_id);
    let mut items = load_registry(&st)?;
    items.retain(|r| r.safe_id != safe_id);
    save_registry(&st, &items)?;
    Ok(())
}

#[tauri::command]
pub async fn qsafe_unlock(
    state: State<'_, ManagedState>,
    safe_id: String,
    safe_password: String,
) -> IpcResult<SafeUnlockResponse> {
    let pwd = Zeroizing::new(safe_password);
    let (reg_entry, keys_clone, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let items = load_registry(&st)?;
        let entry = items
            .into_iter()
            .find(|r| r.safe_id == safe_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Quantum Safe not found in registry."))?;
        let session = st.require_session()?;
        let keys = session.keys().clone_keys().map_err(IpcError::from)?;
        (entry, keys, st.lock_epoch)
    };

    let root = PathBuf::from(&reg_entry.path);
    let anchor = reg_entry.anchor.clone();
    let root_job = root.clone();
    let (unlocked, warning) = tokio::task::spawn_blocking(move || {
        unlock_safe(
            &root_job,
            &pwd,
            Some(&keys_clone.kem_keypair),
            Some(&keys_clone.signing_keypair),
            anchor.as_ref(),
        )
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("Unlock Safe task error: {e}")))??;

    let mut st = state.0.write().await;
    if st.lock_epoch != start_epoch {
        return Err(IpcError::vault_locked());
    }
    let next_anchor = unlocked.to_anchor();
    if warning.is_none() {
        update_anchor_in_registry(&st, next_anchor.clone());
    }
    if reg_entry.monitor_enabled {
        st.safe_shield
            .register_monitor(&safe_id, &root, reg_entry.handle_lock_enabled);
    }
    if let Some(ref session) = st.session {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SAFE_UNLOCKED",
            if warning.is_some() {
                "critical"
            } else {
                "info"
            },
            &format!("Unlocked Quantum Safe '{}'", unlocked.header.label),
        );
    }
    let resp = SafeUnlockResponse {
        safe_id: unlocked.safe_id.clone(),
        label: unlocked.header.label.clone(),
        mode: unlocked.header.mode,
        entries: unlocked.manifest.entries.clone(),
        anchor: next_anchor,
        warning,
    };
    st.unlocked_safes.insert(safe_id, Arc::new(unlocked));
    Ok(resp)
}

#[tauri::command]
pub async fn qsafe_lock(state: State<'_, ManagedState>, safe_id: String) -> IpcResult<()> {
    let mut st = state.0.write().await;
    cancel_ops_for_safe(&mut st, &safe_id);
    st.safe_preview_tokens.revoke_safe(&safe_id);
    st.unlocked_safes.remove(&safe_id);
    st.safe_write_busy.remove(&safe_id);
    if let Some(ref session) = st.session
        && !session.is_duress
    {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SAFE_LOCKED",
            "info",
            &format!("Locked Quantum Safe '{safe_id}'"),
        );
    }
    Ok(())
}

#[tauri::command]
pub async fn qsafe_lock_all(state: State<'_, ManagedState>) -> IpcResult<()> {
    let mut st = state.0.write().await;
    for (_, flag) in st.safe_cancel_flags.values() {
        flag.store(true, Ordering::Release);
    }
    st.safe_preview_tokens.revoke_all();
    st.unlocked_safes.clear();
    st.safe_write_busy.clear();
    Ok(())
}

#[tauri::command]
pub async fn qsafe_list_entries(
    state: State<'_, ManagedState>,
    safe_id: String,
) -> IpcResult<Vec<SafeEntry>> {
    let st = state.0.read().await;
    let _ = st.require_session()?;
    let safe = st
        .unlocked_safes
        .get(&safe_id)
        .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?;
    Ok(safe.manifest.entries.clone())
}

#[tauri::command]
pub async fn qsafe_cancel_transfer(state: State<'_, ManagedState>, op_id: String) -> IpcResult<()> {
    let st = state.0.read().await;
    if let Some((_, flag)) = st.safe_cancel_flags.get(&op_id) {
        flag.store(true, Ordering::Release);
    }
    Ok(())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn qsafe_encrypt_paths(
    app: AppHandle,
    state: State<'_, ManagedState>,
    safe_id: String,
    parent_folder_id: Option<String>,
    sources: Vec<String>,
    delete_mode: SourceDeleteMode,
    op_id: String,
) -> IpcResult<SafeEncryptResult> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let (mut safe_copy, reg_entry, protected, shield, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        if st.safe_write_busy.contains(&safe_id) {
            return Err(IpcError::new(
                "SAFE_BUSY",
                "Another write operation is already running on this Quantum Safe.",
            ));
        }
        let items = load_registry(&st)?;
        let reg = items
            .into_iter()
            .find(|r| r.safe_id == safe_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Safe not registered."))?;
        let safe_arc = st
            .unlocked_safes
            .get(&safe_id)
            .cloned()
            .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?;
        let cloned = safe_arc.snapshot_clone()?;
        st.safe_write_busy.insert(safe_id.clone());
        st.safe_cancel_flags
            .insert(op_id.clone(), (safe_id.clone(), Arc::clone(&cancel_flag)));
        (
            cloned,
            reg,
            protected_nullkey_paths(&st),
            st.safe_shield.clone(),
            st.lock_epoch,
        )
    };

    let src_paths: Vec<PathBuf> = sources.into_iter().map(PathBuf::from).collect();
    let mirror_opt = reg_entry.mirror_path.as_deref().map(PathBuf::from);
    let safe_root = safe_copy.root_dir.clone();
    let sid_job = safe_id.clone();
    let op_job = op_id.clone();
    let app_prog = app.clone();
    let reacquire_lock = reg_entry.handle_lock_enabled;
    let acl_on = reg_entry.ntfs_acl_shield;
    let no_copy = reg_entry.protected_view_default;

    let res = tokio::task::spawn_blocking(move || {
        // Spec 34 §6.1 step 1: enforce `source_size * 1.05 + 16 MiB` free disk space before writing.
        let est_bytes = match estimate_sources_bytes(&src_paths, &safe_root) {
            Ok(b) => b,
            Err(e) => return (safe_copy, Err(e)),
        };
        let avail = platform::available_disk_bytes(&safe_root);
        if let Err(e) = check_disk_space_preflight(
            required_disk_bytes(est_bytes),
            avail,
            &safe_root.display().to_string(),
        ) {
            return (safe_copy, Err(e));
        }

        let _acl_guard = AclLiftGuard::lift(&safe_root, acl_on);
        let inner = shield.run_authorized_write(&sid_job, &safe_root, reacquire_lock, || {
            encrypt_paths_into_safe(
                &mut safe_copy,
                parent_folder_id,
                &src_paths,
                delete_mode,
                &protected,
                mirror_opt.as_deref(),
                no_copy,
                &op_job,
                &cancel_flag,
                |p| {
                    let _ = app_prog.emit("qsafe-progress", p);
                },
            )
        });
        (safe_copy, inner)
    })
    .await;

    let (safe_back, inner_res) = match res {
        Ok(pair) => pair,
        Err(e) => {
            let mut st = state.0.write().await;
            st.safe_cancel_flags.remove(&op_id);
            st.safe_write_busy.remove(&safe_id);
            return Err(IpcError::new(
                "INTERNAL",
                format!("Encrypt task error: {e}"),
            ));
        }
    };

    let mut st = state.0.write().await;
    st.safe_cancel_flags.remove(&op_id);
    st.safe_write_busy.remove(&safe_id);
    let ok_res = inner_res?;
    if st.lock_epoch != start_epoch || !st.unlocked_safes.contains_key(&safe_id) {
        return Err(IpcError::vault_locked());
    }
    st.unlocked_safes
        .insert(safe_id.clone(), Arc::new(safe_back));
    update_anchor_in_registry(&st, ok_res.anchor.clone());
    if let Some(ref session) = st.session {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SAFE_FILE_ENCRYPTED",
            "info",
            &format!(
                "Encrypted {} file(s) / {} folder(s) into Safe '{}' (deleted={})",
                ok_res.added_files, ok_res.added_folders, reg_entry.label, ok_res.deleted_sources
            ),
        );
        if ok_res.deleted_sources > 0 {
            let _ = append_sealed_audit_event(
                &session.db,
                session.dek(),
                "SAFE_SOURCE_SHREDDED",
                "warn",
                &format!(
                    "Removed {} verified original source file(s) after encryption",
                    ok_res.deleted_sources
                ),
            );
        }
    }
    Ok(ok_res)
}

#[tauri::command]
pub async fn qsafe_export_entries(
    app: AppHandle,
    state: State<'_, ManagedState>,
    safe_id: String,
    entry_ids: Vec<String>,
    dest_dir: String,
    collision: ExportCollisionPolicy,
    op_id: String,
) -> IpcResult<SafeExportResult> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let (safe_arc, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let safe_arc = st
            .unlocked_safes
            .get(&safe_id)
            .cloned()
            .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?;
        st.safe_cancel_flags
            .insert(op_id.clone(), (safe_id.clone(), Arc::clone(&cancel_flag)));
        (safe_arc, st.lock_epoch)
    };

    let dest = PathBuf::from(dest_dir.trim());
    let op_job = op_id.clone();
    let app_prog = app.clone();
    let res = tokio::task::spawn_blocking(move || {
        let est_bytes = estimate_export_bytes(&safe_arc, &entry_ids);
        let check_dir = if dest.exists() {
            dest.as_path()
        } else {
            dest.parent().unwrap_or(dest.as_path())
        };
        let avail = platform::available_disk_bytes(check_dir);
        check_disk_space_preflight(
            required_disk_bytes(est_bytes),
            avail,
            &dest.display().to_string(),
        )?;
        export_safe_entries(
            &safe_arc,
            &entry_ids,
            &dest,
            collision,
            &op_job,
            &cancel_flag,
            |p| {
                let _ = app_prog.emit("qsafe-progress", p);
            },
        )
    })
    .await;

    let mut st = state.0.write().await;
    st.safe_cancel_flags.remove(&op_id);
    let ok_res =
        res.map_err(|e| IpcError::new("INTERNAL", format!("Export task error: {e}")))??;
    if st.lock_epoch != start_epoch {
        return Err(IpcError::vault_locked());
    }
    if let Some(ref session) = st.session {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SAFE_EXPORTED",
            "warn",
            &format!(
                "Exported {} decrypted file(s) to {}",
                ok_res.exported_files, ok_res.dest_dir
            ),
        );
    }
    Ok(ok_res)
}

#[tauri::command]
pub async fn qsafe_preview_issue_token(
    state: State<'_, ManagedState>,
    safe_id: String,
    entry_id: String,
) -> IpcResult<SafePreviewTokenView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let _ = st.require_session()?;
    let safe = st
        .unlocked_safes
        .get(&safe_id)
        .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?;
    let entry = safe
        .entry(&entry_id)
        .ok_or_else(|| IpcError::new("NOT_FOUND", "Entry not found."))?;
    let token = st.safe_preview_tokens.issue(PreviewTokenMeta {
        safe_id: safe_id.clone(),
        entry_id: entry_id.clone(),
        content_type: entry.content_type.clone(),
        plain_size: entry.plain_size,
        no_copy: entry.no_copy,
    })?;
    #[cfg(windows)]
    let url = format!("http://nksafe.localhost/preview/{token}");
    #[cfg(not(windows))]
    let url = format!("nksafe://localhost/preview/{token}");
    Ok(SafePreviewTokenView {
        token,
        url,
        content_type: entry.content_type.clone(),
        plain_size: entry.plain_size,
        no_copy: entry.no_copy,
    })
}

#[tauri::command]
pub async fn qsafe_preview_revoke_token(
    state: State<'_, ManagedState>,
    token: String,
) -> IpcResult<()> {
    let st = state.0.read().await;
    st.safe_preview_tokens.revoke_token(&token);
    Ok(())
}

#[tauri::command]
pub async fn qsafe_preview_text(
    state: State<'_, ManagedState>,
    safe_id: String,
    entry_id: String,
) -> IpcResult<SafeTextPreview> {
    let safe_arc = {
        let st = state.0.read().await;
        let _ = st.require_session()?;
        st.unlocked_safes
            .get(&safe_id)
            .cloned()
            .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?
    };
    tokio::task::spawn_blocking(move || read_entry_text_preview(&safe_arc, &entry_id))
        .await
        .map_err(|e| IpcError::new("INTERNAL", format!("Text preview task error: {e}")))?
        .map_err(IpcError::from)
}

#[tauri::command]
pub async fn qsafe_preview_hex(
    state: State<'_, ManagedState>,
    safe_id: String,
    entry_id: String,
) -> IpcResult<SafeBinaryPeek> {
    let safe_arc = {
        let st = state.0.read().await;
        let _ = st.require_session()?;
        st.unlocked_safes
            .get(&safe_id)
            .cloned()
            .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?
    };
    tokio::task::spawn_blocking(move || read_entry_hex_peek(&safe_arc, &entry_id))
        .await
        .map_err(|e| IpcError::new("INTERNAL", format!("Hex preview task error: {e}")))?
        .map_err(IpcError::from)
}

#[tauri::command]
pub async fn qsafe_create_folder(
    state: State<'_, ManagedState>,
    safe_id: String,
    parent_id: Option<String>,
    name: String,
) -> IpcResult<SafeEntry> {
    run_safe_manifest_mutation(&state, &safe_id, move |safe, mirror| {
        create_virtual_folder(safe, parent_id, &name, mirror)
    })
    .await
}

#[tauri::command]
pub async fn qsafe_rename_entry(
    state: State<'_, ManagedState>,
    safe_id: String,
    entry_id: String,
    new_name: String,
) -> IpcResult<()> {
    run_safe_manifest_mutation(&state, &safe_id, move |safe, mirror| {
        let anchor = rename_safe_entry(safe, &entry_id, &new_name, mirror)?;
        Ok(((), anchor))
    })
    .await
}

#[tauri::command]
pub async fn qsafe_set_no_copy(
    state: State<'_, ManagedState>,
    safe_id: String,
    entry_id: String,
    no_copy: bool,
) -> IpcResult<()> {
    run_safe_manifest_mutation(&state, &safe_id, move |safe, mirror| {
        let anchor = set_entry_no_copy(safe, &entry_id, no_copy, mirror)?;
        Ok(((), anchor))
    })
    .await
}

#[tauri::command]
pub async fn qsafe_delete_entries(
    state: State<'_, ManagedState>,
    safe_id: String,
    entry_ids: Vec<String>,
) -> IpcResult<usize> {
    let removed = run_safe_manifest_mutation(&state, &safe_id, move |safe, mirror| {
        delete_safe_entries(safe, &entry_ids, mirror)
    })
    .await?;
    let st = state.0.read().await;
    st.safe_preview_tokens.revoke_safe(&safe_id);
    Ok(removed)
}

#[tauri::command]
pub async fn qsafe_verify_integrity(
    state: State<'_, ManagedState>,
    safe_id: String,
    deep_check: bool,
) -> IpcResult<SafeIntegrityReport> {
    let (safe_arc, anchor, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let reg = load_registry(&st)?
            .into_iter()
            .find(|r| r.safe_id == safe_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Safe not registered."))?;
        let safe_arc = st
            .unlocked_safes
            .get(&safe_id)
            .cloned()
            .ok_or_else(|| IpcError::new("SAFE_LOCKED", "Unlock this Quantum Safe first."))?;
        (safe_arc, reg.anchor, st.lock_epoch)
    };
    let report = tokio::task::spawn_blocking(move || {
        let rep = verify_safe_integrity(&safe_arc, anchor.as_ref(), deep_check);
        (safe_arc, rep)
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("Integrity verify error: {e}")))?;

    let (safe_back, rep) = report;
    let st = state.0.read().await;
    if st.lock_epoch == start_epoch
        && rep.ok
        && let Some(cur) = st.unlocked_safes.get(&safe_id)
        && cur.manifest.manifest_seq == safe_back.manifest.manifest_seq
    {
        update_anchor_in_registry(&st, safe_back.to_anchor());
    }
    Ok(rep)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn qsafe_update_shield(
    state: State<'_, ManagedState>,
    safe_id: String,
    monitor_enabled: bool,
    handle_lock_enabled: bool,
    ntfs_acl_shield: bool,
    protected_view_default: bool,
    mirror_path: Option<String>,
) -> IpcResult<SafeRegistryEntry> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let mut items = load_registry(&st)?;
    let entry = items
        .iter_mut()
        .find(|r| r.safe_id == safe_id)
        .ok_or_else(|| IpcError::new("NOT_FOUND", "Safe not registered."))?;
    let root = PathBuf::from(&entry.path);
    if entry.ntfs_acl_shield != ntfs_acl_shield {
        set_ntfs_delete_shield(&root, ntfs_acl_shield)
            .map_err(|e| IpcError::new("SHIELD_ERROR", format!("ACL shield error: {e}")))?;
    }
    entry.monitor_enabled = monitor_enabled;
    entry.handle_lock_enabled = handle_lock_enabled;
    entry.ntfs_acl_shield = ntfs_acl_shield;
    entry.protected_view_default = protected_view_default;
    entry.mirror_path = mirror_path.filter(|m| !m.trim().is_empty());
    let cloned = entry.clone();
    save_registry(&st, &items)?;

    if monitor_enabled {
        st.safe_shield
            .register_monitor(&safe_id, &root, handle_lock_enabled);
    } else {
        st.safe_shield.unregister(&safe_id);
    }
    if let Some(ref session) = st.session {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SAFE_SHIELD_CHANGED",
            "info",
            &format!(
                "Updated shield on Safe '{}' (monitor={monitor_enabled}, handle_lock={handle_lock_enabled}, acl={ntfs_acl_shield})",
                cloned.label
            ),
        );
    }
    Ok(cloned)
}

#[tauri::command]
pub async fn qsafe_sync_mirror(
    state: State<'_, ManagedState>,
    safe_id: String,
) -> IpcResult<usize> {
    let (primary, mirror) = {
        let st = state.0.read().await;
        let reg = load_registry(&st)?
            .into_iter()
            .find(|r| r.safe_id == safe_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Safe not registered."))?;
        let mp = reg.mirror_path.ok_or_else(|| {
            IpcError::new("VALIDATION_ERROR", "No Shadow Mirror folder configured.")
        })?;
        (PathBuf::from(reg.path), PathBuf::from(mp))
    };
    let synced = tokio::task::spawn_blocking(move || sync_mirror_dir(&primary, &mirror))
        .await
        .map_err(|e| IpcError::new("INTERNAL", format!("Mirror sync error: {e}")))??;
    Ok(synced)
}

#[tauri::command]
pub async fn qsafe_restore_mirror(
    state: State<'_, ManagedState>,
    safe_id: String,
) -> IpcResult<usize> {
    let (
        primary,
        mirror,
        anchor_sha,
        allowed_blobs,
        reg_lock,
        acl_on,
        shield,
        start_profile,
        start_epoch,
    ) = {
        let st = state.0.read().await;
        let _ = st.require_session()?;
        let reg = load_registry(&st)?
            .into_iter()
            .find(|r| r.safe_id == safe_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Safe not registered."))?;
        let mp = reg.mirror_path.ok_or_else(|| {
            IpcError::new("VALIDATION_ERROR", "No Shadow Mirror folder configured.")
        })?;
        let allowed_blobs = st.unlocked_safes.get(&safe_id).map(|s| {
            s.manifest
                .entries
                .iter()
                .filter_map(|e| e.blob_name.clone())
                .collect::<HashSet<String>>()
        });
        (
            PathBuf::from(reg.path),
            PathBuf::from(mp),
            reg.anchor.map(|a| a.manifest_sha256),
            allowed_blobs,
            reg.handle_lock_enabled,
            reg.ntfs_acl_shield,
            st.safe_shield.clone(),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };
    let sid_job = safe_id.clone();
    let restored = tokio::task::spawn_blocking(move || {
        let _acl_guard = AclLiftGuard::lift(&primary, acl_on);
        shield.run_authorized_write(&sid_job, &primary, reg_lock, || {
            restore_from_mirror_dir_checked(
                &primary,
                &mirror,
                anchor_sha.as_deref(),
                allowed_blobs.as_ref(),
            )
        })
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("Mirror restore error: {e}")))??;

    let mut st = state.0.write().await;
    if st.active_profile_id != start_profile || st.lock_epoch != start_epoch {
        return Ok(restored);
    }
    st.safe_tamper_events.retain(|e| e.safe_id != safe_id);
    if let Ok(session) = st.require_session() {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SAFE_MIRROR_RESTORED",
            "info",
            &format!("Restored {restored} encrypted file(s) from Shadow Mirror"),
        );
    }
    Ok(restored)
}

#[tauri::command]
pub async fn qsafe_prepare_eject(state: State<'_, ManagedState>, safe_id: String) -> IpcResult<()> {
    let mut st = state.0.write().await;
    cancel_ops_for_safe(&mut st, &safe_id);
    st.safe_preview_tokens.revoke_safe(&safe_id);
    st.unlocked_safes.remove(&safe_id);
    st.safe_write_busy.remove(&safe_id);
    st.safe_shield.unregister(&safe_id);
    Ok(())
}

#[tauri::command]
pub async fn qsafe_list_tamper_events(
    state: State<'_, ManagedState>,
    safe_id: Option<String>,
) -> IpcResult<Vec<SafeTamperEvent>> {
    let st = state.0.read().await;
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(Vec::new());
    }
    let out = st
        .safe_tamper_events
        .iter()
        .filter(|e| safe_id.as_deref().is_none_or(|id| e.safe_id == id))
        .cloned()
        .collect();
    Ok(out)
}

#[tauri::command]
pub async fn qsafe_clear_tamper_events(
    state: State<'_, ManagedState>,
    safe_id: Option<String>,
) -> IpcResult<()> {
    let mut st = state.0.write().await;
    let session = st.require_session()?;
    if session.is_duress {
        return Err(IpcError::new(
            "DURESS_BLOCKED",
            "Unavailable in Duress Mode.",
        ));
    }
    match safe_id {
        Some(id) => st.safe_tamper_events.retain(|e| e.safe_id != id),
        None => st.safe_tamper_events.clear(),
    }
    Ok(())
}
