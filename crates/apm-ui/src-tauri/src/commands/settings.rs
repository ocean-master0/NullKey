use apm_core::audit_log::append_sealed_audit_event;
use apm_services::behavioral_guard::SensitiveAction;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::platform;
use crate::state::{
    DEFAULT_LAUNCHER_SHORTCUT, ManagedState, SETTING_AUTO_LOCK_MINUTES, SETTING_AUTOTYPE_ENABLED,
    SETTING_CAPTURE_PROTECTION, SETTING_LAUNCHER_SHORTCUT, SETTING_LOCK_ON_MINIMIZE,
    SETTING_LOCK_ON_WIN_LOCK, SETTING_MINIMIZE_TO_TRAY, SETTING_THEME,
};

#[derive(Debug, Clone, Serialize)]
pub struct SettingsOverview {
    pub db_path: String,
    pub export_dir: String,
    pub backups_dir: String,
    pub total_passwords: usize,
    pub total_notes: usize,
    pub total_cards: usize,
    pub total_identities: usize,
    pub backup_platforms: usize,
    pub backup_codes_available: usize,
    pub backup_codes_used: usize,
    pub db_size_bytes: u64,
    pub schema_version: u32,
    pub auto_lock_minutes: u64,
    pub theme: String,
    pub capture_protection_enabled: bool,
    pub lock_on_win_lock: bool,
    pub clipboard_privacy_shield_active: bool,
    pub pq_fingerprint: String,
    pub migrated_from_v1: bool,
    pub quarantined_count: usize,
}

#[tauri::command]
pub async fn settings_get_overview(state: State<'_, ManagedState>) -> IpcResult<SettingsOverview> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let auto_lock = st.auto_lock_minutes;
    let theme = st.theme.clone();
    let capture_protection_enabled = st.capture_protection_enabled;
    let lock_on_win_lock = st.lock_on_win_lock;
    let export_dir = st.config.paths.export_dir.to_string_lossy().into_owned();
    let backups_dir = st.config.paths.backups_dir().to_string_lossy().into_owned();
    let db_path = st.config.paths.db_path().to_string_lossy().into_owned();

    let session = st.require_session()?;
    let (db_path, export_dir, backups_dir) = if session.is_duress {
        (
            "Local Encrypted Vault".to_string(),
            "Local Folder".to_string(),
            "Local Folder".to_string(),
        )
    } else {
        (db_path, export_dir, backups_dir)
    };
    let stats = session.db.get_statistics()?;

    Ok(SettingsOverview {
        db_path,
        export_dir,
        backups_dir,
        total_passwords: stats.total_passwords,
        total_notes: stats.total_notes,
        total_cards: stats.total_cards,
        total_identities: stats.total_identities,
        backup_platforms: stats.backup_platforms,
        backup_codes_available: stats.backup_codes_available,
        backup_codes_used: stats.backup_codes_used,
        db_size_bytes: stats.db_size_bytes,
        schema_version: stats.schema_version,
        auto_lock_minutes: auto_lock,
        theme,
        capture_protection_enabled,
        lock_on_win_lock,
        clipboard_privacy_shield_active: platform::clipboard_privacy_shield_supported(),
        pq_fingerprint: session.pq_fingerprint(),
        migrated_from_v1: session.migrated_from_v1,
        quarantined_count: session.quarantined_count,
    })
}

#[tauri::command]
pub async fn settings_set_auto_lock(
    state: State<'_, ManagedState>,
    minutes: u64,
) -> IpcResult<u64> {
    let clamped = minutes.clamp(1, 240);
    let mut st = state.0.write().await;
    st.touch_activity();
    {
        let session = st.require_session()?;
        session
            .db
            .save_setting(SETTING_AUTO_LOCK_MINUTES, &clamped)?;
    }
    st.auto_lock_minutes = clamped;
    Ok(clamped)
}

#[tauri::command]
pub async fn settings_set_theme(
    state: State<'_, ManagedState>,
    theme: String,
) -> IpcResult<String> {
    if theme != "dark" && theme != "light" {
        return Err(IpcError::new(
            "VALIDATION_ERROR",
            "Theme must be 'dark' or 'light'.",
        ));
    }
    let mut st = state.0.write().await;
    st.touch_activity();
    {
        let session = st.require_session()?;
        session.db.save_setting(SETTING_THEME, &theme)?;
    }
    st.theme = theme.clone();
    Ok(theme)
}

#[tauri::command]
pub async fn settings_rotate_master_password(
    state: State<'_, ManagedState>,
    current_password: String,
    new_password: String,
) -> IpcResult<bool> {
    let cur = Zeroizing::new(current_password);
    let next = Zeroizing::new(new_password);
    let (detached_session, min_len, min_strength, start_epoch, start_profile) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let min_len = st.config.security.password_min_length;
        let min_strength = st.config.security.password_min_strength;
        let epoch = st.lock_epoch;
        let profile = st.active_profile_id.clone();
        let session = st.require_session()?;
        (
            session.detached_clone()?,
            min_len,
            min_strength,
            epoch,
            profile,
        )
    };
    let db_audit = detached_session.db.clone();
    let dek_audit = Zeroizing::new(*detached_session.dek());
    // Run blocking Argon2id verification & KEK re-wrap off `state.0.write()`.
    tokio::task::spawn_blocking(move || {
        detached_session.rotate_master_password(&cur, &next, min_len, min_strength)
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("password rotation task failed: {e}")))??;
    {
        let st = state.0.read().await;
        if st.lock_epoch != start_epoch || st.active_profile_id != start_profile {
            return Err(IpcError::vault_locked());
        }
    }
    let _ = append_sealed_audit_event(
        &db_audit,
        &dek_audit,
        "MASTER_PASSWORD_ROTATED",
        "critical",
        "Master Password KEK rotated",
    );
    Ok(true)
}

#[tauri::command]
pub async fn settings_local_backup(state: State<'_, ManagedState>) -> IpcResult<String> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let backups_dir = st.config.paths.backups_dir();
    let session = st.require_session()?;
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let dest = backups_dir.join(format!("vault_backup_{ts}.db"));
    session.db.create_vault_backup(&dest)?;
    Ok(dest.to_string_lossy().into_owned())
}

#[tauri::command]
pub async fn settings_clear_clipboard_now(
    app: AppHandle,
    state: State<'_, ManagedState>,
) -> IpcResult<bool> {
    let clipboard = {
        let st = state.0.read().await;
        st.clipboard.clone()
    };
    clipboard
        .clear_now(Some(&app))
        .map_err(|e| IpcError::new("CLIPBOARD_ERROR", e))
}

#[tauri::command]
pub async fn settings_set_capture_protection(
    app: AppHandle,
    state: State<'_, ManagedState>,
    enabled: bool,
) -> IpcResult<bool> {
    {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
    }

    // Verify OS capture protection succeeds BEFORE mutating SQLite or AppState (`BUG-074`).
    let applied = if let Some(window) = app.get_webview_window("main") {
        let (applied, supported) = platform::set_capture_protection(&window, enabled);
        if enabled && !supported {
            return Err(IpcError::new(
                "PLATFORM_UNSUPPORTED",
                "Screen capture protection is only supported on Windows 10/11.",
            ));
        }
        applied
    } else {
        enabled
    };

    {
        let mut st = state.0.write().await;
        let session = st.require_session()?;
        session
            .db
            .save_setting(SETTING_CAPTURE_PROTECTION, &enabled)?;
        st.capture_protection_enabled = enabled;
    }

    Ok(applied)
}

#[tauri::command]
pub async fn settings_set_lock_on_win_lock(
    state: State<'_, ManagedState>,
    enabled: bool,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    {
        let session = st.require_session()?;
        session
            .db
            .save_setting(SETTING_LOCK_ON_WIN_LOCK, &enabled)?;
    }
    st.lock_on_win_lock = enabled;
    Ok(enabled)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DuressStatusView {
    pub configured: bool,
}

#[tauri::command]
pub async fn settings_duress_status(state: State<'_, ManagedState>) -> IpcResult<DuressStatusView> {
    let st = state.0.read().await;
    let session = st.require_session()?;
    let configured = if session.is_duress {
        false
    } else {
        apm_core::duress::is_duress_configured(&st.config.paths)
    };
    Ok(DuressStatusView { configured })
}

#[tauri::command]
pub async fn settings_configure_duress(
    state: State<'_, ManagedState>,
    current_password: String,
    duress_password: String,
    seed_realistic: bool,
) -> IpcResult<bool> {
    let cur = Zeroizing::new(current_password);
    let dur = Zeroizing::new(duress_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(
        apm_services::behavioral_guard::SensitiveAction::HighRiskWorkspaceOpen,
    );
    let paths = st.config.paths.clone();
    let session = st.require_session()?;
    apm_core::duress::configure_duress_vault(&paths, session, &cur, &dur, seed_realistic)?;
    Ok(true)
}

#[tauri::command]
pub async fn settings_disable_duress(
    state: State<'_, ManagedState>,
    current_password: String,
) -> IpcResult<bool> {
    let cur = Zeroizing::new(current_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(
        apm_services::behavioral_guard::SensitiveAction::HighRiskWorkspaceOpen,
    );
    let paths = st.config.paths.clone();
    let session = st.require_session()?;
    apm_core::duress::disable_duress_vault(&paths, session, &cur)?;
    Ok(true)
}

#[derive(Debug, Clone, Serialize)]
pub struct LauncherSettingsView {
    pub minimize_to_tray: bool,
    pub lock_on_minimize: bool,
    pub autotype_enabled: bool,
    pub launcher_shortcut: String,
    pub hotkey_registered: bool,
    pub hotkey_error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateLauncherSettingsRequest {
    pub minimize_to_tray: bool,
    pub lock_on_minimize: bool,
    pub autotype_enabled: bool,
    pub launcher_shortcut: String,
}

#[tauri::command]
pub async fn settings_get_launcher_config(
    state: State<'_, ManagedState>,
) -> IpcResult<LauncherSettingsView> {
    let st = state.0.read().await;
    Ok(LauncherSettingsView {
        minimize_to_tray: st.minimize_to_tray,
        lock_on_minimize: st.lock_on_minimize,
        autotype_enabled: st.autotype_enabled,
        launcher_shortcut: st.launcher_shortcut.clone(),
        hotkey_registered: st.hotkey_status.0,
        hotkey_error: st.hotkey_status.1.clone(),
    })
}

#[tauri::command]
pub async fn settings_set_launcher_config(
    app: AppHandle,
    state: State<'_, ManagedState>,
    request: UpdateLauncherSettingsRequest,
) -> IpcResult<LauncherSettingsView> {
    let trimmed_shortcut = request.launcher_shortcut.trim();
    let normalized_shortcut = if trimmed_shortcut.is_empty() {
        DEFAULT_LAUNCHER_SHORTCUT.to_string()
    } else {
        trimmed_shortcut.to_string()
    };

    let mut st = state.0.write().await;
    st.touch_activity();
    // Authorize session BEFORE rebinding OS global hotkey (`P2-14`).
    let _ = st.require_session()?;
    let (hk_ok, hk_err) = if let Some(ref hk) = st.hotkey_controller {
        let prev_shortcut = st.launcher_shortcut.clone();
        let res = hk.rebind(&normalized_shortcut);
        if !res.0 {
            // Re-register previous working shortcut if the new one failed (`BUG-041`).
            let _ = hk.rebind(&prev_shortcut);
        }
        res
    } else {
        (true, None)
    };

    let effective_shortcut = if hk_ok {
        normalized_shortcut.clone()
    } else {
        st.launcher_shortcut.clone()
    };

    {
        let session = st.require_session()?;
        session
            .db
            .save_setting(SETTING_MINIMIZE_TO_TRAY, &request.minimize_to_tray)?;
        session
            .db
            .save_setting(SETTING_LOCK_ON_MINIMIZE, &request.lock_on_minimize)?;
        session
            .db
            .save_setting(SETTING_AUTOTYPE_ENABLED, &request.autotype_enabled)?;
        session
            .db
            .save_setting(SETTING_LAUNCHER_SHORTCUT, &effective_shortcut)?;
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "LAUNCHER_CONFIG_UPDATED",
            "info",
            &format!(
                "Tray/Launcher updated (tray={}, lock_min={}, autotype={}, shortcut={})",
                request.minimize_to_tray,
                request.lock_on_minimize,
                request.autotype_enabled,
                effective_shortcut
            ),
        );
    }

    st.minimize_to_tray = request.minimize_to_tray;
    st.lock_on_minimize = request.lock_on_minimize;
    st.autotype_enabled = request.autotype_enabled;
    st.launcher_shortcut = effective_shortcut;
    st.hotkey_status = (hk_ok, hk_err);

    let view = LauncherSettingsView {
        minimize_to_tray: st.minimize_to_tray,
        lock_on_minimize: st.lock_on_minimize,
        autotype_enabled: st.autotype_enabled,
        launcher_shortcut: st.launcher_shortcut.clone(),
        hotkey_registered: st.hotkey_status.0,
        hotkey_error: st.hotkey_status.1.clone(),
    };
    drop(st);
    crate::tray::refresh_tray_visuals(&state.0, &app).await;
    Ok(view)
}
