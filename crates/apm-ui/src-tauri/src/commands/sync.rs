use std::path::PathBuf;

use apm_services::gdrive::{
    AutoSyncConfig, CloudFileInfo, GoogleDriveClient, PQBAK_DEFAULT_FILENAME, SyncLogEntry,
};
use serde::Serialize;
use tauri::State;

use crate::error::{IpcError, IpcResult};
use crate::state::{ManagedState, SETTING_AUTO_SYNC};

#[derive(Debug, Clone, Serialize)]
pub struct SyncStatusView {
    pub authenticated: bool,
    pub folder_id: Option<String>,
    pub auto_sync_enabled: bool,
    pub auto_sync_interval_minutes: u64,
    pub activity: Vec<SyncLogEntry>,
}

#[tauri::command]
pub async fn sync_status(state: State<'_, ManagedState>) -> IpcResult<SyncStatusView> {
    let (gdrive_arc, auto_cfg) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Ok(SyncStatusView {
                authenticated: false,
                folder_id: None,
                auto_sync_enabled: false,
                auto_sync_interval_minutes: 30,
                activity: vec![],
            });
        }
        (st.gdrive.clone(), st.auto_sync_config.clone())
    };

    let mut gd = gdrive_arc.lock().await;
    if !gd.is_authenticated() {
        let _ = gd.load_or_refresh_token().await;
    }

    Ok(SyncStatusView {
        authenticated: gd.is_authenticated(),
        folder_id: gd.folder_id().map(ToString::to_string),
        auto_sync_enabled: auto_cfg.enabled,
        auto_sync_interval_minutes: auto_cfg.interval_minutes,
        activity: gd.activity_log.list(),
    })
}

#[tauri::command]
pub async fn sync_connect_oauth(
    state: State<'_, ManagedState>,
    credentials_path: Option<String>,
) -> IpcResult<bool> {
    let (gdrive_arc, default_creds) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "CLOUD_UNAVAILABLE",
                "Google Drive OAuth service is offline or unreachable.",
            ));
        }
        (
            st.gdrive.clone(),
            st.config.paths.data_dir.join("credentials.json"),
        )
    };

    let path_opt = credentials_path
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| default_creds.exists().then_some(default_creds));

    let secrets = GoogleDriveClient::load_client_secrets(path_opt.as_deref())?;
    let mut gd = gdrive_arc.lock().await;
    gd.run_loopback_oauth_flow(&secrets, |url| {
        if !apm_services::gdrive::is_allowed_google_oauth_url(url)
            || url.chars().any(|c| c.is_control())
        {
            return;
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::UI::Shell::ShellExecuteW;
            use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
            let op: Vec<u16> = "open\0".encode_utf16().collect();
            let wide_url: Vec<u16> = std::ffi::OsStr::new(url)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            #[allow(unsafe_code)]
            // SAFETY: Valid null-terminated UTF-16 strings passed to Win32 ShellExecuteW (no cmd.exe shell).
            unsafe {
                ShellExecuteW(
                    std::ptr::null_mut(),
                    op.as_ptr(),
                    wide_url.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                );
            }
        }
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open").arg(url).spawn();
        #[cfg(all(unix, not(target_os = "macos")))]
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    })
    .await?;
    Ok(true)
}

#[tauri::command]
pub async fn sync_disconnect(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let (gdrive_arc, paths) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "CLOUD_UNAVAILABLE",
                "Google Drive sync is offline or unavailable.",
            ));
        }
        (st.gdrive.clone(), st.config.paths.clone())
    };
    let mut gd = gdrive_arc.lock().await;
    let token_file = paths.data_dir.join("drive_token.json");
    if token_file.exists() {
        let _ = std::fs::remove_file(&token_file);
    }
    *gd = GoogleDriveClient::from_paths(&paths);
    gd.activity_log
        .record("Disconnect", true, "Removed local Drive OAuth token");
    Ok(true)
}

#[tauri::command]
pub async fn sync_upload_pqbak(state: State<'_, ManagedState>) -> IpcResult<String> {
    // Clone handle & keyring under short write lock so state.0 is NOT held across Drive HTTP I/O (`BUG-014`).
    let (gdrive_arc, db, cloned_keys) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "CLOUD_UNAVAILABLE",
                "Google Drive sync is offline or unavailable.",
            ));
        }
        let cloned_keys = session
            .keys()
            .clone_keys()
            .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
        (st.gdrive.clone(), session.db.clone(), cloned_keys)
    };

    let mut gd = gdrive_arc.lock().await;
    let file_id = gd
        .upload_pqbak_backup(&db, &cloned_keys, PQBAK_DEFAULT_FILENAME)
        .await?;
    Ok(file_id)
}

#[tauri::command]
pub async fn sync_restore_pqbak(
    state: State<'_, ManagedState>,
    file_name: Option<String>,
) -> IpcResult<String> {
    let target = file_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| PQBAK_DEFAULT_FILENAME.to_string());
    let (gdrive_arc, db, cloned_keys, backups_dir) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "CLOUD_UNAVAILABLE",
                "Google Drive sync is offline or unavailable.",
            ));
        }
        let cloned_keys = session
            .keys()
            .clone_keys()
            .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
        (
            st.gdrive.clone(),
            session.db.clone(),
            cloned_keys,
            st.config.paths.backups_dir(),
        )
    };

    let mut gd = gdrive_arc.lock().await;
    let (stats, snap) = gd
        .restore_pqbak_from_drive(&db, &cloned_keys, &target, &backups_dir)
        .await?;
    Ok(format!(
        "Restored {} passwords, {} notes (snapshot saved: {})",
        stats.passwords,
        stats.notes,
        snap.display()
    ))
}

#[tauri::command]
pub async fn sync_list_files(state: State<'_, ManagedState>) -> IpcResult<Vec<CloudFileInfo>> {
    let gdrive_arc = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Ok(vec![]);
        }
        st.gdrive.clone()
    };
    let mut gd = gdrive_arc.lock().await;
    Ok(gd.list_files().await?)
}

#[tauri::command]
pub async fn sync_delete_file(
    state: State<'_, ManagedState>,
    file_name: String,
) -> IpcResult<bool> {
    let gdrive_arc = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "CLOUD_UNAVAILABLE",
                "Google Drive sync is offline or unavailable.",
            ));
        }
        st.gdrive.clone()
    };
    let mut gd = gdrive_arc.lock().await;
    Ok(gd.delete_file(&file_name).await?)
}

#[tauri::command]
pub async fn sync_set_auto_sync(
    state: State<'_, ManagedState>,
    enabled: bool,
    interval_minutes: u64,
) -> IpcResult<AutoSyncConfig> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let cfg = AutoSyncConfig::validated(enabled, interval_minutes)
        .map_err(|e| IpcError::new("VALIDATION_ERROR", e.to_string()))?;
    {
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "CLOUD_UNAVAILABLE",
                "Google Drive sync is offline or unavailable.",
            ));
        }
        session.db.save_setting(SETTING_AUTO_SYNC, &cfg)?;
    }
    st.auto_sync_config = cfg.clone();
    Ok(cfg)
}
