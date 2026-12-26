use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_updater::UpdaterExt;

use crate::error::{IpcError, IpcResult};
use crate::state::{ManagedState, lock_vault_and_wipe};

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub available: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressEvent {
    pub phase: String,
    pub downloaded: u64,
    pub total: Option<u64>,
    pub percent: Option<u32>,
}

#[tauri::command]
pub fn updater_current_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Checks GitHub Releases (`latest.json`) over HTTPS for a newer signed NullKey version.
/// Zero telemetry: sends no user ID, vault metadata, or hardware identifiers.
#[tauri::command]
pub async fn updater_check(app: AppHandle) -> IpcResult<UpdateCheckResult> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let updater = app
        .updater()
        .map_err(|e| IpcError::new("UPDATER_INIT", format!("Updater unavailable: {e}")))?;

    let update_opt = updater
        .check()
        .await
        .map_err(|e| IpcError::new("UPDATER_CHECK", format!("Failed to check for updates: {e}")))?;

    if let Some(update) = update_opt {
        Ok(UpdateCheckResult {
            available: true,
            current_version: current,
            latest_version: Some(update.version),
            notes: update.body,
            pub_date: update.date.map(|d| d.to_string()),
        })
    } else {
        Ok(UpdateCheckResult {
            available: false,
            current_version: current,
            latest_version: None,
            notes: None,
            pub_date: None,
        })
    }
}

/// Downloads the signed update, verifies its Ed25519 signature against the embedded `pubkey`,
/// locks and wipes all in-memory vault secrets, and runs the in-place Windows NSIS installer.
#[tauri::command]
pub async fn updater_install(app: AppHandle, state: State<'_, ManagedState>) -> IpcResult<()> {
    {
        let st = state.0.read().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "UPDATER_BLOCKED",
                "Updates cannot be installed in Duress Mode.",
            ));
        }
    }
    let updater = app
        .updater()
        .map_err(|e| IpcError::new("UPDATER_INIT", format!("Updater unavailable: {e}")))?;

    let Some(update) = updater.check().await.map_err(|e| {
        IpcError::new(
            "UPDATER_CHECK",
            format!("Failed to verify latest release: {e}"),
        )
    })?
    else {
        return Err(IpcError::new(
            "UPDATER_NONE",
            "NullKey is already on the latest version.",
        ));
    };

    let _ = app.emit(
        "updater-progress",
        UpdateProgressEvent {
            phase: "downloading".into(),
            downloaded: 0,
            total: None,
            percent: Some(0),
        },
    );

    let downloaded = Arc::new(AtomicU64::new(0));
    let dl_counter = Arc::clone(&downloaded);
    let app_progress = app.clone();
    let app_finish = app.clone();

    let bytes = update
        .download(
            move |chunk_len, content_len| {
                let total_dl =
                    dl_counter.fetch_add(chunk_len as u64, Ordering::Relaxed) + chunk_len as u64;
                let pct = content_len
                    .filter(|&t| t > 0)
                    .map(|t| ((total_dl.saturating_mul(100)) / t).min(100) as u32);
                let _ = app_progress.emit(
                    "updater-progress",
                    UpdateProgressEvent {
                        phase: "downloading".into(),
                        downloaded: total_dl,
                        total: content_len,
                        percent: pct,
                    },
                );
            },
            move || {
                let _ = app_finish.emit(
                    "updater-progress",
                    UpdateProgressEvent {
                        phase: "verifying".into(),
                        downloaded: downloaded.load(Ordering::Relaxed),
                        total: None,
                        percent: Some(100),
                    },
                );
            },
        )
        .await
        .map_err(|e| IpcError::new("UPDATER_DOWNLOAD", format!("Update download failed: {e}")))?;

    // Fail-closed security: wipe vault DEKs, SSH agent keys, and AI model RAM before installing.
    lock_vault_and_wipe(&state.0, Some(&app), "app_update").await;

    let _ = app.emit(
        "updater-progress",
        UpdateProgressEvent {
            phase: "installing".into(),
            downloaded: bytes.len() as u64,
            total: Some(bytes.len() as u64),
            percent: Some(100),
        },
    );

    update.install(bytes).map_err(|e| {
        IpcError::new(
            "UPDATER_INSTALL",
            format!("Update verification/install failed: {e}"),
        )
    })?;

    app.restart();
}
