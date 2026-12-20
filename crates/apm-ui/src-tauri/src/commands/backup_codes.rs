use apm_core::backup_codes::{
    BackupPlatformSummary, DecryptedBackupCode, add_backup_codes, create_backup_platform,
    delete_backup_platform, list_backup_codes, list_backup_platforms, set_backup_code_used,
};
use tauri::{AppHandle, State};

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::commands::passwords::CopySecretResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[tauri::command]
pub async fn backup_codes_list_platforms(
    state: State<'_, ManagedState>,
) -> IpcResult<Vec<BackupPlatformSummary>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(list_backup_platforms(&session.db)?)
}

#[tauri::command]
pub async fn backup_codes_list_codes(
    state: State<'_, ManagedState>,
    platform_id: String,
) -> IpcResult<Vec<DecryptedBackupCode>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(list_backup_codes(&session.db, session.dek(), &platform_id)?)
}

#[tauri::command]
pub async fn backup_codes_create_platform(
    state: State<'_, ManagedState>,
    platform_name: String,
    codes: Vec<String>,
    password_id: Option<i64>,
) -> IpcResult<String> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(create_backup_platform(
        &session.db,
        session.dek(),
        &platform_name,
        &codes,
        password_id,
    )?)
}

#[tauri::command]
pub async fn backup_codes_add(
    state: State<'_, ManagedState>,
    platform_id: String,
    codes: Vec<String>,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    add_backup_codes(&session.db, session.dek(), &platform_id, &codes)?;
    Ok(true)
}

#[tauri::command]
pub async fn backup_codes_toggle_used(
    state: State<'_, ManagedState>,
    code_id: i64,
    is_used: bool,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    set_backup_code_used(&session.db, code_id, is_used)?;
    Ok(true)
}

#[tauri::command]
pub async fn backup_codes_delete_platform(
    state: State<'_, ManagedState>,
    platform_id: String,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(delete_backup_platform(&session.db, &platform_id)?)
}

#[tauri::command]
pub async fn backup_codes_copy(
    app: AppHandle,
    state: State<'_, ManagedState>,
    platform_id: String,
    code_id: i64,
) -> IpcResult<CopySecretResponse> {
    let (code_val, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        let codes = list_backup_codes(&session.db, session.dek(), &platform_id)?;
        let item = codes
            .into_iter()
            .find(|c| c.id == code_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Backup code not found"))?;
        (
            zeroize::Zeroizing::new(item.code.clone()),
            st.clipboard.clone(),
        )
    };
    let (ttl, generation) = clipboard
        .copy_secret(
            &code_val,
            "Recovery code",
            DEFAULT_CLIPBOARD_CLEAR_SECS,
            Some(app),
        )
        .map_err(|e| IpcError::new("CLIPBOARD_ERROR", e))?;
    Ok(CopySecretResponse {
        copied: true,
        auto_clear_seconds: ttl,
        generation,
    })
}
