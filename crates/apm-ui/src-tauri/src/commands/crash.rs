use apm_core::crash_report::{
    CrashReport, clear_crash_reports, crash_reports_dir, list_crash_reports, record_crash_report,
};
use tauri::State;

use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[tauri::command]
pub async fn crash_reports_list(state: State<'_, ManagedState>) -> IpcResult<Vec<CrashReport>> {
    let log_dir = {
        let st = state.0.read().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Ok(Vec::new());
        }
        st.config.paths.log_dir.clone()
    };
    list_crash_reports(&log_dir).map_err(IpcError::from)
}

#[tauri::command]
pub async fn crash_report_record_frontend(
    state: State<'_, ManagedState>,
    source: String,
    location: String,
    message: String,
    details: String,
) -> IpcResult<CrashReport> {
    let log_dir = state.0.read().await.config.paths.log_dir.clone();
    let tag = match source.as_str() {
        "frontend_rejection" => "frontend_rejection",
        _ => "frontend_error",
    };
    record_crash_report(&log_dir, tag, &location, &message, &details).map_err(IpcError::from)
}

#[tauri::command]
pub async fn crash_reports_clear(state: State<'_, ManagedState>) -> IpcResult<usize> {
    let log_dir = {
        let st = state.0.read().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "DURESS_BLOCKED",
                "Unavailable in Duress Mode.",
            ));
        }
        st.config.paths.log_dir.clone()
    };
    clear_crash_reports(&log_dir).map_err(IpcError::from)
}

#[tauri::command]
pub async fn crash_reports_dir_path(state: State<'_, ManagedState>) -> IpcResult<String> {
    let log_dir = {
        let st = state.0.read().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Ok("Local Diagnostics Folder".to_string());
        }
        st.config.paths.log_dir.clone()
    };
    Ok(crash_reports_dir(&log_dir).to_string_lossy().into_owned())
}
