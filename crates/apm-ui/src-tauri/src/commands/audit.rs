use apm_core::audit_log::{
    AuditEventView, AuditVerificationReport, acknowledge_audit_alerts_sealed, list_audit_events,
    seal_pending_and_verify,
};
use serde::Serialize;
use tauri::State;

use crate::error::IpcResult;
use crate::state::ManagedState;

#[derive(Debug, Clone, Serialize)]
pub struct AuditListResponse {
    pub report: AuditVerificationReport,
    pub events: Vec<AuditEventView>,
}

#[tauri::command]
pub async fn audit_status(state: State<'_, ManagedState>) -> IpcResult<AuditVerificationReport> {
    let st = state.0.read().await;
    let session = st.require_session()?;
    Ok(seal_pending_and_verify(&session.db, session.dek())?)
}

#[tauri::command]
pub async fn audit_list(
    state: State<'_, ManagedState>,
    alerts_only: bool,
    limit: Option<usize>,
) -> IpcResult<AuditListResponse> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let (report, events) = list_audit_events(
        &session.db,
        session.dek(),
        alerts_only,
        limit.unwrap_or(100),
    )?;
    Ok(AuditListResponse { report, events })
}

#[tauri::command]
pub async fn audit_acknowledge(state: State<'_, ManagedState>, last_seq: i64) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    acknowledge_audit_alerts_sealed(&session.db, session.dek(), last_seq)?;
    Ok(true)
}
