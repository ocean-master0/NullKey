use apm_core::audit_log::append_sealed_audit_event;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Serialize)]
pub struct TwoFaStatusView {
    pub enabled: bool,
    pub username: Option<String>,
    pub has_stored_secret: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TotpEnrollView {
    pub qr_data_url: String,
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub username: String,
}

#[tauri::command]
pub async fn twofa_status(state: State<'_, ManagedState>) -> IpcResult<TwoFaStatusView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let db = session.db.clone();
    let dek = *session.dek();
    let status = st.twofa.load(&db, &dek)?;
    Ok(TwoFaStatusView {
        enabled: status.enabled,
        username: status.username,
        has_stored_secret: status.has_stored_secret,
    })
}

#[tauri::command]
pub async fn twofa_begin_enroll(
    state: State<'_, ManagedState>,
    username: String,
) -> IpcResult<TotpEnrollView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    if st.session.is_none() {
        return Err(IpcError::vault_locked());
    }
    let enroll = st.twofa.begin_enrollment(&username)?;
    let qr_data_url = format!("data:image/png;base64,{}", STANDARD.encode(&enroll.qr_png));
    Ok(TotpEnrollView {
        qr_data_url,
        secret_base32: enroll.secret_base32.to_string(),
        otpauth_uri: enroll.otpauth_uri,
        username: enroll.username,
    })
}

#[tauri::command]
pub async fn twofa_verify_enable(state: State<'_, ManagedState>, code: String) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let db = session.db.clone();
    let dek = *session.dek();
    let ok = st.twofa.verify_and_enable(&db, &dek, &code)?;
    Ok(ok)
}

#[tauri::command]
pub async fn twofa_disable(
    state: State<'_, ManagedState>,
    master_password: String,
) -> IpcResult<bool> {
    let mp = Zeroizing::new(master_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if !session.verify_master_password(&mp)? {
        return Err(IpcError::new("AUTH_ERROR", "Master password is incorrect."));
    }
    let db = session.db.clone();
    let dek = *session.dek();
    st.twofa.disable(&db, &dek)?;
    let _ = append_sealed_audit_event(
        &db,
        &dek,
        "TWOFA_DISABLED",
        "critical",
        "Vault login 2FA disabled",
    );
    Ok(true)
}
