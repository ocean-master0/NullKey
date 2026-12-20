use apm_core::identities::{
    DecryptedIdentity, IdentityKind, IdentityPayload, IdentitySummary, delete_identity,
    get_decrypted_identity, list_identity_summaries, save_identity,
};
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::qr_utils::render_wifi_qr_data_uri;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::commands::passwords::CopySecretResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Deserialize)]
pub struct SaveIdentityRequest {
    pub id: Option<String>,
    pub title: String,
    pub payload: IdentityPayload,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiQrView {
    pub ssid: String,
    pub data_uri: String,
}

#[tauri::command]
pub async fn identities_list(
    state: State<'_, ManagedState>,
    query: Option<String>,
    kind_filter: Option<String>,
) -> IpcResult<Vec<IdentitySummary>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let mut list = list_identity_summaries(&session.db, session.dek())?;
    if let Some(kind_raw) = kind_filter.filter(|k| !k.trim().is_empty() && k.trim() != "all") {
        let wanted = IdentityKind::parse(&kind_raw)?;
        list.retain(|item| item.kind == wanted);
    }
    if let Some(q) = query {
        let needle = q.trim().to_lowercase();
        if !needle.is_empty() {
            list.retain(|item| {
                item.title.to_lowercase().contains(&needle)
                    || item.subtitle.to_lowercase().contains(&needle)
            });
        }
    }
    Ok(list)
}

#[tauri::command]
pub async fn identities_reveal(
    state: State<'_, ManagedState>,
    id: String,
) -> IpcResult<DecryptedIdentity> {
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
    let session = st.require_session()?;
    Ok(get_decrypted_identity(&session.db, session.dek(), &id)?)
}

#[tauri::command]
pub async fn identities_save(
    state: State<'_, ManagedState>,
    request: SaveIdentityRequest,
) -> IpcResult<String> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let id = save_identity(
        &session.db,
        session.dek(),
        request.id.as_deref(),
        &request.title,
        &request.payload,
        request.overwrite,
    )?;
    Ok(id)
}

#[tauri::command]
pub async fn identities_copy_field(
    app: AppHandle,
    state: State<'_, ManagedState>,
    id: String,
    field: String,
) -> IpcResult<CopySecretResponse> {
    let (secret, label, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let session = st.require_session()?;
        let dec = get_decrypted_identity(&session.db, session.dek(), &id)?;
        let raw = dec.payload.get_field(&field).ok_or_else(|| {
            IpcError::new(
                "VALIDATION_ERROR",
                format!("Field '{field}' does not exist on '{}'", dec.title),
            )
        })?;
        if raw.trim().is_empty() {
            return Err(IpcError::new(
                "EMPTY_FIELD",
                format!("Field '{field}' is empty."),
            ));
        }
        (
            Zeroizing::new(raw.to_string()),
            format!("{} ({field})", dec.title),
            st.clipboard.clone(),
        )
    };
    let (ttl, generation) = clipboard
        .copy_secret(&secret, &label, DEFAULT_CLIPBOARD_CLEAR_SECS, Some(app))
        .map_err(|e| IpcError::new("CLIPBOARD_ERROR", e))?;
    Ok(CopySecretResponse {
        copied: true,
        auto_clear_seconds: ttl,
        generation,
    })
}

#[tauri::command]
pub async fn identities_wifi_qr(
    state: State<'_, ManagedState>,
    id: String,
) -> IpcResult<WifiQrView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let dec = get_decrypted_identity(&session.db, session.dek(), &id)?;
    let IdentityPayload::Wifi {
        ssid,
        security,
        password,
        hidden,
        ..
    } = &dec.payload
    else {
        return Err(IpcError::new(
            "VALIDATION_ERROR",
            "Wi-Fi QR generation applies only to Wi-Fi entries.",
        ));
    };
    let data_uri = render_wifi_qr_data_uri(ssid, security, password, *hidden)?;
    Ok(WifiQrView {
        ssid: ssid.clone(),
        data_uri: data_uri.to_string(),
    })
}

#[tauri::command]
pub async fn identities_delete(state: State<'_, ManagedState>, id: String) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(delete_identity(&session.db, &id)?)
}
