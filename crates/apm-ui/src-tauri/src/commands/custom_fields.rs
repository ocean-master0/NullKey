use apm_core::custom_fields::{
    CustomFieldInput, CustomFieldType, ParentKind, get_custom_field_by_label, list_custom_fields,
    replace_custom_fields,
};
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::site_totp::{LiveTotpCode, generate_current_otp, parse_and_normalize_totp_input};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::commands::passwords::CopySecretResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Serialize)]
pub struct CustomFieldView {
    pub id: String,
    pub seq: usize,
    pub label: String,
    pub field_type: CustomFieldType,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustomFieldSaveItem {
    pub label: String,
    pub value: String,
    pub field_type: CustomFieldType,
}

#[tauri::command]
pub async fn custom_fields_list(
    state: State<'_, ManagedState>,
    parent_kind: String,
    parent_id: String,
) -> IpcResult<Vec<CustomFieldView>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let kind = ParentKind::parse(&parent_kind)?;
    let session = st.require_session()?;
    let rows = list_custom_fields(&session.db, session.dek(), kind, &parent_id)?;
    Ok(rows
        .into_iter()
        .map(|f| CustomFieldView {
            id: f.id,
            seq: f.seq,
            label: f.label,
            field_type: f.field_type,
            value: f.value.to_string(),
        })
        .collect())
}

#[tauri::command]
pub async fn custom_fields_save(
    state: State<'_, ManagedState>,
    parent_kind: String,
    parent_id: String,
    fields: Vec<CustomFieldSaveItem>,
) -> IpcResult<Vec<CustomFieldView>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let kind = ParentKind::parse(&parent_kind)?;
    let session = st.require_session()?;

    let mut inputs = Vec::with_capacity(fields.len());
    for item in fields {
        let raw_val = Zeroizing::new(item.value);
        let value = match item.field_type {
            CustomFieldType::Totp => {
                if raw_val.trim().is_empty() {
                    return Err(IpcError::new(
                        "VALIDATION_ERROR",
                        format!("Custom TOTP field '{}' secret cannot be empty.", item.label),
                    ));
                }
                parse_and_normalize_totp_input(&raw_val)?
            }
            _ => raw_val,
        };
        inputs.push(CustomFieldInput {
            label: item.label,
            value,
            field_type: item.field_type,
        });
    }

    replace_custom_fields(&session.db, session.dek(), kind, &parent_id, &inputs)?;
    let updated = list_custom_fields(&session.db, session.dek(), kind, &parent_id)?;
    Ok(updated
        .into_iter()
        .map(|f| CustomFieldView {
            id: f.id,
            seq: f.seq,
            label: f.label,
            field_type: f.field_type,
            value: f.value.to_string(),
        })
        .collect())
}

#[tauri::command]
pub async fn custom_fields_copy(
    app: AppHandle,
    state: State<'_, ManagedState>,
    parent_kind: String,
    parent_id: String,
    label: String,
) -> IpcResult<CopySecretResponse> {
    let (secret, copy_label, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let kind = ParentKind::parse(&parent_kind)?;
        let session = st.require_session()?;
        let cf = get_custom_field_by_label(&session.db, session.dek(), kind, &parent_id, &label)?
            .ok_or_else(|| {
            IpcError::new("NOT_FOUND", format!("Custom field '{label}' not found."))
        })?;
        let val = match cf.field_type {
            CustomFieldType::Totp => Zeroizing::new(generate_current_otp(&cf.value)?.code),
            _ => cf.value,
        };
        if val.is_empty() {
            return Err(IpcError::new(
                "EMPTY_FIELD",
                format!("Custom field '{}' is empty.", cf.label),
            ));
        }
        (val, format!("Custom: {}", cf.label), st.clipboard.clone())
    };
    let (ttl, generation) = clipboard
        .copy_secret(
            &secret,
            &copy_label,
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

#[tauri::command]
pub async fn custom_fields_live_otp(
    state: State<'_, ManagedState>,
    parent_kind: String,
    parent_id: String,
    field_id: String,
) -> IpcResult<LiveTotpCode> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let kind = ParentKind::parse(&parent_kind)?;
    let session = st.require_session()?;
    let rows = list_custom_fields(&session.db, session.dek(), kind, &parent_id)?;
    let target = rows
        .into_iter()
        .find(|f| f.id == field_id && f.field_type == CustomFieldType::Totp)
        .ok_or_else(|| IpcError::new("NOT_FOUND", "Custom TOTP field not found."))?;
    Ok(generate_current_otp(&target.value)?)
}
