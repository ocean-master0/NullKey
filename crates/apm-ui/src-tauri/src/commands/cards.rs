use apm_core::cards::{
    CardInput, CardSummary, delete_card, get_decrypted_card, list_card_summaries, save_card,
};
use apm_services::behavioral_guard::SensitiveAction;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::commands::passwords::CopySecretResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Serialize)]
pub struct DecryptedCardView {
    pub id: String,
    pub title: String,
    pub brand: String,
    pub last4: String,
    pub cardholder: String,
    pub number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv: String,
    pub pin: String,
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveCardRequest {
    pub id: Option<String>,
    pub title: String,
    pub cardholder: String,
    pub number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv: String,
    pub pin: String,
    pub notes: String,
    #[serde(default)]
    pub brand_override: Option<String>,
    #[serde(default)]
    pub skip_luhn_check: bool,
    #[serde(default)]
    pub overwrite: bool,
}

#[tauri::command]
pub async fn cards_list(
    state: State<'_, ManagedState>,
    query: Option<String>,
) -> IpcResult<Vec<CardSummary>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let mut list = list_card_summaries(&session.db, session.dek())?;
    if let Some(q) = query {
        let needle = q.trim().to_lowercase();
        if !needle.is_empty() {
            list.retain(|c| {
                c.title.to_lowercase().contains(&needle)
                    || c.brand.to_lowercase().contains(&needle)
                    || c.last4.contains(&needle)
                    || c.cardholder.to_lowercase().contains(&needle)
            });
        }
    }
    Ok(list)
}

#[tauri::command]
pub async fn cards_reveal(
    state: State<'_, ManagedState>,
    id: String,
) -> IpcResult<DecryptedCardView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
    let session = st.require_session()?;
    let dec = get_decrypted_card(&session.db, session.dek(), &id)?;
    Ok(DecryptedCardView {
        id: dec.id,
        title: dec.title,
        brand: dec.brand,
        last4: dec.last4,
        cardholder: dec.cardholder,
        number: dec.number.to_string(),
        exp_month: dec.exp_month,
        exp_year: dec.exp_year,
        cvv: dec.cvv.to_string(),
        pin: dec.pin.to_string(),
        notes: dec.notes.to_string(),
        created_at: dec.created_at,
        updated_at: dec.updated_at,
    })
}

#[tauri::command]
pub async fn cards_save(
    state: State<'_, ManagedState>,
    request: SaveCardRequest,
) -> IpcResult<String> {
    let number = Zeroizing::new(request.number);
    let cvv = Zeroizing::new(request.cvv);
    let pin = Zeroizing::new(request.pin);
    let notes = Zeroizing::new(request.notes);
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let id = save_card(
        &session.db,
        session.dek(),
        CardInput {
            id: request.id.as_deref(),
            title: &request.title,
            cardholder: &request.cardholder,
            number: &number,
            exp_month: &request.exp_month,
            exp_year: &request.exp_year,
            cvv: &cvv,
            pin: &pin,
            notes: &notes,
            brand_override: request.brand_override.as_deref(),
            skip_luhn_check: request.skip_luhn_check,
            overwrite: request.overwrite,
        },
    )?;
    Ok(id)
}

#[tauri::command]
pub async fn cards_copy_field(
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
        let dec = get_decrypted_card(&session.db, session.dek(), &id)?;
        let (val, field_label): (Zeroizing<String>, &str) =
            match field.trim().to_ascii_lowercase().as_str() {
                "number" => (dec.number, "Card Number"),
                "cvv" => (dec.cvv, "Card CVV"),
                "pin" => (dec.pin, "Card PIN"),
                "expiry" | "exp" => (
                    Zeroizing::new(format!("{}/{}", dec.exp_month, dec.exp_year)),
                    "Card Expiry",
                ),
                "cardholder" => (Zeroizing::new(dec.cardholder), "Cardholder"),
                other => {
                    return Err(IpcError::new(
                        "VALIDATION_ERROR",
                        format!("Unsupported card copy field '{other}'"),
                    ));
                }
            };
        if val.is_empty() {
            return Err(IpcError::new(
                "EMPTY_FIELD",
                format!("{field_label} is empty for this card."),
            ));
        }
        (
            val,
            format!("{} {field_label}", dec.title),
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
pub async fn cards_delete(state: State<'_, ManagedState>, id: String) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(delete_card(&session.db, &id)?)
}
