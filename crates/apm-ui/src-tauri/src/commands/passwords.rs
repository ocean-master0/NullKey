use apm_core::passwords::{
    PasswordHistoryEntryMeta, PasswordSummary, delete_password, get_decrypted_password,
    list_password_history, list_password_summaries, repair_password, restore_password_from_history,
    reveal_password_history_secret, save_password, set_password_totp, update_password_by_id,
};
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::site_totp::{LiveTotpCode, generate_current_otp, parse_and_normalize_totp_input};
use serde::Serialize;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

/// Non-secret metadata + notes returned when selecting a login without pulling the plaintext
/// password across the Tauri IPC boundary into the WebView2 JavaScript heap.
#[derive(Debug, Clone, Serialize)]
pub struct PasswordInfoView {
    pub id: i64,
    pub website: String,
    pub username: String,
    pub notes: String,
    pub has_totp: bool,
    pub quarantined: bool,
    pub password_updated_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecryptedPasswordView {
    pub id: i64,
    pub website: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub has_totp: bool,
    pub quarantined: bool,
    pub password_updated_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CopySecretResponse {
    pub copied: bool,
    pub auto_clear_seconds: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BreachCheckView {
    pub breached: bool,
    pub count: u64,
    pub reachable: bool,
    pub from_cache: bool,
}

#[tauri::command]
pub async fn passwords_list(
    state: State<'_, ManagedState>,
    query: Option<String>,
) -> IpcResult<Vec<PasswordSummary>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let mut list = list_password_summaries(&session.db, session.dek())?;
    if let Some(q) = query {
        let needle = q.trim().to_lowercase();
        if !needle.is_empty() {
            list.retain(|item| {
                item.website.to_lowercase().contains(&needle)
                    || item.username.to_lowercase().contains(&needle)
            });
        }
    }
    Ok(list)
}

/// Fetch metadata + notes for a login without sending the plaintext password across IPC.
#[tauri::command]
pub async fn passwords_get_info(
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<PasswordInfoView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let dec = get_decrypted_password(&session.db, session.dek(), id)?;
    Ok(PasswordInfoView {
        id: dec.id,
        website: dec.website,
        username: dec.username,
        notes: dec.notes.to_string(),
        has_totp: dec.has_totp,
        quarantined: dec.quarantined,
        password_updated_at: dec.password_updated_at,
        updated_at: dec.updated_at,
    })
}

#[tauri::command]
pub async fn passwords_reveal(
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<DecryptedPasswordView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(SensitiveAction::SecretRevealOrCopy { item_id: id });
    let session = st.require_session()?;
    let dec = get_decrypted_password(&session.db, session.dek(), id)?;
    Ok(DecryptedPasswordView {
        id: dec.id,
        website: dec.website,
        username: dec.username,
        password: dec.password.to_string(),
        notes: dec.notes.to_string(),
        has_totp: dec.has_totp,
        quarantined: dec.quarantined,
        password_updated_at: dec.password_updated_at,
        updated_at: dec.updated_at,
    })
}

/// Copies the password directly into the OS clipboard from Rust; plaintext never crosses IPC.
#[tauri::command]
pub async fn passwords_copy(
    app: AppHandle,
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<CopySecretResponse> {
    let (password, website, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::SecretRevealOrCopy { item_id: id });
        let session = st.require_session()?;
        let dec = get_decrypted_password(&session.db, session.dek(), id)?;
        (dec.password, dec.website, st.clipboard.clone())
    };
    let (ttl, generation) = clipboard
        .copy_secret(
            &password,
            &format!("{} password", website),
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
pub async fn passwords_copy_username(state: State<'_, ManagedState>, id: i64) -> IpcResult<bool> {
    let (username, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        let dec = get_decrypted_password(&session.db, session.dek(), id)?;
        (dec.username, st.clipboard.clone())
    };
    clipboard
        .copy_secret(&username, "Username", 300, None)
        .map_err(|e| IpcError::new("CLIPBOARD_ERROR", e))?;
    Ok(true)
}

#[tauri::command]
pub async fn passwords_save(
    state: State<'_, ManagedState>,
    id: Option<i64>,
    website: String,
    username: String,
    password: String,
    notes: String,
    overwrite: bool,
) -> IpcResult<i64> {
    let pwd_guard = Zeroizing::new(password);
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let row_id = if let Some(existing_id) = id {
        update_password_by_id(
            &session.db,
            session.dek(),
            existing_id,
            &website,
            &username,
            &pwd_guard,
            &notes,
        )?;
        existing_id
    } else {
        save_password(
            &session.db,
            session.dek(),
            &website,
            &username,
            &pwd_guard,
            &notes,
            overwrite,
        )?
    };
    Ok(row_id)
}

#[tauri::command]
pub async fn passwords_delete(state: State<'_, ManagedState>, id: i64) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let removed = delete_password(&session.db, id)?;
    Ok(removed)
}

#[tauri::command]
pub async fn passwords_repair(
    state: State<'_, ManagedState>,
    id: i64,
    new_password: String,
) -> IpcResult<bool> {
    let pwd = Zeroizing::new(new_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    repair_password(&session.db, session.dek(), id, &pwd)?;
    Ok(true)
}

#[tauri::command]
pub async fn passwords_check_breach(
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<BreachCheckView> {
    let (pwd, checker) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        let dec = get_decrypted_password(&session.db, session.dek(), id)?;
        (dec.password, st.breach_checker.clone())
    };
    let res = checker.check_password(&pwd).await;
    Ok(BreachCheckView {
        breached: res.breached,
        count: res.count,
        reachable: res.reachable,
        from_cache: res.from_cache,
    })
}

#[tauri::command]
pub async fn passwords_get_live_otp(
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<Option<LiveTotpCode>> {
    let st = state.0.read().await;
    let session = st.require_session()?;
    let dec = get_decrypted_password(&session.db, session.dek(), id)?;
    let Some(ref cfg) = dec.totp_config else {
        return Ok(None);
    };
    Ok(Some(generate_current_otp(cfg)?))
}

#[tauri::command]
pub async fn passwords_copy_otp(
    app: AppHandle,
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<CopySecretResponse> {
    let (otp_code, website, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::SecretRevealOrCopy { item_id: id });
        let session = st.require_session()?;
        let dec = get_decrypted_password(&session.db, session.dek(), id)?;
        let Some(ref cfg) = dec.totp_config else {
            return Err(IpcError::new(
                "NOT_FOUND",
                "No 2FA authenticator configured for this login.",
            ));
        };
        let live = generate_current_otp(cfg)?;
        (Zeroizing::new(live.code), dec.website, st.clipboard.clone())
    };
    let (ttl, generation) = clipboard
        .copy_secret(
            &otp_code,
            &format!("{website} 2FA OTP"),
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
pub async fn passwords_set_totp(
    state: State<'_, ManagedState>,
    id: i64,
    secret_or_uri: Option<String>,
) -> IpcResult<bool> {
    let raw = secret_or_uri.map(Zeroizing::new);
    let normalized = match raw.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(trimmed) => Some(parse_and_normalize_totp_input(trimmed)?),
        None => None,
    };
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    set_password_totp(
        &session.db,
        session.dek(),
        id,
        normalized.as_deref().map(String::as_str),
    )?;
    Ok(true)
}

#[tauri::command]
pub async fn passwords_list_history(
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<Vec<PasswordHistoryEntryMeta>> {
    let st = state.0.read().await;
    let session = st.require_session()?;
    Ok(list_password_history(&session.db, id)?)
}

#[tauri::command]
pub async fn passwords_reveal_history(
    state: State<'_, ManagedState>,
    password_id: i64,
    history_id: i64,
) -> IpcResult<String> {
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(SensitiveAction::SecretRevealOrCopy {
        item_id: password_id,
    });
    let session = st.require_session()?;
    let secret =
        reveal_password_history_secret(&session.db, session.dek(), password_id, history_id)?;
    Ok(secret.to_string())
}

#[tauri::command]
pub async fn passwords_copy_history(
    app: AppHandle,
    state: State<'_, ManagedState>,
    password_id: i64,
    history_id: i64,
) -> IpcResult<CopySecretResponse> {
    let (secret, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::SecretRevealOrCopy {
            item_id: password_id,
        });
        let session = st.require_session()?;
        let secret =
            reveal_password_history_secret(&session.db, session.dek(), password_id, history_id)?;
        (secret, st.clipboard.clone())
    };
    let (ttl, generation) = clipboard
        .copy_secret(
            &secret,
            "Previous password",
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
pub async fn passwords_restore_history(
    state: State<'_, ManagedState>,
    password_id: i64,
    history_id: i64,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    restore_password_from_history(&session.db, session.dek(), password_id, history_id)?;
    Ok(true)
}
