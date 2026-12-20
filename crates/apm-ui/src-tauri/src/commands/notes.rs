use apm_core::notes::{
    NoteSummary, delete_note, get_decrypted_note, list_note_summaries, save_note, update_note_by_id,
};
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::commands::passwords::CopySecretResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Serialize)]
pub struct DecryptedNoteView {
    pub id: i64,
    pub title: String,
    pub content: String,
    pub updated_at: String,
}

#[tauri::command]
pub async fn notes_list(
    state: State<'_, ManagedState>,
    query: Option<String>,
) -> IpcResult<Vec<NoteSummary>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let mut list = list_note_summaries(&session.db, session.dek())?;
    if let Some(q) = query {
        let needle = q.trim().to_lowercase();
        if !needle.is_empty() {
            list.retain(|n| n.title.to_lowercase().contains(&needle));
        }
    }
    Ok(list)
}

#[tauri::command]
pub async fn notes_reveal(state: State<'_, ManagedState>, id: i64) -> IpcResult<DecryptedNoteView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let note = get_decrypted_note(&session.db, session.dek(), id)?;
    Ok(DecryptedNoteView {
        id: note.id,
        title: note.title,
        content: note.content.to_string(),
        updated_at: note.updated_at,
    })
}

#[tauri::command]
pub async fn notes_copy(
    app: AppHandle,
    state: State<'_, ManagedState>,
    id: i64,
) -> IpcResult<CopySecretResponse> {
    let (content, title, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        let note = get_decrypted_note(&session.db, session.dek(), id)?;
        (note.content, note.title, st.clipboard.clone())
    };
    let (ttl, generation) = clipboard
        .copy_secret(
            &content,
            &format!("Note: {}", title),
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
pub async fn notes_save(
    state: State<'_, ManagedState>,
    id: Option<i64>,
    title: String,
    content: String,
    overwrite: bool,
) -> IpcResult<i64> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let row_id = if let Some(existing_id) = id {
        update_note_by_id(&session.db, session.dek(), existing_id, &title, &content)?;
        existing_id
    } else {
        save_note(&session.db, session.dek(), &title, &content, overwrite)?
    };
    Ok(row_id)
}

#[tauri::command]
pub async fn notes_delete(state: State<'_, ManagedState>, id: i64) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let removed = delete_note(&session.db, id)?;
    Ok(removed)
}
