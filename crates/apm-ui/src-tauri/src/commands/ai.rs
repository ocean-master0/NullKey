use std::path::PathBuf;
use std::sync::Arc;

use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use apm_services::ai_assistant::{
    AiStatus, NoteRewriteResult, NoteRewriteStyle, PasswordAnalysisReport,
    PasswordAuditEntryMetadata, PasswordSuggestionItem, SecurityAuditReport,
};
use apm_services::local_llm::{
    ComputePreference, LocalLlmService, LocalModelSpecView, LocalModelStatus, validate_writable_dir,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::error::IpcResult;
use crate::platform;
use crate::state::{
    ManagedState, SETTING_AI_COMPUTE_PREF, SETTING_AI_MODEL_DIR, SETTING_AI_MODEL_ID,
};

#[tauri::command]
pub async fn ai_status(state: State<'_, ManagedState>) -> IpcResult<AiStatus> {
    let (ai, saved_pref) = {
        let st = state.0.read().await;
        let saved_pref = st.session.as_ref().and_then(|s| {
            s.db.get_setting::<String>(SETTING_AI_COMPUTE_PREF)
                .ok()
                .flatten()
                .map(|v| {
                    if v == "cpu" {
                        ComputePreference::Cpu
                    } else {
                        ComputePreference::Auto
                    }
                })
        });
        (Arc::clone(&st.ai), saved_pref)
    };
    let guard = ai.lock().await;
    if let Some(pref) = saved_pref {
        guard.local_llm().configure_compute_preference(pref).await;
    }
    Ok(guard.status().await)
}

#[tauri::command]
pub async fn ai_chat(state: State<'_, ManagedState>, message: String) -> IpcResult<Option<String>> {
    let ai = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        Arc::clone(&st.ai)
    };
    let reply = {
        let mut guard = ai.lock().await;
        guard.chat(&message).await?
    };
    if state.0.read().await.require_session().is_err() {
        return Err(crate::error::IpcError::vault_locked());
    }
    Ok(reply)
}

#[tauri::command]
pub async fn ai_clear_chat(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let ai = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        Arc::clone(&st.ai)
    };
    ai.lock().await.clear_conversation();
    Ok(true)
}

#[tauri::command]
pub async fn ai_analyze_password(
    state: State<'_, ManagedState>,
    password: String,
    check_breach: bool,
) -> IpcResult<PasswordAnalysisReport> {
    let (ai, checker) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        (
            Arc::clone(&st.ai),
            check_breach.then(|| st.breach_checker.clone()),
        )
    };
    let guard = ai.lock().await;
    Ok(guard
        .analyze_password_strength(&password, checker.as_ref())
        .await)
}

#[tauri::command]
pub async fn ai_suggest_passwords(
    state: State<'_, ManagedState>,
    context: String,
    length: usize,
) -> IpcResult<Vec<PasswordSuggestionItem>> {
    let ai = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        Arc::clone(&st.ai)
    };
    let guard = ai.lock().await;
    Ok(guard.suggest_secure_password(&context, length).await?)
}

#[tauri::command]
pub async fn ai_security_audit(state: State<'_, ManagedState>) -> IpcResult<SecurityAuditReport> {
    let (ai, entries) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        let dek = session.dek();
        let summaries = list_password_summaries(&session.db, dek)?;

        let mut entries = Vec::with_capacity(summaries.len());
        for s in summaries {
            if s.quarantined {
                continue;
            }
            if let Ok(entry) = get_decrypted_password(&session.db, dek, s.id) {
                let pwd = &entry.password;
                entries.push(PasswordAuditEntryMetadata {
                    website: entry.website,
                    length: pwd.chars().count(),
                    has_upper: pwd.chars().any(|c| c.is_ascii_uppercase()),
                    has_lower: pwd.chars().any(|c| c.is_ascii_lowercase()),
                    has_digit: pwd.chars().any(|c| c.is_ascii_digit()),
                    has_special: pwd.chars().any(|c| !c.is_alphanumeric()),
                });
            }
        }
        (Arc::clone(&st.ai), entries)
    };

    let guard = ai.lock().await;
    Ok(guard.security_audit(&entries).await)
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalDiskSpaceInfo {
    pub dir: String,
    pub writable: bool,
    pub free_bytes: Option<u64>,
    pub enough_for_1b: bool,
    pub error: Option<String>,
}

#[tauri::command]
pub async fn ai_local_catalog(
    state: State<'_, ManagedState>,
) -> IpcResult<Vec<LocalModelSpecView>> {
    let llm = {
        let st = state.0.read().await;
        Arc::clone(&st.local_llm)
    };
    Ok(llm.catalog().await)
}

#[tauri::command]
pub async fn ai_local_disk_space(
    state: State<'_, ManagedState>,
    dir: Option<String>,
) -> IpcResult<LocalDiskSpaceInfo> {
    let target = match dir {
        Some(d) if !d.trim().is_empty() => PathBuf::from(d),
        _ => {
            let st = state.0.read().await;
            PathBuf::from(st.local_llm.status().await.model_dir)
        }
    };
    let check = validate_writable_dir(&target);
    let free_bytes = platform::available_disk_bytes(&target);
    let enough_for_1b = free_bytes.is_none_or(|b| b >= 1_200_000_000);
    Ok(LocalDiskSpaceInfo {
        dir: target.to_string_lossy().into_owned(),
        writable: check.is_ok(),
        free_bytes,
        enough_for_1b,
        error: check.err().map(|e| e.to_string()),
    })
}

#[tauri::command]
pub async fn ai_local_set_dir(
    state: State<'_, ManagedState>,
    model_dir: String,
    model_id: Option<String>,
) -> IpcResult<LocalModelStatus> {
    let (llm, model_path, start_profile, start_epoch) = {
        let mut st = state.0.write().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI model settings cannot be modified in Duress Mode.",
            ));
        }
        st.touch_activity();
        (
            Arc::clone(&st.local_llm),
            PathBuf::from(&model_dir),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    let status = llm
        .set_model_location(Some(model_path.clone()), model_id.clone())
        .await?;

    {
        let mut st = state.0.write().await;
        if st.active_profile_id != start_profile || st.lock_epoch != start_epoch {
            return Err(crate::error::IpcError::vault_locked());
        }
        let root_dir = st.root_dir.clone();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI model settings cannot be modified in Duress Mode.",
            ));
        }
        session.db.save_setting(SETTING_AI_MODEL_DIR, &model_dir)?;
        if let Some(ref id) = model_id {
            session.db.save_setting(SETTING_AI_MODEL_ID, id)?;
        }
        st.registry.shared_ai_model_dir = Some(model_path);
        if let Some(ref id) = model_id {
            st.registry.shared_ai_model_id = Some(id.clone());
        }
        st.registry.save(&root_dir)?;
    }
    Ok(status)
}

#[tauri::command]
pub async fn ai_local_reset_default_dir(
    state: State<'_, ManagedState>,
    model_id: Option<String>,
) -> IpcResult<LocalModelStatus> {
    let (llm, default_dir, start_profile, start_epoch) = {
        let mut st = state.0.write().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI model settings cannot be modified in Duress Mode.",
            ));
        }
        st.touch_activity();
        let default_dir = LocalLlmService::default_models_dir(&st.root_dir);
        (
            Arc::clone(&st.local_llm),
            default_dir,
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    let default_str = default_dir.to_string_lossy().into_owned();
    let status = llm
        .set_model_location(Some(default_dir.clone()), model_id.clone())
        .await?;

    {
        let mut st = state.0.write().await;
        if st.active_profile_id != start_profile || st.lock_epoch != start_epoch {
            return Err(crate::error::IpcError::vault_locked());
        }
        let root_dir = st.root_dir.clone();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI model settings cannot be modified in Duress Mode.",
            ));
        }
        session
            .db
            .save_setting(SETTING_AI_MODEL_DIR, &default_str)?;
        if let Some(ref id) = model_id {
            session.db.save_setting(SETTING_AI_MODEL_ID, id)?;
        }
        st.registry.shared_ai_model_dir = Some(default_dir);
        if let Some(ref id) = model_id {
            st.registry.shared_ai_model_id = Some(id.clone());
        }
        st.registry.save(&root_dir)?;
    }
    Ok(status)
}

#[tauri::command]
pub async fn ai_local_download_model(
    app: AppHandle,
    state: State<'_, ManagedState>,
    model_id: String,
    target_dir: Option<String>,
) -> IpcResult<bool> {
    let llm = {
        let mut st = state.0.write().await;
        let root_dir = st.root_dir.clone();
        {
            let session = st.require_session()?;
            if session.is_duress {
                return Err(crate::error::IpcError::new(
                    "AI_UNAVAILABLE",
                    "Local AI model download is unavailable in Duress Mode.",
                ));
            }
            if let Some(ref dir) = target_dir {
                validate_writable_dir(&PathBuf::from(dir))?;
                session.db.save_setting(SETTING_AI_MODEL_DIR, dir)?;
            }
            session.db.save_setting(SETTING_AI_MODEL_ID, &model_id)?;
        }
        st.touch_activity();
        if let Some(ref dir) = target_dir {
            st.registry.shared_ai_model_dir = Some(PathBuf::from(dir));
        }
        st.registry.shared_ai_model_id = Some(model_id.clone());
        st.registry.save(&root_dir)?;
        Arc::clone(&st.local_llm)
    };

    let target = target_dir.map(PathBuf::from);
    tauri::async_runtime::spawn(async move {
        let emit_app = app.clone();
        let _ = llm
            .download_model(&model_id, target, move |progress| {
                let _ = emit_app.emit("ai-model-download-progress", &progress);
            })
            .await;
        let _ = app.emit("ai-model-status-changed", ());
    });

    Ok(true)
}

#[tauri::command]
pub async fn ai_local_cancel_download(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let llm = {
        let st = state.0.read().await;
        let _ = st.require_session()?;
        Arc::clone(&st.local_llm)
    };
    llm.cancel_download().await;
    Ok(true)
}

#[tauri::command]
pub async fn ai_local_unload_model(state: State<'_, ManagedState>) -> IpcResult<LocalModelStatus> {
    let llm = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        Arc::clone(&st.local_llm)
    };
    llm.unload_model().await;
    Ok(llm.status().await)
}

#[tauri::command]
pub async fn ai_local_delete_model(
    state: State<'_, ManagedState>,
    model_id: String,
) -> IpcResult<LocalModelStatus> {
    let llm = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        Arc::clone(&st.local_llm)
    };
    Ok(llm.delete_model(&model_id).await?)
}

#[tauri::command]
pub async fn ai_rewrite_note(
    state: State<'_, ManagedState>,
    title: String,
    content: String,
    style: NoteRewriteStyle,
) -> IpcResult<NoteRewriteResult> {
    let ai = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        Arc::clone(&st.ai)
    };
    let guard = ai.lock().await;
    Ok(guard.rewrite_note(&title, &content, style).await?)
}

#[tauri::command]
pub async fn ai_local_set_compute_pref(
    state: State<'_, ManagedState>,
    preference: ComputePreference,
) -> IpcResult<LocalModelStatus> {
    let (llm, start_profile, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI compute settings cannot be modified in Duress Mode.",
            ));
        }
        (
            Arc::clone(&st.local_llm),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    let status = llm.set_compute_preference(preference).await?;
    let pref_str = match preference {
        ComputePreference::Auto => "auto",
        ComputePreference::Cpu => "cpu",
    };

    {
        let st = state.0.read().await;
        if st.active_profile_id == start_profile
            && st.lock_epoch == start_epoch
            && let Ok(session) = st.require_session()
            && !session.is_duress
        {
            let _ = session.db.save_setting(SETTING_AI_COMPUTE_PREF, &pref_str);
        }
    }
    Ok(status)
}
