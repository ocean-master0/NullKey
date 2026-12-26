use std::path::PathBuf;
use std::sync::Arc;

use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use apm_services::ai_assistant::{
    AiStatus, NoteRewriteResult, NoteRewriteStyle, PasswordAnalysisReport,
    PasswordAuditEntryMetadata, PasswordSuggestionItem, SecurityAuditReport,
};
use apm_services::llama_engine::{
    CleanUninstallReport, LlamaBackend, LlamaEngineStatus, LlamaModelSpecView,
};
use apm_services::local_llm::{
    ComputePreference, LocalLlmService, LocalModelSpecView, LocalModelStatus, validate_writable_dir,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::error::IpcResult;
use crate::platform;
use crate::state::{
    AppState, ManagedState, SETTING_AI_COMPUTE_PREF, SETTING_AI_MODEL_DIR, SETTING_AI_MODEL_ID,
    SETTING_LLAMA_BACKEND, SETTING_LLAMA_MODEL_ID, SETTING_LLAMA_ROOT_DIR,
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
    let target = {
        let st = state.0.read().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI disk inspection is unavailable in Duress Mode.",
            ));
        }
        match dir {
            Some(d) if !d.trim().is_empty() => PathBuf::from(d),
            _ => PathBuf::from(st.local_llm.status().await.model_dir),
        }
    };
    let probe_dir = if target.exists() {
        target.as_path()
    } else {
        target
            .ancestors()
            .find(|p| p.exists())
            .unwrap_or(target.as_path())
    };
    let writable = probe_dir
        .metadata()
        .map(|m| m.is_dir() && !m.permissions().readonly())
        .unwrap_or(false);
    let free_bytes = platform::available_disk_bytes(probe_dir);
    let enough_for_1b = free_bytes.is_none_or(|b| b >= 1_200_000_000);
    Ok(LocalDiskSpaceInfo {
        dir: target.to_string_lossy().into_owned(),
        writable,
        free_bytes,
        enough_for_1b,
        error: if writable {
            None
        } else {
            Some("Directory is not writable or does not exist".to_string())
        },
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
        if let Some(ref dir) = target_dir {
            let candidate = std::fs::canonicalize(dir).unwrap_or_else(|_| PathBuf::from(dir));
            let c_low = candidate.to_string_lossy().to_lowercase();
            let c_clean = c_low
                .strip_prefix(r"\\?\")
                .unwrap_or(&c_low)
                .trim_end_matches('\\');
            for prot in protected_vault_dirs(&st) {
                let p_canon = std::fs::canonicalize(&prot).unwrap_or(prot);
                let p_low = p_canon.to_string_lossy().to_lowercase();
                let p_clean = p_low
                    .strip_prefix(r"\\?\")
                    .unwrap_or(&p_low)
                    .trim_end_matches('\\');
                if !p_clean.is_empty()
                    && (c_clean == p_clean
                        || c_clean.starts_with(&format!(r"{p_clean}\"))
                        || p_clean.starts_with(&format!(r"{c_clean}\")))
                {
                    return Err(crate::error::IpcError::new(
                        "AI_UNAVAILABLE",
                        "Cannot store AI models inside or above the NullKey vault data folder.",
                    ));
                }
            }
        }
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
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI controls are unavailable in Duress Mode.",
            ));
        }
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
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI controls are unavailable in Duress Mode.",
            ));
        }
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
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Local AI model deletion is unavailable in Duress Mode.",
            ));
        }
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

// ---------- Native llama.cpp GPU Engine IPC (`Spec 35`) ----------

/// Protects all sensitive vault subtrees (both children and any parent directory including
/// `root_dir` / `base_dir` itself) while allowing NullKey's dedicated sibling AI folders
/// (`<root_dir>\llama_ai` and `<root_dir>\models`).
fn protected_vault_dirs(st: &AppState) -> Vec<PathBuf> {
    vec![
        st.config.paths.data_dir.clone(),
        st.config.paths.export_dir.clone(),
        st.config.paths.log_dir.clone(),
        st.config.paths.backups_dir(),
        st.config.paths.files_dir(),
        st.root_dir.join("profiles"),
    ]
}

fn parse_llama_backend(raw: &str) -> LlamaBackend {
    match raw {
        "vulkan" => LlamaBackend::Vulkan,
        "cuda" => LlamaBackend::Cuda,
        "cpu" => LlamaBackend::Cpu,
        _ => LlamaBackend::Auto,
    }
}

#[tauri::command]
pub async fn ai_engine_status(state: State<'_, ManagedState>) -> IpcResult<LlamaEngineStatus> {
    let (engine, saved_dir, saved_backend, saved_model) = {
        let st = state.0.read().await;
        let (dir, backend, model) = match st.session.as_ref() {
            Some(s) if !s.is_duress => (
                s.db.get_setting::<String>(SETTING_LLAMA_ROOT_DIR)
                    .ok()
                    .flatten()
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from),
                s.db.get_setting::<String>(SETTING_LLAMA_BACKEND)
                    .ok()
                    .flatten()
                    .map(|v| parse_llama_backend(&v)),
                s.db.get_setting::<String>(SETTING_LLAMA_MODEL_ID)
                    .ok()
                    .flatten()
                    .filter(|v| !v.trim().is_empty()),
            ),
            _ => (None, None, None),
        };
        (Arc::clone(&st.llama_engine), dir, backend, model)
    };
    if saved_dir.is_some() || saved_backend.is_some() || saved_model.is_some() {
        engine
            .configure_from_saved(saved_dir, saved_backend, saved_model)
            .await;
    }
    Ok(engine.status().await)
}

#[tauri::command]
pub async fn ai_engine_catalog(
    state: State<'_, ManagedState>,
    root_dir: Option<String>,
) -> IpcResult<Vec<LlamaModelSpecView>> {
    let engine = {
        let st = state.0.read().await;
        Arc::clone(&st.llama_engine)
    };
    let dir = match root_dir {
        Some(d) if !d.trim().is_empty() => PathBuf::from(d),
        _ => PathBuf::from(engine.status().await.root_dir),
    };
    Ok(engine.catalog(&dir))
}

#[tauri::command]
pub async fn ai_engine_set_config(
    state: State<'_, ManagedState>,
    root_dir: Option<String>,
    backend: Option<LlamaBackend>,
    model_id: Option<String>,
) -> IpcResult<LlamaEngineStatus> {
    let (engine, protected, start_profile, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "AI Engine settings cannot be changed in Duress Mode.",
            ));
        }
        (
            Arc::clone(&st.llama_engine),
            protected_vault_dirs(&st),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    let dir_path = root_dir
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let status = engine
        .configure(dir_path, backend, model_id.clone(), &protected)
        .await?;

    {
        let st = state.0.read().await;
        if st.active_profile_id == start_profile
            && st.lock_epoch == start_epoch
            && let Ok(session) = st.require_session()
            && !session.is_duress
        {
            if let Some(ref d) = root_dir
                && !d.trim().is_empty()
            {
                let _ = session.db.save_setting(SETTING_LLAMA_ROOT_DIR, d);
            }
            if let Some(b) = backend {
                let _ = session.db.save_setting(SETTING_LLAMA_BACKEND, &b.as_str());
            }
            if let Some(ref id) = model_id {
                let _ = session.db.save_setting(SETTING_LLAMA_MODEL_ID, id);
            }
        }
    }
    Ok(status)
}

#[tauri::command]
pub async fn ai_engine_install(
    app: AppHandle,
    state: State<'_, ManagedState>,
    backend: LlamaBackend,
    target_dir: Option<String>,
) -> IpcResult<bool> {
    let (engine, protected, start_profile, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "AI Engine install is unavailable in Duress Mode.",
            ));
        }
        (
            Arc::clone(&st.llama_engine),
            protected_vault_dirs(&st),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    let dir_opt = target_dir
        .clone()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    // Validate directory & backend before persisting settings (`P2-08`).
    engine
        .configure(dir_opt.clone(), Some(backend), None, &protected)
        .await?;

    {
        let st = state.0.read().await;
        if st.active_profile_id == start_profile
            && st.lock_epoch == start_epoch
            && let Ok(session) = st.require_session()
            && !session.is_duress
        {
            if let Some(ref d) = target_dir
                && !d.trim().is_empty()
            {
                let _ = session.db.save_setting(SETTING_LLAMA_ROOT_DIR, d);
            }
            let _ = session
                .db
                .save_setting(SETTING_LLAMA_BACKEND, &backend.as_str());
        }
    }

    tauri::async_runtime::spawn(async move {
        let emit_app = app.clone();
        let _ = engine
            .install_engine(backend, dir_opt, &protected, move |p| {
                let _ = emit_app.emit("ai-engine-progress", &p);
            })
            .await;
        let _ = app.emit("ai-model-status-changed", ());
    });
    Ok(true)
}

#[tauri::command]
pub async fn ai_engine_download_model(
    app: AppHandle,
    state: State<'_, ManagedState>,
    model_id: String,
    target_dir: Option<String>,
) -> IpcResult<bool> {
    let (engine, protected, start_profile, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Model download is unavailable in Duress Mode.",
            ));
        }
        (
            Arc::clone(&st.llama_engine),
            protected_vault_dirs(&st),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    let dir_opt = target_dir
        .clone()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    // Validate directory & model ID before persisting settings (`P2-08`).
    engine
        .configure(dir_opt.clone(), None, Some(model_id.clone()), &protected)
        .await?;

    {
        let st = state.0.read().await;
        if st.active_profile_id == start_profile
            && st.lock_epoch == start_epoch
            && let Ok(session) = st.require_session()
            && !session.is_duress
        {
            if let Some(ref d) = target_dir
                && !d.trim().is_empty()
            {
                let _ = session.db.save_setting(SETTING_LLAMA_ROOT_DIR, d);
            }
            let _ = session.db.save_setting(SETTING_LLAMA_MODEL_ID, &model_id);
        }
    }

    tauri::async_runtime::spawn(async move {
        let emit_app = app.clone();
        let _ = engine
            .download_model(&model_id, dir_opt, &protected, move |p| {
                let _ = emit_app.emit("ai-engine-progress", &p);
            })
            .await;
        let _ = app.emit("ai-model-status-changed", ());
    });
    Ok(true)
}

#[tauri::command]
pub async fn ai_engine_cancel_install(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let engine = {
        let st = state.0.read().await;
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "AI Engine controls are unavailable in Duress Mode.",
            ));
        }
        Arc::clone(&st.llama_engine)
    };
    engine.cancel_install().await;
    Ok(true)
}

#[tauri::command]
pub async fn ai_engine_unload(state: State<'_, ManagedState>) -> IpcResult<LlamaEngineStatus> {
    let engine = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "AI Engine controls are unavailable in Duress Mode.",
            ));
        }
        Arc::clone(&st.llama_engine)
    };
    engine.unload().await;
    Ok(engine.status().await)
}

#[tauri::command]
pub async fn ai_engine_delete_engine(state: State<'_, ManagedState>) -> IpcResult<u64> {
    let engine = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Cannot delete AI engine in Duress Mode.",
            ));
        }
        Arc::clone(&st.llama_engine)
    };
    Ok(engine.delete_engine_only().await?)
}

#[tauri::command]
pub async fn ai_engine_delete_model(
    state: State<'_, ManagedState>,
    model_id: String,
) -> IpcResult<u64> {
    let engine = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Cannot delete AI models in Duress Mode.",
            ));
        }
        Arc::clone(&st.llama_engine)
    };
    Ok(engine.delete_model_only(&model_id).await?)
}

#[tauri::command]
pub async fn ai_engine_uninstall_all(
    state: State<'_, ManagedState>,
) -> IpcResult<CleanUninstallReport> {
    let (engine, llm, protected, start_profile, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(crate::error::IpcError::new(
                "AI_UNAVAILABLE",
                "Clean uninstall is unavailable in Duress Mode.",
            ));
        }
        (
            Arc::clone(&st.llama_engine),
            Arc::clone(&st.local_llm),
            protected_vault_dirs(&st),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    llm.cancel_download().await;
    llm.unload_model().await;
    let report = engine.clean_uninstall_all(&protected).await?;

    {
        let mut st = state.0.write().await;
        if st.active_profile_id == start_profile
            && st.lock_epoch == start_epoch
            && let Ok(session) = st.require_session()
            && !session.is_duress
        {
            let _ = session.db.save_setting(SETTING_LLAMA_ROOT_DIR, &"");
            let _ = session.db.save_setting(SETTING_LLAMA_MODEL_ID, &"");
            let _ = session.db.save_setting(SETTING_AI_MODEL_DIR, &"");
            let _ = session.db.save_setting(SETTING_AI_MODEL_ID, &"");
            if report.remaining_errors.is_empty() {
                let root_dir = st.root_dir.clone();
                st.registry.shared_ai_model_dir = None;
                st.registry.shared_ai_model_id = None;
                let _ = st.registry.save(&root_dir);
            }
        }
    }
    Ok(report)
}
