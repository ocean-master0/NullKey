use std::path::PathBuf;

use apm_core::audit_log::append_sealed_audit_event;
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::file_locker::{
    VaultFileImportResult, VaultFileSummary, decrypt_vault_file_bytes_in_memory,
    delete_vault_file, export_vault_file_decrypted, import_vault_file, list_vault_files,
    preview_vault_file_text,
};
use apm_services::ssh_agent::{SshAgentStatus, SshPipeMode, inspect_ssh_private_key};
use tauri::{AppHandle, State};

use crate::error::{IpcError, IpcResult};
use crate::state::{ManagedState, SETTING_SSH_AGENT_ENABLED, SETTING_SSH_AGENT_PIPE_MODE};

#[tauri::command]
pub async fn files_list(state: State<'_, ManagedState>) -> IpcResult<Vec<VaultFileSummary>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(list_vault_files(&session.db, session.dek())?)
}

#[tauri::command]
pub async fn files_import(
    state: State<'_, ManagedState>,
    source_path: String,
    notes: String,
    shred_source: bool,
) -> IpcResult<VaultFileImportResult> {
    let (db, dek, paths, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let paths = st.config.paths.clone();
        let epoch = st.lock_epoch;
        let session = st.require_session()?;
        (
            session.db.clone(),
            zeroize::Zeroizing::new(*session.dek()),
            paths,
            epoch,
        )
    };
    let src = PathBuf::from(source_path.trim());
    let db_job = db.clone();
    let dek_job = dek.clone();
    // Run bounded file chunk encryption & optional shred off `state.0.write()` (`BUG-043`).
    let res = tokio::task::spawn_blocking(move || {
        import_vault_file(&db_job, &paths, &dek_job, &src, &notes, shred_source)
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("file import task failed: {e}")))??;
    {
        let st = state.0.read().await;
        if st.lock_epoch != start_epoch {
            return Err(IpcError::vault_locked());
        }
    }
    let _ = append_sealed_audit_event(
        &db,
        &dek,
        "FILE_LOCKER_IMPORT",
        "info",
        &format!(
            "Encrypted vault file '{}' ({} bytes, shredded={})",
            res.file.filename, res.file.plain_size_bytes, res.source_shredded
        ),
    );
    Ok(res)
}

#[tauri::command]
pub async fn files_preview_text(
    state: State<'_, ManagedState>,
    file_id: String,
) -> IpcResult<String> {
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
    let paths = st.config.paths.clone();
    let session = st.require_session()?;
    let text = preview_vault_file_text(&session.db, &paths, session.dek(), &file_id)?;
    Ok(text.to_string())
}

#[tauri::command]
pub async fn files_export_decrypted(
    state: State<'_, ManagedState>,
    file_id: String,
    dest_path: String,
) -> IpcResult<String> {
    let (db, dek, paths, start_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let paths = st.config.paths.clone();
        let epoch = st.lock_epoch;
        let session = st.require_session()?;
        (
            session.db.clone(),
            zeroize::Zeroizing::new(*session.dek()),
            paths,
            epoch,
        )
    };
    let dest = PathBuf::from(dest_path.trim());
    let db_job = db.clone();
    let dek_job = dek.clone();
    // Run bounded file chunk decryption & write off `state.0.write()` (`BUG-043`).
    let name = tokio::task::spawn_blocking(move || {
        export_vault_file_decrypted(&db_job, &paths, &dek_job, &file_id, &dest)
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("file export task failed: {e}")))??;
    {
        let st = state.0.read().await;
        if st.lock_epoch != start_epoch {
            return Err(IpcError::vault_locked());
        }
    }
    let _ = append_sealed_audit_event(
        &db,
        &dek,
        "FILE_LOCKER_EXPORT",
        "warn",
        &format!("Exported decrypted vault file '{name}'"),
    );
    Ok(name)
}

#[tauri::command]
pub async fn files_delete(
    app: AppHandle,
    state: State<'_, ManagedState>,
    file_id: String,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let paths = st.config.paths.clone();
    let deleted = {
        let session = st.require_session()?;
        let deleted = delete_vault_file(&session.db, &paths, &file_id)?;
        if deleted {
            let _ = append_sealed_audit_event(
                &session.db,
                session.dek(),
                "FILE_LOCKER_DELETE",
                "warn",
                &format!("Deleted locked vault file '{file_id}'"),
            );
        }
        deleted
    };
    if deleted {
        st.sync_ssh_agent_from_session(Some(&app)).await;
    }
    Ok(deleted)
}

#[tauri::command]
pub async fn files_set_ssh_policy(
    app: AppHandle,
    state: State<'_, ManagedState>,
    file_id: String,
    ssh_enabled: bool,
    ssh_require_confirm: bool,
) -> IpcResult<VaultFileSummary> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let paths = st.config.paths.clone();
    let updated_summary = {
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "DURESS_BLOCKED",
                "SSH Agent key policies cannot be modified in Duress mode.",
            ));
        }

        if ssh_enabled {
            let (_name, plaintext) = decrypt_vault_file_bytes_in_memory(
                &session.db,
                &paths,
                session.dek(),
                &file_id,
            )?;
            let inspected = inspect_ssh_private_key(&plaintext)?;
            let found = session.db.update_vault_file_ssh_policy(
                &file_id,
                true,
                ssh_require_confirm,
                Some(&inspected.fingerprint_sha256),
                Some(&inspected.public_key_openssh),
            )?;
            if !found {
                return Err(IpcError::new("NOT_FOUND", "Vault file entry not found."));
            }
        } else {
            let found = session.db.update_vault_file_ssh_policy(
                &file_id,
                false,
                false,
                None,
                None,
            )?;
            if !found {
                return Err(IpcError::new("NOT_FOUND", "Vault file entry not found."));
            }
        }

        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SSH_AGENT_KEY_UPDATED",
            "info",
            &format!(
                "Updated SSH agent policy for vault file '{file_id}' (enabled={ssh_enabled}, confirm={ssh_require_confirm})"
            ),
        );

        list_vault_files(&session.db, session.dek())?
            .into_iter()
            .find(|item| item.id == file_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Vault file entry not found."))?
    };

    st.sync_ssh_agent_from_session(Some(&app)).await;
    Ok(updated_summary)
}

#[tauri::command]
pub async fn ssh_agent_status(state: State<'_, ManagedState>) -> IpcResult<SshAgentStatus> {
    let st = state.0.read().await;
    let _ = st.require_session()?;
    Ok(st.ssh_agent_status_view().await)
}

#[tauri::command]
pub async fn ssh_agent_set_config(
    app: AppHandle,
    state: State<'_, ManagedState>,
    enabled: bool,
    pipe_mode: SshPipeMode,
) -> IpcResult<SshAgentStatus> {
    let mut st = state.0.write().await;
    st.touch_activity();
    {
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "DURESS_BLOCKED",
                "Encrypted SSH Agent cannot be enabled in Duress mode.",
            ));
        }
        session
            .db
            .save_setting(SETTING_SSH_AGENT_ENABLED, &enabled)?;
        session
            .db
            .save_setting(SETTING_SSH_AGENT_PIPE_MODE, &pipe_mode.as_setting_str())?;
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SSH_AGENT_CONFIG_UPDATED",
            "info",
            &format!(
                "SSH agent config updated (enabled={enabled}, pipe_mode={})",
                pipe_mode.as_setting_str()
            ),
        );
    }
    st.sync_ssh_agent_from_session(Some(&app)).await;
    Ok(st.ssh_agent_status_view().await)
}

#[tauri::command]
pub async fn ssh_agent_respond_confirm(
    state: State<'_, ManagedState>,
    request_id: String,
    approved: bool,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let _ = st.require_session()?;
    let tx_opt = st
        .ssh_agent_pending_confirm
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&request_id));
    if let Some(tx) = tx_opt {
        let _ = tx.send(approved);
        Ok(true)
    } else {
        Ok(false)
    }
}
