use std::path::PathBuf;

use apm_core::audit_log::seal_pending_and_verify;
use apm_core::db::Database;
use apm_services::shamir_recovery::{
    GeneratedRecoveryKitResult, RecoverySlotStatusView, generate_shamir_recovery_kit,
    get_recovery_slot_status, recover_vault_with_shares, revoke_shamir_recovery_kit,
    vault_has_recovery_slot,
};
use apm_services::twofa::TwoFactorService;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::commands::auth::UnlockResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[tauri::command]
pub async fn recovery_has_slot(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let st = state.0.read().await;
    if st.session.as_ref().is_some_and(|s| s.is_duress) {
        return Ok(false);
    }
    Ok(vault_has_recovery_slot(&st.config))
}

#[tauri::command]
pub async fn recovery_status(state: State<'_, ManagedState>) -> IpcResult<RecoverySlotStatusView> {
    let st = state.0.read().await;
    let session = st.require_session()?;
    Ok(get_recovery_slot_status(session)?)
}

#[tauri::command]
pub async fn recovery_generate_kit(
    state: State<'_, ManagedState>,
    current_password: String,
    threshold: u8,
    total_shares: u8,
    pdf_path: Option<String>,
) -> IpcResult<GeneratedRecoveryKitResult> {
    let cur = Zeroizing::new(current_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let pdf_buf = pdf_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    Ok(generate_shamir_recovery_kit(
        session,
        &cur,
        threshold,
        total_shares,
        pdf_buf.as_deref(),
    )?)
}

#[tauri::command]
pub async fn recovery_revoke_kit(
    state: State<'_, ManagedState>,
    current_password: String,
) -> IpcResult<bool> {
    let cur = Zeroizing::new(current_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    Ok(revoke_shamir_recovery_kit(session, &cur)?)
}

#[tauri::command]
pub async fn recovery_unlock_with_shares(
    app: AppHandle,
    state: State<'_, ManagedState>,
    shares: Vec<String>,
    new_master_password: String,
) -> IpcResult<UnlockResponse> {
    let new_pw = Zeroizing::new(new_master_password);
    let (cfg, start_epoch, start_profile) = {
        let mut st = state.0.write().await;
        st.active_tracker_mut().check_ready()?;
        (
            st.config.clone(),
            st.lock_epoch,
            st.active_profile_id.clone(),
        )
    };
    let shares_owned = shares.clone();
    // Run blocking Shamir + Argon2id KDF off `state.0.write()` (`BUG-043`).
    let rec_res = tokio::task::spawn_blocking(move || {
        recover_vault_with_shares(&cfg, &shares_owned, &new_pw)
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("recovery task failed: {e}")))?;

    let mut st = state.0.write().await;
    if st.lock_epoch != start_epoch || st.active_profile_id != start_profile {
        return Err(IpcError::vault_locked());
    }
    let session = match rec_res {
        Ok(s) => {
            st.active_tracker_mut().reset();
            s
        }
        Err(e) => {
            let db_path = st.config.paths.db_path();
            if db_path.is_file()
                && let Ok(db) = Database::open(db_path)
            {
                let _ = apm_core::audit_log::append_unsealed_audit_event(
                    &db,
                    "RECOVERY_UNLOCK_FAILED",
                    "critical",
                    "Failed Shamir recovery unlock attempt",
                );
            }
            let _ = st.active_tracker_mut().record_failure();
            return Err(IpcError::from(e));
        }
    };

    let fp = session.pq_fingerprint();
    let _ = seal_pending_and_verify(&session.db, session.dek());

    let mut twofa = TwoFactorService::new();
    let _ = twofa.load(&session.db, session.dek());

    st.twofa = twofa;
    st.session = Some(session);
    st.pending_totp = None;
    st.mark_active_unlocked();
    st.init_behavioral_from_session(None);
    st.sync_ssh_agent_from_session(Some(&app)).await;
    crate::commands::quantum_safe::restore_safe_monitors_for_session(&st);
    st.touch_activity();
    drop(st);
    crate::tray::refresh_tray_visuals(&state.0, &app).await;

    Ok(UnlockResponse {
        status: "unlocked".into(),
        migrated_from_v1: false,
        quarantined_count: 0,
        pq_fingerprint: Some(fp),
    })
}
