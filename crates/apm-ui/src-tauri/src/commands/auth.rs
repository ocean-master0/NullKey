use apm_core::VaultError;
use apm_core::audit_log::{
    append_sealed_audit_event, append_unsealed_audit_event, seal_pending_and_verify,
};
use apm_core::auth::VaultSession;
use apm_core::db::Database;
use apm_services::behavioral_guard::KeystrokeCadenceSummary;
use apm_services::twofa::TwoFactorService;
use serde::Serialize;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::state::{ManagedState, PendingTotpSession, lock_vault_and_wipe};

#[derive(Debug, Clone, Serialize)]
pub struct AuthStatusResponse {
    pub initialized: bool,
    pub locked: bool,
    pub twofa_required: bool,
    pub twofa_enabled: bool,
    pub needs_v1_migration: bool,
    pub theme: String,
    pub auto_lock_minutes: u64,
    pub pq_fingerprint: Option<String>,
    pub migrated_from_v1: bool,
    pub quarantined_count: usize,
    pub has_hardware_unlock: bool,
    pub has_shamir_recovery: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnlockResponse {
    pub status: String,
    pub migrated_from_v1: bool,
    pub quarantined_count: usize,
    pub pq_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateVaultResponse {
    pub unlocked: bool,
    pub pq_fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyTotpResponse {
    pub unlocked: bool,
    pub pq_fingerprint: String,
}

#[tauri::command]
pub async fn auth_status(state: State<'_, ManagedState>) -> IpcResult<AuthStatusResponse> {
    let st = state.0.read().await;
    let db_exists = st.config.paths.db_path().exists();
    let (initialized, needs_v1, has_hw, has_shamir) = if let Some(ref sess) = st.session {
        let hw = if sess.is_duress {
            false
        } else {
            apm_core::hardware_unlock::has_enabled_hardware_slots(&sess.db).unwrap_or(false)
        };
        let shamir =
            !sess.is_duress && apm_services::shamir_recovery::vault_has_recovery_slot(&st.config);
        (true, false, hw, shamir)
    } else if db_exists {
        let db = Database::open(st.config.paths.db_path())?;
        let has_auth = db.has_master_auth()?;
        let v1 = has_auth && (db.schema_version()? < 2 || db.get_vault_keys()?.is_none());
        let hw = has_auth
            && !v1
            && apm_core::hardware_unlock::has_enabled_hardware_slots(&db).unwrap_or(false);
        let shamir =
            has_auth && !v1 && apm_services::shamir_recovery::vault_has_recovery_slot(&st.config);
        (has_auth, v1, hw, shamir)
    } else {
        (false, false, false, false)
    };

    Ok(AuthStatusResponse {
        initialized,
        locked: st.session.is_none(),
        twofa_required: st.pending_totp.is_some(),
        twofa_enabled: st.twofa.is_enabled()
            || st
                .pending_totp
                .as_ref()
                .is_some_and(|p| p.twofa.is_enabled()),
        needs_v1_migration: needs_v1,
        theme: st.theme.clone(),
        auto_lock_minutes: st.auto_lock_minutes,
        pq_fingerprint: st.session.as_ref().map(|s| s.pq_fingerprint()),
        migrated_from_v1: st.session.as_ref().is_some_and(|s| s.migrated_from_v1),
        quarantined_count: st.session.as_ref().map_or(0, |s| s.quarantined_count),
        has_hardware_unlock: has_hw,
        has_shamir_recovery: has_shamir,
    })
}

#[tauri::command]
pub async fn auth_create_vault(
    app: AppHandle,
    state: State<'_, ManagedState>,
    master_password: String,
) -> IpcResult<CreateVaultResponse> {
    let secret = Zeroizing::new(master_password);
    let (cfg, start_epoch, start_profile) = {
        let st = state.0.read().await;
        (
            st.config.clone(),
            st.lock_epoch,
            st.active_profile_id.clone(),
        )
    };
    let session = tokio::task::spawn_blocking(move || VaultSession::create_new(&cfg, &secret))
        .await
        .map_err(|e| IpcError::new("INTERNAL", format!("vault init task failed: {e}")))??;
    let fp = {
        let mut st = state.0.write().await;
        if st.lock_epoch != start_epoch || st.active_profile_id != start_profile {
            return Err(IpcError::vault_locked());
        }
        let fp = session.pq_fingerprint();
        let _ = st.twofa.load(&session.db, session.dek());
        st.active_tracker_mut().reset();
        st.session = Some(session);
        st.mark_active_unlocked();
        st.init_behavioral_from_session(None);
        st.touch_activity();
        fp
    };
    crate::tray::refresh_tray_visuals(&state.0, &app).await;
    Ok(CreateVaultResponse {
        unlocked: true,
        pq_fingerprint: fp,
    })
}

#[tauri::command]
pub async fn auth_unlock(
    app: AppHandle,
    state: State<'_, ManagedState>,
    master_password: String,
    unlock_cadence: Option<KeystrokeCadenceSummary>,
) -> IpcResult<UnlockResponse> {
    let secret = Zeroizing::new(master_password);
    let (cfg, start_epoch, start_profile) = {
        let mut st = state.0.write().await;
        st.active_tracker_mut()
            .check_ready()
            .map_err(IpcError::from)?;
        (
            st.config.clone(),
            st.lock_epoch,
            st.active_profile_id.clone(),
        )
    };

    // Run blocking Argon2id KDF & optional V1 migration off `state.0.write()` (`BUG-043`).
    let unlock_res = tokio::task::spawn_blocking(move || VaultSession::unlock(&cfg, &secret))
        .await
        .map_err(|e| IpcError::new("INTERNAL", format!("vault unlock task failed: {e}")))?;

    let mut st = state.0.write().await;
    if st.lock_epoch != start_epoch || st.active_profile_id != start_profile {
        return Err(IpcError::vault_locked());
    }
    let session = match unlock_res {
        Ok(s) => {
            st.active_tracker_mut().reset();
            s
        }
        Err(_) => {
            let err = st.active_tracker_mut().record_failure();
            if st.config.paths.db_path().exists()
                && let Ok(db) = Database::open(st.config.paths.db_path())
            {
                let (sev, msg) = match &err {
                    VaultError::LockedOut => ("critical", "Master Password attempts locked out"),
                    VaultError::MasterPasswordInvalid {
                        attempts_remaining, ..
                    } => (
                        if *attempts_remaining <= 2 {
                            "critical"
                        } else {
                            "warn"
                        },
                        "Incorrect Master Password unlock attempt",
                    ),
                    _ => ("warn", "Failed unlock attempt"),
                };
                let _ = append_unsealed_audit_event(&db, "AUTH_FAILED", sev, msg);
            }
            return Err(IpcError::from(err));
        }
    };

    let migrated = session.migrated_from_v1;
    let quarantined = session.quarantined_count;
    let fp = session.pq_fingerprint();

    let mut twofa = TwoFactorService::new();
    let status = twofa.load(&session.db, session.dek())?;

    if status.enabled {
        let _ = st.active_totp_tracker_mut();
        st.pending_totp = Some(PendingTotpSession {
            session,
            twofa,
            unlock_cadence,
        });
        st.session = None;
        st.touch_activity();
        return Ok(UnlockResponse {
            status: "totp_required".into(),
            migrated_from_v1: migrated,
            quarantined_count: quarantined,
            pq_fingerprint: None,
        });
    }

    let _ = seal_pending_and_verify(&session.db, session.dek());
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "AUTH_SUCCESS",
        "info",
        "Vault unlocked",
    );
    st.twofa = twofa;
    st.session = Some(session);
    st.pending_totp = None;
    st.mark_active_unlocked();
    st.init_behavioral_from_session(unlock_cadence.as_ref());
    st.sync_ssh_agent_from_session(Some(&app)).await;
    crate::commands::quantum_safe::restore_safe_monitors_for_session(&st);
    st.touch_activity();
    drop(st);
    crate::tray::refresh_tray_visuals(&state.0, &app).await;

    Ok(UnlockResponse {
        status: "unlocked".into(),
        migrated_from_v1: migrated,
        quarantined_count: quarantined,
        pq_fingerprint: Some(fp),
    })
}

#[tauri::command]
pub async fn auth_verify_totp(
    app: AppHandle,
    state: State<'_, ManagedState>,
    code: String,
) -> IpcResult<VerifyTotpResponse> {
    let mut st = state.0.write().await;
    let Some(pending) = st.pending_totp.take() else {
        return Err(IpcError::new(
            "AUTH_ERROR",
            "No pending 2FA challenge active.",
        ));
    };

    if let Err(err) = st.active_totp_tracker_mut().ensure_allowed() {
        st.pending_totp = Some(pending);
        return Err(IpcError::from(err));
    }

    match pending.twofa.verify_login_code(&code) {
        Ok(true) => {
            let fp = pending.session.pq_fingerprint();
            let _ = seal_pending_and_verify(&pending.session.db, pending.session.dek());
            let _ = append_sealed_audit_event(
                &pending.session.db,
                pending.session.dek(),
                "AUTH_SUCCESS",
                "info",
                "Vault unlocked (2FA verified)",
            );
            st.reset_active_totp_tracker();
            st.twofa = pending.twofa;
            st.session = Some(pending.session);
            st.mark_active_unlocked();
            st.init_behavioral_from_session(pending.unlock_cadence.as_ref());
            st.sync_ssh_agent_from_session(Some(&app)).await;
            crate::commands::quantum_safe::restore_safe_monitors_for_session(&st);
            st.touch_activity();
            drop(st);
            crate::tray::refresh_tray_visuals(&state.0, &app).await;
            Ok(VerifyTotpResponse {
                unlocked: true,
                pq_fingerprint: fp,
            })
        }
        Ok(false) => {
            let _ = append_unsealed_audit_event(
                &pending.session.db,
                "TOTP_FAILED",
                "critical",
                "Invalid 2FA verification code during login",
            );
            let err = st.active_totp_tracker_mut().record_failure();
            st.pending_totp = Some(pending);
            Err(IpcError::from(err))
        }
        Err(e) => {
            st.pending_totp = Some(pending);
            Err(IpcError::from(e))
        }
    }
}

#[tauri::command]
pub async fn auth_lock(app: AppHandle, state: State<'_, ManagedState>) -> IpcResult<bool> {
    lock_vault_and_wipe(&state.0, Some(&app), "manual").await;
    Ok(true)
}

#[tauri::command]
pub async fn auth_touch_activity(state: State<'_, ManagedState>) -> IpcResult<()> {
    let mut st = state.0.write().await;
    st.touch_activity();
    Ok(())
}
