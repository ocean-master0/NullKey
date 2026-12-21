use apm_core::audit_log::{
    append_sealed_audit_event, append_unsealed_audit_event, seal_pending_and_verify,
};
use apm_core::db::Database;
use apm_core::hardware_unlock::{
    HardwareSlotKind, HardwareSlotSummary, enroll_hardware_slot_with_id, generate_slot_id,
    list_hardware_slots, revoke_hardware_slot, unlock_session_with_hardware_provider,
};
use apm_crypto::memlock::random_bytes;
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::twofa::TwoFactorService;
use serde::Serialize;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::commands::auth::UnlockResponse;
use crate::error::{IpcError, IpcResult};
use crate::platform;
use crate::state::{ManagedState, PendingTotpSession};

#[derive(Debug, Clone, Serialize)]
pub struct HardwareAvailabilityView {
    pub windows_hello: bool,
    pub fido2: bool,
}

#[tauri::command]
pub async fn hw_availability() -> IpcResult<HardwareAvailabilityView> {
    let (windows_hello, fido2) = tokio::task::spawn_blocking(platform::hardware_availability)
        .await
        .unwrap_or((false, false));
    Ok(HardwareAvailabilityView {
        windows_hello,
        fido2,
    })
}

/// Safe public summaries of enabled real-vault hardware unlock slots rendered on the Lock Screen.
#[tauri::command]
pub async fn hw_login_slots(state: State<'_, ManagedState>) -> IpcResult<Vec<HardwareSlotSummary>> {
    let st = state.0.read().await;
    if st.session.as_ref().is_some_and(|s| s.is_duress) {
        return Ok(Vec::new());
    }
    if !st.config.paths.db_path().exists() {
        return Ok(Vec::new());
    }
    let db = Database::open(st.config.paths.db_path())?;
    let slots = list_hardware_slots(&db)?
        .into_iter()
        .filter(|s| s.enabled)
        .collect();
    Ok(slots)
}

#[tauri::command]
pub async fn hw_slots_list(state: State<'_, ManagedState>) -> IpcResult<Vec<HardwareSlotSummary>> {
    let st = state.0.read().await;
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(Vec::new());
    }
    Ok(list_hardware_slots(&session.db)?)
}

#[tauri::command]
pub async fn hw_enroll_slot(
    app: AppHandle,
    state: State<'_, ManagedState>,
    kind: String,
    label: String,
    current_password: String,
    bypass_totp: bool,
) -> IpcResult<HardwareSlotSummary> {
    let cur = Zeroizing::new(current_password);
    let slot_kind = HardwareSlotKind::parse(&kind)?;
    let trimmed_label = label.trim().to_string();
    if trimmed_label.is_empty() || trimmed_label.len() > 80 {
        return Err(IpcError::new(
            "VALIDATION_ERROR",
            "Hardware slot label must be 1..=80 characters.",
        ));
    }

    let (pepper, start_profile, start_lock_epoch) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let session = st.require_session()?;
        if session.is_duress || !session.verify_master_password(&cur)? {
            return Err(IpcError::new(
                "AUTH_ERROR",
                "Current master password is incorrect.",
            ));
        }
        (
            Zeroizing::new(session.pepper().to_vec()),
            st.active_profile_id.clone(),
            st.lock_epoch,
        )
    };

    let slot_id = generate_slot_id();
    let salt = random_bytes::<32>().map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
    let hwnd = platform::window_hwnd_raw(&app);

    let slot_id_clone = slot_id.clone();
    let label_clone = trimmed_label.clone();
    let (cred_id, raw_hw_secret) = tokio::task::spawn_blocking(move || {
        platform::enroll_hardware_credential(
            hwnd,
            slot_kind,
            &label_clone,
            &slot_id_clone,
            &pepper,
            &salt,
        )
    })
    .await
    .map_err(|e| IpcError::new("HW_ERROR", format!("Hardware task error: {e}")))?
    .map_err(|msg| IpcError::new("HW_ERROR", msg))?;

    let mut st = state.0.write().await;
    st.touch_activity();
    if st.active_profile_id != start_profile || st.lock_epoch != start_lock_epoch {
        platform::delete_hardware_os_key(slot_kind, &slot_id);
        return Err(IpcError::vault_locked());
    }
    let session = match st.require_session() {
        Ok(s) if !s.is_duress => s,
        _ => {
            platform::delete_hardware_os_key(slot_kind, &slot_id);
            return Err(IpcError::vault_locked());
        }
    };

    match enroll_hardware_slot_with_id(
        session,
        slot_id.clone(),
        slot_kind,
        &trimmed_label,
        &cred_id,
        &salt,
        &raw_hw_secret,
        bypass_totp,
    ) {
        Ok(summary) => Ok(summary),
        Err(e) => {
            platform::delete_hardware_os_key(slot_kind, &slot_id);
            Err(IpcError::from(e))
        }
    }
}

#[tauri::command]
pub async fn hw_revoke_slot(
    state: State<'_, ManagedState>,
    slot_id: String,
    current_password: String,
) -> IpcResult<bool> {
    let cur = Zeroizing::new(current_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
    let session = st.require_session()?;
    let removed = revoke_hardware_slot(session, &cur, &slot_id)?;
    if let Some(rec) = removed {
        platform::delete_hardware_os_key(rec.slot_kind, &rec.id);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
pub async fn hw_unlock(
    app: AppHandle,
    state: State<'_, ManagedState>,
    slot_id: String,
) -> IpcResult<UnlockResponse> {
    let (cfg, start_profile) = {
        let mut st = state.0.write().await;
        st.active_tracker_mut()
            .check_ready()
            .map_err(IpcError::from)?;
        (st.config.clone(), st.active_profile_id.clone())
    };

    let hwnd = platform::window_hwnd_raw(&app);
    let slot_id_clone = slot_id.clone();
    let cfg_for_task = cfg.clone();

    let unlock_res = tokio::task::spawn_blocking(move || {
        let provider = platform::OsHardwareKeyProvider { hwnd };
        unlock_session_with_hardware_provider(&cfg_for_task, &slot_id_clone, &provider)
    })
    .await
    .map_err(|e| IpcError::new("HW_ERROR", format!("Hardware task error: {e}")))?;

    let mut st = state.0.write().await;
    if st.active_profile_id != start_profile {
        return Err(IpcError::new(
            "AUTH_ERROR",
            "Active profile changed during hardware prompt.",
        ));
    }
    st.active_tracker_mut()
        .check_ready()
        .map_err(IpcError::from)?;
    let (session, bypass_totp, slot_meta) = match unlock_res {
        Ok(tup) => {
            st.active_tracker_mut().reset();
            tup
        }
        Err(err) => {
            if cfg.paths.db_path().exists()
                && let Ok(db) = Database::open(cfg.paths.db_path())
            {
                let _ = append_unsealed_audit_event(
                    &db,
                    "HW_UNLOCK_FAILED",
                    "warn",
                    &format!("Hardware unlock failed or canceled ({err})"),
                );
            }
            return Err(IpcError::from(err));
        }
    };

    let fp = session.pq_fingerprint();
    let mut twofa = TwoFactorService::new();
    let status = twofa.load(&session.db, session.dek())?;

    if status.enabled && !bypass_totp {
        let _ = st.active_totp_tracker_mut();
        st.pending_totp = Some(PendingTotpSession {
            session,
            twofa,
            unlock_cadence: None,
        });
        st.session = None;
        st.touch_activity();
        return Ok(UnlockResponse {
            status: "totp_required".into(),
            migrated_from_v1: false,
            quarantined_count: 0,
            pq_fingerprint: None,
        });
    }

    let _ = seal_pending_and_verify(&session.db, session.dek());
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "AUTH_SUCCESS",
        "info",
        &format!(
            "Vault unlocked via {} ('{}')",
            slot_meta.slot_kind.as_str(),
            slot_meta.label
        ),
    );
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
