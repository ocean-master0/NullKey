use apm_core::hardware_unlock::{
    HardwareSlotKind, HardwareSlotSummary, list_hardware_slots,
    unlock_session_with_hardware_provider,
};
use apm_crypto::memlock::constant_time_eq;
use apm_services::behavioral_guard::{
    BehavioralDecision, BehavioralStatusView, BehavioralWindowInput, SETTING_BEHAVIORAL_MODE,
    SensitivityMode,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::platform;
use crate::state::{ManagedState, lock_vault_and_wipe};

#[derive(Debug, Clone, Serialize)]
pub struct BehavioralStepUpEvent {
    pub trust_score: f64,
    pub reason: String,
    pub remaining_seconds: u64,
}

#[tauri::command]
pub async fn behavioral_status(state: State<'_, ManagedState>) -> IpcResult<BehavioralStatusView> {
    let st = state.0.read().await;
    let _ = st.require_session_allowing_stepup()?;
    let rt = st.behavioral.as_ref().ok_or_else(IpcError::vault_locked)?;
    Ok(rt.status())
}

#[tauri::command]
pub async fn behavioral_ingest_window(
    app: AppHandle,
    state: State<'_, ManagedState>,
    window: BehavioralWindowInput,
) -> IpcResult<BehavioralDecision> {
    let (decision, should_persist) = {
        let mut st = state.0.write().await;
        let _ = st.require_session()?;
        let Some(rt) = st.behavioral.as_mut() else {
            return Err(IpcError::vault_locked());
        };
        let decision = rt.ingest_window(&window);
        let active_windows = rt
            .profile
            .devices
            .get(&rt.active_device)
            .map_or(0, |d| d.active_windows);
        let should_persist = active_windows > 0 && active_windows % 5 == 0;
        if should_persist {
            st.persist_behavioral_profile();
        }
        (decision, should_persist)
    };
    let _ = should_persist;

    match &decision {
        BehavioralDecision::StepUpRequired {
            trust_score,
            reason,
        } => {
            let _ = app.emit(
                "behavioral-stepup-required",
                BehavioralStepUpEvent {
                    trust_score: *trust_score,
                    reason: reason.clone(),
                    remaining_seconds: 15,
                },
            );
        }
        BehavioralDecision::AnomalyLock { .. } => {
            lock_vault_and_wipe(&state.0, Some(&app), "behavioral_anomaly").await;
        }
        BehavioralDecision::Normal { .. } => {}
    }

    Ok(decision)
}

#[tauri::command]
pub async fn behavioral_verify_stepup(
    app: AppHandle,
    state: State<'_, ManagedState>,
    credential: String,
    recent_window: Option<BehavioralWindowInput>,
    update_baseline: Option<bool>,
) -> IpcResult<BehavioralStatusView> {
    let secret = Zeroizing::new(credential);
    let absorb = update_baseline.unwrap_or(false);
    let mut should_lock = false;

    let res = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let valid = {
            let session = st.require_session_allowing_stepup()?;
            let master_ok = session.verify_master_password(&secret)?;
            if master_ok {
                true
            } else if st.twofa.is_enabled()
                && secret.trim().len() == 6
                && secret.trim().chars().all(|c| c.is_ascii_digit())
            {
                st.twofa.verify_login_code(secret.trim()).unwrap_or(false)
            } else {
                false
            }
        };

        if valid {
            st.behavioral_stepup_failures = 0;
            if let Some(rt) = st.behavioral.as_mut() {
                let win_ref = if absorb { recent_window.as_ref() } else { None };
                rt.verify_stepup_success(win_ref);
            }
            st.persist_behavioral_profile();
            st.behavioral
                .as_ref()
                .map(|r| r.status())
                .ok_or_else(IpcError::vault_locked)
        } else {
            st.behavioral_stepup_failures += 1;
            if st.behavioral_stepup_failures >= 3 {
                should_lock = true;
            }
            let remaining = 3u32.saturating_sub(st.behavioral_stepup_failures);
            Err(IpcError::new(
                "STEPUP_INVALID",
                if should_lock {
                    "Too many failed verification attempts. Locking vault.".into()
                } else {
                    format!("Verification failed. {remaining} attempt(s) left before lock.")
                },
            ))
        }
    };

    if should_lock {
        lock_vault_and_wipe(&state.0, Some(&app), "behavioral_stepup_failed").await;
    } else if res.is_ok() {
        let _ = app.emit("behavioral-stepup-cleared", ());
    }

    res
}

#[tauri::command]
pub async fn behavioral_stepup_hw_slots(
    state: State<'_, ManagedState>,
) -> IpcResult<Vec<HardwareSlotSummary>> {
    let st = state.0.read().await;
    let session = st.require_session_allowing_stepup()?;
    if session.is_duress {
        return Ok(Vec::new());
    }
    let slots = list_hardware_slots(&session.db)?;
    Ok(slots
        .into_iter()
        .filter(|s| s.enabled && s.slot_kind == HardwareSlotKind::WindowsHello)
        .collect())
}

#[tauri::command]
pub async fn behavioral_verify_stepup_hardware(
    app: AppHandle,
    state: State<'_, ManagedState>,
    slot_id: String,
    recent_window: Option<BehavioralWindowInput>,
    update_baseline: Option<bool>,
) -> IpcResult<BehavioralStatusView> {
    let absorb = update_baseline.unwrap_or(false);
    let (cfg, start_profile) = {
        let st = state.0.read().await;
        let session = st.require_session_allowing_stepup()?;
        if session.is_duress {
            return Err(IpcError::new(
                "STEPUP_INVALID",
                "Hardware step-up verification is unavailable in this session.",
            ));
        }
        (st.config.clone(), st.active_profile_id.clone())
    };

    let hwnd = platform::window_hwnd_raw(&app);
    let cfg_clone = cfg.clone();
    let slot_clone = slot_id.clone();

    let hw_res = tokio::task::spawn_blocking(move || {
        let provider = platform::OsHardwareKeyProvider { hwnd };
        unlock_session_with_hardware_provider(&cfg_clone, &slot_clone, &provider)
    })
    .await
    .map_err(|e| IpcError::new("HW_ERROR", format!("Hardware step-up task error: {e}")))?;

    let mut should_lock = false;
    let res = {
        let mut st = state.0.write().await;
        st.touch_activity();
        if st.active_profile_id != start_profile {
            return Err(IpcError::new(
                "AUTH_ERROR",
                "Active profile changed during hardware verification.",
            ));
        }
        let valid = match hw_res {
            Ok((hw_session, _, slot_meta)) => {
                let matched = st.session.as_ref().is_some_and(|active| {
                    !active.is_duress
                        && slot_meta.enabled
                        && constant_time_eq(hw_session.dek(), active.dek())
                });
                drop(hw_session);
                matched
            }
            Err(_) => false,
        };

        if valid {
            st.behavioral_stepup_failures = 0;
            if let Some(rt) = st.behavioral.as_mut() {
                let win_ref = if absorb { recent_window.as_ref() } else { None };
                rt.verify_stepup_success(win_ref);
            }
            st.persist_behavioral_profile();
            st.behavioral
                .as_ref()
                .map(|r| r.status())
                .ok_or_else(IpcError::vault_locked)
        } else {
            st.behavioral_stepup_failures += 1;
            if st.behavioral_stepup_failures >= 3 {
                should_lock = true;
            }
            let remaining = 3u32.saturating_sub(st.behavioral_stepup_failures);
            Err(IpcError::new(
                "STEPUP_INVALID",
                if should_lock {
                    "Too many failed verification attempts. Locking vault.".into()
                } else {
                    format!(
                        "Windows Hello verification failed. {remaining} attempt(s) left before lock."
                    )
                },
            ))
        }
    };

    if should_lock {
        lock_vault_and_wipe(&state.0, Some(&app), "behavioral_stepup_failed").await;
    } else if res.is_ok() {
        let _ = app.emit("behavioral-stepup-cleared", ());
    }

    res
}

#[tauri::command]
pub async fn behavioral_set_mode(
    state: State<'_, ManagedState>,
    mode: String,
) -> IpcResult<BehavioralStatusView> {
    let parsed = SensitivityMode::parse(&mode);
    let mut st = state.0.write().await;
    st.touch_activity();
    if st
        .behavioral
        .as_ref()
        .is_some_and(|r| r.status().stepup_active)
    {
        return Err(IpcError::new(
            "AUTH_ERROR",
            "Complete the active behavioral verification challenge before changing sensitivity mode.",
        ));
    }
    {
        let session = st.require_session()?;
        session
            .db
            .save_setting(SETTING_BEHAVIORAL_MODE, &parsed.as_str())?;
    }
    if let Some(rt) = st.behavioral.as_mut() {
        rt.mode = parsed;
    }
    st.persist_behavioral_profile();
    st.behavioral
        .as_ref()
        .map(|r| r.status())
        .ok_or_else(IpcError::vault_locked)
}

#[tauri::command]
pub async fn behavioral_reset_profile(
    state: State<'_, ManagedState>,
    master_password: String,
) -> IpcResult<BehavioralStatusView> {
    let secret = zeroize::Zeroizing::new(master_password);
    let mut st = state.0.write().await;
    st.touch_activity();
    {
        let session = st.require_session()?;
        if !session.verify_master_password(&secret)? {
            return Err(IpcError::new(
                "AUTH_ERROR",
                "Master Password verification failed.",
            ));
        }
    }
    if st
        .behavioral
        .as_ref()
        .is_some_and(|r| r.status().stepup_active)
    {
        return Err(IpcError::new(
            "AUTH_ERROR",
            "Complete the active behavioral verification challenge before resetting the profile.",
        ));
    }
    st.behavioral_stepup_failures = 0;
    if let Some(rt) = st.behavioral.as_mut() {
        rt.reset_profile();
    }
    st.persist_behavioral_profile();
    st.behavioral
        .as_ref()
        .map(|r| r.status())
        .ok_or_else(IpcError::vault_locked)
}
