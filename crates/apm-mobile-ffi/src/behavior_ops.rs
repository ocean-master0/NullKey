//! Wave 5 (`#7`): Mobile continuous touch behavioral guard wrapping `apm_services::behavioral_guard`.
//!
//! Privacy invariant: only anonymous bounded timing & normalized geometry summary stats ever cross
//! FFI — zero typed characters, key codes, URLs, or persisted `(x, y)` coordinates.
//! Duress sessions return neutral mock status and never read or mutate the real baseline.

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_services::behavioral_guard::{
    BehavioralDecision, BehavioralProfile, BehavioralRuntime, BehavioralWindowInput, DeviceClass,
    SETTING_BEHAVIORAL_MODE, SETTING_BEHAVIORAL_PROFILE, SensitiveAction, SensitivityMode,
};
use zeroize::Zeroizing;

use crate::types::{BehaviorDecisionView, BehaviorStatusView, BehaviorWindowInput, MobileError};

fn load_mode(session: &VaultSession) -> SensitivityMode {
    session
        .db
        .get_setting::<String>(SETTING_BEHAVIORAL_MODE)
        .ok()
        .flatten()
        .map(|s| SensitivityMode::parse(&s))
        .unwrap_or(SensitivityMode::Balanced)
}

fn load_profile(session: &VaultSession) -> BehavioralProfile {
    session
        .db
        .get_setting::<String>(SETTING_BEHAVIORAL_PROFILE)
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
        .and_then(|enc| BehavioralProfile::open_encrypted(&enc, session.dek()).ok())
        .unwrap_or_default()
}

fn save_profile(session: &VaultSession, rt: &BehavioralRuntime) -> Result<(), MobileError> {
    let sealed = rt.profile.seal_encrypted(session.dek())?;
    session
        .db
        .save_setting(SETTING_BEHAVIORAL_PROFILE, &sealed)?;
    Ok(())
}

pub fn init_runtime(session: &VaultSession) -> BehavioralRuntime {
    let mode = load_mode(session);
    let profile = if session.is_duress {
        BehavioralProfile::default()
    } else {
        load_profile(session)
    };
    BehavioralRuntime::new(mode, profile, None)
}

fn map_status(rt: &BehavioralRuntime) -> BehaviorStatusView {
    let s = rt.status();
    BehaviorStatusView {
        mode: s.mode,
        calibrated: s.calibrated,
        active_windows: s.active_windows,
        target_windows: s.target_windows,
        sessions_count: s.sessions_count,
        target_sessions: s.target_sessions,
        trust_score: s.trust_score,
        cusum_score: s.cusum_score,
        stepup_active: s.stepup_active,
        stepup_remaining_secs: s.stepup_remaining_secs,
        status_label: s.status_label,
    }
}

pub fn get_status(session: &VaultSession, rt: &BehavioralRuntime) -> BehaviorStatusView {
    if session.is_duress {
        return BehaviorStatusView {
            mode: "balanced".into(),
            calibrated: false,
            active_windows: 0,
            target_windows: 30,
            sessions_count: 1,
            target_sessions: 10,
            trust_score: 100.0,
            cusum_score: 0.0,
            stepup_active: false,
            stepup_remaining_secs: 0,
            status_label: "Calibrating (0/30 windows)".into(),
        };
    }
    map_status(rt)
}

pub fn set_mode(
    session: &VaultSession,
    rt: &mut BehavioralRuntime,
    mode_str: &str,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
) -> Result<BehaviorStatusView, MobileError> {
    if session.is_duress {
        return Ok(get_status(session, rt));
    }
    let next = match mode_str.trim().to_ascii_lowercase().as_str() {
        "off" | "disabled" => SensitivityMode::Off,
        "balanced" => SensitivityMode::Balanced,
        "strict" => SensitivityMode::Strict,
        other => {
            return Err(MobileError::InvalidInput {
                msg: format!("unsupported behavioral mode '{other}' (off/balanced/strict)"),
            });
        }
    };
    let rank = |m: SensitivityMode| match m {
        SensitivityMode::Off => 0u8,
        SensitivityMode::Balanced => 1u8,
        SensitivityMode::Strict => 2u8,
    };
    if rank(next) < rank(rt.mode) && !bio_verified {
        let raw = Zeroizing::new(master_password_bytes);
        let pw = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
            msg: "secret bytes must be valid UTF-8".into(),
        })?;
        if !session.verify_master_password(pw)? {
            return Err(MobileError::AuthFailed {
                msg: "current master password is incorrect".into(),
            });
        }
    }
    rt.mode = next;
    session
        .db
        .save_setting(SETTING_BEHAVIORAL_MODE, &next.as_str().to_string())?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "BEHAVIOR_MODE_CHANGED",
        if next == SensitivityMode::Off {
            "warn"
        } else {
            "info"
        },
        &format!("Behavioral guard mode set to '{}'", next.as_str()),
    );
    Ok(map_status(rt))
}

pub fn record_window(
    session: &VaultSession,
    rt: &mut BehavioralRuntime,
    win: BehaviorWindowInput,
) -> Result<BehaviorDecisionView, MobileError> {
    if session.is_duress {
        return Ok(BehaviorDecisionView {
            action: "normal".into(),
            trust_score: 100.0,
            reason: String::new(),
        });
    }
    let input = BehavioralWindowInput {
        device_class: DeviceClass::Touchpad,
        pointer_samples: win.pointer_samples,
        key_samples: win.key_samples,
        env_signature: win.env_signature,
        vel_mean: win.vel_mean,
        vel_p90: win.vel_p90,
        accel_p90: win.accel_p90,
        straightness_mean: win.straightness_mean,
        turn_rate_hz: win.turn_rate_hz,
        micro_jitter_ratio: win.micro_jitter_ratio,
        click_hold_mean_ms: win.click_hold_mean_ms,
        click_hold_std_ms: win.click_hold_std_ms,
        pre_click_pause_ms: win.pre_click_pause_ms,
        scroll_cadence_ms: win.scroll_cadence_ms,
        key_dwell_mean_ms: win.key_dwell_mean_ms,
        key_dwell_std_ms: win.key_dwell_std_ms,
        key_flight_mean_ms: win.key_flight_mean_ms,
        key_flight_std_ms: win.key_flight_std_ms,
        jerk_p90: win.jerk_p90,
        curvature_max: win.curvature_max,
        submovement_ratio: win.submovement_ratio,
    };
    let decision = rt.ingest_window(&input);
    let _ = save_profile(session, rt);
    match decision {
        BehavioralDecision::Normal { trust_score, .. } => Ok(BehaviorDecisionView {
            action: "normal".into(),
            trust_score,
            reason: String::new(),
        }),
        BehavioralDecision::StepUpRequired {
            trust_score,
            reason,
        } => {
            let _ = append_sealed_audit_event(
                &session.db,
                session.dek(),
                "BEHAVIOR_STEPUP_REQUIRED",
                "warn",
                &reason,
            );
            Ok(BehaviorDecisionView {
                action: "step_up".into(),
                trust_score,
                reason,
            })
        }
        BehavioralDecision::AnomalyLock {
            trust_score,
            reason,
        } => {
            let _ = append_sealed_audit_event(
                &session.db,
                session.dek(),
                "BEHAVIOR_ANOMALY_LOCK",
                "critical",
                &reason,
            );
            Ok(BehaviorDecisionView {
                action: "lock".into(),
                trust_score,
                reason,
            })
        }
    }
}

pub fn record_secret_access(session: &VaultSession, rt: &mut BehavioralRuntime, item_id: i64) {
    if session.is_duress {
        return;
    }
    rt.record_sensitive_action(SensitiveAction::SecretRevealOrCopy { item_id });
}

pub fn resolve_stepup(
    session: &VaultSession,
    rt: &mut BehavioralRuntime,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
) -> Result<BehaviorStatusView, MobileError> {
    if session.is_duress {
        return Ok(get_status(session, rt));
    }
    if !bio_verified {
        let raw = Zeroizing::new(master_password_bytes);
        let pw = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
            msg: "secret bytes must be valid UTF-8".into(),
        })?;
        if !session.verify_master_password(pw)? {
            return Err(MobileError::AuthFailed {
                msg: "current master password is incorrect".into(),
            });
        }
    }
    rt.verify_stepup_success(None);
    let _ = save_profile(session, rt);
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "BEHAVIOR_STEPUP_CLEARED",
        "info",
        "User verified identity after behavioral step-up alert",
    );
    Ok(map_status(rt))
}

pub fn reset_profile(
    session: &VaultSession,
    rt: &mut BehavioralRuntime,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
) -> Result<BehaviorStatusView, MobileError> {
    if session.is_duress {
        return Ok(get_status(session, rt));
    }
    if !bio_verified {
        let raw = Zeroizing::new(master_password_bytes);
        let pw = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
            msg: "secret bytes must be valid UTF-8".into(),
        })?;
        if !session.verify_master_password(pw)? {
            return Err(MobileError::AuthFailed {
                msg: "current master password is incorrect".into(),
            });
        }
    }
    rt.reset_profile();
    let _ = save_profile(session, rt);
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "BEHAVIOR_PROFILE_RESET",
        "info",
        "Behavioral baseline reset by user",
    );
    Ok(map_status(rt))
}
