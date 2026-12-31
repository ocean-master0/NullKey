//! Pure-Rust Continuous Behavioral Biometrics v2 & Anomaly Auto-Lock Engine (`Doc 14` + `Spec 33`).
//!
//! Privacy invariant: Never records key identities, typed characters, passwords, URLs, or
//! persisted coordinates. Operates strictly on bounded timing/geometry summary statistics
//! and seals persisted profiles under `vault_dek` via `encrypt_v3_field_b64`.
//!
//! v2 upgrades (`Spec 33`):
//! - 17 neuromotor features (`key_flight_std_ms`, `jerk_p90`, `curvature_max`, `submovement_ratio`)
//!   stored via backwards-compatible `#[serde(default)]` `extra_stats` so v1 profiles keep calibration.
//! - Discriminative feature weights (`FEATURE_WEIGHTS`) instead of equal-weight mean Z-scores.
//! - Dual sequential change-point detection: **EWMA Trust** + **Page's CUSUM**.
//! - Calibrated/uncalibrated **Bot & Replay linearity/uniformity detector**.
//! - Capped effective sample size (`N_eff <= 80`) for adaptive drift without losing anti-poisoning.
//! - Display/monitor change grace windows via coarse opaque `env_signature`.
//! - Tighter fast-theft burst escalation (`>= 3` distinct secrets in 45s) and 4-stat unlock cadence.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use serde::{Deserialize, Serialize};

use crate::error::{Result, ServiceError};

const CTX_BEHAVIORAL: &[u8] = b"behavioral_profile";
const AAD_BEHAVIORAL: &[u8] = b"settings:behavioral_profile_v1";

pub const SETTING_BEHAVIORAL_MODE: &str = "security_behavioral_mode";
pub const SETTING_BEHAVIORAL_PROFILE: &str = "security_behavioral_profile_enc";

pub const NUM_LEGACY_FEATURES: usize = 13;
pub const NUM_EXTRA_FEATURES: usize = 4;
pub const NUM_WINDOW_FEATURES: usize = NUM_LEGACY_FEATURES + NUM_EXTRA_FEATURES;

const STEPUP_TIMEOUT_SECS: u64 = 15;
const BURST_WINDOW_SECS: u64 = 45;
const Z_CAP: f64 = 4.5;
const EFFECTIVE_N_CAP: u64 = 80;
const ENV_CHANGE_GRACE_WINDOWS: u8 = 2;

/// Minimum standard deviation floors prevent zero-variance collapse on early homogeneous windows.
const SIGMA_FLOORS: [f64; NUM_WINDOW_FEATURES] = [
    0.08, // 0: vel_mean (screen-diags/sec)
    0.15, // 1: vel_p90
    0.45, // 2: accel_p90
    0.08, // 3: straightness_mean (0..1)
    0.80, // 4: turn_rate_hz
    0.08, // 5: micro_jitter_ratio (0..1)
    18.0, // 6: click_hold_mean_ms
    12.0, // 7: click_hold_std_ms
    35.0, // 8: pre_click_pause_ms
    35.0, // 9: scroll_cadence_ms
    18.0, // 10: key_dwell_mean_ms
    12.0, // 11: key_dwell_std_ms
    40.0, // 12: key_flight_mean_ms
    25.0, // 13: key_flight_std_ms (v2)
    1.50, // 14: jerk_p90 (v2)
    0.06, // 15: curvature_max (v2)
    0.08, // 16: submovement_ratio (v2)
];

/// Research-calibrated discriminative weights (stable neuromotor traits > contextual pauses).
const FEATURE_WEIGHTS: [f64; NUM_WINDOW_FEATURES] = [
    1.1, // 0: vel_mean
    1.3, // 1: vel_p90
    1.1, // 2: accel_p90
    1.2, // 3: straightness_mean
    0.9, // 4: turn_rate_hz
    1.1, // 5: micro_jitter_ratio
    1.2, // 6: click_hold_mean_ms
    0.7, // 7: click_hold_std_ms
    0.5, // 8: pre_click_pause_ms
    0.5, // 9: scroll_cadence_ms
    1.6, // 10: key_dwell_mean_ms
    1.0, // 11: key_dwell_std_ms
    1.5, // 12: key_flight_mean_ms
    1.0, // 13: key_flight_std_ms (v2)
    1.3, // 14: jerk_p90 (v2)
    1.2, // 15: curvature_max (v2)
    1.1, // 16: submovement_ratio (v2)
];

const FEATURE_BOUNDS: [(f64, f64); NUM_WINDOW_FEATURES] = [
    (0.0, 20.0),    // vel_mean
    (0.0, 35.0),    // vel_p90
    (0.0, 250.0),   // accel_p90
    (0.0, 1.0),     // straightness_mean
    (0.0, 60.0),    // turn_rate_hz
    (0.0, 1.0),     // micro_jitter_ratio
    (5.0, 1500.0),  // click_hold_mean_ms
    (0.0, 800.0),   // click_hold_std_ms
    (0.0, 5000.0),  // pre_click_pause_ms
    (5.0, 3000.0),  // scroll_cadence_ms
    (10.0, 1000.0), // key_dwell_mean_ms
    (0.0, 600.0),   // key_dwell_std_ms
    (10.0, 2000.0), // key_flight_mean_ms
    (0.0, 1200.0),  // key_flight_std_ms
    (0.0, 2500.0),  // jerk_p90
    (0.0, 2.0),     // curvature_max
    (0.0, 1.0),     // submovement_ratio
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityMode {
    Off,
    #[default]
    Balanced,
    Strict,
}

impl SensitivityMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" => Self::Off,
            "strict" => Self::Strict,
            _ => Self::Balanced,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Balanced => "balanced",
            Self::Strict => "strict",
        }
    }

    const fn calibration_targets(self) -> (u64, u64) {
        match self {
            Self::Off => (0, 0),
            Self::Balanced => (10, 30), // 10 sessions, 30 active windows
            Self::Strict => (6, 20),    // 6 sessions, 20 active windows
        }
    }

    const fn z_multiplier(self) -> f64 {
        match self {
            Self::Off => 1.0,
            Self::Balanced => 1.0,
            Self::Strict => 0.82,
        }
    }

    const fn ewma_lambda(self) -> f64 {
        match self {
            Self::Off => 0.0,
            Self::Balanced => 0.22,
            Self::Strict => 0.32,
        }
    }

    /// `(reference_k, stepup_threshold_h, decay_slack)` for Page's CUSUM sequential detector.
    const fn cusum_params(self) -> (f64, f64, f64) {
        match self {
            Self::Off => (99.0, 99.0, 0.0),
            Self::Balanced => (1.35, 5.0, 0.15),
            Self::Strict => (1.15, 4.0, 0.10),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    #[default]
    Mouse,
    Touchpad,
    Pen,
}

impl DeviceClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mouse => "mouse",
            Self::Touchpad => "touchpad",
            Self::Pen => "pen",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystrokeCadenceSummary {
    pub dwell_mean_ms: f64,
    pub dwell_std_ms: f64,
    pub flight_mean_ms: f64,
    #[serde(default)]
    pub flight_std_ms: Option<f64>,
}

impl KeystrokeCadenceSummary {
    fn sanitized_array(&self) -> Option<[Option<f64>; 4]> {
        let base = [self.dwell_mean_ms, self.dwell_std_ms, self.flight_mean_ms];
        if base.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let flight_std = self
            .flight_std_ms
            .filter(|v| v.is_finite())
            .map(|v| v.clamp(0.0, 1200.0));
        Some([
            Some(base[0].clamp(10.0, 1000.0)),
            Some(base[1].clamp(0.0, 600.0)),
            Some(base[2].clamp(10.0, 2000.0)),
            flight_std,
        ])
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BehavioralWindowInput {
    #[serde(default)]
    pub device_class: DeviceClass,
    #[serde(default)]
    pub pointer_samples: u32,
    #[serde(default)]
    pub key_samples: u32,
    /// Coarse display/DPR bucket (e.g. `"dpr2:16x9"`) — never contains PII or coordinates.
    #[serde(default)]
    pub env_signature: Option<String>,
    pub vel_mean: Option<f64>,
    pub vel_p90: Option<f64>,
    pub accel_p90: Option<f64>,
    pub straightness_mean: Option<f64>,
    pub turn_rate_hz: Option<f64>,
    pub micro_jitter_ratio: Option<f64>,
    pub click_hold_mean_ms: Option<f64>,
    pub click_hold_std_ms: Option<f64>,
    pub pre_click_pause_ms: Option<f64>,
    pub scroll_cadence_ms: Option<f64>,
    pub key_dwell_mean_ms: Option<f64>,
    pub key_dwell_std_ms: Option<f64>,
    pub key_flight_mean_ms: Option<f64>,
    #[serde(default)]
    pub key_flight_std_ms: Option<f64>,
    #[serde(default)]
    pub jerk_p90: Option<f64>,
    #[serde(default)]
    pub curvature_max: Option<f64>,
    #[serde(default)]
    pub submovement_ratio: Option<f64>,
}

impl BehavioralWindowInput {
    fn to_sanitized_features(&self) -> [Option<f64>; NUM_WINDOW_FEATURES] {
        let raw = [
            self.vel_mean,
            self.vel_p90,
            self.accel_p90,
            self.straightness_mean,
            self.turn_rate_hz,
            self.micro_jitter_ratio,
            self.click_hold_mean_ms,
            self.click_hold_std_ms,
            self.pre_click_pause_ms,
            self.scroll_cadence_ms,
            self.key_dwell_mean_ms,
            self.key_dwell_std_ms,
            self.key_flight_mean_ms,
            self.key_flight_std_ms,
            self.jerk_p90,
            self.curvature_max,
            self.submovement_ratio,
        ];
        let mut out = [None; NUM_WINDOW_FEATURES];
        for i in 0..NUM_WINDOW_FEATURES {
            if let Some(v) = raw[i]
                && v.is_finite()
            {
                let (lo, hi) = FEATURE_BOUNDS[i];
                out[i] = Some(v.clamp(lo, hi));
            }
        }
        out
    }

    fn is_active(&self) -> bool {
        self.pointer_samples >= 6 || self.key_samples >= 4
    }

    /// Detect synthetic/automated linear cursor sweeps or machine-uniform typing cadence.
    fn detect_bot_signal(&self) -> Option<&'static str> {
        if self.pointer_samples >= 12
            && let (Some(straight), Some(jitter), Some(accel)) = (
                self.straightness_mean,
                self.micro_jitter_ratio,
                self.accel_p90,
            )
            && straight.is_finite()
            && jitter.is_finite()
            && accel.is_finite()
            && straight >= 0.992
            && jitter <= 0.01
            && accel <= 0.25
        {
            return Some("Robotic linear pointer movement detected.");
        }

        if self.key_samples >= 6
            && let Some(dwell_std) = self.key_dwell_std_ms
            && dwell_std.is_finite()
            && dwell_std <= 2.5
        {
            return Some("Synthetic uniform keystroke timing detected.");
        }

        None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeatureStat {
    pub count: u64,
    pub mean: f64,
    pub m2: f64,
}

impl FeatureStat {
    /// Capped effective-N Welford update (`N_eff <= 80`) so baselines stay accurate early
    /// while exponentially adapting to genuine long-term habit/hardware drift.
    pub fn update(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        if self.count < EFFECTIVE_N_CAP {
            self.count += 1;
            let delta = value - self.mean;
            self.mean += delta / (self.count as f64);
            let delta2 = value - self.mean;
            self.m2 += delta * delta2;
        } else {
            // Exponential moving mean & variance equivalent to N_eff = EFFECTIVE_N_CAP
            let alpha = 1.0 / (EFFECTIVE_N_CAP as f64);
            let prev_var = (self.m2 / ((self.count - 1).max(1) as f64)).max(0.0);
            let delta = value - self.mean;
            self.mean += alpha * delta;
            let next_var = (1.0 - alpha) * prev_var + alpha * delta * (value - self.mean);
            self.m2 = next_var.max(0.0) * ((self.count - 1).max(1) as f64);
        }
    }

    pub fn stddev(&self, floor: f64) -> f64 {
        if self.count < 2 {
            return floor;
        }
        let variance = (self.m2 / ((self.count - 1) as f64)).max(0.0);
        variance.sqrt().max(floor)
    }

    pub fn z_distance(&self, value: f64, floor: f64) -> f64 {
        if self.count < 3 {
            return 0.0;
        }
        let sigma = self.stddev(floor);
        ((value - self.mean).abs() / sigma).min(Z_CAP)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub active_windows: u64,
    pub sessions_count: u64,
    /// Legacy v1 slots (`0..13`) kept at exact length 13 for seamless deserialization.
    pub stats: [Option<FeatureStat>; NUM_LEGACY_FEATURES],
    /// Extended v2 neuromotor slots (`13..17`), defaulted to `[None; 4]` for v1 profiles.
    #[serde(default)]
    pub extra_stats: [Option<FeatureStat>; NUM_EXTRA_FEATURES],
}

impl DeviceProfile {
    fn stat_ref(&self, idx: usize) -> Option<&FeatureStat> {
        if idx < NUM_LEGACY_FEATURES {
            self.stats[idx].as_ref()
        } else {
            self.extra_stats
                .get(idx - NUM_LEGACY_FEATURES)
                .and_then(|s| s.as_ref())
        }
    }

    fn stat_mut(&mut self, idx: usize) -> &mut FeatureStat {
        if idx < NUM_LEGACY_FEATURES {
            self.stats[idx].get_or_insert_with(FeatureStat::default)
        } else {
            self.extra_stats[idx - NUM_LEGACY_FEATURES].get_or_insert_with(FeatureStat::default)
        }
    }

    fn update_baseline(&mut self, features: &[Option<f64>; NUM_WINDOW_FEATURES]) {
        self.active_windows += 1;
        for (idx, val_opt) in features.iter().enumerate() {
            if let Some(val) = val_opt {
                self.stat_mut(idx).update(*val);
            }
        }
    }

    /// Returns `(match_score_0_100, weighted_z_bar)` across calibrated slots (`count >= 5`).
    fn score_window(
        &self,
        features: &[Option<f64>; NUM_WINDOW_FEATURES],
        z_mult: f64,
    ) -> Option<(f64, f64)> {
        let mut weighted_z_sum = 0.0;
        let mut weight_sum = 0.0;
        let mut k = 0usize;
        for (idx, val_opt) in features.iter().enumerate() {
            if let (Some(val), Some(stat)) = (val_opt, self.stat_ref(idx))
                && stat.count >= 5
            {
                let w = FEATURE_WEIGHTS[idx];
                weighted_z_sum += w * stat.z_distance(*val, SIGMA_FLOORS[idx]);
                weight_sum += w;
                k += 1;
            }
        }
        if k < 2 || weight_sum <= 0.0 {
            return None;
        }
        let z_bar = (weighted_z_sum / weight_sum) / z_mult.max(0.1);
        let match_score = if z_bar <= 1.25 {
            100.0
        } else if z_bar >= 3.50 {
            0.0
        } else {
            100.0 * (1.0 - (z_bar - 1.25) / (3.50 - 1.25))
        };
        Some((match_score.clamp(0.0, 100.0), z_bar))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralProfile {
    pub version: u32,
    pub devices: HashMap<DeviceClass, DeviceProfile>,
    pub unlock_keystroke_stats: [Option<FeatureStat>; 3],
    #[serde(default)]
    pub unlock_flight_std_stat: Option<FeatureStat>,
    pub total_sessions: u64,
}

impl Default for BehavioralProfile {
    fn default() -> Self {
        Self {
            version: 2,
            devices: HashMap::new(),
            unlock_keystroke_stats: [None, None, None],
            unlock_flight_std_stat: None,
            total_sessions: 0,
        }
    }
}

impl BehavioralProfile {
    pub fn seal_encrypted(&self, vault_dek: &[u8; 32]) -> Result<String> {
        let mut copy = self.clone();
        copy.version = 2;
        let json = serde_json::to_string(&copy)
            .map_err(|e| ServiceError::Ai(format!("Failed serializing behavioral profile: {e}")))?;
        encrypt_v3_field_b64(&json, vault_dek, CTX_BEHAVIORAL, AAD_BEHAVIORAL)
            .map_err(ServiceError::from)
    }

    pub fn open_encrypted(b64: &str, vault_dek: &[u8; 32]) -> Result<Self> {
        let pt = decrypt_v3_field_b64(b64, vault_dek, CTX_BEHAVIORAL, AAD_BEHAVIORAL)?;
        let parsed: Self = serde_json::from_str(&pt)
            .map_err(|e| ServiceError::Ai(format!("Corrupt behavioral profile JSON: {e}")))?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SensitiveAction {
    SecretRevealOrCopy { item_id: i64 },
    HighRiskWorkspaceOpen,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BehavioralDecision {
    Normal { trust_score: f64, calibrated: bool },
    StepUpRequired { trust_score: f64, reason: String },
    AnomalyLock { trust_score: f64, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralStatusView {
    pub mode: String,
    pub calibrated: bool,
    pub active_windows: u64,
    pub target_windows: u64,
    pub sessions_count: u64,
    pub target_sessions: u64,
    pub trust_score: f64,
    pub cusum_score: f64,
    pub stepup_active: bool,
    pub stepup_remaining_secs: u64,
    pub active_device: String,
    pub status_label: String,
}

pub struct BehavioralRuntime {
    pub mode: SensitivityMode,
    pub profile: BehavioralProfile,
    pub trust_score: f64,
    pub cusum_score: f64,
    pub active_device: DeviceClass,
    session_started_at: Instant,
    session_recorded_devices: [bool; 3],
    stepup_started_at: Option<Instant>,
    stepup_reason: Option<String>,
    recent_secret_access: VecDeque<(Instant, i64)>,
    early_high_risk_flagged: bool,
    last_window_match: Option<f64>,
    last_env_signature: Option<String>,
    env_grace_remaining: u8,
}

impl BehavioralRuntime {
    pub fn new(
        mode: SensitivityMode,
        profile: BehavioralProfile,
        unlock_cadence: Option<&KeystrokeCadenceSummary>,
    ) -> Self {
        let mut rt = Self {
            mode,
            profile,
            trust_score: 88.0,
            cusum_score: 0.0,
            active_device: DeviceClass::Mouse,
            session_started_at: Instant::now(),
            session_recorded_devices: [false; 3],
            stepup_started_at: None,
            stepup_reason: None,
            recent_secret_access: VecDeque::with_capacity(32),
            early_high_risk_flagged: false,
            last_window_match: None,
            last_env_signature: None,
            env_grace_remaining: 0,
        };
        rt.profile.total_sessions += 1;

        if mode != SensitivityMode::Off
            && let Some(cadence) = unlock_cadence.and_then(|c| c.sanitized_array())
        {
            rt.apply_unlock_cadence(&cadence);
        }
        rt
    }

    fn apply_unlock_cadence(&mut self, cadence: &[Option<f64>; 4]) {
        let floors = [18.0, 12.0, 40.0, 25.0];
        let weights = [1.5, 1.0, 1.4, 1.0];

        let mut weighted_z = 0.0;
        let mut weight_sum = 0.0;
        let mut calibrated_slots = 0usize;

        for idx in 0..4 {
            let stat_opt = if idx < 3 {
                self.profile.unlock_keystroke_stats[idx].as_ref()
            } else {
                self.profile.unlock_flight_std_stat.as_ref()
            };
            if let (Some(val), Some(stat)) = (cadence[idx], stat_opt)
                && stat.count >= 5
            {
                weighted_z += weights[idx] * stat.z_distance(val, floors[idx]);
                weight_sum += weights[idx];
                calibrated_slots += 1;
            }
        }

        if calibrated_slots >= 2 && weight_sum > 0.0 {
            let z_bar = (weighted_z / weight_sum) / self.mode.z_multiplier();
            if z_bar <= 1.5 {
                self.trust_score = 95.0;
            } else if z_bar >= 3.0 {
                // Steep unlock rhythm mismatch starts session under tightened scrutiny
                self.trust_score = 62.0;
                self.cusum_score = 1.8;
            } else if z_bar >= 2.2 {
                self.trust_score = 72.0;
                self.cusum_score = 0.8;
            }
        }

        // Only update unlock baseline if unlock cadence didn't show a steep mismatch
        if self.trust_score >= 75.0 {
            for (idx, val_opt) in cadence.iter().enumerate() {
                if let Some(val) = val_opt {
                    if idx < 3 {
                        let slot = self.profile.unlock_keystroke_stats[idx]
                            .get_or_insert_with(FeatureStat::default);
                        slot.update(*val);
                    } else {
                        let slot = self
                            .profile
                            .unlock_flight_std_stat
                            .get_or_insert_with(FeatureStat::default);
                        slot.update(*val);
                    }
                }
            }
        }
    }

    fn device_index(d: DeviceClass) -> usize {
        match d {
            DeviceClass::Mouse => 0,
            DeviceClass::Touchpad => 1,
            DeviceClass::Pen => 2,
        }
    }

    pub fn is_device_calibrated(&self, device: DeviceClass) -> bool {
        if self.mode == SensitivityMode::Off {
            return false;
        }
        let (min_sessions, min_windows) = self.mode.calibration_targets();
        self.profile
            .devices
            .get(&device)
            .is_some_and(|d| d.sessions_count >= min_sessions && d.active_windows >= min_windows)
    }

    pub fn record_sensitive_action(&mut self, action: SensitiveAction) {
        if self.mode == SensitivityMode::Off {
            return;
        }
        let now = Instant::now();
        match action {
            SensitiveAction::SecretRevealOrCopy { item_id } => {
                while let Some((ts, _)) = self.recent_secret_access.front() {
                    if now.duration_since(*ts) > Duration::from_secs(BURST_WINDOW_SECS) {
                        self.recent_secret_access.pop_front();
                    } else {
                        break;
                    }
                }
                if !self
                    .recent_secret_access
                    .iter()
                    .any(|(_, id)| *id == item_id)
                {
                    self.recent_secret_access.push_back((now, item_id));
                }
            }
            SensitiveAction::HighRiskWorkspaceOpen => {
                if self.session_started_at.elapsed() <= Duration::from_secs(25) {
                    self.early_high_risk_flagged = true;
                }
            }
        }
    }

    fn current_risk_penalty(&self, window_match: f64) -> f64 {
        let mut penalty = 0.0;
        let recent_count = self.recent_secret_access.len();
        if recent_count > 5 && window_match < 75.0 {
            penalty += 10.0;
        } else if recent_count >= 3 && window_match < 75.0 {
            penalty += 5.0;
        }
        if self.early_high_risk_flagged && window_match < 65.0 {
            penalty += 8.0;
        }
        penalty
    }

    pub fn check_stepup_expiry(&mut self) -> Option<BehavioralDecision> {
        let started = self.stepup_started_at?;
        if started.elapsed() >= Duration::from_secs(STEPUP_TIMEOUT_SECS) {
            return Some(BehavioralDecision::AnomalyLock {
                trust_score: self.trust_score,
                reason: "Step-up verification timed out after 15 seconds.".into(),
            });
        }
        None
    }

    fn trigger_stepup(&mut self, reason: String) -> BehavioralDecision {
        self.stepup_started_at = Some(Instant::now());
        self.stepup_reason = Some(reason.clone());
        BehavioralDecision::StepUpRequired {
            trust_score: self.trust_score,
            reason,
        }
    }

    pub fn ingest_window(&mut self, win: &BehavioralWindowInput) -> BehavioralDecision {
        self.active_device = win.device_class;

        if self.mode == SensitivityMode::Off {
            return BehavioralDecision::Normal {
                trust_score: 100.0,
                calibrated: false,
            };
        }

        if let Some(lock_decision) = self.check_stepup_expiry() {
            return lock_decision;
        }

        if self.stepup_started_at.is_some() {
            return BehavioralDecision::StepUpRequired {
                trust_score: self.trust_score,
                reason: self
                    .stepup_reason
                    .clone()
                    .unwrap_or_else(|| "Unusual input pattern requires verification.".into()),
            };
        }

        if !win.is_active() {
            return BehavioralDecision::Normal {
                trust_score: self.trust_score,
                calibrated: self.is_device_calibrated(win.device_class),
            };
        }

        // Anti-bot / replay guard runs regardless of calibration status.
        if let Some(bot_reason) = win.detect_bot_signal() {
            self.trust_score = self.trust_score.min(48.0);
            self.cusum_score = self.cusum_score.max(self.mode.cusum_params().1);
            return self.trigger_stepup(bot_reason.to_string());
        }

        // Coarse monitor/DPI switch grace period reduces false step-ups when docking/undocking.
        let mut grace_active = false;
        if let Some(ref sig) = win.env_signature {
            let trimmed = sig.trim();
            if !trimmed.is_empty() && trimmed.len() <= 32 {
                if let Some(ref prev) = self.last_env_signature
                    && prev != trimmed
                {
                    self.env_grace_remaining = ENV_CHANGE_GRACE_WINDOWS;
                }
                self.last_env_signature = Some(trimmed.to_string());
            }
        }
        if self.env_grace_remaining > 0 {
            self.env_grace_remaining -= 1;
            grace_active = true;
        }

        let dev_idx = Self::device_index(win.device_class);
        if !self.session_recorded_devices[dev_idx] {
            self.session_recorded_devices[dev_idx] = true;
            let dev_entry = self.profile.devices.entry(win.device_class).or_default();
            dev_entry.sessions_count += 1;
        }

        let features = win.to_sanitized_features();
        let feature_count = features.iter().filter(|f| f.is_some()).count();
        if feature_count == 0 {
            return BehavioralDecision::Normal {
                trust_score: self.trust_score,
                calibrated: self.is_device_calibrated(win.device_class),
            };
        }

        let calibrated = self.is_device_calibrated(win.device_class);
        if !calibrated {
            self.profile
                .devices
                .entry(win.device_class)
                .or_default()
                .update_baseline(&features);
            let any_calibrated = [DeviceClass::Mouse, DeviceClass::Touchpad, DeviceClass::Pen]
                .iter()
                .any(|&d| self.is_device_calibrated(d));
            if !any_calibrated {
                self.trust_score = 100.0;
            }
            return BehavioralDecision::Normal {
                trust_score: self.trust_score,
                calibrated: false,
            };
        }

        let score_opt = self
            .profile
            .devices
            .get(&win.device_class)
            .and_then(|dev| dev.score_window(&features, self.mode.z_multiplier()));

        let Some((window_match, z_bar)) = score_opt else {
            if self.trust_score >= 78.0
                && self.cusum_score < 1.0
                && self.current_risk_penalty(100.0) == 0.0
            {
                self.profile
                    .devices
                    .entry(win.device_class)
                    .or_default()
                    .update_baseline(&features);
            }
            return BehavioralDecision::Normal {
                trust_score: self.trust_score,
                calibrated: true,
            };
        };

        self.last_window_match = Some(window_match);
        let lambda = if grace_active {
            self.mode.ewma_lambda() * 0.5
        } else {
            self.mode.ewma_lambda()
        };
        let risk_penalty = self.current_risk_penalty(window_match);
        let effective_penalty = if grace_active {
            risk_penalty * 0.5
        } else {
            risk_penalty
        };

        self.trust_score = ((1.0 - lambda) * self.trust_score + lambda * window_match
            - effective_penalty)
            .clamp(0.0, 100.0);

        // Page's CUSUM catches subtle, persistent moderate shifts (z_bar ~ 1.6..2.2).
        let (k_ref, h_thresh, slack) = self.mode.cusum_params();
        let cusum_delta = z_bar - k_ref;
        let scaled_delta = if grace_active && cusum_delta > 0.0 {
            cusum_delta * 0.5
        } else {
            cusum_delta
        };
        self.cusum_score = (self.cusum_score + scaled_delta - slack).max(0.0);

        // Strengthened anti-poisoning guard: block updates when trust dips or CUSUM is elevated.
        if self.trust_score >= 78.0
            && effective_penalty == 0.0
            && self.cusum_score < 1.0
            && !grace_active
        {
            self.profile
                .devices
                .entry(win.device_class)
                .or_default()
                .update_baseline(&features);
        }

        if self.trust_score < 30.0 || self.cusum_score >= h_thresh * 1.6 {
            return BehavioralDecision::AnomalyLock {
                trust_score: self.trust_score,
                reason: "Sustained behavioral mismatch detected — vault locked.".into(),
            };
        }

        if self.trust_score < 55.0 || self.cusum_score >= h_thresh {
            let reason = if effective_penalty > 0.0 {
                "Unusual pointer/typing pattern combined with rapid sensitive access.".to_string()
            } else if self.cusum_score >= h_thresh && self.trust_score >= 55.0 {
                format!(
                    "Persistent {} rhythm drift detected (CUSUM {:.1}, Trust {}%).",
                    win.device_class.as_str(),
                    self.cusum_score,
                    self.trust_score.round() as u32
                )
            } else {
                format!(
                    "Unusual {} movement/rhythm detected (Trust {}%).",
                    win.device_class.as_str(),
                    self.trust_score.round() as u32
                )
            };
            return self.trigger_stepup(reason);
        }

        BehavioralDecision::Normal {
            trust_score: self.trust_score,
            calibrated: true,
        }
    }

    pub fn verify_stepup_success(&mut self, recent_window: Option<&BehavioralWindowInput>) {
        self.stepup_started_at = None;
        self.stepup_reason = None;
        self.trust_score = 90.0;
        self.cusum_score = 0.0;
        self.recent_secret_access.clear();
        self.early_high_risk_flagged = false;

        if let Some(win) = recent_window
            && win.is_active()
        {
            let features = win.to_sanitized_features();
            self.profile
                .devices
                .entry(win.device_class)
                .or_default()
                .update_baseline(&features);
        }
    }

    pub fn reset_profile(&mut self) {
        self.profile = BehavioralProfile {
            total_sessions: 1,
            ..Default::default()
        };
        self.session_recorded_devices = [false; 3];
        self.trust_score = 100.0;
        self.cusum_score = 0.0;
        self.stepup_started_at = None;
        self.stepup_reason = None;
        self.recent_secret_access.clear();
        self.early_high_risk_flagged = false;
        self.env_grace_remaining = 0;
    }

    pub fn status(&self) -> BehavioralStatusView {
        let (target_sessions, target_windows) = self.mode.calibration_targets();
        let dev = self.profile.devices.get(&self.active_device);
        let active_windows = dev.map_or(0, |d| d.active_windows);
        let sessions_count = dev.map_or(0, |d| d.sessions_count);
        let calibrated = self.is_device_calibrated(self.active_device);

        let stepup_remaining_secs = self
            .stepup_started_at
            .map(|t| STEPUP_TIMEOUT_SECS.saturating_sub(t.elapsed().as_secs()))
            .unwrap_or(0);

        let status_label = if self.mode == SensitivityMode::Off {
            "Disabled".to_string()
        } else if self.stepup_started_at.is_some() {
            "Verification Required".to_string()
        } else if !calibrated {
            format!("Calibrating ({active_windows}/{target_windows} windows)")
        } else if self.trust_score >= 78.0 && self.cusum_score < 1.5 {
            "Trusted".to_string()
        } else {
            "Monitoring Closely".to_string()
        };

        BehavioralStatusView {
            mode: self.mode.as_str().to_string(),
            calibrated,
            active_windows,
            target_windows,
            sessions_count,
            target_sessions,
            trust_score: (self.trust_score * 10.0).round() / 10.0,
            cusum_score: (self.cusum_score * 100.0).round() / 100.0,
            stepup_active: self.stepup_started_at.is_some(),
            stepup_remaining_secs,
            active_device: self.active_device.as_str().to_string(),
            status_label,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner_window(jitter: f64, device: DeviceClass) -> BehavioralWindowInput {
        BehavioralWindowInput {
            device_class: device,
            pointer_samples: 24,
            key_samples: 0,
            env_signature: Some("dpr1:16x9".into()),
            vel_mean: Some(0.45 + jitter * 0.02),
            vel_p90: Some(0.95 + jitter * 0.03),
            accel_p90: Some(3.2 + jitter * 0.1),
            straightness_mean: Some(0.84 + jitter * 0.01),
            turn_rate_hz: Some(2.4 + jitter * 0.1),
            micro_jitter_ratio: Some(0.18 + jitter * 0.01),
            click_hold_mean_ms: Some(92.0 + jitter * 3.0),
            click_hold_std_ms: Some(14.0),
            pre_click_pause_ms: Some(180.0 + jitter * 5.0),
            scroll_cadence_ms: None,
            key_dwell_mean_ms: None,
            key_dwell_std_ms: None,
            key_flight_mean_ms: None,
            key_flight_std_ms: None,
            jerk_p90: Some(18.0 + jitter * 0.8),
            curvature_max: Some(0.22 + jitter * 0.02),
            submovement_ratio: Some(0.32 + jitter * 0.02),
        }
    }

    fn intruder_window() -> BehavioralWindowInput {
        BehavioralWindowInput {
            device_class: DeviceClass::Mouse,
            pointer_samples: 30,
            key_samples: 0,
            env_signature: Some("dpr1:16x9".into()),
            vel_mean: Some(2.6),
            vel_p90: Some(5.8),
            accel_p90: Some(18.0),
            straightness_mean: Some(0.32),
            turn_rate_hz: Some(11.0),
            micro_jitter_ratio: Some(0.74),
            click_hold_mean_ms: Some(290.0),
            click_hold_std_ms: Some(85.0),
            pre_click_pause_ms: Some(620.0),
            scroll_cadence_ms: None,
            key_dwell_mean_ms: None,
            key_dwell_std_ms: None,
            key_flight_mean_ms: None,
            key_flight_std_ms: None,
            jerk_p90: Some(95.0),
            curvature_max: Some(0.88),
            submovement_ratio: Some(0.85),
        }
    }

    fn build_calibrated_profile() -> BehavioralProfile {
        let mut profile = BehavioralProfile::default();
        let dev = profile.devices.entry(DeviceClass::Mouse).or_default();
        dev.sessions_count = 10;
        for i in 0..32 {
            let jitter = ((i % 5) as f64 - 2.0) * 0.5;
            dev.update_baseline(&owner_window(jitter, DeviceClass::Mouse).to_sanitized_features());
        }
        profile
    }

    #[test]
    fn calibration_gate_prevents_lockout_before_threshold() {
        let mut rt = BehavioralRuntime::new(
            SensitivityMode::Balanced,
            BehavioralProfile::default(),
            None,
        );
        for _ in 0..5 {
            let dec = rt.ingest_window(&intruder_window());
            assert!(matches!(
                dec,
                BehavioralDecision::Normal {
                    calibrated: false,
                    ..
                }
            ));
        }
    }

    #[test]
    fn owner_stays_trusted_and_attacker_triggers_stepup_then_lock_without_poisoning() {
        let profile = build_calibrated_profile();
        let baseline_mean_before = profile.devices[&DeviceClass::Mouse].stats[0]
            .as_ref()
            .unwrap()
            .mean;
        let baseline_count_before = profile.devices[&DeviceClass::Mouse].active_windows;

        let mut rt = BehavioralRuntime::new(SensitivityMode::Balanced, profile, None);
        for _ in 0..3 {
            let dec = rt.ingest_window(&owner_window(0.2, DeviceClass::Mouse));
            assert!(matches!(
                dec,
                BehavioralDecision::Normal {
                    calibrated: true,
                    ..
                }
            ));
            assert!(rt.trust_score >= 85.0);
        }

        let mut saw_stepup = false;
        for _ in 0..6 {
            let dec = rt.ingest_window(&intruder_window());
            if matches!(dec, BehavioralDecision::StepUpRequired { .. }) {
                saw_stepup = true;
                break;
            }
        }
        assert!(saw_stepup, "expected StepUpRequired on sustained mismatch");

        let dev = &rt.profile.devices[&DeviceClass::Mouse];
        assert_eq!(dev.active_windows, baseline_count_before + 3);
        let after_mean = dev.stats[0].as_ref().unwrap().mean;
        assert!((after_mean - baseline_mean_before).abs() < 0.02);

        rt.stepup_started_at = Some(Instant::now() - Duration::from_secs(STEPUP_TIMEOUT_SECS + 1));
        let final_dec = rt.ingest_window(&intruder_window());
        assert!(matches!(final_dec, BehavioralDecision::AnomalyLock { .. }));
    }

    #[test]
    fn corrupt_nan_and_inactive_windows_are_safely_ignored() {
        let mut rt =
            BehavioralRuntime::new(SensitivityMode::Balanced, build_calibrated_profile(), None);
        let before = rt.trust_score;
        let empty_or_nan = BehavioralWindowInput {
            pointer_samples: 2,
            vel_mean: Some(f64::NAN),
            vel_p90: Some(f64::INFINITY),
            ..Default::default()
        };
        let dec = rt.ingest_window(&empty_or_nan);
        assert!(matches!(dec, BehavioralDecision::Normal { .. }));
        assert_eq!(rt.trust_score, before);
    }

    #[test]
    fn encrypted_profile_roundtrip_under_vault_dek() {
        let dek = [42u8; 32];
        let profile = build_calibrated_profile();
        let sealed = profile.seal_encrypted(&dek).unwrap();
        let opened = BehavioralProfile::open_encrypted(&sealed, &dek).unwrap();
        assert_eq!(opened.version, 2);
        assert_eq!(
            opened.devices[&DeviceClass::Mouse].active_windows,
            profile.devices[&DeviceClass::Mouse].active_windows
        );
        assert!(BehavioralProfile::open_encrypted(&sealed, &[7u8; 32]).is_err());
    }

    #[test]
    fn legacy_v1_profile_json_deserializes_and_preserves_calibration() {
        let v1_json = serde_json::json!({
            "version": 1,
            "devices": {
                "mouse": {
                    "active_windows": 35,
                    "sessions_count": 12,
                    "stats": vec![serde_json::json!({"count": 35, "mean": 0.5, "m2": 0.8}); 13]
                }
            },
            "unlock_keystroke_stats": [null, null, null],
            "total_sessions": 12
        })
        .to_string();
        let parsed: BehavioralProfile = serde_json::from_str(&v1_json).unwrap();
        assert_eq!(parsed.devices[&DeviceClass::Mouse].active_windows, 35);
        assert!(
            parsed.devices[&DeviceClass::Mouse]
                .extra_stats
                .iter()
                .all(|s| s.is_none())
        );
        assert!(parsed.unlock_flight_std_stat.is_none());
    }

    #[test]
    fn cusum_catches_subtle_persistent_impostor_drift() {
        let mut rt =
            BehavioralRuntime::new(SensitivityMode::Balanced, build_calibrated_profile(), None);
        // Subtle mismatch hovering above owner variance (~2.4 sigma), where pure EWMA decays slowly
        let subtle = BehavioralWindowInput {
            device_class: DeviceClass::Mouse,
            pointer_samples: 24,
            env_signature: Some("dpr1:16x9".into()),
            vel_mean: Some(0.68),
            vel_p90: Some(1.38),
            accel_p90: Some(4.4),
            straightness_mean: Some(0.62),
            turn_rate_hz: Some(4.5),
            micro_jitter_ratio: Some(0.40),
            click_hold_mean_ms: Some(138.0),
            click_hold_std_ms: Some(32.0),
            pre_click_pause_ms: Some(250.0),
            jerk_p90: Some(25.0),
            curvature_max: Some(0.39),
            submovement_ratio: Some(0.55),
            ..Default::default()
        };
        let mut triggered = false;
        for _ in 0..8 {
            if matches!(
                rt.ingest_window(&subtle),
                BehavioralDecision::StepUpRequired { .. } | BehavioralDecision::AnomalyLock { .. }
            ) {
                triggered = true;
                break;
            }
        }
        assert!(triggered, "CUSUM should detect subtle persistent impostor");
    }

    #[test]
    fn bot_detector_flags_robotic_cursor_and_uniform_typing_even_uncalibrated() {
        let mut rt = BehavioralRuntime::new(
            SensitivityMode::Balanced,
            BehavioralProfile::default(),
            None,
        );
        let robotic_pointer = BehavioralWindowInput {
            device_class: DeviceClass::Mouse,
            pointer_samples: 20,
            straightness_mean: Some(0.999),
            micro_jitter_ratio: Some(0.0),
            accel_p90: Some(0.05),
            ..Default::default()
        };
        assert!(matches!(
            rt.ingest_window(&robotic_pointer),
            BehavioralDecision::StepUpRequired { .. }
        ));

        rt.reset_profile();
        let robotic_keys = BehavioralWindowInput {
            device_class: DeviceClass::Mouse,
            key_samples: 10,
            key_dwell_mean_ms: Some(75.0),
            key_dwell_std_ms: Some(1.2),
            key_flight_mean_ms: Some(90.0),
            ..Default::default()
        };
        assert!(matches!(
            rt.ingest_window(&robotic_keys),
            BehavioralDecision::StepUpRequired { .. }
        ));
    }

    #[test]
    fn capped_effective_n_allows_gradual_habit_adaptation() {
        let mut stat = FeatureStat::default();
        for _ in 0..200 {
            stat.update(100.0);
        }
        assert_eq!(stat.count, EFFECTIVE_N_CAP);
        for _ in 0..40 {
            stat.update(150.0);
        }
        assert!(
            stat.mean > 115.0,
            "capped N_eff should adapt toward legitimate new mean, got {}",
            stat.mean
        );
    }

    #[test]
    fn unlock_cadence_mismatch_tightens_initial_trust_and_fast_burst_penalizes_at_three() {
        let mut profile = build_calibrated_profile();
        for _ in 0..8 {
            profile.unlock_keystroke_stats[0]
                .get_or_insert_with(FeatureStat::default)
                .update(90.0);
            profile.unlock_keystroke_stats[1]
                .get_or_insert_with(FeatureStat::default)
                .update(15.0);
            profile.unlock_keystroke_stats[2]
                .get_or_insert_with(FeatureStat::default)
                .update(120.0);
            profile
                .unlock_flight_std_stat
                .get_or_insert_with(FeatureStat::default)
                .update(20.0);
        }
        let mismatched = KeystrokeCadenceSummary {
            dwell_mean_ms: 260.0,
            dwell_std_ms: 95.0,
            flight_mean_ms: 480.0,
            flight_std_ms: Some(150.0),
        };
        let mut rt = BehavioralRuntime::new(SensitivityMode::Balanced, profile, Some(&mismatched));
        assert!(rt.trust_score <= 65.0);
        assert!(rt.cusum_score > 1.0);

        for id in [1, 2, 3] {
            rt.record_sensitive_action(SensitiveAction::SecretRevealOrCopy { item_id: id });
        }
        assert_eq!(rt.current_risk_penalty(60.0), 5.0);
    }

    #[test]
    fn env_signature_change_grants_soft_grace_window() {
        let mut rt =
            BehavioralRuntime::new(SensitivityMode::Balanced, build_calibrated_profile(), None);
        let _ = rt.ingest_window(&owner_window(0.1, DeviceClass::Mouse));
        let trust_before = rt.trust_score;
        let mut docked_shifted = intruder_window();
        docked_shifted.env_signature = Some("dpr2:16x10".into());
        let _ = rt.ingest_window(&docked_shifted);
        assert_eq!(rt.env_grace_remaining, ENV_CHANGE_GRACE_WINDOWS - 1);
        // First grace window applies half lambda, avoiding instant drop to stepup on monitor dock
        assert!(rt.trust_score > 55.0);
        assert!(rt.trust_score < trust_before);
    }
}
