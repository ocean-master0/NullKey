# Spec 33 — Continuous Behavioral Biometrics v2 Upgrade (World-Class Pattern Recognition)

**Status:** Approved for Implementation  
**Supersedes / Extends:** `14-behavioral-biometrics-architecture.md`  
**Modules Affected:**
- `crates/apm-services/src/behavioral_guard.rs`
- `crates/apm-ui/src-tauri/src/commands/behavioral.rs`
- `crates/apm-ui/src-tauri/src/state.rs`
- `crates/apm-ui/src-tauri/src/main.rs`
- `crates/apm-ui/frontend/src/lib/ipc.ts`
- `crates/apm-ui/frontend/src/lib/behavioralCollector.ts`
- `crates/apm-ui/frontend/src/components/BehavioralStepUpModal.tsx`
- `crates/apm-ui/frontend/src/features/auth/AuthScreens.tsx`
- `crates/apm-ui/frontend/src/features/launcher/QuickLauncher.tsx`
- `crates/apm-ui/frontend/src/features/settings/SettingsWorkspace.tsx`
- `crates/apm-ui/frontend/src/App.tsx`

---

## 1. Research Summary (State-of-the-Art Continuous Behavioral Biometrics)

Industry and academic best practices for **on-device, privacy-preserving continuous authentication** combine four pillars:

1. **Neuromotor Kinematics (Mouse & Pointer Dynamics):**
   - Beyond velocity/acceleration/straightness, human pointing movements governed by Fitts's Law carry repeatable signatures in **jerk** (`|da/dt|`, movement smoothness), **curvature** (max perpendicular deviation relative to chord length), and **corrective sub-movements** (deceleration / re-acceleration aiming loops).
   - **Hardware invariance:** Pointer coordinates must be normalized against **screen resolution / DPR**, not application window size. Physical mice and laptop precision touchpads have fundamentally different friction, lift-off, and jitter mechanics and must be modeled in **separate device profiles**.
2. **Timing-Only Keystroke Dynamics (Privacy-Preserving):**
   - Never inspect `event.key`, `event.code`, or characters. Only capture `performance.now()` intervals (`dwell` and `flight` latencies).
   - Fast typists produce **rollover** (key B pressed before key A is released). Rollover-safe pairing + **outlier-resistant statistics** (trimmed means / IQR + flight variance `flight_std_ms`) significantly cut False Rejection Rate (FRR) caused by pauses or typos.
3. **Discriminative Scoring + Sequential Change-Point Detection (EWMA + CUSUM):**
   - Equal-weight mean Z-scores allow noisy contextual metrics (`pre_click_pause_ms`, `scroll_cadence_ms`) to dilute strong biometric traits (`key_dwell_mean_ms`, `vel_p90`, `jerk_p90`, `curvature_max`).
   - Combining **EWMA** (smooth intuitive Trust score, catches sudden large shifts) with **Page's CUSUM** (accumulates persistent moderate deviations) catches subtle impostors who hover just outside normal variation while suppressing single-window noise.
   - **Anti-bot sanity check:** Automated scripts and remote replay macros exhibit unnaturally low spatial jitter (`straightness >= 0.992`, `jitter <= 0.01`) or robotic keystroke timing (`dwell_std <= 2.5ms`).
4. **Adaptive Drift Without Poisoning + Hardware Step-Up:**
   - Pure Welford `1/count` updates freeze after hundreds of sessions, preventing legitimate long-term habit adaptation. **Capped effective sample size (`N_eff <= 80`)** maintains exponential adaptability *strictly when* Trust is high, CUSUM is calm, and no sensitive burst penalty is active.
   - Offering **Windows Hello** quick verification on step-up reduces user friction without lowering security.

---

## 2. Full Audit of Gaps Found in NullKey v1

| # | Severity | Component & Location | Defect / Weakness | Fix in v2 |
|---|---|---|---|---|
| 1 | High | `behavioralCollector.ts:126` | Normalizes by `window.innerWidth/innerHeight` instead of screen/DPR — resizing the window causes false step-up alerts. | Normalize by `screen.width/height * clamp(devicePixelRatio, 0.5, 4)` + coarse `env_signature` grace window. |
| 2 | High | `behavioralCollector.ts:116-123, 162-165` | Windows WebView2 precision touchpads emit `pointerType: "mouse"`, overwriting touchpad wheel detection and mixing both devices into one baseline. | Sticky touchpad hysteresis (`30s` after fractional/horizontal precision wheel delta) so pointer moves don't flip device back to `"mouse"`. |
| 3 | High | `behavioralCollector.ts:34-59` | FIFO `pendingDowns.shift()` mis-pairs overlapped rollover keystrokes; raw `mean`/`stddev` skews badly on single pauses; no `flight_std_ms`. | Bounded rollover-safe tracker with trimmed mean (drops min/max on `>= 5` samples) + `flight_std_ms` added to both continuous and unlock cadence. |
| 4 | High | `behavioralCollector.ts:239` | `turn_rate_hz` divides by total span `last.t - first.t`, including reading pauses inside the 5s window. | Sum only active inter-sample intervals (`0.001s < dt <= 0.5s`). |
| 5 | High | `behavioral_guard.rs:248-274` | Missing neuromotor discriminators (`jerk_p90`, `curvature_max`, `submovement_ratio`, `key_flight_std_ms`). | Extend feature vector from **13 → 17 features** with `#[serde(default)]` `extra_stats` for 100% backwards compatibility with v1 profiles. |
| 6 | High | `behavioral_guard.rs:248-274` | Equal-weight Z-score average dilutes strong traits with noisy ones; no CUSUM sequential detector; no bot/replay check. | Add calibrated `FEATURE_WEIGHTS`, **Page's CUSUM** dual detector (`EWMA + CUSUM`), and calibrated/uncalibrated **bot-linearity/robotic-timing detector**. |
| 7 | Medium | `behavioral_guard.rs:199-215` | Pure Welford `1/count` never forgets old sessions, so gradual habit shifts stop adapting after long use. | **Capped effective-N Welford/EWMA update (`N_eff <= 80`)**, gated by `trust_score >= 78`, `risk_penalty == 0`, and `cusum_score < 1.0`. |
| 8 | Medium | `behavioral_guard.rs:463` | Burst penalty triggers only after `> 5` distinct secrets in 45s — attacker can steal 2–3 high-value items quickly. | Escalating burst penalty starting at `>= 3` distinct secrets in 45s when `window_match < 75`. |
| 9 | Medium | `behavioral_guard.rs:355-395` | Unlock cadence mismatch only drops `trust_score` to `72.0` and ignores `flight_std_ms`. | Upgrade unlock stats to 4 features; steep mismatch (`z_bar >= 3.0`) tightens initial `trust_score` to `62.0`. |
| 10 | Medium | `QuickLauncher.tsx:146-149` | Passes `unlockCadence: null` on launcher unlock and runs no behavioral collector while popup is visible. | Wire `KeystrokeCadenceTracker` into Quick Launcher unlock and run `startBehavioralCollector` while launcher is open & unlocked. |
| 11 | Medium | `state.rs:774` | `spawn_idle_monitor` ticks every `5s`, allowing the `15s` step-up timeout to stretch to `15–20s`. | Tick every `1s` for exact 1-second step-up timeout enforcement (pure in-memory check, negligible CPU). |
| 12 | Medium | `BehavioralStepUpModal.tsx:49-52` | Unconditionally absorbs `recentWindow` into owner baseline on verify; no Windows Hello quick verification option. | Add explicit *"Trust this new mouse/touchpad"* checkbox (default unchecked to avoid accidental poisoning) + **Windows Hello step-up IPC (`behavioral_verify_stepup_hardware`)** when enrolled. |

---

## 3. Architecture & Data Contracts

### 3.1 Strict Privacy Invariants (Non-Negotiable)
- Never inspect, hash, store, or transmit `event.key`, `event.code`, typed characters, passwords, URLs, or absolute screen coordinates.
- Persisted `BehavioralProfile` remains AES/XChaCha20-sealed under `vault_dek` (`CTX_BEHAVIORAL`, `AAD_BEHAVIORAL`).
- `env_signature` is only an opaque short bucket string (`"dpr2:16x9"` style) never containing user PII or window titles.

### 3.2 Extended 17-Feature Vector
| Idx | Feature | Category | Weight | Floor | Bounds |
|---:|---|---|---:|---:|---|
| 0 | `vel_mean` | Pointer | `1.1` | `0.08` | `0.0 ..= 20.0` |
| 1 | `vel_p90` | Pointer | `1.3` | `0.15` | `0.0 ..= 35.0` |
| 2 | `accel_p90` | Pointer | `1.1` | `0.45` | `0.0 ..= 250.0` |
| 3 | `straightness_mean` | Geometry | `1.2` | `0.08` | `0.0 ..= 1.0` |
| 4 | `turn_rate_hz` | Geometry | `0.9` | `0.80` | `0.0 ..= 60.0` |
| 5 | `micro_jitter_ratio` | Geometry | `1.1` | `0.08` | `0.0 ..= 1.0` |
| 6 | `click_hold_mean_ms` | Click | `1.2` | `18.0` | `5.0 ..= 1500.0` |
| 7 | `click_hold_std_ms` | Click | `0.7` | `12.0` | `0.0 ..= 800.0` |
| 8 | `pre_click_pause_ms` | Context | `0.5` | `35.0` | `0.0 ..= 5000.0` |
| 9 | `scroll_cadence_ms` | Context | `0.5` | `35.0` | `5.0 ..= 3000.0` |
| 10 | `key_dwell_mean_ms` | Keystroke | `1.6` | `18.0` | `10.0 ..= 1000.0` |
| 11 | `key_dwell_std_ms` | Keystroke | `1.0` | `12.0` | `0.0 ..= 600.0` |
| 12 | `key_flight_mean_ms` | Keystroke | `1.5` | `40.0` | `10.0 ..= 2000.0` |
| 13 | `key_flight_std_ms` | Keystroke (v2) | `1.0` | `25.0` | `0.0 ..= 1200.0` |
| 14 | `jerk_p90` | Neuromotor (v2) | `1.3` | `1.50` | `0.0 ..= 2500.0` |
| 15 | `curvature_max` | Neuromotor (v2) | `1.2` | `0.06` | `0.0 ..= 2.0` |
| 16 | `submovement_ratio` | Neuromotor (v2) | `1.1` | `0.08` | `0.0 ..= 1.0` |

### 3.3 Dual-Detector Scoring Pipeline
1. **Backwards-compatible migration:** Old v1 profiles deserialize with `extra_stats = [None; 4]`, `extra_unlock_stats = None`, preserving all existing calibration progress.
2. **Display-change grace:** If `env_signature` changes (e.g., laptop docked to external monitor), grant `2` softened grace windows (50% penalty multiplier, no baseline overwrite until trust stabilizes) to cut false locks.
3. **Bot/Replay detector:**
   - Linear pointer bot: `pointer_samples >= 12 && straightness_mean >= 0.992 && micro_jitter_ratio <= 0.01 && accel_p90 <= 0.25`.
   - Robotic keystroke script: `key_samples >= 6 && key_dwell_std_ms <= 2.5`.
   - Triggers immediate `StepUpRequired` (independent of calibration state).
4. **Weighted Z-score + Match Score:**
   - Compute weighted average `z_bar = sum(w_i * z_i) / sum(w_i)` across calibrated slots (`count >= 5`).
   - Map `z_bar` (`<= 1.25` → `100`, `>= 3.50` → `0`, linear between).
5. **EWMA + CUSUM Fusion:**
   - `trust = (1 - lambda) * trust + lambda * match - risk_penalty`
   - `cusum = max(0, cusum + (z_bar - k_ref) - slack)` (balanced: `k_ref=1.35, h=5.0`; strict: `k_ref=1.15, h=4.0`).
   - Trigger `StepUpRequired` when `trust < 55.0 || cusum >= h`.
   - Trigger `AnomalyLock` when `trust < 30.0 || cusum >= h * 1.6`.
6. **Capped Exponential Welford Update (`N_eff <= 80`):**
   - For `count < 80`: standard exact Welford update.
   - For `count >= 80`: exponential moving mean/variance with `alpha = 1.0 / 80.0` (only when `trust >= 78.0`, `risk_penalty == 0.0`, `cusum < 1.0`, and `!bot_suspect`).

### 3.4 Windows Hello Step-Up Verification
- New Tauri command `behavioral_verify_stepup_hardware(slot_id, update_baseline, recent_window)`:
  - Validates the vault is unlocked with an active `WindowsHello` slot matching `slot_id`.
  - Runs `OsHardwareKeyProvider::unseal_hw_secret` on `spawn_blocking`.
  - Unseals the slot and verifies **constant-time equality** with the currently unlocked `vault_dek`.
  - Clears step-up state on match, increments `behavioral_stepup_failures` on failure (locks on 3rd failure).

---

## 4. Verification Plan
- **Rust unit tests (`behavioral_guard.rs`):**
  1. Legacy v1 JSON profile deserializes cleanly into v2 without losing calibration.
  2. Weighted Z-score + **CUSUM** catches sustained moderate impostor (`z_bar ~ 1.9`).
  3. **Bot detector** catches linear robotic pointer sweep & machine-uniform keystroke timing even before calibration finishes.
  4. **Capped-N adaptation** adapts smoothly to gradual genuine drift while **anti-poisoning** blocks impostor updates when CUSUM > 1.0 or trust < 78.
  5. **Display/DPI grace** softens transition on `env_signature` change.
  6. **Fast-theft burst penalty** triggers at `>= 3` secrets in 45s.
- **Frontend tests (`behavioralCollector.test.ts`):**
  1. Existing dwell/flight tests pass unchanged.
  2. Outlier trimming suppresses single mid-password pause spikes on `>= 5` samples and computes `flight_std_ms`.
  3. Rollover-safe tracker handles overlapped key-down/key-up cleanly without corrupting dwell.
- **Build gates:** `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p apm-services --lib behavioral_guard`, `cargo test -p apm-ui --bin apm-ui`, `npm test`, and `npm run build`.
