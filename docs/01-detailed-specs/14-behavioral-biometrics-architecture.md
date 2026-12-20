# 14 — Continuous Behavioral Biometrics & Auto-Lock Architecture Plan (`NullKey`)

> **Document Status:** Architecture & Design Specification (**Implemented (Audit Verified)** — `apm-services/src/behavioral_guard.rs` & `src-tauri/src/commands/behavioral.rs`)  
> **Target Crate Integration:** `apm-services` + `apm-core` + `apm-ui` (Rust/Tauri v2 + React Frontend)  
> **Related Existing Components:** `lock_vault_and_wipe` & `spawn_idle_monitor` in `crates/apm-ui/src-tauri/src/state.rs`, `encrypt_v3_field` / `decrypt_v3_field` in `crates/apm-crypto/src/aead.rs`, `settings` table in `crates/apm-core/src/db.rs`.

---

## 1. Objective & Threat Model

### 1.1 Goal
Master Password authentication verifies identity **once** at unlock time. **Continuous Behavioral Authentication** adds a zero-cloud, privacy-preserving secondary defense layer inside **NullKey**:
- Learns the legitimate owner's **pointer kinematics** (mouse/trackpad speed, curvature, click hold, hesitation, scroll cadence), **keystroke timing rhythm** (dwell/flight ms — *never characters*), and **session action patterns**.
- Continuously computes a **Trust Score (`0–100`)** while the vault is unlocked.
- If an unauthorized user unlocks the vault (e.g., via shoulder-surfed or leaked Master Password) or sits down at an already-unlocked workstation, sustained behavioral mismatch triggers **Step-Up Verification** (Master Password or TOTP) and automatically invokes **`lock_vault_and_wipe`** if unverified or strongly anomalous.

### 1.2 Threat Model Boundaries (Honest Scope)
| Threat Scenario | Protected? | Mechanism |
| :--- | :---: | :--- |
| Attacker learns Master Password and unlocks vault on owner's PC | **Yes** (once calibrated) | Mouse + typing cadence mismatch + high-risk bursts drop Trust Score -> Step-Up / Auto-Lock |
| Opportunistic intruder accesses unattended unlocked NullKey window | **Yes** | Active pointer mismatch locks faster than idle timeout (`spawn_idle_monitor`) |
| Offline disk theft / SQLite inspection to mimic owner's mouse profile | **Yes** | Profile stored encrypted under `vault_dek` via `encrypt_v3_field` |
| OS-level kernel malware / keylogger / RAT controlling the user session | **No** | Out of scope for user-space app controls; relies on OS endpoint security |
| Cold brand-new vault first day (before calibration completes) | **Safe Fallback** | Calibration gate prevents premature lockouts during first sessions |

---

## 2. Strict Privacy & Security Invariants

1. **Zero Keylogging Guarantee:**
   - Frontend collectors **NEVER** read, store, or transmit `event.key`, `event.code`, `event.charCode`, typed words, password strings, field values, URLs, or coordinates paired with UI labels.
   - `keydown`/`keyup` listeners inspect `performance.now()` timestamps **only**, discarding key identity immediately in browser memory.
2. **Zero Raw Telemetry Persistence:**
   - Raw pointer coordinates (`x, y`) live only inside a short in-memory ring buffer (~5 seconds) in the WebView; only aggregated **summary feature vectors** (13–15 floats) cross IPC.
3. **Post-Quantum / AEAD Profile Confidentiality:**
   - The learned behavioral baseline is serialized as JSON and encrypted inside SQLite `settings` using `encrypt_v3_field(json, vault_dek, b"behavioral_profile", b"settings:behavioral_profile_v1")` (`0x03 || XChaCha20-Poly1305` keyed via HKDF-SHA3-256 from `vault_dek`).
   - Attacker without `vault_dek` cannot inspect or forge the behavioral profile.
4. **Zero Cloud / Zero LLM Overhead:**
   - Scoring runs purely in deterministic Rust math (**< 1 ms CPU**, **< 1 MB RAM**, zero network requests, does not load Gemma 3 weights).
5. **Anti-Poisoning Rule:**
   - Baseline statistics ONLY update when `trust_score >= 75.0` and no high-risk burst is active. An attacker whose pattern mismatches **cannot** corrupt the owner's baseline.

---

## 3. High-Level System Architecture

```mermaid
flowchart TD
    UI["Frontend Collector (behavioralCollector.ts)<br/>Pointer geometry, click hold, key dwell/flight ms"] -->|"5s Summary Window (13 floats + action counts)"| IPC["Tauri IPC<br/>behavioral_ingest_window"]
    IPC --> LockCheck{"Session Unlocked &<br/>Mode != Off?"}
    LockCheck -- No --> Drop["Ignore / Clear Memory"]
    LockCheck -- Yes --> Engine["Rust Behavioral Engine<br/>(crates/apm-services/src/behavioral_guard.rs)"]
    Engine --> DeviceBucket{"Match by pointerType<br/>(mouse vs touchpad)"}
    DeviceBucket --> Calib{"Calibrated?<br/>(>=10 sessions & >=30 windows)"}
    Calib -- No --> LearnOnly["Update Baseline Only<br/>Trust = 100 (No Auto-Lock)"]
    Calib -- Yes --> Score["Welford Z-Score Distance +<br/>Risk Burst Penalty + EWMA Smoothing"]
    Score --> Decision{"Trust Score Tier"}
    Decision -- ">= 55" --> Normal["Normal Operation<br/>(Update baseline only if Trust >= 75)"]
    Decision -- "30..54.9" --> StepUp["Emit 'behavioral-stepup-required'<br/>15s Verification Modal (Password / TOTP)"]
    StepUp -- "Verified by Owner" --> ReTrust["Reset Trust = 90<br/>Learn current device mode"]
    Decision -- "< 30 or Step-Up Timeout/Fail" --> HardLock["lock_vault_and_wipe(..., 'behavioral_anomaly')<br/>Wipe DEK + Clipboard + Unload AI"]
```

---

## 4. Feature Vector Design & Normalization

### 4.1 Resolution / DPI Normalization (Critical for Multi-Monitor Accuracy)
If the user switches between a 1080p laptop screen and a 4K external monitor, raw `px/ms` velocity changes drastically.
- Every pointer delta `(dx, dy)` is normalized by the active window's diagonal scale:
  $$D = \sqrt{W^2 + H^2}, \qquad \hat{dx} = \frac{dx}{D}, \quad \hat{dy} = \frac{dy}{D}$$
- Velocities and distances become **scale-invariant** (`screen-diagonals/sec`) rather than fragile raw pixels.

### 4.2 Privacy-Safe Feature Vector (Per 5-Second Active Window)
Windows with zero input (`pointer_samples < 6 && key_samples == 0`) are **skipped** (handing off idle detection cleanly to existing `spawn_idle_monitor`).

| # | Modality | Feature Name | Definition & What It Captures |
| :---: | :--- | :--- | :--- |
| 1 | Pointer | `vel_mean` | Mean normalized pointer speed across movement segments |
| 2 | Pointer | `vel_p90` | 90th percentile burst speed (fast sweep style) |
| 3 | Pointer | `accel_p90` | 90th percentile speed change magnitude (`dv/dt`) |
| 4 | Pointer | `straightness_mean` | Net displacement / total arc length per stroke (`0..1`) — measures arc vs straight cursor path |
| 5 | Pointer | `turn_rate_hz` | Frequency of significant direction angle shifts (`> 25°`) |
| 6 | Pointer | `micro_jitter_ratio` | Fraction of tiny corrective steps (`< 0.004 * D`) near targets |
| 7 | Pointer | `click_hold_mean_ms` | Mean `pointerdown -> pointerup` hold duration (`10..1500 ms` clamped) |
| 8 | Pointer | `click_hold_std_ms` | Consistency of click hold timing |
| 9 | Pointer | `pre_click_pause_ms` | Hover dwell time right before clicking buttons/items |
| 10 | Pointer | `scroll_cadence_ms` | Median interval between wheel ticks (`scroll_events >= 3`) |
| 11 | Keystroke | `key_dwell_mean_ms` | Mean hold time (`keyup - keydown`) in unlock/search inputs |
| 12 | Keystroke | `key_dwell_std_ms` | Variance of key hold duration |
| 13 | Keystroke | `key_flight_mean_ms` | Mean inter-key gap (`next_keydown - prev_keyup`, `< 1500 ms` filter) |

### 4.3 Separate Sub-Profiles by Input Hardware (`pointerType`)
External mice, laptop touchpads, and styluses produce completely different physical signatures.
- The collector tags each window with `device_class`: `"mouse"` vs `"touch"` vs `"pen"` (inferred safely via DOM `PointerEvent.pointerType` + wheel granularity heuristic for precision touchpads vs notched mouse wheels).
- Each `device_class` maintains **its own independent baseline bucket & calibration counter** so switching from an office mouse to a laptop trackpad never confuses the model.

---

## 5. Mathematical Engine (Pure Rust, Deterministic, Bounded)

### 5.1 Online Baseline Storage (`WelfordStats`)
For every feature $i$ in each `device_class`, track online mean and variance without storing historical samples:
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureStat {
    pub count: u64,
    pub mean: f64,
    pub m2: f64, // sum of squared deviations
}
```
- **Variance & Floor:**
  $$\sigma_i = \max\left(\sqrt{\frac{m2_i}{\max(count_i - 1, 1)}}, \ \sigma_{\text{floor}, i}\right)$$
  Using a domain-specific $\sigma_{\text{floor}, i}$ prevents zero-variance division bugs or ultra-sensitive thresholds on features that happen to stay uniform early on.

### 5.2 Window Anomaly Distance
For a window providing $K$ active features (only features observed in that window are scored — e.g., keyboard-only search skips pointer features):
1. Compute winsorized Z-score per active feature:
   $$z_i = \min\left(\frac{|x_i - \mu_i|}{\sigma_i}, \ Z_{\max}\right), \qquad Z_{\max} = 4.5$$
2. Aggregate robust mean absolute Z-score:
   $$\bar{Z} = \frac{1}{K} \sum_{i=1}^{K} z_i$$
3. Map distance $\bar{Z}$ to an instantaneous window match score $M \in [0, 100]$:
   - $\bar{Z} \le 1.25 \implies M = 100$ (inside normal variance)
   - $\bar{Z} \ge 3.50 \implies M = 0$ (strong anomaly)
   - Linear/smooth interpolation between `[1.25, 3.50]`.

### 5.3 Sensitivity Modes
| Mode | Learning Gate (`min_windows`) | Z-Threshold Multiplier | EWMA Decay ($\lambda$) | Target Use Case |
| :--- | :---: | :---: | :---: | :--- |
| **`Off`** | N/A | Disabled | N/A | Disabled (standard idle lock only) |
| **`Balanced`** *(Default)* | `30` active windows (~10 sessions) | `1.0x` | `0.22` | Everyday protection with minimal false prompts |
| **`Strict`** | `20` active windows (~6 sessions) | `0.82x` | `0.32` | High-security environments; faster Step-Up trigger |

### 5.4 EWMA Trust Score + Action Risk Penalty
Initial Trust Score at unlock = `88.0` (boosted to `95.0` if Master Password typing cadence matched baseline, or dropped to `72.0` if Master Password typing cadence strongly diverged).

Every active window updates Trust via:
$$\text{Trust}_t = \text{clamp}\Big((1 - \lambda)\,\text{Trust}_{t-1} + \lambda\,M_t - P_{\text{risk}},\ 0,\ 100\Big)$$

Where **Action Risk Penalty ($P_{\text{risk}}$)** adds extra caution ONLY when behavior combines with sensitive operations:
- `+6.0` penalty if > 5 distinct credentials are revealed or copied within 45 seconds.
- `+8.0` penalty if user opens `Export & Decrypt` or `Rotate Master Password` within 25 seconds of unlock **AND** instantaneous match $M_t < 65$.
- **Never** triggers lock solely from legitimate fast clicks without an input mismatch (`Trust` stays safe whenever $M_t \ge 70$).

### 5.5 Graduated Decision State Machine
| Trust Range | State | Behavior & User Experience |
| :--- | :--- | :--- |
| `55.0 ..= 100.0` | `Trusted` | Silent normal operation. Subtle shield status in Settings (`Trusted · 92%`). |
| `30.0 .. 54.9` | `StepUpRequired` | Backend pauses normal updates and emits `behavioral-stepup-required` (15s timer). UI shows quick verification modal (Master Password or 6-digit TOTP). |
| `< 30.0` (or 15s timeout / wrong verification) | `AnomalyLock` | Calls `lock_vault_and_wipe(&shared, Some(&app), "behavioral_anomaly")` immediately — clears DEK, clipboard, sharing, and AI weights. |

---

## 6. Planned Codebase Structure (Clean & Modular)

### 6.1 Backend Rust Modules
1. **`crates/apm-services/src/behavioral_guard.rs`** *(New pure-Rust module)*
   - `SensitivityMode` (`Off`, `Balanced`, `Strict`)
   - `DeviceClass` (`Mouse`, `Touchpad`, `Pen`)
   - `BehavioralWindowInput` (deserialized IPC struct with NaN/Inf/bounds sanitization!)
   - `BehavioralProfile` (serializable per-device `WelfordStats` + session counters + version `v1`)
   - `BehavioralRuntime` (holds `SessionTrustState`, `ActionBurstTracker`, calibration gate, `ingest_window()`, `record_sensitive_action()`, `on_unlock_timing()`, `on_stepup_verified()`)
   - Comprehensive unit tests: calibration safety, Welford accuracy, anti-poisoning during attack, DPI invariance, NaN/Inf rejection, burst escalation, Step-Up recovery, Hard Lock threshold.
2. **`crates/apm-core` / `crates/apm-crypto` Reuse (No Schema Migration Required)**
   - Reuse existing `Database::save_setting` / `Database::get_setting` (`settings` table).
   - Store encrypted base64/binary ciphertext produced by `encrypt_v3_field(&json, session.dek(), b"behavioral_profile", b"settings:behavioral_profile_v1")`.
   - Store non-secret mode toggle (`SETTING_BEHAVIORAL_MODE`: `"off" | "balanced" | "strict"`) cleanly.
3. **`crates/apm-ui/src-tauri/src/state.rs` & `src/commands/behavioral.rs`**
   - Hold `pub behavioral: Mutex<Option<BehavioralRuntime>>` in `AppState` (loaded after `auth_unlock` / `auth_verify_totp` decrypted with `session.dek()`; wiped & zeroed inside `take_secrets_for_lock()`).
   - New Tauri IPC commands:
     - `behavioral_status()` -> `{ mode, calibrated, active_windows, target_windows, trust_score, stepup_active, device_buckets }`
     - `behavioral_ingest_window(window: BehavioralWindowInput)` -> evaluates active window; triggers `behavioral-stepup-required` or `lock_vault_and_wipe` asynchronously outside any `state.0` deadlock!
     - `behavioral_verify_stepup(secret_or_totp: String)` -> verifies against current session Master Password or TOTP, resets Trust, optionally expands current device baseline.
     - `behavioral_set_mode(mode: String)` -> persists sensitivity mode (`requires unlocked session`).
     - `behavioral_reset_profile()` -> wipes stored encrypted profile and restarts calibration cleanly.
4. **Hook Sensitive Operations Cleanly:**
   - Inside `passwords_reveal`, `passwords_copy`, `export_vault`, and `settings_rotate_master_password`, call `behavioral.record_sensitive_action(ActionKind)` (microsecond update, zero latency added).

### 6.2 Frontend React Modules (`crates/apm-ui/frontend/src`)
1. **`src/lib/behavioralCollector.ts`**
   - Attaches passive `pointermove`, `pointerdown`, `pointerup`, `wheel`, `keydown`, `keyup` listeners ONLY while `authStatus && !authStatus.locked`.
   - Samples pointer moves at max ~60Hz (`>= 16ms` gap) into a bounded array (`<= 300` points/window).
   - Computes normalized 13-feature summary every 5 seconds and sends via `callIpc("behavioral_ingest_window", ...)`.
   - Supports optional unlock keystroke cadence capture on `AuthScreens.tsx` (`keydown`/`keyup` timestamp deltas passed ONLY as `[dwell_mean, dwell_std, flight_mean]` on unlock — zero characters read!).
   - Immediately wipes buffers on lock (`vault-locked`).
2. **`src/components/BehavioralStepUpModal.tsx`**
   - Non-blocking emergency overlay with visible 15-second countdown bar when `behavioral-stepup-required` fires.
   - Offers **Verify with Master Password** (or **TOTP** if 2FA enabled) + **"Lock Vault Immediately"** button.
3. **`src/features/settings/SettingsWorkspace.tsx`**
   - New **Behavioral Protection Guard** card:
     - Sensitivity selector (`Off` / `Balanced` / `Strict`)
     - Calibration progress bar (`18 / 30 windows learned — Active Soon`)
     - Live Trust Score indicator (`92% · Mouse Profile Active`)
     - **Reset & Re-learn Behavior** button (with confirmation).

---

## 7. Critical Edge-Case & Mistake Prevention Checklist

| Risk / Pitfall | How This Plan Prevents It |
| :--- | :--- |
| **App locks while user sits idle reading a note** | Empty 5s windows (`< 6` pointer moves & `0` keystrokes) do NOT decay Trust; `spawn_idle_monitor` handles inactivity. |
| **User switches from USB mouse to laptop trackpad** | Separate `mouse` vs `touchpad` feature buckets + `StepUpRequired` modal gracefully learns the new device once verified. |
| **Screen resolution / zoom changes break speed metric** | All `(dx, dy)` deltas normalized by viewport diagonal $\sqrt{W^2 + H^2}$. |
| **Keyboard-only power user (`Ctrl+K`, `/` search, Tab)** | Missing pointer features are omitted from denominator $K$ cleanly; keyboard cadence alone is evaluated safely. |
| **Malicious attacker slowly shifts behavior to poison profile** | Baseline updates are strictly **frozen** whenever `trust_score < 75.0` or during burst anomalies. |
| **Frontend sends corrupted `NaN` / `Infinity` / negative counts** | Backend validates `f64::is_finite()` and clamps every feature to physical bounds before math runs. |
| **Holding `state.0` `RwLock` during lock trigger** | `behavioral_ingest_window` drops `state.0` lock before awaiting `lock_vault_and_wipe`, preventing deadlocks. |
| **Frustrating day-1 lockouts** | Strict Calibration Gate enforces >= 30 windows across >= 10 sessions before `StepUpRequired` or `AnomalyLock` can ever fire. |

---

## 8. Implementation Phases (When Approved)

1. **Phase 1 (`apm-services`):** Implement `behavioral_guard.rs` math engine, validation, encryption codec helpers, and full unit tests (`cargo test -p apm-services behavioral_guard`).
2. **Phase 2 (`src-tauri`):** Wire `AppState`, encrypted profile load/save via `vault_dek`, `commands/behavioral.rs`, sensitive-action hooks, and `lock_vault_and_wipe` cleanup (`cargo clippy` + `cargo test`).
3. **Phase 3 (`frontend`):** Implement `behavioralCollector.ts`, `BehavioralStepUpModal.tsx`, `AuthScreens.tsx` timing hook, and Settings Behavioral Guard panel (`npm run build`).
4. **Phase 4 (Verification & Bundle):** Full `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, manual verification of Calibration -> Normal -> Anomaly -> Step-Up -> Auto-Lock cycle, and NSIS rebuild.

---

## 9. Next Features Discussion Notes
- Can pair cleanly with future features (e.g., **Duress Password / Decoy Vault**, **Hardware Security Key / WebAuthn Step-Up**, **USB Kill-Switch / Auto-Lock on Screen Capture Detection**, or **Local AI Audit Insights**).
