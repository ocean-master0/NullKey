# Bug Report: NullKey (Advanced Password Manager V2)

**Date:** 2026-12-18 | **Scope:** `D:\All Project\Advanced Password Manager V2` (Full project) | **Revision:** not a git repo
**Independent verification:** ran (5 parallel read-only Partition Hunters + 35 independent Goldfish verifier runs across 67 non-style claims; 63 claims confirmed, 4 refuted/partially refuted, remaining low/polish items marked `Same-context only`)

## 1. Summary
> **BLUF:** NullKey codebase ke latest build (`Specs 28–31` ke baad) me core PQC primitives solid hain, lekin profile lifecycle, behavioral enforcement, QuickLauncher field mapping, selective export filtering, CLI 2FA/masking, aur gateway HTTP downgrade guards me **4 P0 Blockers** aur **22 P1 Defects** hain. Release build chalane se pehle `BUG-001` se `BUG-004` aur high-impact `P1` security/integrity defects (`BUG-005`–`BUG-013`) fix karna zaroori hai.

| Severity | Verified | Needs human check | Same-context only |
| --- | --- | --- | --- |
| 🔴 P0 Blocker | 4 | 0 | 0 |
| 🟠 P1 Defect | 22 | 0 | 0 |
| 🟡 P2 Polish | 39 | 0 | 10 |
| 🟢 P3 Nit | 0 | 0 | 17 |

Top risks:
- **BUG-001** (`crates/apm-ui/src-tauri/src/commands/profiles.rs:186-191`): Unauthenticated `profiles_delete(..., "delete_files", "")` kisi bhi uninitialized/corrupt `custom_dir` par `fs::remove_dir_all` chala kar unrelated user files delete kar deta hai.
- **BUG-002** (`crates/apm-ui/src-tauri/src/state.rs:462-464`): `AppState::require_session()` `behavioral.stepup_active` check nahi karta, isliye active step-up challenge ke dauran bhi secret reveal, copy, auto-type, aur `files_export_decrypted` succeed ho jaate hain.
- **BUG-003** (`crates/apm-ui/frontend/src/features/launcher/QuickLauncher.tsx:181-187`, `crates/apm-ui/src-tauri/src/commands/launcher.rs:254-261`): Payment Card par `Ctrl+Shift+C` ("Copy User") `"cardholder"` bhejta hai jo `_ => dec.number` wildcard me gir kar PAN card number copy kar deta hai.

## 2. Reviewer status
| Reviewer | Candidates | Status |
| --- | --- | --- |
| Partition Hunter 1–5 | `C-001`–`C-095` (hunt across all 5 workspace partitions) | completed |
| Goldfish V01A & V01B | `C-049` (double-verified) | completed |
| Goldfish V02A & V02B | `C-035` (double-verified) | completed |
| Goldfish V03 | `C-074` | completed |
| Goldfish V04A & V04B | `C-033` (double-verified) | completed |
| Goldfish V05, V06, V07 | `C-056`, `C-058`, `C-016` | completed |
| Goldfish V08–V12 | `C-001`–`C-004`, `C-013`–`C-015`, `C-031`, `C-032`, `C-034`, `C-050` | completed |
| Goldfish V13–V17 | `C-036`, `C-037`, `C-051`, `C-052`, `C-065` | completed |
| Goldfish V18–V22 | `C-075`–`C-078`, `C-005`, `C-006`, `C-008`, `C-017`–`C-019` | completed |
| Goldfish V23–V27 | `C-020`, `C-021`, `C-024`, `C-038`–`C-045`, `C-059`, `C-060`, `C-064`, `C-072` | completed |
| Goldfish V28–V32 | `C-054`, `C-055`, `C-069`, `C-061`, `C-062`, `C-070`, `C-066`, `C-067`, `C-079`–`C-084`, `C-088` | completed |
| Goldfish V33–V35 | `C-057`, `C-022`, `C-007`, `C-009` | completed |

## 3. Coverage
| Area | Fully read | Partly read | Not read (reason) |
| --- | --- | --- | --- |
| `crates/apm-crypto/src/*` (11 files) & `crates/wasm-share/src/lib.rs` | Yes (all 12) | - | - |
| `crates/apm-core/src/*` (20 files) & `crates/apm-cli/src/*` (2 files) | Yes (all 22) | - | - |
| `crates/apm-services/src/*` (20 files) & `crates/apm-gateway/src/*` (9 files) | Yes (all 29) | - | - |
| `crates/apm-ui/src-tauri/src/*` (33 files) + manifests/capabilities | Yes | - | - |
| `crates/apm-ui/frontend/src/*` (32 files) + config | Yes | - | - |
| `fuzz/fuzz_targets/*` (4 files) & Rust integration tests (`tests/*.rs`, 11 files) | Yes (all 15) | - | - |
| Frontend tests | - | - | None present in repo (`package.json` has no test runner/specs) |

- **Docs read:** `PROJECT_TRACKER.md`, `BUG_FIX_TRACKER.md`, `deny.toml`, `.gitignore`, `docs/01-detailed-specs/{15,26,27,28,29,30,31}*.md`.
- **Files skipped by `EXCLUDE` / secrets rule:** `target/`, `node_modules/`, `dist/`, `.cargo/`, lockfiles (`Cargo.lock`, `package-lock.json` — only specific crate blocks inspected by verifiers), icons/images/binaries (`33` entries skipped). `.env.example` observed; `.env` / `.pem` / `.key` workspace me maujood nahi hain aur `.gitignore` me covered hain.
- **Limit statement:** Static review; no code was executed (`ALLOW_RUNNING_TESTS: no`).

## 4. Project map
- **Desktop GUI (`apm-ui/src-tauri`):** `crates/apm-ui/src-tauri/src/main.rs:main` initializes `%APPDATA%\NullKey` (`resolve_base_dir`, non-destructive copy from `AdvancedPasswordManagerV2` via `migrate_legacy_dir_if_needed`), tray (`tray::init_system_tray`), Win32 hotkey/power listener (`platform::spawn_sleep_and_hotkey_listener`), and ~95 Tauri IPC commands (`tauri::generate_handler!`). Core state sits in `state.rs:AppState` (`SharedState = Arc<RwLock<AppState>>`), `profiles.rs:ProfilesRegistry` (`profiles.json`), `clipboard.rs:ClipboardManager`, and `platform/{windows.rs,windows_autotype.rs,windows_hw.rs}`.
- **Frontend (`apm-ui/frontend`):** `src/App.tsx:App` & `src/lib/ipc.ts:{callIpc,subscribeEvent}`, 13 workspace views plus `QuickLauncher.tsx` window (`launcher` label in `tauri.conf.json`) and `lib/behavioralCollector.ts:startBehavioralCollector`.
- **CLI (`apm-cli`):** `crates/apm-cli/src/main.rs:{main,Commands}` (`Status`, `Verify`, `Migrate`, `Backup`, `Restore`, `PqKeygen`, `Export`, `DecryptExport`, `Run`) + `env_injector.rs` (`nk://` secret resolution into child RAM + output redaction).
- **Cryptography & Storage (`apm-crypto`, `apm-core`, `wasm-share`):** `apm-crypto/src/lib.rs:{UnlockedVaultKeys,PinnedSecret32,SealedVaultKeyring}` (Argon2id + `pepper.key`, `ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`, `XChaCha20-Poly1305`, legacy Fernet); `apm-core/src/db.rs:Database` (SQLite WAL with `passwords`, `secure_notes`, `master_auth`, `vault_keys`, `backup_codes`, `settings`, `password_history`, `security_audit_log`, `vault_files`, `hardware_unlock_slots`, `vault_cards`, `vault_identities`, `entry_custom_fields`); `wasm-share/src/lib.rs:wasm_abi::wasm_decrypt_share`.
- **Services & Gateway (`apm-services`, `apm-gateway`):** `apm-services/src/lib.rs` (HIBP `breach_check`, Drive `gdrive`, Cloudflared `sharing`, PQC AI `gateway_client` + local Candle `local_llm` + `ai_assistant`, Named Pipe `ssh_agent`, `export`, `file_locker`, `importer`, `shredder`, `behavioral_guard`, `phishing_guard`, `shamir_recovery`, `twofa`, `site_totp`); `apm-gateway/src/server.rs:start_https_gateway` (`X25519MLKEM768` TLS proxy to NVIDIA NIM with HMAC + `RateLimiter` + `ReplayCache`).

## 5. Findings (P0 first, then P1, P2, P3)

### BUG-001: Unauthenticated recursive directory deletion (`remove_dir_all`) via `profiles_delete`: 🔴 P0 Blocker
- **Lens:** Boundaries and exceptions / Design critic | **Category:** Security / Data Loss
- **Location:** `crates/apm-ui/src-tauri/src/commands/profiles.rs:186-191` & `crates/apm-ui/src-tauri/src/profiles.rs:203-212, 446-452, 500-514`
- **Evidence:**
  ```rust
        let needs_verify = profile_is_dir_accessible(&target.base_dir)
            && profile_is_initialized(&target.base_dir);
        (target, iters, needs_verify)
    };

    if needs_verify {
  ```
- **Why it is a bug / trigger:** `profiles_create` bina authentication aur bina folder emptiness check ke kisi bhi accessible `custom_dir` ko profile bana deta hai aur `passwords.db` create nahi karta (`profile_is_initialized` false rehta hai; even locked/corrupt `passwords.db` par bhi `profile_is_initialized` `.unwrap_or(false)` se `false` return karta hai). Uske baad locked state me hi `profiles_delete(id, Some("delete_files"), "")` call karne par `needs_verify` `false` hota hai aur `remove_profile_entry_verified` seedha `fs::remove_dir_all(&target.base_dir)` chala deta hai (`verify_target_master_password_with_iters` khud bhi missing DB par `Ok(())` deta hai).
- **Impact:** Unauthenticated/locked state (ya Duress mode) me target directory ke andar ki saari non-vault user files recursively delete ho sakti hain.
- **Verification:** Verified by independent Goldfish (V04A & V04B both `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `profiles_create` me `custom_dir` ya to empty/dedicated subfolder hona enforce karein aur non-default actions (`profiles_create`/`profiles_delete`) ko unlocked non-duress session (ya active vault master password verification + empty-or-vault-files-only delete guard) se gate karein; `profile_is_initialized` aur `verify_target_master_password_with_iters` me DB errors ko fail-closed banayein.
- **How to test:** Ek temp dir me unrelated file `keep.txt` rakh kar locked state me `profiles_create(..., Some(dir))` aur `profiles_delete(id, Some("delete_files"), "")` call karein — `Err` return hona chahiye aur `keep.txt` intact rehni chahiye.

### BUG-002: `AppState::require_session()` skips `behavioral.stepup_active` check across all secret commands: 🔴 P0 Blocker
- **Lens:** Design critic / Contracts | **Category:** Security / Auth Bypass
- **Location:** `crates/apm-ui/src-tauri/src/state.rs:462-464` (also `crates/apm-ui/src-tauri/src/commands/files.rs:72-88`)
- **Evidence:**
  ```rust
    pub fn require_session(&self) -> Result<&VaultSession, IpcError> {
        self.session.as_ref().ok_or_else(IpcError::vault_locked)
    }
  ```
- **Why it is a bug / trigger:** Jab `behavioral_ingest_window` `BehavioralDecision::StepUpRequired` trigger karta hai (`trust_score < 55.0`), `stepup_active` `true` ho jaata hai aur modal khulta hai, lekin `self.session` `Some(...)` rehta hai. Sirf `behavioral_set_mode` aur `behavioral_reset_profile` hi `stepup_active` check karte hain; baaki saare secret IPC commands (`passwords_reveal`, `passwords_copy`, `launcher_copy_field`, `launcher_auto_type`, `export_vault`, `files_export_decrypted` — jisme master-password re-auth bhi nahi hai) `st.require_session()?` par succeed ho jaate hain.
- **Impact:** Active Behavioral Step-Up challenge ke 15-second window me bina credential verify kiye attacker/caller vault secrets reveal, copy, auto-type, aur files decrypt-export kar sakta hai.
- **Verification:** Verified by independent Goldfish (V02A & V02B both `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `require_session()` ko `stepup_active` true hone par fail-closed error (`BEHAVIORAL_STEPUP_REQUIRED`) return karne dein, aur sirf `behavioral_verify_stepup`, `behavioral_status`, `auth_lock`, aur `auth_status` ko alag helper (`session_allowing_stepup`) se route karein; saath hi `files_export_decrypted` par master-password re-auth ya step-up gate consider karein.
- **How to test:** Calibrated behavioral runtime ko anomalous windows dekar `stepup_active == true` trigger karein, phir `passwords_reveal` aur `files_export_decrypted` call karein — dono step-up solve hone tak `Err` return karne chahiye.

### BUG-003: QuickLauncher `Ctrl+Shift+C` on Cards sends `"cardholder"`, copying PAN `number` instead: 🔴 P0 Blocker
- **Lens:** Contracts | **Category:** Logic / Secret Exposure
- **Location:** `crates/apm-ui/frontend/src/features/launcher/QuickLauncher.tsx:181-187, 232-241` & `crates/apm-ui/src-tauri/src/commands/launcher.rs:254-261`
- **Evidence:**
  ```tsx
          : item.kind === "card"
            ? field === "totp"
              ? "pin"
              : field === "username"
                ? "cardholder"
                : "number"
            : field;
  ```
- **Why it is a bug / trigger:** Card entry select karke `Ctrl+Shift+C` ("Copy User") press karne par `QuickLauncher` `field: "cardholder"` bhejta hai, lekin backend `launcher_copy_field` me `"card"` match sirf `"cvv"` aur `"pin"` handle karta hai aur `_ => (dec.number, format!("{} number", dec.title))` wildcard par gir jaata hai. (Adjacent: `"custom"` items par `Ctrl+Shift+C` ignored hai aur card `Ctrl+T` `has_totp: false` hone se PIN copy trigger nahi hota.)
- **Impact:** User jab Cardholder name copy karne ke liye `Ctrl+Shift+C` dabata hai, to silently sensitive full Card Number clipboard par copy ho jaata hai.
- **Verification:** Verified by independent Goldfish (V03 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `commands/launcher.rs` ke `"card"` match arm me explicit `"cardholder" => (Zeroizing::new(dec.cardholder), ...)` aur `"number" => (dec.number, ...)` add karein, unknown fields par error return karein, aur card/custom keyboard hints ko consistent banayein.
- **How to test:** Payment card par `launcher_copy_field(kind: "card", id, field: "cardholder")` call karein aur assert karein ki clipboard me cardholder name aaye, `dec.number` nahi.

### BUG-004: `PqcGatewayClient` allows plaintext `http://` bypassing TLS & certificate pinning: 🔴 P0 Blocker
- **Lens:** Design critic | **Category:** Security / Cryptography
- **Location:** `crates/apm-services/src/gateway_client.rs:294-301, 328-335, 544-553` & `crates/apm-ui/src-tauri/src/state.rs:190-193`
- **Evidence:**
  ```rust
    pub fn new(cfg: GatewayClientConfig, bundle: Option<GatewayPublicBundle>) -> Result<Self> {
        let is_local = is_loopback_gateway_url(&cfg.gateway_url)?;
        if !is_local && (!cfg.verify_tls || cfg.expected_cert_sha256.is_none()) {
            return Err(ServiceError::Gateway(
                "non-loopback AI gateway requires AI_GATEWAY_VERIFY_TLS=1 and AI_GATEWAY_CERT_SHA256 certificate pinning".into(),
            ));
        }
  ```
- **Why it is a bug / trigger:** `is_loopback_gateway_url` aur `PqcGatewayClient::new` URL `scheme() == "https"` check nahi karte, aur `reqwest::Client::builder()` me `.https_only(true)` nahi laga. `AI_GATEWAY_URL=http://gateway.example.com:8443` ke saath `verify_tls = true` aur `expected_cert_sha256` set hone par bhi constructor pass ho jaata hai aur `reqwest` plaintext HTTP bhejta hai bina `PinnedCertVerifier` chalaye.
- **Impact:** Remote gateway se `/api/v1/public-key` aur AI traffic plaintext HTTP par ja sakte hain; active MitM server ke `mlkem1024_pk`/`mldsa65_vk` keys replace karke subsequent encrypted `send_v3` packets decrypt kar sakta hai.
- **Verification:** Verified by independent Goldfish (V06 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `is_loopback_gateway_url` / `GatewayClientConfig::from_env` / `PqcGatewayClient::new` me non-`https` URLs ko reject karein (`parsed.scheme() == "https"`) aur `Client::builder().https_only(true)` set karein.
- **How to test:** `PqcGatewayClient::new` ko `http://gateway.example.com:8443` (with `verify_tls: true` + valid pin) dein — constructor `Err` return karna chahiye.

---

### BUG-005: Selective export leaks all vault custom fields, while Encrypted PDF drops custom fields & card notes: 🟠 P1 Defect
- **Lens:** Boundaries and exceptions / Contracts | **Category:** Data Confidentiality / Data Integrity
- **Location:** `crates/apm-services/src/export.rs:870-878, 917-936, 685-709`
- **Evidence:**
  ```rust
    let custom_fields = if !passwords.is_empty()
        || !notes.is_empty()
        || !cards.is_empty()
        || !identities.is_empty()
    {
        collect_export_custom_fields(session)?
    } else {
        Vec::new()
    };
  ```
- **Why it is a bug / trigger:** `collect_export_custom_fields` SQLite `entry_custom_fields` se saari rows bina `VaultExportFilter` (aur bina parent `quarantined` status) check kiye le aata hai. Jab user ek single password `.pqvault`/`.txt` me export karta hai, saare unselected/quarantined entries ke custom field secrets bhi export ho jaate hain (aur single-item `.enc.txt` path `format_combined_txt` me fall back ho jaata hai). Ulta `EncryptedPdf` branch (`917-936`) `custom_fields` aur `push_cards_pdf_lines` me `row.notes` ko completely ignore karta hai.
- **Impact:** Selective exports me unintended secrets leak hote hain, aur PDF backups me custom fields + card notes silently missing rehte hain.
- **Verification:** Verified by independent Goldfish (V12 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `collect_export_custom_fields` ko exported parent `(parent_kind, parent_id)` pairs se filter karein (quarantined parents exclude karte hue), aur PDF exporter me `push_custom_fields_pdf_lines` + card `row.notes` add karein.
- **How to test:** 2 passwords (donon par custom fields) aur 1 card (with notes) bana kar sirf Password #1 ko `.pqvault` aur `.pdf` me export karein; verify `.pqvault` me Password #2 ka custom field na aaye aur `.pdf` me Password #1 ka custom field + card notes present hon.

### BUG-006: `export_vault_with_gate` reuses selected password row IDs as `secure_notes` row IDs: 🟠 P1 Defect
- **Lens:** Design critic / Contracts | **Category:** Data Integrity / Logic
- **Location:** `crates/apm-services/src/export.rs:962-975`
- **Evidence:**
  ```rust
    let cat_scope = match scope {
        ExportScope::All => CategoryScope::All,
        ExportScope::SelectedIds(ids) => CategoryScope::Selected(ids.clone()),
    };
    let notes_scope = if include_notes {
        cat_scope.clone()
    } else {
        CategoryScope::None
    };
  ```
- **Why it is a bug / trigger:** `passwords.id` aur `secure_notes.id` alag SQLite `AUTOINCREMENT` sequences hain. Direct callers jab `ExportScope::SelectedIds(vec![1])` + `include_notes: true` pass karte hain, `notes_scope` wahi password IDs `secure_notes.id` par match karta hai (note: current in-repo callers sirf `ExportScope::All` bhejte hain).
- **Impact:** Unrelated secure note row `id = 1` accidentally export ho jaati hai jab password `id = 1` select hota hai.
- **Verification:** Verified by independent Goldfish (V01A & V01B both `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `notes_scope` (aur baaki categories) par `matches!(scope, ExportScope::All) && include_notes` guard lagayein ya `ExportScope` me explicit note IDs support karein.
- **How to test:** Password `id = 1` + Note `id = 1` ke saath `export_vault_with_gate(..., &ExportScope::SelectedIds(vec![1]), ..., true, ...)` call karein aur verify karein ki unrelated note `id = 1` export na ho.

### BUG-007: `BehavioralRuntime::ingest_window` resets `trust_score = 100.0` on uncalibrated `DeviceClass`: 🟠 P1 Defect
- **Lens:** Design critic / State | **Category:** Security
- **Location:** `crates/apm-services/src/behavioral_guard.rs:559-571`
- **Evidence:**
  ```rust
        let calibrated = self.is_device_calibrated(win.device_class);
        if !calibrated {
            self.profile
                .devices
                .entry(win.device_class)
                .or_default()
                .update_baseline(&features);
            self.trust_score = 100.0;
            return BehavioralDecision::Normal {
                trust_score: 100.0,
                calibrated: false,
            };
        }
  ```
- **Why it is a bug / trigger:** `Mouse` par anomaly aur risk penalty se `trust_score` 58.0 tak girne ke baad, ek bhi active window uncalibrated `Touchpad` ya `Pen` par bhejne par line 566 `self.trust_score = 100.0` overwrite kar deti hai (jab tak `stepup_started_at` ya `AnomalyLock` trigger na hua ho), aur `anti-poisoning` guard (>= 75.0) ko bhi reset kar deti hai.
- **Impact:** Multi-device switch ya synthetic event se accumulated behavioral decay aur penalties erase ki ja sakti hain.
- **Verification:** Verified by independent Goldfish (V05 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Uncalibrated `DeviceClass` branch par `self.trust_score` ko `100.0` par reset na karein (use `.max(self.trust_score)` ya current `self.trust_score` preserve karein jab koi calibrated device already active ho).
- **How to test:** Calibrated `Mouse` par `trust_score` 60 tak girayein, phir 1 uncalibrated `Touchpad` window ingest karein — `trust_score` 60 se jump hokar 100 nahi hona chahiye.

### BUG-008: `apm-cli run`, `decrypt-export --db`, and `export` bypass vault `twofa_enabled` enforcement: 🟠 P1 Defect
- **Lens:** Design critic / Contracts | **Category:** Security / Auth Bypass
- **Location:** `crates/apm-cli/src/main.rs:285, 311-326, 353-358` & `crates/apm-cli/src/env_injector.rs:627-637`
- **Evidence:**
  ```rust
            let (resolved_env, secrets_for_mask) = if templates_need_vault(&templates) {
                let db_path = resolve_run_db_path(db, profile.as_deref())?;
                let master_pwd = read_secret(master_password, "Master Password: ")?;
                let session = unlock_vault_session_for_run(&db_path, &master_pwd)?;
  ```
- **Why it is a bug / trigger:** `VaultSession::unlock` sirf master password check karta hai; TOTP enforcement caller layer par `TwoFactorService::load` se hoti hai. `apm-cli run`, `apm-cli decrypt-export --db`, aur `apm-cli export` kabhi `twofa_enabled` load/verify nahi karte.
- **Impact:** 2FA enabled vault par bhi sirf Master Password se `apm-cli` ke through secrets extract ya `.pqvault` decrypt/export kiye ja sakte hain.
- **Verification:** Verified by independent Goldfish (V07 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Ek shared CLI unlock helper banayein jo `session.is_duress` ke baad `TwoFactorService::load` check kare, aur `enabled == true` hone par CLI TOTP prompt / `--totp` verify kare (tracked `TwoFactorService::verify_login_code`).
- **How to test:** 2FA-enabled test vault par bina TOTP verify kiye `apm-cli run` aur `apm-cli decrypt-export --db` fail hone chahiye.

### BUG-009: `switch_internal` lock drop + `apply_profile_switch` leaves old `VaultSession` active under new profile: 🟠 P1 Defect
- **Lens:** Concurrency and state | **Category:** Security / Concurrency
- **Location:** `crates/apm-ui/src-tauri/src/commands/profiles.rs:35-41` & `crates/apm-ui/src-tauri/src/state.rs:367-413`
- **Evidence:**
  ```rust
    lock_vault_and_wipe(&managed.0, Some(app), "profile_switch").await;

    let (resp, capture_protection) = {
        let mut st = managed.0.write().await;
        st.apply_profile_switch(profile_id);
        (st.registry.to_list_response(), st.capture_protection_enabled)
    };
  ```
- **Why it is a bug / trigger:** `lock_vault_and_wipe` apna write guard drop karne ke baad async cleanup (`local_llm.unload_model`, `ssh_agent.stop`) run karta hai. Is gap me agar `auth_unlock` / `hw_unlock` Profile A ke liye run ho jaye, to `st.session = Some(session_A)` set ho jaata hai; uske baad line 39 par `apply_profile_switch` `st.session` ya `st.pending_totp` clear kiye bina `st.config` aur `st.active_profile_id` ko Profile B par switch kar deta hai.
- **Impact:** Profile B ki UI/config ke neeche Profile A ka decrypted `VaultSession` (aur DEK) active reh jaata hai.
- **Verification:** Verified by independent Goldfish (V11 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `profiles_switch` aur `auth_*` / `hw_unlock` / `recovery_unlock` ko serialize karein, aur `apply_profile_switch` ke andar explicitly `self.session = None; self.pending_totp = None; self.behavioral = None;` enforce karein (ya lock+switch same write lock me karein).
- **How to test:** Profile A ke concurrent `auth_unlock` ke dauran `profiles_switch("B")` chalayein — `st.session` guarantee se `None` rehni chahiye.

### BUG-010: `profiles_delete` drops `state.0` before removal, allowing active unlocked profile deletion: 🟠 P1 Defect
- **Lens:** Concurrency and state | **Category:** State Corruption / Data Loss
- **Location:** `crates/apm-ui/src-tauri/src/commands/profiles.rs:227-251`
- **Evidence:**
  ```rust
        let next_active =
            st.registry
                .remove_profile_entry_verified(&root, &profile_id, delete_files)?;
        st.login_trackers.remove(&profile_id);
        st.totp_trackers.remove(&profile_id);
        if was_active {
            st.apply_profile_switch(&next_active);
        }
  ```
- **Why it is a bug / trigger:** Line 233 par `was_active` check karke lock drop hota hai; `lock_vault_and_wipe` (line 236) bhi lock drop karta hai. Agar is window me target profile switch/unlock ho jaye, to line 244 active profile ko registry + disk se delete kar deta hai jabki stale `was_active` ki wajah se `apply_profile_switch` nahi chalta (ya `st.session` live reh jaata hai).
- **Impact:** `profiles.json` se deleted profile ki active `VaultSession` aur config pointer desync/live reh jaate hain.
- **Verification:** Verified by independent Goldfish (V11 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Re-acquire karne par `st.active_profile_id == profile_id` aur `st.session.is_some()` dubara check karein, lock+wipe ke baad hi atomic write lock ke andar profile remove karein.
- **How to test:** Inactive profile delete ke dauran concurrent `profiles_switch` + `auth_unlock` simulate karein — active deleted state never possible.

### BUG-011: `profiles_*` commands ignore `session.is_duress`, leaking real profiles and allowing mutations in Duress mode: 🟠 P1 Defect
- **Lens:** Design critic | **Category:** Security / Plausible Deniability
- **Location:** `crates/apm-ui/src-tauri/src/commands/profiles.rs:50-54, 56-258`
- **Evidence:**
  ```rust
  #[tauri::command]
  pub async fn profiles_list(state: State<'_, ManagedState>) -> IpcResult<ProfilesListResponse> {
      let st = state.0.read().await;
      Ok(st.registry.to_list_response())
  }
  ```
- **Why it is a bug / trigger:** `auth_status`, `hw_login_slots`, aur `recovery_has_slot` Duress mode check karte hain, lekin `profiles_list`, `profiles_create`, `profiles_import_existing`, `profiles_switch`, `profiles_rename`, aur `profiles_delete` me se koi bhi `st.session.as_ref().is_some_and(|s| s.is_duress)` check nahi karta.
- **Impact:** Duress password se unlock karne par bhi adversary saari real profiles ke names, filesystem `base_dir` paths, aur `last_unlocked_at` timestamps dekh aur mutate kar sakta hai.
- **Verification:** Verified by independent Goldfish (V11 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Jab `session.is_duress == true` ho, `profiles_list` sirf active single decoy profile sanitize karke dikhaye aur `profiles_create`/`import`/`switch`/`rename`/`delete` safe error return karein.
- **How to test:** Duress password se unlock karke `profiles_list` aur `profiles_switch` call karein — baaki real profiles hidden aur immutable rehni chahiye.

### BUG-012: `launcher_auto_type` and `*_copy*` drop state lock before OS actions, racing `lock_vault_and_wipe` (+ `units` zeroize gap): 🟠 P1 Defect
- **Lens:** Concurrency and state / Design critic | **Category:** Security / Secret Exposure
- **Location:** `crates/apm-ui/src-tauri/src/commands/launcher.rs:371-378`, `crates/apm-ui/src-tauri/src/platform/windows_autotype.rs:276-299`, `crates/apm-ui/src-tauri/src/commands/generator.rs:115-138`
- **Evidence:**
  ```rust
        (target, Zeroizing::new(dec.username), dec.password, otp_opt, seq)
    };

    hide_quick_launcher(&state.0, &app).await;

    let res = tokio::task::spawn_blocking(move || {
        let otp_str = totp.as_ref().map(|z| z.as_str().to_string());
        crate::platform::execute_autotype(&target, &seq, &username, &password, otp_str.as_deref())
  ```
- **Why it is a bug / trigger:** Auto-type aur saari `*_copy*` commands `state.0.write()` drop karne ke baad sleeps (`90ms`+`60ms`), `SendInput`, ya `clipboard.copy_secret` chalati hain. Agar beech me `lock_vault_and_wipe` (`Win+L`, idle, `auth_lock`) chal jaye to vault lock hone aur `clipboard.clear_now` run hone *ke baad* plaintext secret type ya clipboard par write ho jaata hai. Saath hi: `totp` unzeroized `String` me copy hota hai (`launcher.rs:376`), `send_unicode_text_checked` (`windows_autotype.rs:279`) early `verify_target_focus_intact?` par `units` zeroize nahi karta, aur `generator_copy_raw` (`generator.rs:115`) `require_session()` check hi nahi karta.
- **Impact:** Vault lock ho jaane ke baad bhi secrets external window/clipboard par leak ho sakte hain; plaintext UTF-16 `units` heap me bach sakte hain.
- **Verification:** Verified by independent Goldfish (V13 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `lock_epoch` + active lock cancellation token pass karke clipboard/auto-type se pehle re-validate karein (aur clipboard/autotype lock ke andar `lock_epoch` check karein), `totp` ko `&str` se pass karein, `units` ke liye `Zeroizing<Vec<u16>>` use karein, aur `generator_copy_raw` par `require_session()` lagayein.
- **How to test:** Lock epoch bump hone ke baad pending copy/autotype abort hona chahiye; locked vault par `generator_copy_raw` reject hona chahiye.

### BUG-013: `set_private_clipboard_text` sets `CF_UNICODETEXT` before Win+V exclusion flags without error rollback: 🟠 P1 Defect
- **Lens:** Design critic / Boundaries and exceptions | **Category:** Security / Win32 Clipboard
- **Location:** `crates/apm-ui/src-tauri/src/platform/windows.rs:480-497` & `crates/apm-ui/src-tauri/src/clipboard.rs:97`
- **Evidence:**
  ```rust
        write_clipboard_format_bytes(u32::from(CF_UNICODETEXT), &utf16_bytes)?;

        let fmt_history: Vec<u16> = "CanIncludeInClipboardHistory\0".encode_utf16().collect();
        let fmt_cloud: Vec<u16> = "CanUploadToCloudClipboard\0".encode_utf16().collect();
        let fmt_monitor: Vec<u16> = "ExcludeClipboardContentFromMonitorProcessing\0"
            .encode_utf16()
            .collect();

        write_clipboard_format_bytes(register_format_id(&fmt_history)?, &0u32.to_le_bytes())?;
  ```
- **Why it is a bug / trigger:** Line 485 par `CF_UNICODETEXT` clipboard me rakhne ke baad agar lines 493–495 par `RegisterClipboardFormatW` ya `SetClipboardData` fail hokar `?` return kare, to `EmptyClipboard()` dubara call kiye bina `ClipboardGuard::drop` `CloseClipboard()` call kar deta hai. Windows ko plaintext text bina exclusion metadata milta hai aur `ClipboardManager::copy_secret` `Err` ki wajah se auto-clear timer bhi start nahi karta.
- **Impact:** Partial failure par plaintext password bina `Win+V` exclusion aur bina 30s auto-wipe ke clipboard me chhoot jaata hai.
- **Verification:** Verified by independent Goldfish (V14 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Pehle exclusion format IDs register karein (before writing `CF_UNICODETEXT`), ya error branch par explicit `EmptyClipboard()` call karein before `CloseClipboard()`.
- **How to test:** Format registration failure inject karke verify karein ki `CloseClipboard()` ke waqt clipboard empty rahe.

### BUG-014: `verify_argon2_phc` skips `validate_argon2_bounds` on untrusted PHC strings: 🟠 P1 Defect
- **Lens:** Boundaries and exceptions / Design critic | **Category:** Availability / DoS
- **Location:** `crates/apm-crypto/src/kdf.rs:133-140`
- **Evidence:**
  ```rust
  pub fn verify_argon2_phc(password: &str, phc_str: &str) -> bool {
      let Ok(parsed) = PasswordHash::new(phc_str) else {
          return false;
      };
      Argon2::default()
          .verify_password(password.as_bytes(), &parsed)
          .is_ok()
  }
  ```
- **Why it is a bug / trigger:** Untrusted ya tampered SQLite `master_auth.password_hash` me agar `m=4194304,t=99999,p=1` jaisa PHC string ho, to `verify_argon2_phc` (aur V1 `verify_v1_master_password`) `validate_argon2_bounds` check kiye bina `Argon2::default().verify_password` run karta hai.
- **Impact:** OOM crash (multi-GB allocation) ya CPU hang.
- **Verification:** Verified by independent Goldfish (V08 Claim 1 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `parsed.params` se `m`, `t`, `p` extract karke `validate_argon2_bounds` aur `argon2id` algorithm verify karne ke baad hi `verify_password` run karein.
- **How to test:** `$argon2id$v=19$m=4194304,t=100,p=1$...` par `verify_argon2_phc` immediately `false` return kare bina memory allocate kiye.

### BUG-015: `decrypt_v1_file` routes any `0x01`-prefixed byte stream unconditionally to AES-256-GCM: 🟠 P1 Defect
- **Lens:** Boundaries and exceptions / Codebase details | **Category:** Data Compatibility / Decryption
- **Location:** `crates/apm-crypto/src/legacy.rs:210-221`
- **Evidence:**
  ```rust
    if encrypted_data[0] == V1_AES256_VERSION_BYTE {
        if encrypted_data.len() < 1 + 16 + V1_NONCE_LEN + 16 {
            return Err(CryptoError::DecryptionFailed);
        }
        let salt = &encrypted_data[1..17];
        let nonce = &encrypted_data[17..17 + V1_NONCE_LEN];
        let ct = &encrypted_data[17 + V1_NONCE_LEN..];
        let key = derive_v1_pbkdf2_key(password, salt, pbkdf2_iterations, b"vault")?;
  ```
- **Why it is a bug / trigger:** Legacy V1 Fernet exports (`salt(16B) || "gAAAA..."`) random 16-byte salt se start hote hain; ~1 in 256 files ka `salt[0] == 0x01` hota hai. `decrypt_v1_file` byte 16 ke `gAAAA` prefix ko check kiye ya fallback kiye bina line 218 par `DecryptionFailed` return kar deta hai.
- **Impact:** Lagbhag 0.39% valid V1 Fernet backups decrypt/preview nahi ho paate.
- **Verification:** Verified by independent Goldfish (V09 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `aes256_gcm_decrypt` fail hone par (ya jab `encrypted_data.len() >= 116 && &encrypted_data[16..21] == b"gAAAA"`) Fernet decryption path par fall back karein.
- **How to test:** Random salt ke first byte ko `0x01` force karke V1 Fernet payload encrypt karein aur `decrypt_v1_file` se round-trip pass karayein.

### BUG-016: `decrypt_pq_file` falls back to 6-byte `PQ_FILE_MAGIC` AAD if 50-byte header AAD fails: 🟠 P1 Defect
- **Lens:** Contradictions / Design critic | **Category:** Cryptography
- **Location:** `crates/apm-crypto/src/envelope.rs:150-157`
- **Evidence:**
  ```rust
    xchacha_decrypt(&key, aead_blob, header)
        .or_else(|_| xchacha_decrypt(&key, aead_blob, PQ_FILE_MAGIC))
  ```
- **Why it is a bug / trigger:** Line 157 ke fallback se 6-byte `APMPQ1` magic-only AAD wali file accept hoti hai, jisse bytes `6..50` (`m_cost`, `t_cost`, `p_cost`, `salt`) AEAD tag se unauthenticated reh jaate hain (saath hi har galat password par double AEAD attempt hota hai).
- **Impact:** Strict header-AAD integrity guarantee kamzor hoti hai.
- **Verification:** Verified by independent Goldfish (V08 Claim 2 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `PQ_FILE_MAGIC`-only legacy fallback remove karein (ya explicit migration flag/API me isolate karein) so `APMPQ1` always full 50-byte header authenticate kare.
- **How to test:** `PQ_FILE_MAGIC` AAD se sealed blob ko `decrypt_pq_file` reject kare.

### BUG-017: `percent_decode_simple` uses `u8 as char` (Latin-1), corrupting UTF-8 in `nk://` targets/labels: 🟠 P1 Defect
- **Lens:** Boundaries and exceptions / Codebase details | **Category:** Data Correctness / CLI
- **Location:** `crates/apm-cli/src/env_injector.rs:275-293`
- **Evidence:**
  ```rust
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                out.push(val as char);
                i += 3;
                continue;
            }
            out.push(bytes[i] as char);
  ```
- **Why it is a bug / trigger:** `nk://notes/café/content` ya `nk://notes/caf%C3%A9/content` ke UTF-8 bytes `0xC3 0xA9` ko byte-by-byte `u8 as char` push karne par `"cafÃ©"` ban jaata hai (saath hi `from_str_radix` `%+A` jaisa leading `+` bhi accept karta hai).
- **Impact:** Non-ASCII entry titles/websites/custom labels CLI secret injection me resolve nahi ho paate.
- **Verification:** Verified by independent Goldfish (V10 Claim 1 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Raw bytes ko `Vec<u8>` me decode karke (`hex::is_ascii_hexdigit` validate karte hue) ek saath `String::from_utf8` se UTF-8 me convert karein.
- **How to test:** `"Café"` / `"Caf%C3%A9"` vault entries ke saath `apm-cli run` lookup test chalayein.

### BUG-018: `stream_redacted_pipe` masks line-by-line, leaking multi-line secrets in `apm-cli run`: 🟠 P1 Defect
- **Lens:** Design critic / Boundaries and exceptions | **Category:** Security / Secret Leak
- **Location:** `crates/apm-cli/src/env_injector.rs:548-568`
- **Evidence:**
  ```rust
            buf.clear();
            match br.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).into_owned();
                    let cleaned = redact_line(line, &secrets);
  ```
- **Why it is a bug / trigger:** Multi-line secure note / SSH PEM key ya CRLF (`\r\n`) output jab child stdout/stderr par print hota hai, `read_until(b'\n')` ek baar me ek hi line padhta hai, isliye `line.contains(multi_line_secret)` hamesha `false` rehta hai.
- **Impact:** Child output masking enabled hone par bhi multi-line injected secrets plaintext me terminal/logs par print ho jaate hain.
- **Verification:** Verified by independent Goldfish (V10 Claim 2 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Multi-line secrets ke non-trivial line fragments (`>= 4` chars, `\r\n`/`\n` normalized) bhi redact list me index karein ya rolling cross-line buffer (`Aho-Corasick` / sliding window) se redact karein.
- **How to test:** Multi-line note inject karke child process se print karwayein aur verify karein har line `[NK_REDACTED]` ho.

### BUG-019: `apm-cli run` exposes explicit `"Duress mode vault..."` error string: 🟠 P1 Defect
- **Lens:** Design critic / Contradictions | **Category:** Security / Plausible Deniability
- **Location:** `crates/apm-cli/src/env_injector.rs:188-190, 627-637`
- **Evidence:**
  ```rust
    let cfg = AppConfig::for_db_file(db_path);
    let session = VaultSession::unlock(&cfg, master_password)?;
    if session.is_duress {
        return Err("Duress mode vault cannot be used for CLI secret injection".into());
    }
  ```
- **Why it is a bug / trigger:** Duress password se `apm-cli run` chalane par explicitly stderr par print hota hai ki Duress mode vault active hai (jabki decoy vault ka maqsad normal decoy lookup dikhana ya generic failure dena hota hai).
- **Impact:** Coercer/adversary ko real vault ke existence ka direct proof mil jaata hai.
- **Verification:** Verified by independent Goldfish (V10 Claim 3 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Ya to decoy vault ke entries par hi normally `nk://` resolve hone dein (true plausible deniability) ya generic `"Invalid vault key or entry"` message dein without mentioning `"Duress"`.
- **How to test:** Duress vault par `apm-cli run` chalakar stderr me `"duress"` substring na hone ki assertion lagayein.

### BUG-020: `import_vault_file` has `symlink_metadata`/`meta.len()` TOCTOU and unbounded chunk loop: 🟠 P1 Defect
- **Lens:** Design critic / Boundaries and exceptions | **Category:** Security / Resource Exhaustion
- **Location:** `crates/apm-services/src/file_locker.rs:154-223, 265`
- **Evidence:**
  ```rust
    let meta = fs::symlink_metadata(source_path)
        .map_err(|e| ServiceError::Export(format!("Cannot open {}: {e}", source_path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
  ```
- **Why it is a bug / trigger:** `symlink_metadata` + `meta.len()` check aur `File::open(source_path)` (`line 186`) ke beech race window hai (no `FILE_FLAG_OPEN_REPARSE_POINT` / `O_NOFOLLOW` or handle metadata re-check), aur chunk loop (`lines 202-223`) `MAX_VAULT_FILE_BYTES` (50 MiB) check nahi karta; line 265 stale `plain_size` save karta hai jisse `preview_vault_file_text` oversized blob RAM me load kar sakta hai.
- **Impact:** Symlink check aur 50 MiB limit bypass ho sakti hai.
- **Verification:** Verified by independent Goldfish (V15 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `shredder.rs` ki tarah reparse/nofollow open + `file.metadata()` on opened handle use karein aur read loop me running byte total <= `MAX_VAULT_FILE_BYTES` enforce karke actual byte count DB me store karein.
- **How to test:** Stream reader par 50 MiB+1 byte feed par import abort hone ka unit test add karein.

### BUG-021: SSH Agent accept loop dies permanently at `max_instances(16)` while `status()` reports `running: true`: 🟠 P1 Defect
- **Lens:** Concurrency and state / Readiness | **Category:** Availability / Diagnostics
- **Location:** `crates/apm-services/src/ssh_agent.rs:1015-1022, 1042-1055`
- **Evidence:**
  ```rust
                match bind_next_pipe_instance(&pipe_name_loop, &sd) {
                    Ok(next_server) => current_server = next_server,
                    Err(err_msg) => {
                        *last_err_loop.write().await = Some(err_msg);
                        break;
                    }
                }
  ```
- **Why it is a bug / trigger:** 16 concurrent clients pipe hold kar lein (read timeout nahi hai) to 17th `bind_next_pipe_instance` fail hokar accept loop `break` kar deta hai (`connect()` error at `984` bhi yahi karta hai). Loop exit hone ke baad bhi `status()` hardcoded `running: true` deta hai, `sync_ssh_agent` loop restart nahi karta, aur `reload_keys` purana pipe error overwrite kar deta hai.
- **Impact:** SSH agent silently permanently dead ho jaata hai jab tak vault lock/unlock na ho.
- **Verification:** Verified by independent Goldfish (V16 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `Semaphore` (`16` permits) ya backoff retry on `ERROR_PIPE_BUSY` use karein bina accept loop tode, `serve_pipe_client` me I/O timeout lagayein, aur `AtomicBool` `running` flag ko loop exit par `false` set karein.
- **How to test:** 16 simultaneous pipe clients open-close karke 17th client connect karayein aur `status().running` check karein.

### BUG-022: `start_https_gateway` has no TLS handshake timeout, HTTP timer, or connection cap (Slowloris DoS): 🟠 P1 Defect
- **Lens:** Design critic | **Category:** Security / Availability
- **Location:** `crates/apm-gateway/src/server.rs:221-252`
- **Evidence:**
  ```rust
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                            return;
                        };
  ```
- **Why it is a bug / trigger:** `accept` se spawn hone wali tasks par koi max-connection semaphore, TLS handshake timeout, Hyper timer (`header_read_timeout` bina Timer inactive rehta hai), HTTP serve timeout, ya shutdown cancellation nahi hai (`RateLimiter` sirf parsed `POST /api/v1/ai` ke andar chalta hai).
- **Impact:** Slow/stalled TCP/TLS connections se gateway file descriptors aur tasks exhaust ho sakte hain.
- **Verification:** Verified by independent Goldfish (V17 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Active connection `Semaphore`, `tokio::time::timeout` around `acceptor.accept` aur `serve_connection`, Hyper `TokioTimer`, aur shutdown `CancellationToken` add karein.
- **How to test:** TCP connect karke 0 bytes bhejne wale client par handshake timeout ke andar socket close hona test karein.

### BUG-023: Jumping to a quarantined login from Health/CommandPalette before `items` loads breaks Repair UI: 🟠 P1 Defect
- **Lens:** Concurrency and state | **Category:** UI / Functional Defect
- **Location:** `crates/apm-ui/frontend/src/features/passwords/PasswordsWorkspace.tsx:181-214`
- **Evidence:**
  ```tsx
    const summary = items.find((i) => i.id === selectedId);
    if (summary?.quarantined) {
      setDetail({
        id: summary.id,
        website: summary.website,
        username: summary.username,
  ```
- **Why it is a bug / trigger:** Health tab me "Repair" dabane (ya search filter/unmounted state se CommandPalette jump karne) par `PasswordsWorkspace` ke paas `items` khali ya filtered rehta hai, aur `items` `useEffect` dependency array (`[selectedId, focusTrigger, detailRefreshSeq]`) me bhi nahi hai. Effect `passwords_reveal` call karke error dikhata hai aur `"Select a login to inspect"` screen par atka rehta hai.
- **Impact:** User Health tab se direct V1 quarantined password Repair nahi kar paata.
- **Verification:** Verified by independent Goldfish (V18 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `passwords_reveal` backend/frontend contract ko quarantined summary/metadata cleanly return karne dein ya `useEffect` ko `items` / `selectedSummary?.quarantined` par depend karwayein (without recording `SecretRevealOrCopy` when quarantined).
- **How to test:** Health tab se quarantined item par Repair click karein — direct Repair UI khulni chahiye.

### BUG-024: `hw_login_slots` does not re-fetch when switching between two initialized hardware-unlock profiles: 🟠 P1 Defect
- **Lens:** Concurrency and state | **Category:** Auth UX / State Bug
- **Location:** `crates/apm-ui/frontend/src/features/auth/AuthScreens.tsx:90-98`
- **Evidence:**
  ```tsx
  useEffect(() => {
    if (!status.initialized || !status.has_hardware_unlock || status.twofa_required) {
      setHwSlots([]);
      return;
    }
    callIpc<HardwareSlotSummary[]>("hw_login_slots")
      .then(setHwSlots)
      .catch(() => setHwSlots([]));
  }, [status.initialized, status.has_hardware_unlock, status.twofa_required]);
  ```
- **Why it is a bug / trigger:** `<AuthScreens />` par profile-keyed `key` nahi hai aur line 98 dependencies me `activeProfile?.id` missing hai. Profile A -> Profile B (dono hardware-unlock enabled) switch karne par Profile A ke `hwSlots` UI me dikhte rehte hain (saath hi stale `hw_login_slots` promise par cancellation guard bhi nahi hai).
- **Impact:** Hardware quick-unlock click karne par wrong profile slot ID jaati hai aur unlock fail hota hai.
- **Verification:** Verified by independent Goldfish (V19 Claim 1 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** `activeProfile?.id` ko effect deps + reset effect me add karein (ya `<AuthScreens key={activeProfile?.id ?? "default"} ... />` lagayein) aur async cleanup flag add karein.
- **How to test:** Two hardware-enabled profiles ke beech switch karke verify karein ki slots refresh hon.

### BUG-025: `App.tsx` `refreshAuth`, `refreshProfiles`, and unawaited `audit_status` lack race/cancellation guards: 🟠 P1 Defect
- **Lens:** Concurrency and state | **Category:** UI State / Auth Consistency
- **Location:** `crates/apm-ui/frontend/src/App.tsx:62-92`
- **Evidence:**
  ```tsx
    if (!st.locked) {
      callIpc<AuditVerificationReport>("audit_status")
        .then((rep) => {
          setAuditBanner(rep.tamper_detected || rep.unseen_alert_count > 0 ? rep : null);
        })
        .catch(() => setAuditBanner(null));
    } else {
  ```
- **Why it is a bug / trigger:** `vault-locked`, `profile-switched`, aur `onAuthenticated` overlapping `refreshAuth()` chalate hain bina sequence counter ke; `profiles_switch` ek hi switch me 3 refreshes trigger kar sakta hai. Out-of-order response ya unawaited `audit_status` lock ke baad bhi unlocked `authStatus` ya `auditBanner` set kar sakta hai.
- **Impact:** Stale profile metadata, stale audit alerts, ya lock race overwrite UI ko out-of-sync kar sakta hai.
- **Verification:** Verified by independent Goldfish (V19 Claim 2 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Monotonic `refreshSeqRef` counter lagayein aur har `await`/`.then` ke baad `reqSeq !== refreshSeqRef.current` par stale result discard karein.
- **How to test:** Fast unlock -> lock / profile switch transitions par final UI state hamesha latest locked/active profile reflect kare.

### BUG-026: Missing `busy` double-submit guards across core vault CRUD workspaces (and synchronous ref guard in `AuthScreens`): 🟠 P1 Defect
- **Lens:** Concurrency and state | **Category:** Data Integrity / Auth Attempts
- **Location:** `crates/apm-ui/frontend/src/features/passwords/PasswordsWorkspace.tsx:282-299` (plus `CardsWorkspace.tsx:146-164`, `NotesWorkspace.tsx:89-97`, `IdentitiesWorkspace.tsx:182-193`, `BackupCodesWorkspace.tsx:69-78`, `AuthScreens.tsx:139-172, 230-240`)
- **Evidence:**
  ```tsx
  const handleSave = async (forceOverwrite = overwriteConfirm) => {
    setFormError(null);
    try {
      const id = await callIpc<number>("passwords_save", {
        id: editingId,
  ```
- **Why it is a bug / trigger:** Paanchon CRUD workspaces me save/delete/create actions par koi `busy`/`saving` state ya ref guard nahi hai (`handleSave` double-click par do `passwords_save` with `id: null` bhejta hai, causing duplicate backup platforms ya spurious `DUPLICATE_ENTRY`). `AuthScreens` me `busy` state button disable karta hai par same-tick Enter/submit ke liye synchronous `useRef` guard nahi hai (`handleSwitchProfile` par `busy` hi nahi hai).
- **Impact:** Accidental double-click/Enter par duplicate records, spurious overwrite errors, ya double failed auth attempts consume hote hain.
- **Verification:** Verified by independent Goldfish (V20 `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Shared `savingRef`/`saving` state har mutating form aur workspace delete/create action par lagayein, aur `AuthScreens` handlers me synchronous `busyRef` + `handleSwitchProfile` guard add karein.
- **How to test:** Save / Create button double-click karke verify karein sirf ek IPC call dispatch ho.

---

### Verified P2 Polish Findings (`BUG-027`–`BUG-065`)

- **BUG-027** (`crates/apm-crypto/tests/crypto_security.rs:175-180`): Test `m_cost_kib` (bytes `6..10`) ke bajay `salt` (bytes `24..28`) corrupt karta hai aur error variant check nahi karta, jisse `decrypt_pq_file` Argon2 bounds check untested reh jaata hai. (*Test audit | Verified by independent Goldfish V08*)
- **BUG-028** (`crates/apm-crypto/src/lib.rs:58-62, 79-84`): `PinnedSecret32::drop` / `zeroize_in_place` 32-byte heap `Box<[u8; 32]>` par `VirtualUnlock` *pehle* aur `zeroize()` *baad* me call karta hai, jisse same 4KB OS heap page par maujood live `vault_dek` unpin ho sakti hai (non-Windows par `lock_slice` no-op hai). (*Concurrency/Security | Verified by independent Goldfish V21*)
- **BUG-029** (`crates/wasm-share/src/lib.rs:44-56, 168-174`): `wasm_decrypt_share` `Box<[u8]>` (`align=1`) se aane wale `out_len_ptr` par aligned `*mut u32` store karta hai, `iterations` par upper cap nahi hai (`u32::MAX` browser freeze), aur `sharing.rs:1374` error check se pehle `DataView.getUint32` padhta hai. (*Safety/DoS | Verified by independent Goldfish V21*)
- **BUG-030** (`crates/apm-crypto/src/shamir.rs:96-138`): `combine_shares_32` `shares[..threshold]` slice karke trailing `shares[threshold..]` ke duplicates, invalid `x`, ya inconsistent shares ko silently ignore kar deta hai. (*Boundaries | Verified by independent Goldfish V21*)
- **BUG-031** (`crates/apm-crypto/src/kdf.rs:83-164`): `derive_master_kek` empty `&[]` pepper accept karta hai, `hash_master_password_argon2id` empty password accept karta hai, aur `derive_v1_pbkdf2_key` `iterations == 0` par error ke bajay `U_1` (`iterations = 1` output) return karta hai. (*Contracts | Verified by independent Goldfish V35*)
- **BUG-032** (`crates/apm-crypto/src/lib.rs:172-198, 327-329`): `unseal_with_password` `sealed.kdf_algorithm` validate nahi karta, aur `verify_and_assemble` `pq_dek` vs `vault_dek` comparison non-constant-time `!=` se karta hai. (*Contracts/Crypto | Verified by independent Goldfish V35*)
- **BUG-033** (`crates/apm-cli/src/main.rs:54-61, 192-205`): `apm-cli migrate` `--pepper` ko CWD `data/pepper.key` default karta hai bhale `--db` dusri directory me ho (aur `ensure_v3_schema_columns` bhi nahi chalata), jisse subsequent unlock galat pepper path ki wajah se fail hota hai. (*Contracts | Verified by independent Goldfish V22*)
- **BUG-034** (`crates/apm-core/src/audit_log.rs:179-217`): `MAX_AUDIT_ROWS` exceed hone par `append_sealed_audit_event` `seq <= cutoff_seq` delete aur anchor HMAC sign kar deta hai bina existing anchor ya pruned prefix hash/MAC chain verify kiye. (*Security/Audit | Verified by independent Goldfish V22*)
- **BUG-035** (`crates/apm-core/src/audit_log.rs:275-283, 447-449`): `audit_last_acknowledged_seq` `settings` me plaintext/unauthenticated stored hai; offline `i64::MAX` set karne par future security alerts bina `tamper_detected` ke hide ho jaate hain. (*Security/Audit | Verified by independent Goldfish V22*)
- **BUG-036** (`crates/apm-core/src/migration.rs:441-452`): V1 migration par corrupt `twofa_secret_key` delete hota hai par `twofa_enabled = true` reset nahi hota, jisse unlock ke baad permanent TOTP lockout ho jaata hai. (*State/Migration | Verified by independent Goldfish V23*)
- **BUG-037** (`crates/apm-core/src/db.rs:797-828`): `restore_vault_backup` live `self.conn` par seedha overwrite karta hai, validation me V4 tables ignore karta hai, aur failure par `snapshot_path` se rollback nahi karta. (*Data Integrity | Verified by independent Goldfish V23*)
- **BUG-038** (`crates/apm-cli/src/env_injector.rs:263-270`): `find_nk_token_end` `':'` par break karta hai, jisse URL scheme ya port (`localhost:5432`) aur title colons (`Prod: DB`) bina percent-encoding ke truncate ho jaate hain (`splitn`/`rsplit_once` par `/` bhi fragile hai). (*Boundaries | Verified by independent Goldfish V34*)
- **BUG-039** (`crates/apm-core/src/hardware_unlock.rs:254-268, 412-415`): `unlock_session_with_hardware_provider` callers ko `bypass_totp` bool ke saath unlocked `VaultSession` return karta hai aur `enroll_hardware_slot_with_id` khud master password verify nahi karta (UI caller `commands/hardware.rs:90` karta hai). (*Contracts | Verified by independent Goldfish V23*)
- **BUG-040** (`crates/apm-ui/src-tauri/src/clipboard.rs:195-230`, `state.rs:733`): `clear_now` / `clear_if_matching` `self.backend.get_text()?` par fail hota hai jab OS clipboard me image/file ho, jisse `expected_hash` aur `cancel_tx` lock par bhi clear nahi hote. (*Boundaries | Verified by independent Goldfish V24*)
- **BUG-041** (`crates/apm-ui/src-tauri/src/platform/windows.rs:152-166`, `commands/settings.rs:336-361`): `apply_hotkey_registration` naya shortcut fail hone se pehle purana working `HOTKEY_ID_LAUNCHER` unregister kar deta hai jabki `settings_set_launcher_config` failed shortcut DB me save kar deta hai. (*Boundaries | Verified by independent Goldfish V24*)
- **BUG-042** (`crates/apm-ui/src-tauri/src/main.rs:124-136`): `on_window_event` Win32 UI thread par `block_on(shared_win.read())` call karta hai, jisse long `state.0.write()` par UI freeze ya deadlock ho sakta hai. (*Concurrency | Verified by independent Goldfish V25*)
- **BUG-043** (`crates/apm-ui/src-tauri/src/commands/export.rs:97-101` + `auth.rs`, `settings.rs`, `recovery.rs`, `files.rs`): Blocking Argon2id KDFs aur 50 MiB sync file/SQLite crypto I/O `state.0.write().await` pakad kar Tokio async workers par run hote hain. (*Concurrency | Verified by independent Goldfish V25*)
- **BUG-044** (`crates/apm-ui/src-tauri/src/commands/recovery.rs:79-89`): `recovery_unlock_with_shares` `check_ready()` cooldown skip karta hai aur failed Shamir shares par na `record_failure()` chalata hai na audit event likhta hai. (*Security/Brute-Force | Verified by independent Goldfish V24*)
- **BUG-045** (`crates/apm-ui/src-tauri/src/commands/ai.rs:173-254`): `ai_local_set_dir` / `ai_local_reset_default_dir` `state.0` ke bahar `local_llm` mutate karke re-acquire par `active_profile_id`, `lock_epoch`, aur `session.is_duress` re-check nahi karte. (*Concurrency/TOCTOU | Verified by independent Goldfish V25*)
- **BUG-046** (`crates/apm-ui/src-tauri/src/commands/export.rs:127-146`): `scope_kind != "all"` par `ExportVaultRequest` cards/identities fields nahi leta aur `..Default::default()` se unhe silently `CategoryScope::None` set kar deta hai. (*Contracts | Verified by independent Goldfish V26*)
- **BUG-047** (`crates/apm-ui/src-tauri/src/commands/launcher.rs:373-378`, `windows_autotype.rs:320`): `launcher_auto_type` `hide_quick_launcher` ke baad 90ms sleep + `SetForegroundWindow` (unchecked return) chalata hai, jisse OS foreground transfer reject hokar Auto-Type abort ho sakta hai. (*Win32 Focus | Verified by independent Goldfish V26*)
- **BUG-048** (`crates/apm-services/src/ssh_agent.rs:1002-1013, 1062-1069, 1138-1173`): `SshAgentHandle::stop()` spawned `serve_pipe_client` tasks cancel/track nahi karta, isliye blocked pipe/confirm_sign task `Arc<LoadedSshKey>` secrets RAM me rakhta hai. (*Concurrency/Zeroize | Verified by independent Goldfish V28*)
- **BUG-049** (`crates/apm-services/src/behavioral_guard.rs:573-600`): Pointer windows se calibration hone ke baad pure-keystroke windows `score_window` -> `None` par early return ho kar `update_baseline` tak kabhi nahi pahunchti. (*State/Coverage | Verified by independent Goldfish V33*)
- **BUG-050** (`crates/apm-services/src/phishing_guard.rs:458-488`): Substring match `contains("{ref_core}.")` legit domains jaise `fedex.com.br` (`"x.com."`) aur regional ccTLDs (`google.com.br`) par `Critical` false positives deta hai. (*Logic | Verified by independent Goldfish V27*)
- **BUG-051** (`crates/apm-services/src/phishing_guard.rs:344-360`): `AT_AUTHORITY_SPOOF` sirf `!username().is_empty()` check karta hai, jisse `https://:paypal.com@attacker.example` aur unparseable `@` fallback bypass ho jaate hain. (*Security | Verified by independent Goldfish V27*)
- **BUG-052** (`crates/apm-services/src/gdrive.rs:354-365`): `load_client_secrets` `credentials.json` ke unvalidated `auth_uri` aur `token_uri` bina HTTPS/Google origin check ke accept aur persist karta hai. (*Security/SSRF | Verified by independent Goldfish V29*)
- **BUG-053** (`crates/apm-services/src/gdrive.rs:440-478`): `run_loopback_oauth_flow` sirf ek TCP connection `accept()` karta hai aur `/callback` path ya preconnect/favicon requests ignore karke abort ho jaata hai. (*Concurrency/Reliability | Verified by independent Goldfish V29*)
- **BUG-054** (`crates/apm-services/src/sharing.rs:104-126, 513-536`): `cleanup_expired` OTPs 2 min par delete karta hai jabki shares 30 min tak zinda rehte hain, jisse `/view/{share_id}` dead link par bhi active OTP form render karta hai. (*State | Verified by independent Goldfish V27*)
- **BUG-055** (`crates/apm-gateway/src/server.rs:132-144`): `handle_ai` synchronous `state.replay_cache` `std::sync::Mutex` ko poori ML-KEM/RSA decapsulation, HMAC, AEAD decrypt, aur JSON parsing par hold karta hai. (*Concurrency | Verified by independent Goldfish V30*)
- **BUG-056** (`crates/apm-gateway/src/rate_limit.rs:108-121`): `RateLimiter::allow` par distinct IP bucket cap nahi hai aur >= 128 IPs par har request par `O(N)` `retain` scan chalta hai. (*Design/DoS | Verified by independent Goldfish V30*)
- **BUG-057** (`crates/apm-services/src/importer.rs:899-907`, `commands/export.rs:252-276`): `commit_import` DB commit ke baad `shred_file_securely` fail hone par `Err` return karta hai aur UI `IMPORT_COMMITTED` audit log skip kar deta hai. (*State/Atomicity | Verified by independent Goldfish V29*)
- **BUG-058** (`crates/apm-services/src/local_llm.rs:334-376, 433-437, 635-661`): `generate_chat` `LoadedGemmaEngine` ko `self.runtime` se nikal kar `spawn_blocking` me chalata hai, jisse lock-time `unload_model()` weights unload kiye bina return karta hai aur `status()` `installed_unloaded` dikhata hai. (*Concurrency/Zeroize | Verified by independent Goldfish V26*)
- **BUG-059** (`crates/apm-ui/frontend/src/features/auth/AuthScreens.tsx:71-84, 106-117`): Profile switch par `cadenceRef.current.reset()` nahi hota aur in-flight `generator_score` promise cancel nahi hoti. (*Concurrency/State | Verified by independent Goldfish V30*)
- **BUG-060** (`crates/apm-ui/frontend/src/features/launcher/QuickLauncher.tsx:38-46, 102-118`): `clearEphemeral` `query = ""` set karta hai jo non-empty query ke baad `useEffect` se turant `launcher_search` chala kar hidden window me 25 items dubara load kar deta hai. (*State/Privacy | Verified by independent Goldfish V31*)
- **BUG-061** (`crates/apm-ui/frontend/src/features/launcher/QuickLauncher.tsx:125-147, 331-333`): QuickLauncher unlock button `!masterPwd` / `totpCode.length !== 6` / `backoffSecs` check nahi karta, empty inputs submit hone par auth attempt waste hota hai. (*Boundaries | Verified by independent Goldfish V31*)
- **BUG-062** (`crates/apm-ui/frontend/src/features/settings/SettingsWorkspace.tsx:343-349, 1445`): `handleAckAudit` aur inline `profiles_switch` me error catch nahi hai, aur Settings se audit acknowledge karne par `App.tsx` ka `auditBanner` clear nahi hota. (*Boundaries/State | Verified by independent Goldfish V31*)
- **BUG-063** (`crates/apm-ui/frontend/src/features/generator/GeneratorWorkspace.tsx:19-32, 111-113`): `GeneratorWorkspace.roll()` me `try/catch` aur sequence guard nahi hai (`generator_copy_raw` par `.catch` missing), jisse stale ya failed output screen par reh sakta hai. (*Boundaries/State | Verified by independent Goldfish V32*)
- **BUG-064** (`crates/apm-ui/frontend/src/App.tsx:167-212`): `BehavioralStepUpModal` aur `SshSignConfirmModal` open hone par bhi `App.tsx` ke global shortcuts (`Ctrl+K`/`N`/`B`/`L`/`/`) aur `notifyActivity` active rehte hain. (*Concurrency/UI | Verified by independent Goldfish V32*)
- **BUG-065** (`crates/apm-ui/frontend/src/lib/behavioralCollector.ts:37-48, 124-128, 169-171, 181-183`): `activeDevice` `"touchpad"`/`"pen"` hone ke baad `"mouse"` par wapas nahi aata, aur `KeystrokeCadenceTracker` OS `ev.repeat` keydowns filter nahi karta (`AuthScreens.tsx:507,670` par bhi). (*Codebase details | Verified by independent Goldfish V32*)

### Same-Context P2 Polish Findings (`BUG-066`–`BUG-075`, not independently Goldfish-verified)

- **BUG-066** (`fuzz/fuzz_targets/fuzz_envelope_decrypt.rs:10-13`): `fuzz_envelope_decrypt` signature check aur high `m_cost` OOM me atakta hai; `apm-crypto/tests/*` me `file_cipher.rs` aur `tls_x25519mlkem768_*` tests missing hain. (*Test audit | Same-context only*)
- **BUG-067** (`crates/apm-cli/tests/cli_smoke.rs:311-314`): `apm-cli run` integration tests `#[cfg(windows)]` tak limited hain aur UTF-8, multi-line masking, `--profile`, aur 2FA cases cover nahi karte. (*Test audit | Same-context only*)
- **BUG-068** (`crates/apm-services/src/ssh_agent.rs:990-1015`): `spawn_accept_loop` `bind_next_pipe_instance` se pehle `serve_pipe_client` spawn karta hai, jisse quick disconnect par zero-instance window banta hai. (*Concurrency | Same-context only*)
- **BUG-069** (`crates/apm-services/src/gdrive.rs:394-400`): `set_token_and_save` `drive_token.json` directly write karne ke baad `restrict_file_to_owner` call karta hai (brief ACL/truncation window). (*Design critic | Same-context only*)
- **BUG-070** (`crates/apm-services/tests/services_phase3.rs:294-304`): Integration tests selective notes export, PDF custom fields, multi-device behavioral reset, SSH pipe exhaustion, expired-OTP `/view`, aur `http://` gateway URL rejection miss karte hain. (*Test audit | Same-context only*)
- **BUG-071** (`crates/apm-ui/frontend/src/features/passwords/PasswordsWorkspace.tsx:579-586`): Password edit form `type="text"` unmasked field render karta hai aur save/cancel ke baad component state me secret retains karta hai. (*Design critic | Same-context only*)
- **BUG-072** (`crates/apm-ui/frontend/src/features/ai/AiWorkspace.tsx:807-826`): `ai-len` number input `<= 0` values `ai_suggest_passwords(length: usize)` ko bhej sakta hai, aur `null` `ai_chat` reply par user prompt unanswered rehta hai. (*Contracts | Same-context only*)
- **BUG-073** (`crates/apm-ui/frontend/src/features/sync/SyncWorkspace.tsx:95-104`): `handleSaveAuto` IPC se pehle schedule state update karta hai without rollback, aur Drive buttons `busy` par disable nahi hote. (*Concurrency/State | Same-context only*)
- **BUG-074** (`crates/apm-ui/frontend/src/App.tsx:125-129`): Concurrent `ssh-agent-sign-request` events pehli request overwrite kar dete hain aur timeout ke baad modal `0s` par atka rehta hai. (*Concurrency/State | Same-context only*)
- **BUG-075** (`crates/apm-ui/frontend/package.json:6-10`): Frontend package me koi test runner ya unit/component tests configure nahi hain. (*Test audit | Same-context only*)

### P3 Nits (`BUG-076`–`BUG-092`, `Same-context only`)

- **BUG-076** (`crates/apm-crypto/src/file_cipher.rs:36-42`): `encode_nkfile_header` zero/oversized `chunk_size` reject nahi karta jo `decode_nkfile_header` par fail hota hai.
- **BUG-077** (`crates/wasm-share/src/lib.rs:68-70, 105`): `encrypt_share_blob` AEAD failure ko `DecryptionFailed` map karta hai, aur `decrypt_share_blob` UTF-8 validation me `to_vec()` unzeroized copy banata hai.
- **BUG-078** (`crates/apm-cli/src/main.rs:93-100`): `--master-password`, `--export-password`, `--password`, `--passphrase` CLI flags process cmdline args me secrets expose karte hain.
- **BUG-079** (`crates/apm-cli/src/main.rs:332-337`): `Commands::DecryptExport` decrypted export file ko disk par likhne ke baad `restrict_file_to_owner` call karta hai.
- **BUG-080** (`crates/apm-core/src/db.rs:76-83`): `Database::open` `db_path` ko restrict karta hai lekin `-wal` aur `-shm` sidecar files par ACL restrict nahi karta.
- **BUG-081** (`crates/apm-core/src/passwords.rs:604-611`): `commit_import_batch_atomic` new inserts par bhi `overwrite: true` hone par `updated_passwords`/`updated_notes` increment karta hai.
- **BUG-082** (`crates/apm-core/src/duress.rs:140-146`): `configure_duress_vault` `save_vault_keys` ya seeding failure par half-initialized `decoy.db` remove nahi karta.
- **BUG-083** (`crates/apm-core/src/auth.rs:277-284, 421-434`): Normal unlock/rotation me `decoy.db` read-write `Database::open` se open hota hai, `-wal`/`-shm` metadata touch karte hue.
- **BUG-084** (`crates/apm-ui/src-tauri/src/commands/auth.rs:108-117`): `auth_create_vault` `tray::refresh_tray_visuals` call nahi karta, jisse tray tooltip/menu locked state dikhata rehta hai.
- **BUG-085** (`crates/apm-ui/src-tauri/src/commands/settings.rs:48-56`): `settings_get_overview` Duress mode me bhi `st.config.paths.db_path()` (`passwords.db`) path report karta hai.
- **BUG-086** (`crates/apm-ui/src-tauri/src/tray.rs:21-27`): Tray menu `"Quick Launcher (Ctrl+Shift+Space)"` label hardcode karta hai even jab shortcut customized ho.
- **BUG-087** (`crates/apm-gateway/src/packet.rs:131-141, 254`): `v3_hmac_signing_input` aur AEAD `aad` `device_id` aur `request_id` ko `:` se join karte hain bina length-prefixing/delimiter validation ke.
- **BUG-088** (`crates/apm-services/src/importer.rs:199-206, 476`): `read_bounded_import_text` aur `parse_keepass_xml` up-to-25 MiB plaintext imports unzeroized `String`/`HashMap` me hold karte hain.
- **BUG-089** (`crates/apm-ui/frontend/src/features/cards/CardsWorkspace.tsx:214`): `CardsWorkspace`, `IdentitiesWorkspace:351`, aur `QuickLauncher:263,425` undefined CSS token `--bg-sidebar` use karte hain.
- **BUG-090** (`crates/apm-ui/frontend/src/features/health/HealthWorkspace.tsx:146-188`): `HealthWorkspace` weak/missing/stale rows ko sirf `site` se key karta hai, duplicate domains par React key collision deta hai.
- **BUG-091** (`crates/apm-ui/frontend/src/components/CustomFieldsPanel.tsx:137-146`): `saveDrafts` blank label wali rows ko bina error dikhaye silently drop kar deta hai.
- **BUG-092** (`crates/apm-ui/frontend/src/features/backup-codes/BackupCodesWorkspace.tsx:25-27` + `ExportWorkspace.tsx:588-589`): `BackupCodesWorkspace` modals ke beech `rawCodes` share karta hai without cancel reset, aur `ExportWorkspace` `"Everything (N)"` me cards/identities count nahi jorta.

## 6. Drift (design vs code)

### `28-win32-clipboard-history-shield-spec.md`
* **[High] Unexplained deviation**: Win32 clipboard transaction writes `CF_UNICODETEXT` before privacy flags without calling `EmptyClipboard()` on subsequent flag write errors.
  * Design: `docs/01-detailed-specs/28-win32-clipboard-history-shield-spec.md:28-31` — single atomic transaction with no partial unprotected text committed.
  * Code: `crates/apm-ui/src-tauri/src/platform/windows.rs:485-496` — writes `CF_UNICODETEXT` first and exits via `?` into `CloseClipboard()` on failure.
  * Priority: High — leaves copied secrets exposed in OS clipboard without exclusion flags or timer on partial failure.
  * Proposed action: `Code change`
* **[Low] Design correction**: Implementation checklist items `[ ]` in `28-win32-clipboard-history-shield-spec.md:91-94` remain unchecked despite implemented code.
  * Design: `docs/01-detailed-specs/28-win32-clipboard-history-shield-spec.md:91-94`
  * Code: `crates/apm-ui/src-tauri/Cargo.toml`, `clipboard.rs`, `commands/settings.rs:34,72`
  * Priority: Low — tracking checkboxes lag behind implemented status.
  * Proposed action: `Design correction`

### `29-cli-secret-injector-and-ssh-agent-spec.md`
* **[High] Unexplained deviation**: `apm-cli run` (and `export`/`decrypt-export --db`) skips 2FA enforcement, leaks duress existence in error text, and fails to mask multi-line secrets.
  * Design: `docs/01-detailed-specs/29-cli-secret-injector-and-ssh-agent-spec.md:1-155` & `15-security-features-master-roadmap.md:75`
  * Code: `crates/apm-cli/src/main.rs:285, 311-326, 353-358`; `crates/apm-cli/src/env_injector.rs:188-190, 548-568, 627-637`
  * Priority: High — weakens vault 2FA, duress opsec, and child stdout secret redaction.
  * Proposed action: `Code change`
* **[Medium] Unexplained deviation**: `SshAgentHandle::status()` hardcodes `running: true` even when accept loop dies at `max_instances(16)`, and `stop()` does not abort spawned `serve_pipe_client` tasks.
  * Design: `docs/01-detailed-specs/29-cli-secret-injector-and-ssh-agent-spec.md`
  * Code: `crates/apm-services/src/ssh_agent.rs:1015-1022, 1042-1069`
  * Priority: Medium — misreports dead pipe agent as running and delays key Arc drop on lock.
  * Proposed action: `Code change`

### `30-structured-cards-identities-and-custom-fields-spec.md`
* **[High] Missing implementation / Unexplained deviation**: `.pqvault`/`.txt`/`.pdf` selective export filters ignore `entry_custom_fields` scoping and quarantine rules, selective Tauri `export_vault` omits cards/identities, and PDF drops custom fields + card notes.
  * Design: `docs/01-detailed-specs/30-structured-cards-identities-and-custom-fields-spec.md:5` (full `.pqvault` export parity)
  * Code: `crates/apm-services/src/export.rs:685-709, 870-878, 917-936`; `crates/apm-ui/src-tauri/src/commands/export.rs:127-146`
  * Priority: High — leaks unselected custom field secrets and drops user data in PDF/selective exports.
  * Proposed action: `Code change`

### `31-system-tray-quick-launcher-and-auto-type-spec.md`
* **[High] Unexplained deviation**: QuickLauncher card `"cardholder"` field maps to PAN `number`, `clearEphemeral` triggers background re-search, `launcher_auto_type` hides launcher before `SetForegroundWindow`, and tray hardcodes default shortcut label.
  * Design: `docs/01-detailed-specs/31-system-tray-quick-launcher-and-auto-type-spec.md:5, 139`
  * Code: `QuickLauncher.tsx:102-118, 181-187`; `commands/launcher.rs:254-261, 371-378`; `tray.rs:21-27`
  * Priority: High — copies wrong sensitive field (`number` instead of `cardholder`) and risks focus loss on auto-type.
  * Proposed action: `Code change`

### `26-multi-profile-vaults-spec.md` & `14-behavioral-biometrics-architecture.md`
* **[High] Unexplained deviation**: Multi-profile commands lack `is_duress` isolation, lock-free race windows leave prior sessions active across switches/deletes, `profiles_delete` allows unauthenticated `remove_dir_all` on uninitialized custom folders, and `require_session()` skips `stepup_active`.
  * Design: `docs/01-detailed-specs/26-multi-profile-vaults-spec.md:98-104, 117, 150`; `docs/01-detailed-specs/14-behavioral-biometrics-architecture.md`
  * Code: `crates/apm-ui/src-tauri/src/commands/profiles.rs:35-41, 50-54, 186-191, 227-251`; `crates/apm-ui/src-tauri/src/state.rs:462-464`; `crates/apm-services/src/behavioral_guard.rs:559-600`
  * Priority: High — exposes duress deniability, risks arbitrary directory deletion, and bypasses behavioral step-up enforcement.
  * Proposed action: `Code change`

## 7. Needs human decision
None (`UNCLEAR` items: 0; all 67 claims tested by Goldfish reached either `CONFIRMED` or `REFUTED`).

## 8. Rejected candidates
- `C-008` (Part 1: "`ParsedShamirShare` derives `Debug` printing secret share `y`") — **REFUTED** by Goldfish V21: `Zeroizing<[u8; 32]>::fmt` (`zeroize-1.9.2/src/lib.rs:584-590`) redacts payload as `Zeroizing { .. }`. (Part 2 `combine_shares_32` truncation retained as `BUG-030`.)
- `C-007` (Sub-claim: "`derive_v1_pbkdf2_key` with `iterations == 0` returns all-zero `[0u8; 32]` key") — **REFUTED** by Goldfish V35: `pbkdf2-0.13.0/src/lib.rs:119-144` computes `U_1` before looping `1..rounds`, so `0` matches `iterations == 1` (argument validation gap retained as `BUG-031`).
- `C-055` ("`parse_openssh_v1` constructs `RsaPrivateKey::from_components` without `.validate()`, accepting zero/invalid primes") — **REFUTED** by Goldfish V28: `rsa-0.10.0/src/private_key.rs:372-382` executes `k.validate()?` and `k.precompute()?` internally inside `PrivateKey::from_components`.
- `C-069` ("`generate_shamir_recovery_kit` writes recovery PDF without `restrict_file_to_owner`") — **REFUTED** for final destination by Goldfish V28: `replace_file_safely` (`crates/apm-core/src/fs_security.rs:52`) restricts `dest_path` to owner (though staging `tmp_pdf` at line 193 is briefly written before rename/ACL restriction).

## 9. Systemic patterns
1. **Lock-Drop Windows in Async IPC (`state.0` released before side effects or re-acquired without epoch re-validation):** Profile switch/delete (`BUG-009`, `BUG-010`), clipboard/auto-type (`BUG-012`), aur local AI config (`BUG-045`) all drop `state.0` mid-operation without verifying `lock_epoch` / `active_profile_id` / `is_duress`.
2. **Inconsistent Policy Gates Across Secondary Entry Points:** `twofa_enabled`, `session.is_duress`, `behavioral.stepup_active`, aur `require_session()` desktop main paths par enforced hain, lekin `apm-cli` (`BUG-008`, `BUG-019`), `profiles_*` (`BUG-011`), `recovery_unlock_with_shares` (`BUG-044`), aur `generator_copy_raw` (`BUG-012`) me chhoot gaye hain.
3. **Category-Wide vs Item-Scoped Filters in New V4 Entities:** Cards, Identities, aur Custom Fields add karne ke baad export pipelines aur UI (`BUG-005`, `BUG-006`, `BUG-046`, `BUG-003`) partial scopes ke saath puri tarah align nahi hue.
4. **Blocking Crypto/I/O on Async Workers & UI Thread (`BUG-042`, `BUG-043`, `BUG-055`):** Slow Argon2id/ML-KEM/file crypto operations Tokio workers aur mutexes par chal rahe hain, jabki `on_window_event` Win32 UI thread par `block_on` karta hai.

## 10. How this report was produced
- **Method:** Read-only Elephant-Goldfish static audit (`ALLOW_RUNNING_TESTS: no`), preceded by Phase 0 queued tree walk (`38` source dirs, `147` source files) and Phase 1 mapping.
- **Hunters & Verifiers:** `5` parallel read-only Partition Hunters (`100%` file coverage of non-excluded source and test files across all 7 workspace crates + frontend) generated `95` raw candidates; `35` independent Goldfish verifier runs (dispatched in parallel batches of `<= 5` with zero Elephant reasoning/severity, including A/B double-verification on `P0`/critical candidates) verified `67` high/medium claims (`63` confirmed, `4` refuted/sub-claim refuted, `0` unclear/not-run).
- **Coverage Limits:** Static review only; koi test suite, clippy, build, fuzz target, ya network call execute nahi hua. Frontend `package.json` me koi unit/E2E test script maujood nahi hai. Static review program ko bug-free prove nahi kar sakta, aur reviewed scope ke bahar koi further bugs claim nahi kiye jaate.
