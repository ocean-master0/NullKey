# Bug Report: NullKey (Advanced Password Manager V2)

**Date:** 2026-12-13 | **Scope:** `D:\All Project\Advanced Password Manager V2` | **Revision:** not a git repo (sibling Python V1 repo at `6b44d6f`)
**Independent verification:** ran (20 fresh Goldfish verifiers across 4 parallel waves; every P0, all 28 P1 findings, and 20 high-impact P2 findings independently verified)

## 1. Summary
> **BLUF:** NullKey V2 ke core cryptography primitives aur modular workspace structure achhe hain, lekin Windows Hello OS consent enforcement, authentication rate-limit/TOTP throttling gates, multi-profile async locking, aur frontend secret-state hygiene me critical aur high-risk defects hain. Release build ya installer banane se pehle `BUG-001` (P0 Windows Hello silent unwrap) aur auth/lock/migration P1 blockers fix karna zaroori hai.

| Severity | Verified | Needs human check | Same-context only |
| --- | --- | --- | --- |
| 🔴 P0 Blocker | 1 | 0 | 0 |
| 🟠 P1 Defect | 28 | 0 | 0 |
| 🟡 P2 Polish | 20 | 0 | 19 |
| 🟢 P3 Nit | 0 | 0 | 14 |

Top risks:
- `BUG-001` (`windows_hw.rs`): Windows Hello unlock me OS-level key consent missing hai, jisse same-user process silently `VaultDEK` aur PQ keys unwrap kar sakta hai aur 2FA bypass ho jata hai.
- `BUG-002` & `BUG-003` (`commands/auth.rs`): `auth_unlock` lockout check aur backoff skip karta hai, aur re-call par `TotpAttemptTracker` reset ho jata hai.
- `BUG-012` / `BUG-014` / `BUG-015` (`commands/hardware.rs`, `sync.rs`, `share.rs`): `AppState` locks network/OS prompts par chhode ya hold kiye gaye hain, jisse cross-profile session corruption, `lock_vault_and_wipe` starvation, ya orphaned `cloudflared` tunnels hote hain.

## 2. Reviewer status
| Reviewer | Candidates | Status |
| --- | --- | --- |
| Partition A–E Hunters (5 agents) | 86 raw candidates + 10 drift items | completed |
| verifier-01 | `C-057` (`BUG-001`, Verifier A) | completed (`CONFIRMED`) |
| verifier-02 | `C-040`, `C-041` (`BUG-002`, `BUG-003`) | completed (`CONFIRMED` x2) |
| verifier-03 | `C-001`, `C-002` (`BUG-009`, `BUG-008`) | completed (`CONFIRMED` x2) |
| verifier-04 | `C-003` (`BUG-007`, 2 claims) | completed (`CONFIRMED` x2) |
| verifier-05 | `C-004`, `C-005` (`BUG-010`, `BUG-011`) | completed (`CONFIRMED` x2) |
| verifier-06 | `C-042`, `C-043`, `C-044` (`BUG-006`, `BUG-004`, `BUG-005`) | completed (`C-044 CONFIRMED`; `C-042`/`C-043` overclaims refined -> `REFUTED`) |
| verifier-07 | `C-045`, `C-046`, `C-047` (`BUG-014`, `BUG-015`, `BUG-017`) | completed (`CONFIRMED` x3) |
| verifier-08 | `C-048`, `C-049`, `C-051` + duress (`BUG-012`, `BUG-018`, `BUG-013`) | completed (`C-048`/`C-051 CONFIRMED`; `C-049` `clear_if_matching` sub-claim `REFUTED` + auto-clear `MISSED` folded) |
| verifier-09 | `C-016`, `C-018`, `C-019` (`BUG-022`, `BUG-023`, `BUG-024`) | completed (`CONFIRMED` x3; `validate_website_name` sub-claim trigger refuted cleanly) |
| verifier-10 | `C-020`+`C-021`, `C-022`, `C-024` (`BUG-016`, `BUG-020`, `BUG-021`) | completed (`CONFIRMED` x3) |
| verifier-11 | `C-057` (`BUG-001`, Verifier B double-check) | completed (`CONFIRMED`) |
| verifier-12 | `C-027`, `C-074`, `C-082`+`C-083` (`BUG-025`, `BUG-029`, `BUG-030`+`BUG-031`) | completed (`CONFIRMED` x3) |
| verifier-13 | `C-058`, `C-059`, `C-062` (`BUG-026`, `BUG-027`) | completed (`CONFIRMED` x3) |
| verifier-14 | `C-060`, `C-061` (`BUG-019`, `BUG-028`) | completed (`CONFIRMED` x2) |
| verifier-15 | `C-006`, `C-017`, `C-012`/`C-029`/`C-053` (`BUG-032`, `BUG-033`, `BUG-034`) | completed (`CONFIRMED` x3) |
| verifier-16 | `C-071`, `C-072`, `C-073` (`BUG-044`, `BUG-045`, `BUG-046`) | completed (`CONFIRMED` x3) |
| verifier-17 | `C-075`, `C-076`, `C-077` (`BUG-047`, `BUG-048`, `BUG-049`) | completed (`CONFIRMED` x3; `migrate` vs `export` refined) |
| verifier-18 | `C-025`, `C-026`, `C-038` (`BUG-035`, `BUG-036`, `BUG-037`) | completed (`CONFIRMED` x3) |
| verifier-19 | `C-032`, `C-033`, `C-034` (`BUG-038`, `BUG-039`, `BUG-040`) | completed (`CONFIRMED` x3) |
| verifier-20 | `C-050`, `C-052`, `C-068` (`BUG-041`, `BUG-042`, `BUG-043`) | completed (`CONFIRMED` x3) |

## 3. Coverage
| Area | Fully read | Partly read | Not read (reason) |
| --- | --- | --- | --- |
| `crates/apm-crypto/src/*` (11 files + `Cargo.toml`) | All 11 `.rs` files + `Cargo.toml` | — | — |
| `crates/apm-core/src/*` (17 files + `Cargo.toml`) | All 17 `.rs` files + `Cargo.toml` | — | — |
| `crates/apm-services/src/*` (18 files + `Cargo.toml`) | All 18 `.rs` files + `Cargo.toml` | — | `assets/wasm_share.wasm` (binary skipped per EXCLUDE) |
| `crates/apm-gateway/src/*` (9 files + `Cargo.toml`) | All 9 `.rs` files + `Cargo.toml` | — | — |
| `crates/apm-cli/src/*` & `crates/wasm-share/src/*` | `apm-cli/src/main.rs`, `wasm-share/src/lib.rs`, `Cargo.toml` | — | — |
| `crates/apm-ui/src-tauri/*` (28 `.rs` files + configs) | All 28 `.rs` files, `Cargo.toml`, `build.rs`, `tauri.conf.json`, `capabilities/default.json` | — | `gen/schemas/*` (generated JSON), `icons/*` (binary icons) |
| `crates/apm-ui/frontend/*` (28 files) | All 28 `.ts`/`.tsx`/`.css`/config files | — | `package-lock.json`, `node_modules/*`, `dist/*` |
| Tests (`crates/*/tests/*`) | All 11 test files | — | No runtime execution (`ALLOW_RUNNING_TESTS: no`) |
| Docs (`docs/00-foundation/*`, `docs/01-detailed-specs/13..26*`) | Foundation 4 docs + Spec 13–26 (14 docs) | — | Specs `01`–`12` & `MIGRATION_GUIDE.md` full line-by-line check nahi kiya gaya |

Skipped by EXCLUDE/secrets: `/target/`, `node_modules/`, `frontend/dist/`, `Logo Design/`, binaries/icons/WASM, lockfiles (`Cargo.lock`, `package-lock.json`), aur `.env` (sibling Python V1 folder me `.env` present hai; V2 `.gitignore` me `.env`, `.env_gateway`, `data/`, `exports/`, `logs/`, `*.db*`, `*.pqbak`, `*.pqvault`, `*.pem`, `*.key`, `drive_token.json`, `credentials.json` covered hain).
Static review; no code was executed (`ALLOW_RUNNING_TESTS: no`).

## 4. Project map
NullKey (Advanced Password Manager V2) ek Rust workspace (`Cargo.toml`: 7 workspace crates, Rust edition `2024`, MSRV `1.89`, `unsafe_code = "warn"`) + Tauri v2 + React 19 desktop vault application hai:

- **Entry Points:**
  - Desktop GUI App: `crates/apm-ui/src-tauri/src/main.rs:main` — base dir resolution (`resolve_base_dir`, `%APPDATA%\NullKey`, non-destructive legacy migration `migrate_legacy_dir_if_needed`), `init_logging`, idle monitor (`state::spawn_idle_monitor`), OS sleep/Win+L lock listener (`platform::spawn_sleep_lock_listener`), `SetWindowDisplayAffinity` capture shield (`platform::set_capture_protection`), aur ~95 Tauri IPC commands (`commands/*`).
  - Frontend SPA: `crates/apm-ui/frontend/src/main.tsx` -> `App.tsx`, `lib/ipc.ts`, `lib/behavioralCollector.ts`, aur 13 feature workspaces (`features/*`), hardened CSP (`tauri.conf.json`) + `dialog` capabilities (`capabilities/default.json`).
  - CLI Tool: `crates/apm-cli/src/main.rs:main` (`Commands`: `Status`, `Verify`, `Migrate`, `Backup`, `Restore`, `PqKeygen`, `Export`, `DecryptExport`).
  - Standalone PQC AI Gateway: `crates/apm-gateway/src/main.rs:main` (`start_https_gateway`, hybrid PQ TLS + v2/v3 signed/encrypted packets + NVIDIA NIM proxy/anonymizer).
  - Browser WASM E2EE Share Codec: `crates/wasm-share/src/lib.rs` (`encrypt_share_blob`, `decrypt_share_blob`, AES-256-GCM + PBKDF2-HMAC-SHA256 `600_000` rounds).
- **Core Modules & Trust Boundaries:**
  - `crates/apm-crypto/src/*`: `aead.rs` (XChaCha20-Poly1305 / AES-256-GCM), `kdf.rs` (Argon2id + HKDF-SHA3-256), `pqc.rs` (ML-KEM-1024+X25519 KEM, ML-DSA-65+Ed25519 signatures), `envelope.rs`, `file_cipher.rs`, `blind_index.rs`, `shamir.rs`, `legacy.rs`, `memlock.rs`.
  - `crates/apm-core/src/*`: SQLite vault (`db.rs`), auth/duress unlock (`auth.rs`, `duress.rs`), passwords + history (`passwords.rs`), notes (`notes.rs`), backup codes (`backup_codes.rs`), audit chain (`audit_log.rs`), hardware unlock slots (`hardware_unlock.rs`), V1 migration (`migration.rs`), ACL hardening (`fs_security.rs`).
  - `crates/apm-services/src/*`: Local Gemma 3 candle inference (`local_llm.rs`, `ai_assistant.rs`), behavioral biometrics (`behavioral_guard.rs`), HIBP (`breach_check.rs`), export/decrypt (`export.rs`), file locker (`file_locker.rs`), gateway client (`gateway_client.rs`), Google Drive OAuth sync (`gdrive.rs`), importer/shredder (`importer.rs`, `shredder.rs`), phishing guard (`phishing_guard.rs`), Shamir recovery (`shamir_recovery.rs`), secure sharing + `cloudflared` (`sharing.rs`), 2FA/TOTP (`twofa.rs`, `site_totp.rs`).

## 5. Findings (P0 first, then P1, P2, P3)

### BUG-001: Windows Hello unlock lacks OS key-access consent binding, allowing silent DEK unwrap by same-user processes: 🔴 P0 Blocker
- **Lens:** Design critic / Security flaws | **Category:** Security / Authentication Bypass
- **Location:** `crates/apm-ui/src-tauri/src/platform/windows_hw.rs:257-425`
- **Evidence:**
  ```rust
  let hr = unsafe {
      NCryptCreatePersistedKey(
          prov,
          &mut key,
          NCRYPT_RSA_ALGORITHM,
          key_name.as_ptr(),
          0,
          NCRYPT_OVERWRITE_KEY_FLAG,
      )
  };
  ```
- **Why it is a bug / trigger:** `hello_enroll_slot` software `MS_KEY_STORAGE_PROVIDER` me persisted RSA key `NullKey_Hello_{slot_id}` banata hai aur bina kisi `NCryptSetProperty` (`NCRYPT_UI_POLICY` ya NGC/TPM policy) ke `NCryptFinalizeKey(key, 0)` call kar deta hai; DPAPI-protected RSA ciphertext SQLite `hardware_unlock_slots.credential_id` me store hota hai (`dpapi_protect` with `CRYPTPROTECT_UI_FORBIDDEN`). Koi bhi same-Windows-user process `passwords.db` + `pepper.key` padh kar `CryptUnprotectData` aur `NCryptDecrypt` directly call karke bina `hello_verify_user` (`UserConsentVerifier`) run kiye `raw_secret` aur `VaultDEK` + PQ private keys recover kar sakta hai.
- **Impact:** Windows Hello security guarantee aur Doc 23 threat model completely bypass ho jate hain, aur `bypass_totp = 0` wala 2FA gate bhi bypass ho jata hai kyunki TOTP check sirf Tauri command layer (`commands/hardware.rs:213`) par hai.
- **Verification:** Verified by independent Goldfish (2 independent verifiers: verifier-01 aur verifier-11 dono `CONFIRMED`)
- **Suggested fix (prose only, nothing was changed):** Windows Hello key protection ke liye `Microsoft Passport Key Storage Provider` (`MS_NGC_KEY_STORAGE_PROVIDER` / `KeyCredentialManager`) ya TPM `MS_PLATFORM_CRYPTO_PROVIDER` par `NCRYPT_UI_POLICY` (`NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG`) enforce karein taaki private key operation bina OS biometric/PIN consent ke succeed na ho sake; software KSP fallback ko silent consent bypass allow na karein.
- **How to test:** Enrolled Windows Hello slot par ek alag test binary ya unit helper se `CryptUnprotectData` + `NCryptOpenKey("NullKey_Hello_<id>")` + `NCryptDecrypt` call karke verify karein ki OS prompt ya `NTE_PERM` failure ke bina decrypt na ho sake.

---

### BUG-002: `auth_unlock` skips lockout check and server-side backoff enforcement: 🟠 P1 Defect
- **Lens:** Design critic / Missing auth checks | **Category:** Security / Authentication
- **Location:** `crates/apm-ui/src-tauri/src/commands/auth.rs:121-157`
- **Evidence:**
  ```rust
  let secret = Zeroizing::new(master_password);
  let mut st = state.0.write().await;

  let session = match VaultSession::unlock(&st.config, &secret) {
      Ok(s) => {
          st.active_tracker_mut().reset();
          s
      }
  ```
- **Why it is a bug / trigger:** `hw_unlock` aur `recovery_unlock_with_shares` ke vipreet, `auth_unlock` kabhi `st.is_active_locked_out()` check nahi karta aur `backoff_seconds` bhi server side par enforce nahi karta. 5 wrong passwords ke baad tracker `LOCKED_OUT` return karta hai, lekin 6th `auth_unlock` call phir bhi `VaultSession::unlock` execute karta hai aur sahi password aane par `active_tracker_mut().reset()` karke vault khol deta hai.
- **Impact:** Active session ke andar IPC caller unlimited Master Password brute-force kar sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-02)
- **Suggested fix (prose only, nothing was changed):** `auth_unlock` ke start me `if st.is_active_locked_out()` check karke early `LOCKED_OUT` return karein aur tracker me server-side cooldown `Instant` enforce karein.
- **How to test:** 5 wrong `auth_unlock` calls ke baad 6th call par correct password bhejein; `LOCKED_OUT` error return hona chahiye aur `VaultSession::unlock` run nahi hona chahiye.

### BUG-003: Re-calling `auth_unlock` (or `hw_unlock`) resets `TotpAttemptTracker` throttling: 🟠 P1 Defect
- **Lens:** Design critic / State | **Category:** Security / 2FA Bypass
- **Location:** `crates/apm-ui/src-tauri/src/commands/auth.rs:166-175`
- **Evidence:**
  ```rust
  if status.enabled {
      let max_twofa = st.config.security.max_twofa_attempts;
      st.pending_totp = Some(PendingTotpSession {
          session,
          twofa,
          tracker: TotpAttemptTracker::new(max_twofa, 30),
          unlock_cadence,
      });
  ```
- **Why it is a bug / trigger:** `TotpAttemptTracker` sirf transient `PendingTotpSession` ke andar rehta hai (`hw_unlock` at `commands/hardware.rs:213-220` me bhi same issue hai). 2FA enabled vault par `max_twofa_attempts` wrong OTPs ke baad jab `auth_verify_totp` `TOTP_THROTTLED` dene lage, attacker dobara valid Master Password se `auth_unlock` (ya `hw_unlock` / `auth_lock`) call karke fresh `TotpAttemptTracker::new(..., 30)` install kar sakta hai.
- **Impact:** Master Password hold karne wala attacker 30-second cooldown bypass karke 6-digit TOTP codes brute-force kar sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-02)
- **Suggested fix (prose only, nothing was changed):** `TotpAttemptTracker` ko per-profile `AppState` (e.g., `totp_trackers: HashMap<String, TotpAttemptTracker>`) me store karein taaki re-unlock ya lock se cooldown reset na ho.
- **How to test:** 5 wrong `auth_verify_totp` attempts ke baad `auth_unlock` dobara call karein aur turant `auth_verify_totp` call karein; `TOTP_THROTTLED` active rehna chahiye.

### BUG-004: `behavioral_reset_profile` cancels active step-up countdown without re-authentication: 🟠 P1 Defect
- **Lens:** Design critic / Behavioral Guard | **Category:** Security / Lock Bypass
- **Location:** `crates/apm-ui/src-tauri/src/commands/behavioral.rs:165-180`
- **Evidence:**
  ```rust
  pub async fn behavioral_reset_profile(
      state: State<'_, ManagedState>,
  ) -> IpcResult<BehavioralStatusView> {
      let mut st = state.0.write().await;
      st.touch_activity();
      let _ = st.require_session()?;
      st.behavioral_stepup_failures = 0;
  ```
- **Why it is a bug / trigger:** Jab behavioral anomaly detect hone par 15-second step-up challenge (`stepup_started_at = Some(...)`) chalu ho, tab `behavioral_reset_profile` bina Master Password ya TOTP re-verify kiye sirf `require_session()` check karke `rt.reset_profile()` run kar deta hai, jo `stepup_started_at = None` aur `trust_score = 100.0` kar deta hai aur owner baseline mita deta hai. (Verifier-06 ne confirm kiya ki `behavioral_set_mode("off")` timer ko nahi rokta, lekin `behavioral_reset_profile` rok deta hai.)
- **Impact:** Intruder 15-second behavioral anomaly lock aur owner ke calibrated behavioral profile ko ek command se bypass/wipe kar sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-06)
- **Suggested fix (prose only, nothing was changed):** `behavioral_reset_profile` (aur step-up active hone par `behavioral_set_mode`) ke liye Master Password verify zaroori karein ya active step-up chalte waqt `reset_profile` reject karein.
- **How to test:** Active step-up state (`stepup_active == true`) me `behavioral_reset_profile` call karein; command reject honi chahiye aur 15s countdown continue rehna chahiye.

### BUG-005: `profiles_delete` allows unthrottled synchronous Argon2id password brute-force under `AppState` lock: 🟠 P1 Defect
- **Lens:** Design critic / Concurrency & state | **Category:** Security / Denial of Service
- **Location:** `crates/apm-ui/src-tauri/src/commands/profiles.rs:146-191`
- **Evidence:**
  ```rust
  let target = st
      .registry
      .find(&profile_id)
      .ok_or_else(|| IpcError::new("NOT_FOUND", "Vault profile not found."))?;
  ProfilesRegistry::verify_target_master_password(target, &pwd)?;
  st.active_profile_id == profile_id
  ```
- **Why it is a bug / trigger:** `profiles_delete` locked state me bhi chal sakta hai, kabhi `login_trackers[profile_id]` check ya increment nahi karta, aur `AppState` `read`/`write` lock pakde hue synchronous Argon2id run karta hai — balki sahi password par `verify_target_master_password` DO baar (`commands/profiles.rs:168` aur `profiles.rs:482`) chalta hai. (Legacy V1 PBKDF2 hash wale profile ko delete bhi nahi kar sakta kyunki sirf `verify_argon2_phc` call hota hai.)
- **Impact:** Kisi bhi non-single profile ke against unlimited Master Password guesses + validity oracle milta hai aur async lock starve hota hai.
- **Verification:** Verified by independent Goldfish (verifier-06)
- **Suggested fix (prose only, nothing was changed):** `profiles_delete` ko target profile ke `AuthAttemptTracker` ke saath throttle karein, verification ko `spawn_blocking` par run karein (bina `AppState` lock hold kiye), aur double Argon2id call hatayein.
- **How to test:** Target profile par wrong passwords se `profiles_delete` 5+ baar call karein; tracker lockout trigger hona chahiye aur `LOCKED_OUT` return hona chahiye.

### BUG-006: AI local model directory commands mutate disk and `profiles.json` before auth check and await under write lock: 🟠 P1 Defect
- **Lens:** Missing auth checks / Concurrency & state | **Category:** Security / Concurrency
- **Location:** `crates/apm-ui/src-tauri/src/commands/ai.rs:174-256`
- **Evidence:**
  ```rust
  let status = st
      .local_llm
      .set_model_location(Some(model_path.clone()), model_id.clone())
      .await?;
  st.registry.shared_ai_model_dir = Some(model_path);
  ...
  let _ = st.registry.save(&root_dir);
  let session = st.require_session()?;
  ```
- **Why it is a bug / trigger:** `ai_local_set_dir` (`ai.rs:180-193`) aur `ai_local_reset_default_dir` (`ai.rs:209-223`) `state.0.write().await` hold kiye hue `.await` par `local_llm.set_model_location(...).await` (jo dir create/probe karta aur model unload karta hai), `registry` update, aur `profiles.json` save pehle karte hain aur `st.require_session()?` baad me check karte hain. `ai_local_download_model` (`ai.rs:241-256`) bhi `target_dir` probe aur `profiles.json` write `require_session()?` se pehle karta hai (halanki wo write lock drop karke spawn karta hai).
- **Impact:** Locked vault (ya duress state) me bhi caller shared model directory config aur `profiles.json` overwrite / disk probe kar sakta hai, aur `.await` ke dauran poora app state lock rehta hai.
- **Verification:** Verified by independent Goldfish (verifier-06)
- **Suggested fix (prose only, nothing was changed):** Teeno commands me sabse pehle `require_session()` (+ non-duress check) validate karein, `LocalLlmService` arc clone karke `RwLockWriteGuard` drop karne ke baad `.await` karein, aur `registry.save` error discard na karein.
- **How to test:** Vault lock karke `ai_local_set_dir` call karein; `VAULT_LOCKED` error return hona chahiye aur `profiles.json` ya `model_dir` modify nahi hona chahiye.

### BUG-007: Unbounded untrusted Argon2id parameters cause pre-authentication OOM/CPU DoS in `decrypt_pq_file` and `unseal_with_password`: 🟠 P1 Defect
- **Lens:** Boundaries & exceptions / Security | **Category:** Security / DoS
- **Location:** `crates/apm-crypto/src/envelope.rs:129-149` & `crates/apm-crypto/src/lib.rs:117-138`
- **Evidence:**
  ```rust
  let m_cost = u32::from_le_bytes(data[6..10].try_into().unwrap());
  let t_cost = u32::from_le_bytes(data[10..14].try_into().unwrap());
  let p_cost = u32::from_le_bytes(data[14..18].try_into().unwrap());
  let salt = &data[18..50];
  let aead_blob = &data[50..];

  let key = derive_master_kek(password, salt, b"apm-pq-file-export-v1", m_cost, t_cost, p_cost)?;
  ```
- **Why it is a bug / trigger:** `decrypt_pq_file` (`APMPQ1` header bytes `[6..18]`) aur `unseal_with_password` (`sealed.kdf_params_json`) dono untrusted `u32` `m_cost`/`t_cost`/`p_cost` values seedha `derive_master_kek` (`argon2::Params::new`) me pass karte hain kisi upper bound aur AAD verification ke bina. Malicious file me `m_cost = 100_000_000` ya `t_cost = u32::MAX` rakhne par AEAD check (`xchacha_decrypt`) se pehle hi process gigabytes allocate karke crash ya hang ho jata hai.
- **Impact:** Crafted `.pq` export decrypt karte hi app turant OOM crash ya indefinitely freeze ho jata hai.
- **Verification:** Verified by independent Goldfish (verifier-04)
- **Suggested fix (prose only, nothing was changed):** `derive_master_kek` (aur `Argon2ParamsConfig`) me safe bounds (e.g., `m_cost_kib <= 512 * 1024`, `t_cost <= 32`, `p_cost <= 16` + minimum bounds) enforce karein aur export header/KDF params ko AEAD AAD me bind karein.
- **How to test:** Malicious `APMPQ1` payload with `m_cost = u32::MAX` `decrypt_pq_file` me pass karein; Argon2id allocation ke bajay turant `CryptoError::Kdf` / `InvalidFormat` return hona chahiye.

### BUG-008: Tamper-evident audit chain skips anchor HMAC verification when `mac_hex` is `None` or anchor JSON is invalid: 🟠 P1 Defect
- **Lens:** Security flaws | **Category:** Security / Integrity
- **Location:** `crates/apm-core/src/audit_log.rs:72-81, 229-246`
- **Evidence:**
  ```rust
  if let Some(ref a) = anchor
      && let Some(ref a_mac) = a.mac_hex
  {
      let expected_anchor_mac = hex::encode(hmac_sha3_256(
          mac_key.as_ref(),
          a.entry_hash_hex.as_bytes(),
      )?);
  ```
- **Why it is a bug / trigger:** `load_anchor` (`audit_log.rs:80`) `serde_json::from_str::<AuditChainAnchor>(&s).ok()` use karta hai jo corrupted JSON ko silently `None` bana deta hai, aur `seal_pending_and_verify` (`229-230`) `mac_hex == None` hone par anchor HMAC check skip kar deta hai. Agar attacker DB me `security_audit_log` truncate karke `settings['audit_chain_anchor']` me `mac_hex: null` wala forged JSON ya invalid JSON daal de, to audit chain reset/truncate `tamper_detected: false` report karta hai.
- **Impact:** Intruder detection alerts aur audit history chupchap delete ki ja sakti hain bina user ko tamper alert dikhaye.
- **Verification:** Verified by independent Goldfish (verifier-03)
- **Suggested fix (prose only, nothing was changed):** `load_anchor` parse failure par explicit error/tamper flag return karein, aur anchor me mandatory HMAC require karein (pre-unlock cutoff row prune karte waqt ya to unsealed cutoff prune na karein ya unlock par retroactive anchor MAC seal karein).
- **How to test:** Test me `audit_chain_anchor` ko `{"cutoff_seq":5,"entry_hash_hex":"00","mac_hex":null}` ya `"{bad"` par set karke `seal_pending_and_verify` call karein; `tamper_detected == true` aana chahiye.

### BUG-009: Master password setup, recovery reset, and rotation persist `master_auth` and `vault_keys` non-atomically: 🟠 P1 Defect
- **Lens:** Security / Data integrity | **Category:** Data Integrity / Lockout
- **Location:** `crates/apm-core/src/auth.rs:144-146, 328-329, 411-413`
- **Evidence:**
  ```rust
  self.db
      .save_master_password_hash(new_phc.as_bytes(), &new_salt)?;
  self.db.save_vault_keys(&new_sealed)?;
  ```
- **Why it is a bug / trigger:** `VaultSession::create_new`, `unlock_from_verified_recovery`, aur `rotate_master_password` SQLite me `save_master_password_hash`, `save_vault_keys`, aur (`create_new` me) `save_setting("salt", ...)` alag-alag auto-committed `lock_conn()` calls me karte hain, jabki `db.rs` me `save_master_auth_on_conn` aur `save_vault_keys_on_conn` already available hain. Agar pehle write ke baad crash ya disk error aaye, to `master_auth` new password accept karta hai jabki `vault_keys` purane KEK se wrapped rehta hai (`create_new` me half-initialized DB unlock par V1 migration me chala jata hai).
- **Impact:** Password rotation ya recovery reset ke dauran crash hone par vault password unlock permanently toot sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-03)
- **Suggested fix (prose only, nothing was changed):** `Database` par ek single `conn.transaction()` helper add karein jo `save_master_auth_on_conn`, `save_vault_keys_on_conn` (aur `create_new` me `"salt"`) ko ek atomic SQLite transaction me commit kare.
- **How to test:** Mock/fail `save_vault_keys` step in `rotate_master_password` and verify `master_auth` still validates old password after failure.

### BUG-010: V1-to-V2 migration fails on case/whitespace-colliding blind indexes: 🟠 P1 Defect
- **Lens:** Boundaries & exceptions / Contracts | **Category:** Data Integrity / Migration
- **Location:** `crates/apm-core/src/migration.rs:160-193, 261-283`
- **Evidence:**
  ```rust
  let blind_idx = compute_blind_index(&v2_keys.vault_dek, b"website", &site)?;
  ...
  tx.execute(
      "UPDATE passwords
       SET website = ?1, website_blind_idx = ?2, username = ?3, password = ?4,
           notes = ?5, crypto_version = 3, password_updated_at = COALESCE(password_updated_at, updated_at)
       WHERE id = ?6",
  ```
- **Why it is a bug / trigger:** V1 vault me do entries `"GitHub.com"` aur `"github.com"` (ya trailing space ke saath) alag rows ho sakti hain. Migration ke waqt `compute_blind_index` `value.trim().to_lowercase()` normalize karke dono ke liye identical hash banata hai aur `idx_passwords_blind_idx` / `idx_notes_blind_idx` `UNIQUE` index (`db.rs:230, 244`) par `UNIQUE constraint failed` se poora migration fail kar deta hai (quarantined password arm `195-227` me bhi same issue hai).
- **Impact:** Aise V1 users V2 me vault unlock/migrate hi nahi kar pate.
- **Verification:** Verified by independent Goldfish (verifier-05)
- **Suggested fix (prose only, nothing was changed):** Migration loop me seen blind-indexes track karke colliding rows ke site/title ko suffix (`#2` etc.) se disambiguate karein (original label backup/notes me note karke) ya migration report me surface karein.
- **How to test:** V1 test DB me `"GitHub"` aur `"github "` rows insert karke `migrate_v1_database_if_needed` run karein; abhi `UNIQUE constraint` fail hota hai.

### BUG-011: `migrate_v1_database_if_needed` alters V1 schema outside the migration transaction: 🟠 P1 Defect
- **Lens:** Concurrency & state / Contracts | **Category:** Data Integrity / Migration
- **Location:** `crates/apm-core/src/migration.rs:118-130`
- **Evidence:**
  ```rust
  db.ensure_v2_schema_columns()?;
  // 5. Perform all record re-encryption inside one atomic SQLite transaction.
  ...
  let mut conn = db.lock_conn()?;
  let tx = conn.transaction()?;
  ```
- **Why it is a bug / trigger:** `ensure_v2_schema_columns()` line 118 par transaction ke bahar auto-commit `ALTER TABLE` (`crypto_version INTEGER NOT NULL DEFAULT 2`), `CREATE UNIQUE INDEX`, aur `CREATE TABLE vault_keys` run karta hai. Agar lines 129-367 me migration fail (e.g. `BUG-010` collision ya 2FA error) aur `tx` rollback ho jaye, tab bhi V1 DB par V2 columns + `DEFAULT 2` tags aur `vault_keys` table permanently mutate ho chuke hote hain jabki `user_version < 2` rehta hai.
- **Impact:** Failed migration ke baad V1 database dirty half-altered state me chhoot jata hai.
- **Verification:** Verified by independent Goldfish (verifier-05)
- **Suggested fix (prose only, nothing was changed):** `ensure_v2_columns_on_conn(&tx)` ko `let tx = conn.transaction()?;` ke andar call karein (SQLite transactional DDL support karta hai).
- **How to test:** Migration ko transaction ke beech me force-fail karein aur check karein ki `vault_keys` table ya `website_blind_idx` column DB par commit na ho.

### BUG-012: Hardware unlock/enrollment commands drop `AppState` lock across OS prompts without re-checking `active_profile_id`: 🟠 P1 Defect
- **Lens:** Concurrency & state | **Category:** Multi-Profile Isolation / State Corruption
- **Location:** `crates/apm-ui/src-tauri/src/commands/hardware.rs:82-141, 165-256`
- **Evidence:**
  ```rust
  let unlock_res = tokio::task::spawn_blocking(move || {
      let provider = platform::OsHardwareKeyProvider { hwnd };
      unlock_session_with_hardware_provider(&cfg, &slot_id_clone, &provider)
  }).await ...?;
  let mut st = state.0.write().await;
  ...
  st.session = Some(session);
  ```
- **Why it is a bug / trigger:** `hw_enroll_slot` aur `hw_unlock` 60s blocking Windows Hello/FIDO2 prompt se pehle `state.0` lock chhod dete hain aur `active_profile_id` note nahi karte. Prompt open rehte hue agar `profiles_switch` Profile B par switch kar de, to completion par `hw_unlock` Profile A ka `VaultSession` Profile B ke `active_profile_id`/`config` me install kar deta hai (aur failure par `HW_UNLOCK_FAILED` Profile B ki DB me likhta hai), aur `hw_enroll_slot` Profile A ke `pepper` se DPAPI-wrapped credential ko Profile B ki DB me enroll kar deta hai.
- **Impact:** Cross-profile vault session mixup, unusable hardware slots, aur galat profile ke audit logs pollute hona.
- **Verification:** Verified by independent Goldfish (verifier-08)
- **Suggested fix (prose only, nothing was changed):** Prompt se pehle `captured_profile_id = st.active_profile_id.clone()` store karein aur re-acquire par `st.active_profile_id == captured_profile_id` (plus locked/unlocked preconditions) verify karke mismatch par discard/abort karein.
- **How to test:** Profile A par `hw_unlock` start karke prompt resolve hone se pehle `profiles_switch("B")` run karein; Profile A session Profile B me attach nahi hona chahiye.

### BUG-013: Duress Mode leaks real vault slot state via `recovery_has_slot` / `hw_login_slots` and allows real Cloudflare tunnels via `share_create`: 🟠 P1 Defect
- **Lens:** Contradictions / Security | **Category:** Duress Plausible Deniability
- **Location:** `crates/apm-ui/src-tauri/src/commands/recovery.rs:18-21`, `commands/hardware.rs:40-51`, `commands/share.rs:26-179`
- **Evidence:**
  ```rust
  #[tauri::command]
  pub async fn recovery_has_slot(state: State<'_, ManagedState>) -> IpcResult<bool> {
      let st = state.0.read().await;
      Ok(vault_has_recovery_slot(&st.config))
  }
  ```
- **Why it is a bug / trigger:** Duress password se unlock karne par (`session.is_duress == true`, `session.db` decoy DB par hota hai), `auth_status` `has_shamir_recovery: false` aur `has_hardware_unlock: false` dikhata hai, lekin `recovery_has_slot` aur `hw_login_slots` seedha real `st.config.paths.db_path()` (`passwords.db`) padh kar `true` aur real hardware slot list return kar dete hain. Saath hi `share_create` (`enable_tunnel: true`), `share_status`, aur `share_install_cloudflared` me koi `session.is_duress` guard nahi hai, jo Doc 15 §5 ("disable real Cloudflared sharing in duress") ko violate karta hai.
- **Impact:** Adversary duress session ke andar hi detect kar sakta hai ki decoy vault fake hai aur real vault me recovery/hardware keys maujood hain.
- **Verification:** Verified by independent Goldfish (verifier-08)
- **Suggested fix (prose only, nothing was changed):** Jab `st.session.as_ref().is_some_and(|s| s.is_duress)` ho to `recovery_has_slot` ko `Ok(false)` aur `hw_login_slots` ko `Ok(vec![])` return karwayein, aur `share_create` (`enable_tunnel`) / `share_install_cloudflared` ko duress mode me local/disabled ya blocked rakhein.
- **How to test:** Real vault par Shamir + Hello slot setup karein, Duress Password se unlock karein, aur `recovery_has_slot` / `hw_login_slots` / `share_create(..., enable_tunnel: true)` call karein.

### BUG-014: `sync_upload_pqbak` and `sync_restore_pqbak` hold `state.0.read().await` across network I/O, starving vault lock and idle monitor: 🟠 P1 Defect
- **Lens:** Concurrency & state | **Category:** Deadlock / Lock Starvation
- **Location:** `crates/apm-ui/src-tauri/src/commands/sync.rs:135-171`
- **Evidence:**
  ```rust
  let st_read = state.0.read().await;
  let session = st_read.require_session()?;
  let mut gd = gdrive_arc.lock().await;
  let file_id = gd
      .upload_pqbak_backup(&session.db, session.keys(), PQBAK_DEFAULT_FILENAME)
      .await?;
  ```
- **Why it is a bug / trigger:** Dono commands `state.0.read().await` guard hold karte hue `gdrive_arc.lock().await` aur up to 60s Google Drive HTTPS `.await` calls karte hain. Tokio ka `RwLock` write-preferring hota hai, isliye jaise hi `lock_vault_and_wipe` (`auth_lock`, `Win+L`, `system_suspend`, ya 5s `spawn_idle_monitor`) `shared.write().await` par queue hota hai, vault secrets memory me zinda rehte hain aur sabhi read/write IPC calls freeze ho jate hain jab tak Drive network transfer khatam na ho.
- **Impact:** Slow/stalled network par emergency vault lock (manual ya `Win+L`) hang ho jata hai aur app UI unresponsive ho sakti hai.
- **Verification:** Verified by independent Goldfish (verifier-07)
- **Suggested fix (prose only, nothing was changed):** `st_read` ke andar sirf `Database::open` handle / cloned `UnlockedVaultKeys` aur `backups_dir` nikaal kar guard immediately drop karein, phir network `.await` karein (aur auto-sync/lock cancellation token add karein).
- **How to test:** Slow mock Drive endpoint par `sync_upload_pqbak` trigger karke turant `auth_lock` call karein; `auth_lock` 60s wait kiye bina turant complete hona chahiye.

### BUG-015: `share_create` removes `st.sharing` across `.await` calls, causing orphaned servers or cross-session share attachment: 🟠 P1 Defect
- **Lens:** Concurrency & state / Resource leaks | **Category:** Concurrency / Security
- **Location:** `crates/apm-ui/src-tauri/src/commands/share.rs:141-178`
- **Evidence:**
  ```rust
  let mut srv = {
      let mut st = state.0.write().await;
      st.sharing.take().unwrap_or_else(SharingService::new)
  };
  ...
  let info_res = srv.create_shared_link(&secret_payload).await;
  {
      let mut st = state.0.write().await;
      if let Some(ref session) = st.session { ... st.sharing = Some(srv); }
  ```
- **Why it is a bug / trigger:** `share_create` `st.sharing` ko `.take()` karke lock release karta hai aur up to 25s Cloudflare tunnel startup wait karta hai: (1) Agar user is dauran vault lock karke Profile B unlock kar de, to wapas aane par Profile A ka active secret server Profile B me attach ho jata hai aur koi existing `st.sharing` bina `stop_service()` kiye drop ho jata hai; (2) Agar `start_service_with_public` error de aur lock ho chuka ho (`commands/share.rs:150-151`), to `st.session` check kiye bina `st.sharing = Some(srv)` locked state me save ho jata hai; (3) Concurrent calls se port-bind race aur orphan process leak hota hai.
- **Impact:** Vault lock ya profile switch ke baad bhi purane vault ka secret HTTP server / tunnel chalta reh sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-07)
- **Suggested fix (prose only, nothing was changed):** Active `profile_id` aur monotonic `lock_epoch` track karein, `SharingService` operations ko ek dedicated async mutex se serialize karein, aur mismatch par `srv.stop_service().await` run karein.
- **How to test:** `share_create(enable_tunnel: true)` start karke tunnel await ke dauran `auth_lock` phir `auth_unlock` karein; purana `srv` attach hone ke bajay stop hona chahiye.

### BUG-016: `start_cloudflare_tunnel` closes pipe readers immediately and `SharingService` lacks `Drop` / `kill_on_drop(true)`: 🟠 P1 Defect
- **Lens:** Resource leaks / Concurrency & state | **Category:** Reliability / Resource Leak
- **Location:** `crates/apm-services/src/sharing.rs:123-130, 789-835`
- **Evidence:**
  ```rust
  if let Some(stderr) = child.stderr.take() {
      let tx_err = tx;
      tokio::spawn(async move {
          let mut lines = BufReader::new(stderr).lines();
          while let Ok(Some(line)) = lines.next_line().await {
              if let Some(url) = extract_cloudflare_url(&line) {
                  let _ = tx_err.send(url).await;
                  break;
              }
  ```
- **Why it is a bug / trigger:** Tunnel URL milte hi `break;` pipe reader task ko khatam kar deta hai jisse child process ka `ChildStderr` / `ChildStdout` pipe read end close ho jata hai; jab `cloudflared` aage request/tunnel logs likhta hai to broken-pipe/`SIGPIPE` se wo crash ho sakta hai. Iske alawa `SharingService` me `impl Drop` nahi hai aur `Command::new(&cf_bin)` par `.kill_on_drop(true)` bhi set nahi hai.
- **Impact:** Active global share tunnels achanak toot sakte hain aur drop/cancel par orphan `cloudflared` processes localhost port expose karte rehte hain.
- **Verification:** Verified by independent Goldfish (verifier-10)
- **Suggested fix (prose only, nothing was changed):** URL send karne ke baad `break` mat karein (loop drain karte rahein EOF tak), `.kill_on_drop(true)` set karein, aur `SharingService` me `Drop` guard se remaining child kill / abort handles karein.
- **How to test:** Cloudflare tunnel chalakar logs emit karwayein aur `SharingService` ko `stop_service` ke bina drop karein; `cloudflared` zinda rehna ya broken pipe par marna nahi chahiye.

### BUG-017: `lock_vault_and_wipe` uses `try_lock()` on `ai`, skipping conversation wipe during inference: 🟠 P1 Defect
- **Lens:** Concurrency & state / Security | **Category:** Secret Retention
- **Location:** `crates/apm-ui/src-tauri/src/state.rs:391-395` & `crates/apm-services/src/local_llm.rs:431-435`
- **Evidence:**
  ```rust
  handles.local_llm.cancel_download().await;
  handles.local_llm.unload_model().await;
  if let Ok(mut guard) = handles.ai.try_lock() {
      guard.clear_conversation();
  }
  ```
- **Why it is a bug / trigger:** `ai_chat` / `ai_security_audit` `ai.lock().await` hold karke inference wait karta hai (`unload_model()` bhi `inference_gate` hold nahi karta, so turant return ho jata hai). Is dauran `lock_vault_and_wipe` chale to `handles.ai.try_lock()` fail ho kar silently `clear_conversation()` skip kar deta hai, aur jab `ai_chat` finish hota hai to wo prompt/reply `self.conversation` me push bhi kar deta hai (jo `apply_profile_switch` par bhi clear nahi hota).
- **Impact:** AI chat prompts/audit context vault lock ya profile switch ke baad bhi RAM me aur agle profile me accessible rehte hain.
- **Verification:** Verified by independent Goldfish (verifier-07)
- **Suggested fix (prose only, nothing was changed):** Shared `ai_epoch: AtomicU64` + `lock_vault_and_wipe` par `handles.ai.lock().await` (ya separate non-blocking cancel/clear slot) use karein taaki in-flight inference khatam hote hi reply history me push na ho aur purani conversation wipe ho.
- **How to test:** `ai_chat` run karte waqt `auth_lock` trigger karein aur phir re-unlock karke `ai_status` check karein; `conversation_len` `0` hona chahiye.

### BUG-018: `ClipboardManager` races `copy_secret`/`clear_now`, loses hash on lock error, and ignores timer clear errors: 🟠 P1 Defect
- **Lens:** Concurrency & state / Security | **Category:** Secret Exposure
- **Location:** `crates/apm-ui/src-tauri/src/clipboard.rs:77-94, 116-126, 165-203`
- **Evidence:**
  ```rust
      let cleared = match self.backend.get_text() {
          Ok(current) if sha256_bytes(&current) == expected_hash => {
              self.backend.set_text("")?;
              true
          }
          _ => false,
      };
  ```
- **Why it is a bug / trigger:** (1) `copy_secret` line 77 par mutex ke bahar `self.backend.set_text(secret)?` karta hai, isliye line 82 lock se pehle `clear_now` aaye to wo `expected_hash == None` dekh kar clipboard clear kiye bina return ho jata hai; (2) `clear_now` line 188 par `guard.expected_hash = None` pehle kar deta hai aur line 195 par `set_text("")?` fail ho jaye to retry ke liye hash kho deta hai; (3) `copy_secret` ka timer task (`clipboard.rs:116-126`) `let _ = manager.clear_if_matching(...)` error discard karke `active: false` emit karta hai aur exit ho jata hai (aur `clear_if_matching` `get_text()` fail hone par bhi hash discard karta hai).
- **Impact:** Copied passwords OS clipboard par lock ke baad ya 30s TTL ke baad silently chhoot sakte hain jab koi Windows app clipboard transiently hold kare ya call race ho.
- **Verification:** Verified by independent Goldfish (verifier-08 — `clear_if_matching` on `set_text` fail refuted, rest confirmed + `MISSED` timer defect)
- **Suggested fix (prose only, nothing was changed):** `expected_hash` update aur clipboard write/clear ko consistent mutex/generation protocol me rakhein, `clear_now` fail par state rollback karein, aur auto-clear timer ko transient `set_text("")` errors par retry karne dein.
- **How to test:** Mock `ClipboardBackend` par `set_text("")` ko pehle call par `Err` return karwayein aur verify karein ki `clear_now` / auto-clear retry par secret clear hota hai.

### BUG-019: Export, Files, Shamir Recovery, and Share workspaces use `navigator.clipboard.writeText`, bypassing auto-wipe: 🟠 P1 Defect
- **Lens:** Security flaws | **Category:** Security / Secret Exposure
- **Location:** `crates/apm-ui/frontend/src/features/export/ExportWorkspace.tsx:181-186`, `files/FilesWorkspace.tsx:156-161`, `settings/SettingsWorkspace.tsx:983-987`, `share/ShareWorkspace.tsx:163-184`
- **Evidence:**
  ```tsx
  const handleCopyPreview = async () => {
    if (!previewText) return;
    await navigator.clipboard?.writeText(previewText);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  ```
- **Why it is a bug / trigger:** Yeh char components decrypted export previews, private SSH/vault files, Shamir recovery shares (`NKSH1:...`), aur share URLs (`#fragment` AES-256-GCM key ke saath) + OTPs seedha browser `navigator.clipboard.writeText` se copy karte hain, jiski wajah se Rust `ClipboardManager` ka 30-second countdown timer aur `vault-locked` par `clear_now` kabhi nahi chalta (`AiWorkspace.tsx:269` bhi chat copy ke liye yahi karta hai).
- **Impact:** Poora decrypted vault dump, private key, ya recovery share vault lock hone ke ghanton baad bhi Windows clipboard history/clipboard me pada rehta hai.
- **Verification:** Verified by independent Goldfish (verifier-14)
- **Suggested fix (prose only, nothing was changed):** Decrypted secrets, Shamir shares, aur share URLs/OTPs ke liye Rust backend `ClipboardManager` commands (`generator_copy_raw` jaise secret-copy IPC) call karein aur un-scoped `navigator.clipboard.writeText` hatayein.
- **How to test:** Share link ya decrypted file preview copy karke `auth_lock` call karein; OS clipboard empty hona chahiye.

### BUG-020: Drive backup/restore writes unencrypted SQLite files in shared `temp_dir()` without owner ACLs and leaks them on read error: 🟠 P1 Defect
- **Lens:** Security flaws / Resource leaks | **Category:** Security / Secret Exposure
- **Location:** `crates/apm-services/src/gdrive.rs:139-207` & `crates/apm-core/src/db.rs:575-601`
- **Evidence:**
  ```rust
  let tmp_dir = std::env::temp_dir();
  let unique = uuid::Uuid::new_v4();
  let snap_path = tmp_dir.join(format!("apm_pqbak_src_{unique}.db"));
  let snapshot_res = db.create_vault_backup(&snap_path);
  ...
  let sqlite_bytes = Zeroizing::new(std::fs::read(&snap_path)?);
  let _ = std::fs::remove_file(&snap_path);
  ```
- **Why it is a bug / trigger:** `create_pqbak_bytes` aur `restore_vault_from_pqbak_bytes` unencrypted SQLite `.db` container shared `std::env::temp_dir()` me likhte hain bina `restrict_file_to_owner` lagaye, aur agar `std::fs::read(&snap_path)?` (`gdrive.rs:150`) ya `create_dir_all(backups_dir)?` (`198`) fail ho jaye to early `?` return ke kaaran `snap_path` / `candidate_path` (aur `{snap_path}.part`) disk par chhoot jate hain.
- **Impact:** Multi-user systems par SQLite metadata (`master_auth`, `vault_keys`, `recovery_slot_v1`, encrypted credentials) temp dir me leak ho sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-10)
- **Suggested fix (prose only, nothing was changed):** Backup staging vault ke private `backups_dir` ke andar `0600`/owner-ACL temp dir me karein aur RAII `Drop` guard se file (`.db` aur `.part`) hamesha zeroize/remove karein.
- **How to test:** `std::fs::read` fail condition par `temp_dir()` me koi `apm_pqbak_*` file nahi bachni chahiye, aur file ACL sirf current owner ko allow kare.

### BUG-021: `LocalLlmService::download_model` blocks Tokio runtime on 806 MB sync I/O, lacks stream timeout/byte caps, and mutates config early: 🟠 P1 Defect
- **Lens:** Concurrency & state / Resource/timeout omissions | **Category:** Performance / Reliability / Security
- **Location:** `crates/apm-services/src/local_llm.rs:304-308, 479-535, 761-854`
- **Evidence:**
  ```rust
  if !verify_existing_file(&gguf_dest, spec.gguf_sha256)? {
      download_verified_file(
          &self.http, spec.id, spec.gguf_url, &gguf_dest, spec.gguf_sha256,
  ```
- **Why it is a bug / trigger:** (1) `verify_existing_file` aur `download_verified_file` async task par directly `std::fs` sync reads/writes aur 806 MB SHA-256 hashing run karte hain bina `spawn_blocking` ya `tokio::fs` ke; (2) `Client::builder()` sirf `connect_timeout(20s)` set karta hai — stalled TCP chunk stream par `resp.chunk()` hamesha hang rahega aur response par koi `max_bytes` cap nahi hai (oversized response disk bhar sakta hai SHA-256 fail hone se pehle); (3) `self.config` download start hone se pehle hi mutate ho jata hai aur cancel/error par rollback nahi hota.
- **Impact:** Tokio runtime freeze, hung downloads, disk exhaustion risk before digest check, aur half-downloaded directory par stuck UI config.
- **Verification:** Verified by independent Goldfish (verifier-10)
- **Suggested fix (prose only, nothing was changed):** Per-chunk read timeout (`tokio::time::timeout`) + strict `expected_size + slack` max-byte cap enforce karein, hashing/disk write ko `spawn_blocking` / buffered async I/O me move karein, aur `self.config` sirf verified download completion par commit karein.
- **How to test:** Mock HTTP server se >`gguf_size_bytes` payload ya stalled stream bhej kar verify karein ki download bounded time/size me fail hota hai aur `config.model_dir` purana rehta hai.

### BUG-022: `file_locker::sanitize_filename` panics on multi-byte UTF-8 filenames over 180 bytes: 🟠 P1 Defect
- **Lens:** Boundaries & exceptions | **Category:** Crash / Panic
- **Location:** `crates/apm-services/src/file_locker.rs:54-63`
- **Evidence:**
  ```rust
  fn sanitize_filename(raw: &str) -> String {
      let base = raw.trim().replace(['\\', '/', '\0'], "_");
      if base.is_empty() {
          "untitled.bin".into()
      } else if base.len() > 180 {
          base[..180].to_string()
  ```
- **Why it is a bug / trigger:** `import_vault_file` `sanitize_filename` call karta hai; agar filename 180 UTF-8 bytes se lamba ho aur byte index 180 multi-byte Unicode character (`é`, Hindi/CJK, emoji) ke beech pade, to `base[..180]` panic (`byte index 180 is not a char boundary`) kar deta hai (uske pehle encrypted `.nkblob` disk par likh chuka hota hai to orphan blob bhi chhoot jata hai).
- **Impact:** Non-ASCII lambi files import karne par app thread panic aur orphan `.nkblob` files.
- **Verification:** Verified by independent Goldfish (verifier-09)
- **Suggested fix (prose only, nothing was changed):** `floor_char_boundary(180)` (ya `.char_indices()` loop) se valid char boundary par truncate karein, aur truncation `insert` se pehle karein.
- **How to test:** `"a".repeat(179) + "🔐.txt"` filename ke saath `import_vault_file` call karein.

### BUG-023: `parse_keepass_xml` drops XML entities and CDATA and overwrites chunked `Event::Text`, corrupting imported secrets: 🟠 P1 Defect
- **Lens:** Boundaries & exceptions / Input validation | **Category:** Data Corruption
- **Location:** `crates/apm-services/src/importer.rs:488-500, 560`
- **Evidence:**
  ```rust
  Ok(Event::Text(e)) => {
      let raw = e.into_inner();
      let text = quick_xml::escape::unescape(&raw)...into_owned();
      if reading_key {
          current_key = text;
      } else if reading_val && !current_key.is_empty() {
          fields.insert(current_key.clone(), text);
      }
  }
  ```
- **Why it is a bug / trigger:** `Cargo.toml` me `quick-xml = "0.42.0"` entities (`&amp;`, `&lt;`, `&#...;`) ko `Event::GeneralRef` aur CDATA ko `Event::CData` me emit karta hai. `parse_keepass_xml` in dono ko `_ => {}` (line 560) se ignore kar deta hai aur `fields.insert` har `Event::Text` fragment par purani value overwrite kar deta hai — e.g. `<Value>P@ss&amp;123</Value>` import hokar sirf `"123"` reh jata hai (`trim_text(true)` aas-paas ke spaces bhi kha jata hai).
- **Impact:** KeePass XML import me `&`, `<`, `>`, quotes, ya CDATA wale passwords/notes/URLs silently corrupt ho kar vault me save hote hain bina kisi error ke.
- **Verification:** Verified by independent Goldfish (verifier-09)
- **Suggested fix (prose only, nothing was changed):** `<Value>` / `<Key>` element ke andar string accumulator (`push_str`) use karein, `Event::GeneralRef` resolve karke append karein, aur `Event::CData` text ko preserve karein (with `trim_text(false)` inside `<String><Value>`).
- **How to test:** `<Value>foo&amp;bar &lt;1&gt;</Value>` aur `<Value><![CDATA[sec&ret]]></Value>` wale KeePass XML ko `parse_keepass_xml` me pass karke exact strings verify karein.

### BUG-024: `commit_import` lacks atomic batch transaction, silently ignores `set_password_totp` failures, and accepts whitespace-only passwords: 🟠 P1 Defect
- **Lens:** Concurrency & state / Input validation | **Category:** Data Integrity
- **Location:** `crates/apm-services/src/importer.rs:387-394, 516-519, 726-837`
- **Evidence:**
  ```rust
  let id = save_password(
      db, vault_dek, &target_site, &p.username, &p.password, &p.notes, overwrite,
  )?;
  if let Some(ref totp_cfg) = p.totp_normalized {
      let _ = set_password_totp(db, vault_dek, id, Some(totp_cfg));
  }
  ```
- **Why it is a bug / trigger:** `commit_import` har entry ko alag `save_password` / `save_note` transaction me commit karta hai; beech me kisi error (`save_note`, encryption, ya `shred_file_securely`) par partial import DB me reh jata hai. Saath hi `let _ = set_password_totp(...)` TOTP failures ko silently swallow karta hai aur Bitwarden/KeePass parsers CSV ke vipreet `pwd.trim().is_empty()` check nahi karte (`"   "` whitespace password import ho jata hai).
- **Impact:** Partial vault imports, silently missing 2FA seeds after import, aur whitespace passwords.
- **Verification:** Verified by independent Goldfish (verifier-09 — `validate_website_name` sub-claim refuted cleanly; transaction/TOTP/whitespace confirmed)
- **Suggested fix (prose only, nothing was changed):** `apm-core` me ek atomic batch transaction API expose karein jo `save_password` + `set_password_totp` + `save_note` ek transaction me run kare, aur `set_password_totp` error / whitespace password trim handle karein.
- **How to test:** 2nd item failure wali import batch test karein (1st item commit nahi hona chahiye) aur `set_password_totp` error propagate check karein.

### BUG-025: `sanitize_pdf_winansi` replaces non-ASCII characters and newlines in password notes with `'?'` in AES-256 PDF backups: 🟠 P1 Defect
- **Lens:** Boundaries & exceptions | **Category:** Data Corruption
- **Location:** `crates/apm-services/src/export.rs:433, 774-787`
- **Evidence:**
  ```rust
  fn sanitize_pdf_winansi(input: &str) -> String {
      input
          .chars()
          .map(|ch| {
              if ch.is_ascii() && !ch.is_ascii_control() {
                  ch
              } else if ch == '\t' {
                  ' '
              } else {
                  '?'
  ```
- **Why it is a bug / trigger:** `ExportTargetFormat::EncryptedPdf` (aur `export_passwords_pdf_bytes` / `export_notes_pdf_bytes`) har text field ko `sanitize_pdf_winansi` se guzarta hai, jo har non-ASCII char (`é`, `€`, Hindi, emoji) aur password `notes` ke `\n` / `\r` (kyunki `push_passwords_pdf_lines` `notes.lines()` split nahi karta) ko `'?'` me badal deta hai bina kisi warning ke. (Khud header `"NullKey — Vault Export"` bhi `'?'` ho jata hai!)
- **Impact:** Non-ASCII passwords ya multi-line password notes PDF backup me permanently `'?'` ban kar destroy ho jate hain.
- **Verification:** Verified by independent Goldfish (verifier-12)
- **Suggested fix (prose only, nothing was changed):** PDF me Unicode/UTF-8 Identity-H font embed karein (ya minimum lossless WinAnsi mapping + `row.notes.lines()` split + lossy fallback par explicit warning/error return karein).
- **How to test:** `"p@ss€wörd"` aur `"line1\nline2"` notes wala vault EncryptedPdf me export karein aur decrypted PDF streams check karein.

### BUG-026: Editing or repairing the selected password or note leaves stale decrypted detail on screen: 🟠 P1 Defect
- **Lens:** Concurrency & state | **Category:** UI State / Data Integrity
- **Location:** `crates/apm-ui/frontend/src/features/passwords/PasswordsWorkspace.tsx:164-202, 286-293, 345-351` & `notes/NotesWorkspace.tsx:49-58, 82-92`
- **Evidence:**
  ```tsx
  setEditing(false);
  setEditingId(null);
  ...
  await loadList();
  onSelectId(id);
  ```
- **Why it is a bug / trigger:** Dono workspaces me `detail` fetch karne wala `useEffect` sirf `[selectedId, focusTrigger]` (ya `[selectedId]`) par depend karta hai. Jab user currently selected login ya note edit/repair karta hai to `id === selectedId`, isliye `onSelectId(id)` (`setSelectedPasswordId(id)`) React state no-op hota hai aur `detail` (plus `PasswordsWorkspace` ka `historyMeta`, `revealed`, `breach`, `liveOtp`) purani values dikhata rehta hai — repaired quarantined entry bhi UI me `"Quarantined V1 Entry"` hi dikhati rehti hai!
- **Impact:** User ko save ke baad bhi purana password/note/2FA state dikhta hai, jisse galat secret copy ya re-edit ka risk banta hai.
- **Verification:** Verified by independent Goldfish (verifier-13)
- **Suggested fix (prose only, nothing was changed):** Save/repair complete hone par explicit `reloadDetail(id)` function (ya incremented `detailRefreshSeq` state dependency) trigger karein aur `revealed`/`breach`/`historyRevealed` reset karein.
- **How to test:** Selected entry #1 ko edit karke naya password save karein; inspector turant updated password aur history count dikhana chahiye.

### BUG-027: Async reveal/preview calls lack cancellation guards and retain previous secrets on error: 🟠 P1 Defect
- **Lens:** Concurrency & state / Security | **Category:** UI Secret Mismatch
- **Location:** `crates/apm-ui/frontend/src/features/passwords/PasswordsWorkspace.tsx:164-202`, `notes/NotesWorkspace.tsx:49-58, 176-180`, `files/FilesWorkspace.tsx:112-124`
- **Evidence:**
  ```tsx
  callIpc<DecryptedPasswordView>("passwords_reveal", { id: selectedId })
    .then((d) => {
      setDetail(d);
      callIpc<PasswordHistoryMetaView[]>("passwords_list_history", { id: d.id })...
    })
    .catch((err) => {
      setFeedback(parseIpcError(err).message);
    });
  ```
- **Why it is a bug / trigger:** `passwords_reveal`, `notes_reveal`, `passwords_reveal_history`, aur `files_preview_text` me koi `cancelled` / request-sequence guard nahi hai, aur selection change ya error par `detail` clear nahi hota. Agar user tezi se Item A -> Item B click kare ya Item B ki decryption fail ho jaye, to Item A ka decrypted password/note/SSH key Item B ke header ke neeche dikhta rehta hai (`NotesWorkspace.tsx:176-180` me error banner bhi sirf `editing` mode me render hota hai, so reveal error dikhta tak nahi!).
- **Impact:** Wrong account ka password copy ya edit ho sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-13)
- **Suggested fix (prose only, nothing was changed):** Har selection `useEffect` me `let cancelled = false; setDetail(null); ... return () => { cancelled = true; };` lagayein, preview async handlers me `requestIdRef` check karein, aur `NotesWorkspace` read view me bhi error banner render karein.
- **How to test:** Fast switch A -> B karein jahan A ka reveal delay ho; UI par sirf B ka data (ya loading/error) dikhna chahiye.

### BUG-028: `AiWorkspace.tsx` leaks Tauri event listeners on async subscription cleanup: 🟠 P1 Defect
- **Lens:** Concurrency & state / Resource leaks | **Category:** Memory/Event Leak
- **Location:** `crates/apm-ui/frontend/src/features/ai/AiWorkspace.tsx:203-236` & `src/main.tsx:6-10`
- **Evidence:**
  ```tsx
  subscribeEvent<DownloadProgress>("ai-model-download-progress", (prog) => { ... })
    .then((fn) => { unlistenProgress = fn; });
  ...
  return () => {
    unlistenProgress?.();
    unlistenStatus?.();
  };
  ```
- **Why it is a bug / trigger:** React 19 `<React.StrictMode>` (enabled in `src/main.tsx:7`) ya fast workspace switch me cleanup synchronously chal jata hai jab `subscribeEvent` Promise abhi pending hota hai (`unlistenProgress === undefined`). Promise baad me resolve hone par callback variable assign hota hai par kabhi invoke nahi hota.
- **Impact:** Orphaned Tauri event listeners accumulate ho kar duplicate IPC calls (`refreshAiState()`) aur unmounted component par state updates karte hain.
- **Verification:** Verified by independent Goldfish (verifier-14)
- **Suggested fix (prose only, nothing was changed):** `App.tsx:88-123` pattern ki tarah `let cancelled = false;` flag aur cleanup me `if (cancelled) fn(); else unlisten = fn;` (ya returned promise `.then((u) => u())`) use karein.
- **How to test:** StrictMode dev me AI tab khol kar model download progress event emit karein; handler sirf 1 baar fire hona chahiye.

### BUG-029: `apm-cli pq-keygen` generates PQ keypairs, writes only public keys, and drops secret keys: 🟠 P1 Defect
- **Lens:** Readiness / Functional bug | **Category:** Functionality / Key Loss
- **Location:** `crates/apm-cli/src/main.rs:174-191`
- **Evidence:**
  ```rust
  Commands::PqKeygen { out_dir } => {
      std::fs::create_dir_all(&out_dir)?;
      let kem = HybridKemKeypair::generate();
      let sig = HybridSigningKeypair::generate();
      ...
      let pub_path = out_dir.join("pq_public.json");
      std::fs::write(&pub_path, serde_json::to_string_pretty(&pub_json)?)?;
  ```
- **Why it is a bug / trigger:** `pq-keygen` `kem` aur `sig` keypairs generate karke sirf `pq_public.json` write karta hai aur `to_secret_bytes()` ya secret key file kahin persist kiye bina function end par `kem` aur `sig` ko drop kar deta hai.
- **Impact:** Generated `pq_public.json` par encrypt kiya gaya koi bhi data kabhi decrypt nahi ho sakta aur signing identity useless rehti hai.
- **Verification:** Verified by independent Goldfish (verifier-12)
- **Suggested fix (prose only, nothing was changed):** Secret keys ko encrypted keystore file (`restrict_file_to_owner` + password-wrapped `seal_pq_envelope` / explicit `--secret-out`) me save karein ya command purpose clear karein.
- **How to test:** `apm-cli pq-keygen --out-dir tmp` run karke verify karein ki secret identity artifact bhi generated/encrypted hai.

---

### BUG-030: `gateway_security.rs` has a dead no-op v3.0 packet/replay test block: 🟡 P2 Polish
- **Lens:** Test audit | **Category:** Test Coverage Gap
- **Location:** `crates/apm-gateway/tests/gateway_security.rs:275-298`
- **Evidence:**
  ```rust
  // Verify v3.0 packet roundtrip & replay rejection at packet layer too
  let kem_pk = HybridKemPublicKey { ... };
  let _ = (
      kem_pk,
      ...
      std::any::type_name::<GatewayPacketV3>(),
  ```
- **Why it is a bug / trigger:** Comment ke bawajood lines `275-298` sirf dummy structs aur function pointers ko `let _ = (...)` me discard karti hain; actual `"3.0"` `process_incoming_packet` roundtrip aur replay rejection gateway suite me test hi nahi hua hai.
- **Impact:** PQC gateway v3 packet protocol regression bina test fail hue slip ho sakta hai.
- **Verification:** Verified by independent Goldfish (verifier-12)
- **Suggested fix (prose only, nothing was changed):** `HybridKemKeypair`/`HybridSigningKeypair` se real v3.0 packet seal karke `process_incoming_packet` -> `encrypt_outgoing_response` aur replay error assert karein.
- **How to test:** `cargo test -p apm-gateway --test gateway_security` me v3 roundtrip + duplicate nonce failure verify karein.

### BUG-031: `crates/apm-cli` has zero automated tests for any of its 8 subcommands: 🟡 P2 Polish
- **Lens:** Test audit | **Category:** Test Coverage Gap
- **Location:** `crates/apm-cli/src/main.rs:1-260`
- **Evidence:**
  ```rust
  // crates/apm-cli me tests/ directory nahi hai aur main.rs me zero #[test] functions hain.
  ```
- **Why it is a bug / trigger:** `Status`, `Verify`, `Migrate`, `Backup`, `Restore`, `PqKeygen`, `Export`, `DecryptExport` par zero tests hone ke kaaran `BUG-029`, `BUG-047`, aur `BUG-048` bina pakde chale gaye.
- **Impact:** CLI regressions undetected rehte hain.
- **Verification:** Verified by independent Goldfish (verifier-12)
- **Suggested fix (prose only, nothing was changed):** `crates/apm-cli/tests/cli_smoke.rs` add karke `assert_cmd` / helper functions se har subcommand test karein.
- **How to test:** CLI integration suite me `status --db missing.db`, `export` + `decrypt-export`, aur `pq-keygen` verify karein.

### BUG-032: `repair_password` sets `crypto_version = 3` without fixing V1 metadata on `0`-quarantined rows: 🟡 P2 Polish
- **Lens:** Boundaries & exceptions / Contracts | **Category:** Data Integrity
- **Location:** `crates/apm-core/src/passwords.rs:385-426` & `migration.rs:228-234`
- **Evidence:**
  ```rust
  tx.execute(
      "UPDATE passwords
       SET password = ?1, crypto_version = 3,
           password_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
       WHERE id = ?2",
      params![enc_pwd, id],
  )?;
  ```
- **Why it is a bug / trigger:** Agar V1 migration me `website`/`username`/`notes` me se koi corrupt tha (`migration.rs:228-234` `crypto_version = 0` set karta hai bina metadata re-encrypt kiye), to `repair_password` sirf `password` update karke `crypto_version = 3` set kar deta hai. Agli baar `get_decrypted_password` `website`/`username` ko V3 samajh kar decrypt karne par fail hota hai aur `website_blind_idx` `NULL` rehta hai.
- **Impact:** Aisi quarantined rows repair hone ke baad bhi unreadable rehti hain.
- **Verification:** Verified by independent Goldfish (verifier-15)
- **Suggested fix (prose only, nothing was changed):** `migration.rs` me decrypt ho chuke metadata fields ko alag-alag V3 migrate karein ya `repair_password` ko full entry fields + `website_blind_idx` check/repair accept karne dein.
- **How to test:** Corrupted `notes` wale V1 row ko migrate karke `repair_password` run karein, phir `get_decrypted_password` check karein.

### BUG-033: `validate_drive_filename` panics on non-ASCII invalid Drive filenames over 50 bytes: 🟡 P2 Polish
- **Lens:** Boundaries & exceptions | **Category:** Crash / Panic
- **Location:** `crates/apm-services/src/gdrive.rs:211-219`
- **Evidence:**
  ```rust
  pub fn validate_drive_filename(name: &str) -> Result<()> {
      if name.is_empty() || !SAFE_FILENAME_RE.is_match(name) {
          return Err(ServiceError::GoogleDrive(format!(
              "invalid characters in Drive file name: {}",
              &name[..name.len().min(50)]
          )));
  ```
- **Why it is a bug / trigger:** `sync_restore_pqbak` / `sync_delete_file` se non-ASCII characters wala lamba invalid naam pass hone par `&name[..50]` char boundary ke andar cut kar ke panic kar deta hai.
- **Impact:** Panic instead of clean `ServiceError::GoogleDrive`.
- **Verification:** Verified by independent Goldfish (verifier-15)
- **Suggested fix (prose only, nothing was changed):** `name.chars().take(50).collect::<String>()` use karein.
- **How to test:** `"🦀".repeat(20)` ko `validate_drive_filename` me pass karein.

### BUG-034: File export, SQLite backup, and `ProfilesRegistry::save` delete existing target before `rename` succeeds: 🟡 P2 Polish
- **Lens:** Boundaries & exceptions / Security | **Category:** Data Loss / Permissions
- **Location:** `crates/apm-services/src/file_locker.rs:494-500`, `apm-core/src/db.rs:594-598`, `apm-ui/src-tauri/src/profiles.rs:291-294`
- **Evidence:**
  ```rust
  if dest_path.exists() {
      let _ = fs::remove_file(dest_path);
  }
  if let Err(e) = fs::rename(&part_path, dest_path) {
      let _ = fs::remove_file(&part_path);
      return Err(ServiceError::Io(e));
  }
  ```
- **Why it is a bug / trigger:** Teeno functions existing destination file ko pehle `remove_file` karte hain aur phir `fs::rename` chalate hain (plus `create_vault_backup` owner ACL lagana bhoolta hai aur `db.rs`/`profiles.rs` failed rename par `.part`/`.tmp` clean nahi karte). Windows AV/indexer transient lock par rename fail hua to purani file + nayi file dono ja sakti hain.
- **Impact:** Overwrite ke waqt existing backup, exported document, ya `profiles.json` permanently delete hone ka risk.
- **Verification:** Verified by independent Goldfish (verifier-15)
- **Suggested fix (prose only, nothing was changed):** Existing file ko `.bak_swap` par rename ya Windows `ReplaceFileW` / retry-rename strategy use karein aur failure par `.part`/`.tmp` cleanup + `restrict_file_to_owner` lagayein.
- **How to test:** Mock/locked rename failure par verify karein ki original destination file intact bachi rahe.

### BUG-035: `LocalLlmService::delete_model`, `set_model_location`, and `download_model` skip `inference_gate`: 🟡 P2 Polish
- **Lens:** Concurrency & state | **Category:** Race Condition
- **Location:** `crates/apm-services/src/local_llm.rs:383-416, 444-590`
- **Evidence:**
  ```rust
  self.unload_model().await;
  let base_dir = self.config.read().await.model_dir.clone();
  let subdir = spec.model_subdir(&base_dir);
  if subdir.exists() {
      fs::remove_dir_all(&subdir)?;
  }
  ```
- **Why it is a bug / trigger:** `generate_chat` `runtime` lock chhod kar `spawn_blocking` me GGUF load karta hai (sirf `inference_gate` hold karta hai). `delete_model` / `set_model_location` / `download_model` `inference_gate` nahi lete, isliye `LoadedGemmaEngine::load` ke beech model files delete ya dir mutate ho sakti hai.
- **Impact:** Mid-load file-not-found / Windows file-lock failure.
- **Verification:** Verified by independent Goldfish (verifier-18)
- **Suggested fix (prose only, nothing was changed):** Model lifecycle mutation methods me `self.inference_gate.lock().await` acquire karein.
- **How to test:** Concurrent `generate_chat` load aur `delete_model` run karke deterministic serialization verify karein.

### BUG-036: `BreachChecker` HIBP prefix cache grows unboundedly within any 30-minute TTL window: 🟡 P2 Polish
- **Lens:** Concurrency & state / Resource limits | **Category:** Memory Growth
- **Location:** `crates/apm-services/src/breach_check.rs:165-179`
- **Evidence:**
  ```rust
  if guard.len() > MAX_CACHE_ENTRIES {
      guard.retain(|_, v| now.duration_since(v.inserted_at) < CACHE_TTL);
  }
  ```
- **Why it is a bug / trigger:** 30 minute (`CACHE_TTL`) ke andar >1,000 unique SHA-1 prefixes check hone par `retain` ek bhi entry delete nahi karta aur cache `O(N)` scan ke saath bina cap badhta hai.
- **Impact:** Large vaults / bulk scans par heavy RAM growth.
- **Verification:** Verified by independent Goldfish (verifier-18)
- **Suggested fix (prose only, nothing was changed):** Expiry ke baad bhi `guard.len() > MAX_CACHE_ENTRIES` ho to oldest `inserted_at` entries (ya `lru` cache) evict karein.
- **How to test:** 1,200 distinct prefixes insert karke `cache.len() <= 1000` assert karein.

### BUG-037: `spawn_auto_sync_worker` holds `Mutex` across sync backup + HTTP upload and swallows `Database::open` errors: 🟡 P2 Polish
- **Lens:** Concurrency & state | **Category:** Latency / Observability
- **Location:** `crates/apm-services/src/gdrive.rs:769-775`
- **Evidence:**
  ```rust
  if let Ok(db) = Database::open(&db_path) {
      let mut guard = client.lock().await;
      if let Err(err) = guard.upload_pqbak_backup(&db, &keys, PQBAK_DEFAULT_FILENAME).await {
          guard.activity_log.record("Auto-Sync", false, err.to_string());
      }
  }
  ```
- **Why it is a bug / trigger:** Sync `Database::open` aur `create_pqbak_bytes` Tokio thread par chalta hai while `GoogleDriveClient` mutex held across network upload; saath hi `Database::open` failure silently skip hota hai bina `activity_log` record ke.
- **Impact:** Auto-sync ke dauran interactive Drive calls block hote hain aur DB errors user ko pata nahi chalte.
- **Verification:** Verified by independent Goldfish (verifier-18)
- **Suggested fix (prose only, nothing was changed):** Snapshot bytes `spawn_blocking` me generate karke mutex sirf short token/metadata updates par lein aur DB open errors log/record karein.
- **How to test:** Missing `db_path` par tick run karke `activity_log` error entry verify karein.

### BUG-038: `phishing_guard` collapses shared hosting domains and can break early on `Warning` before `Critical`: 🟡 P2 Polish
- **Lens:** Security flaws / Logic | **Category:** Security / Phishing Detection
- **Location:** `crates/apm-services/src/phishing_guard.rs:201-216, 412-468`
- **Evidence:**
  ```rust
  if ascii_from_confusable == *ref_domain
      || ascii_from_confusable.ends_with(&format!(".{ref_domain}"))
      || core_incoming == ref_core
  {
      ...
      continue;
  }
  ```
- **Why it is a bug / trigger:** `core_domain` sirf 6 two-part TLDs (`co`, `org`, `net`, `gov`, `ac`, `edu`) ke alawa baaki sab (`github.io`, `netlify.app`, `com.au`) ko 2-label collapse kar deta hai, jisse `leg1t-app.github.io` vs `legit-app.github.io` bypass ho jata hai; aur `HashSet` iteration me `core_skel == ref_core` `Warning` milte hi `best_match` overwrite karke `break` kar deta hai, jisse baad me aane wala `Critical` match (ya pehle wala `Critical` match downgrade) miss ho jata hai.
- **Impact:** Shared-suffix impersonation miss hota hai aur severity non-deterministically `Warning` vs `Critical` flip hoti hai.
- **Verification:** Verified by independent Goldfish (verifier-19)
- **Suggested fix (prose only, nothing was changed):** Public Suffix List (`psl`/`addr`) use karein, `reference_hosts` ko deterministic `BTreeSet` banayein, aur max-severity select karke early `break` (jab tak max `Critical` na ho) hatayein.
- **How to test:** `legit-app.github.io` saved ke saath `leg1t-app.github.io` aur `google.com.paypa1.com` deterministically check karein.

### BUG-039: `TwoFactorService::begin_enrollment` reuses old secret left behind by `disable()`: 🟡 P2 Polish
- **Lens:** Security flaws | **Category:** Security / 2FA Hygiene
- **Location:** `crates/apm-services/src/twofa.rs:104-116, 180-203`
- **Evidence:**
  ```rust
  if self.decrypted_secret_b32.is_none() {
      let secret = Secret::generate();
      self.decrypted_secret_b32 = Some(Zeroizing::new(secret.to_base32()));
  }
  ```
- **Why it is a bug / trigger:** `disable()` sirf `enabled = false` karta hai, `decrypted_secret_b32` aur DB `SETTING_SECRET` nahi mitata; agli `begin_enrollment()` purana secret hi wapas de deti hai.
- **Impact:** 2FA disable-then-reenroll karne par compromised/old TOTP seed rotate nahi hota.
- **Verification:** Verified by independent Goldfish (verifier-19)
- **Suggested fix (prose only, nothing was changed):** `disable()` me `decrypted_secret_b32` zeroize/`None` karein aur DB se `SETTING_SECRET`/`SETTING_USERNAME` delete/clear karein (jab `!enabled` ho to `begin_enrollment` hamesha naya secret generate kare).
- **How to test:** Enroll -> verify -> `disable()` -> `begin_enrollment()` run karke `secret_base32` change assert karein.

### BUG-040: `site_totp::parse_and_normalize_totp_input` skips percent-decoding on URI path labels: 🟡 P2 Polish
- **Lens:** Input validation / Contracts | **Category:** Compatibility / Logic
- **Location:** `crates/apm-services/src/site_totp.rs:132-151, 223-242`
- **Evidence:**
  ```rust
  let label_raw = parsed.path().trim_start_matches('/').to_string();
  let (label_issuer, account) = match label_raw.split_once(':') {
  ```
- **Why it is a bug / trigger:** `otpauth://totp/GitHub%3Aalice%40example.com?...` me `parsed.path()` `%3A`/`%40` decode nahi karta, isliye `split_once(':')` fail hota hai aur `to_otpauth_uri` `%` ko `%25` double-encode kar deta hai.
- **Impact:** Valid exported `otpauth://` URIs galat issuer/account aur corrupted re-export banate hain.
- **Verification:** Verified by independent Goldfish (verifier-19)
- **Suggested fix (prose only, nothing was changed):** `percent_encoding::percent_decode_str` se path label decode karke `split_once(':')` chalayein.
- **How to test:** `GitHub%3Aalice%40example.com` URI ko parse karke `to_otpauth_uri` roundtrip verify karein.

### BUG-041: `AppState::apply_profile_switch` leaves OS capture shield and `twofa` flags out of sync: 🟡 P2 Polish
- **Lens:** Concurrency & state | **Category:** Multi-Profile State
- **Location:** `crates/apm-ui/src-tauri/src/state.rs:225-260, 356` & `commands/profiles.rs:10-40`
- **Evidence:**
  ```rust
  self.capture_protection_enabled = capture_protection_enabled;
  self.lock_on_win_lock = lock_on_win_lock;
  ```
- **Why it is a bug / trigger:** Profile switch par `platform::set_capture_protection(&window, ...)` call nahi hota, aur `clear_secret()` `self.twofa.enabled`/`username` clear nahi karta (`auth_status` Profile B ke lock screen par bhi `twofa_enabled: true` dikha sakta hai).
- **Impact:** Capture shield setting aur 2FA indicator profile switch par stale rehte hain.
- **Verification:** Verified by independent Goldfish (verifier-20)
- **Suggested fix (prose only, nothing was changed):** `switch_internal` (aur `profiles_delete` fallback switch) me `platform::set_capture_protection` sync karein aur `apply_profile_switch` me `self.twofa = TwoFactorService::new()` reset karein.
- **How to test:** Profile A (2FA on, capture off) se Profile B (2FA off, capture on) switch karke window affinity aur `auth_status` check karein.

### BUG-042: `AppState::is_idle_expired` returns `false` during `PendingTotpSession`: 🟡 P2 Polish
- **Lens:** Concurrency & state / Security | **Category:** Secret Retention
- **Location:** `crates/apm-ui/src-tauri/src/state.rs:317-323`
- **Evidence:**
  ```rust
  pub fn is_idle_expired(&self) -> bool {
      if self.session.is_none() {
          return false;
      }
  ```
- **Why it is a bug / trigger:** Master Password pass karne ke baad 2FA screen par decrypted `VaultSession` (`VaultDEK` + PQ keys) `st.pending_totp` me rehta hai, par `st.session.is_none()` ke kaaran idle timeout kabhi fire nahi hota.
- **Impact:** Un-authenticated 2FA prompt par chhoda gaya vault RAM me DEK hold kiye rehta hai.
- **Verification:** Verified by independent Goldfish (verifier-20)
- **Suggested fix (prose only, nothing was changed):** `if self.session.is_none() && self.pending_totp.is_none() { return false; }` karein.
- **How to test:** 2FA screen par `auto_lock_minutes` guzarne ke baad `is_idle_expired()` `true` hona chahiye.

### BUG-043: `ShareWorkspace.tsx` loses active share link and OTP on tab switch and `share_status` hardcodes `active_count: 0`: 🟡 P2 Polish
- **Lens:** Concurrency & state / Contracts | **Category:** UX / Functionality
- **Location:** `crates/apm-ui/frontend/src/features/share/ShareWorkspace.tsx:28, 144-188` & `commands/share.rs:45`
- **Evidence:**
  ```tsx
  const [shareInfo, setShareInfo] = useState<ShareLinkInfo | null>(null);
  ```
- **Why it is a bug / trigger:** `App.tsx:324` tab switch par `ShareWorkspace` unmount karta hai; `shareInfo` (jisme link `#fragment` key aur OTP hai) local state me kho jata hai aur `SharingService` bhi fragment key retain nahi karta (aur `share_status` `active_count: 0` hardcode karta hai).
- **Impact:** Tab badalne par user active share URL/OTP dobara copy nahi kar pata jabki server/tunnel background me chalta rehta hai.
- **Verification:** Verified by independent Goldfish (verifier-20)
- **Suggested fix (prose only, nothing was changed):** `shareInfo` ko `App.tsx` state me lift karein (jo `vault-locked` par clear ho) aur `share_status` ko accurate active count return karwayein.
- **How to test:** Share create karke Passwords tab -> Share tab wapas aayein; active share link & OTP dikhne chahiye.

### BUG-044: `NvidiaClient::is_readable_response` rejects ASCII digits `0-9` and symbols >25%, breaking password suggestions: 🟡 P2 Polish
- **Lens:** Boundaries & exceptions | **Category:** Logic / Gateway
- **Location:** `crates/apm-gateway/src/nvidia.rs:361-374`
- **Evidence:**
  ```rust
  let symbols = text
      .chars()
      .filter(|c| !c.is_alphabetic() && !c.is_whitespace() && !matches!(c, '.' | ',' | '!' | '?' | '-' | ':' | ';' | '\'' | '"' | '(' | ')'))
      .count();
  if (symbols as f64) / (text.chars().count().max(1) as f64) > 0.25 { return false; }
  ```
- **Why it is a bug / trigger:** `!c.is_alphabetic()` ke bajay `!c.is_alphanumeric()` na hone se digits `0-9` aur `@#$%^&*_+=` sab disallowed symbol gine jate hain; `suggest_password` output ya numeric advice 25% threshold cross kar ke silently `local-fallback` par gir jata hai.
- **Impact:** NVIDIA NIM se aaye valid password suggestions discard ho jate hain.
- **Verification:** Verified by independent Goldfish (verifier-16)
- **Suggested fix (prose only, nothing was changed):** `!c.is_alphanumeric()` use karein aur `suggest_password` operation par prose sentence/symbol heuristic skip karein.
- **How to test:** `"A9#kP2$mQ7!vL4@x\nZ8%wR3^nT6&jB5*c"` par `is_readable_response` `true` hona chahiye.

### BUG-045: `ReplayCache::verify_and_record` uses unchecked `now - timestamp`, panicking or accepting `i64::MIN`: 🟡 P2 Polish
- **Lens:** Boundaries & exceptions | **Category:** Panic / Replay Check
- **Location:** `crates/apm-gateway/src/rate_limit.rs:42-46`
- **Evidence:**
  ```rust
  let now = Self::unix_now() as i64;
  if timestamp > now + 30 || (now - timestamp) > self.max_age_secs as i64 {
      return false;
  }
  ```
- **Why it is a bug / trigger:** Signed `now - i64::MIN` debug builds me overflow panic karta hai aur release builds me negative wrap ho kar expired `i64::MIN` timestamp accept kar leta hai.
- **Impact:** Debug crash ya release replay-window bypass.
- **Verification:** Verified by independent Goldfish (verifier-16)
- **Suggested fix (prose only, nothing was changed):** `timestamp < 0` reject karein aur `now.saturating_sub(timestamp)` use karein.
- **How to test:** `verify_and_record("n", i64::MIN)` ko test me `false` assert karein.

### BUG-046: `NvidiaClient::build_messages` allows arbitrary `history[].role` injection and skips metadata anonymization: 🟡 P2 Polish
- **Lens:** Security flaws | **Category:** Prompt Injection / PII Leak
- **Location:** `crates/apm-gateway/src/nvidia.rs:141-181`
- **Evidence:**
  ```rust
  let role = h.get("role").and_then(|v| v.as_str()).unwrap_or("user");
  let content = anonymize_message(h.get("content").and_then(|v| v.as_str()).unwrap_or(""));
  msgs.push(json!({ "role": role, "content": content }));
  ```
- **Why it is a bug / trigger:** `chat` history me `"role": "system"` / `"developer"` forward hota hai, aur `"analyze_password"` `password_metadata` ko bina `anonymize_message` ke upstream bhejta hai.
- **Impact:** Upstream prompt-role injection aur metadata ke zariye PII leakage.
- **Verification:** Verified by independent Goldfish (verifier-16)
- **Suggested fix (prose only, nothing was changed):** `role` ko strictly `"user" | "assistant"` allowlist karein aur `meta.to_string()` par `anonymize_message` run karein.
- **How to test:** `history: [{"role": "system", ...}]` aur email metadata wale `build_messages` par output check karein.

### BUG-047: `apm-cli decrypt-export` rejects default `.pqvault` exports and hardcodes `600_000` PBKDF2 iterations: 🟡 P2 Polish
- **Lens:** Contracts / Functionality | **Category:** CLI Usability
- **Location:** `crates/apm-cli/src/main.rs:75-94, 240-257`
- **Evidence:**
  ```rust
  let plaintext = decrypt_exported_file(&input, &pwd, 600_000)?;
  ```
- **Why it is a bug / trigger:** `apm-cli export` default `.pqvault` format banata hai, lekin `decrypt-export` `None` vault keys pass karta hai (jo `.pqvault` reject karta hai) aur non-default `PBKDF2_ITERATIONS` override karne ka flag bhi nahi deta.
- **Impact:** Default CLI export ko CLI se decrypt nahi kiya ja sakta.
- **Verification:** Verified by independent Goldfish (verifier-17)
- **Suggested fix (prose only, nothing was changed):** `DecryptExport` me optional `--db` (`.pqvault` unseal ke liye) aur `--iterations` flag add karein.
- **How to test:** `export` (pqvault) followed by `decrypt-export --db ...` roundtrip test.

### BUG-048: `apm-cli` ignores custom `--db` filename in `export`, creates dirs early, and creates empty DB files on missing `status`/`restore` paths: 🟡 P2 Polish
- **Lens:** Boundaries & exceptions / Filesystem | **Category:** CLI Path Handling
- **Location:** `crates/apm-cli/src/main.rs:117-228`
- **Evidence:**
  ```rust
  Commands::Status { db } => {
      let database = Database::open(&db)?;
  ```
- **Why it is a bug / trigger:** `Export` `VaultSession::unlock(&cfg)` use karta hai jo hardcoded `passwords.db` kholta hai aur custom `--db` filename ignore karta hai; `Migrate` & `Export` `data_dir` set karne se pehle `AppConfig::load(base)` se directories bana dete hain; `Status`/`Restore`/`Backup` missing `--db` path par naya empty DB file create kar dete hain.
- **Impact:** Silent wrong DB target aur read-only `status` command se disk mutation.
- **Verification:** Verified by independent Goldfish (verifier-17 — `migrate` vs `export` distinction refined)
- **Suggested fix (prose only, nothing was changed):** Read/target commands me pehle `db.exists()` check karein, `AppConfig::load` se pehle paths adjust karein, aur custom `--db` file path support karein.
- **How to test:** `apm-cli status --db missing.db` run karne par error return hona chahiye aur `missing.db` create nahi hona chahiye.

### BUG-049: `fallback_ai_response` `"suggest_password"` uses unbounded `data["length"]`, enabling gateway OOM/DoS: 🟡 P2 Polish
- **Lens:** Boundaries & exceptions / Design critic | **Category:** Security / DoS
- **Location:** `crates/apm-gateway/src/nvidia.rs:189-193, 503-521`
- **Evidence:**
  ```rust
  let len = (data.get("length").and_then(|v| v.as_u64()).unwrap_or(16) as usize).max(12);
  let mut s = String::with_capacity(len);
  ```
- **Why it is a bug / trigger:** Authenticated request me `length: u64::MAX` ya `4_000_000_000` bhejne par gateway multi-GB allocation/CPU loop me crash ho jata hai.
- **Impact:** Gateway availability DoS.
- **Verification:** Verified by independent Goldfish (verifier-17)
- **Suggested fix (prose only, nothing was changed):** `len.clamp(12, 128)` (`build_messages` me bhi `.clamp(8, 128)`) enforce karein.
- **How to test:** `length: 1_000_000_000` par output <= 128 chars ya validation error aana chahiye.

---

### Remaining Same-Context Only Findings (not independently Goldfish-verified)

#### 🟡 P2 Polish (Same-context only)
- **BUG-050** (`C-007` | Crypto/Security): `crates/apm-core/src/auth.rs:46-52, 175` — `VaultSession::unlock` missing `pepper.key` hone par naya random pepper likh deta hai (causing confusing `DecryptionFailed`) aur `load_or_create_pepper` ACL lagane se pehle file write karta hai; **Fix:** `unlock` par existing vault me missing pepper error karein aur create ke dauran restrictive ACL pehle apply karein; **Test:** Delete `pepper.key` on existing vault and call `unlock`.
- **BUG-051** (`C-008` | Crypto/Memory): `crates/apm-core/src/auth.rs:65-69, 141` — `lock_slice(&*keys.vault_dek)` move/return se pehle temporary stack copy lock karta hai aur `Drop` moved address unlock karta hai; **Fix:** `vault_dek` ko heap-allocated `Box<Zeroizing<[u8; 32]>>` par pin karke lock/unlock karein; **Test:** Verify locked pointer remains constant across `VaultSession` move.
- **BUG-052** (`C-009` | Boundaries): `crates/apm-crypto/src/legacy.rs:146-148, 174-184` — `decrypt_v1_note_content_from_storage` / `decrypt_v1_password_from_storage` `"Z0FBQUFB"` fallback seedha `decrypt_fernet_token` ko deta hai (decoding to `gAAAA`) aur decoded first byte `0x01`/`0x02`/`'g'` par plaintext base64 ko misclassify kar sakta hai; **Fix:** Double-b64 path me pehle outer base64 decode karke pass karein; **Test:** Unpadded `"Z0FBQUFB..."` note aur `"Zw=="` plaintext roundtrip.
- **BUG-053** (`C-010` | Boundaries): `crates/apm-core/src/migration.rs:339-343, 393-397` — `looks_like_base32` uppercase karne ke baad check karta hai (mixed-case base64 misclassification risk) aur 2FA decrypt fail poori migration abort karta hai; **Fix:** Case-sensitive base32 check ya length/version tag check aur 2FA quarantine fallback lagayein; **Test:** Corrupted `twofa_secret_key` ke saath V1 migration test.
- **BUG-054** (`C-011` | Boundaries): `crates/apm-core/src/auth.rs:180-184` — `VaultSession::unlock` V1 migration ke turant baad `let _ = db.ensure_v3_schema_columns();` error discard karta hai; **Fix:** `?` se propagate karein; **Test:** Inject schema upgrade failure after migration.
- **BUG-055** (`C-023` | Resource/Timeouts): `crates/apm-services/src/gdrive.rs:404-413` — `run_loopback_oauth_flow` `reader.read_line` par koi read timeout ya max byte cap nahi lagata; **Fix:** `tokio::time::timeout` + `AsyncReadExt::take(8192)` lagayein; **Test:** Connect to loopback port without `\n` and assert timeout.
- **BUG-056** (`C-028` | Filesystem/Limits): `crates/apm-services/src/export.rs:557-567, 745-763` — `write_encrypted_export_file` static `.tmp_export` collide karta hai, rename fail par temp clean aur ACL nahi lagata, aur `decrypt_exported_file` unbounded size read karta hai; **Fix:** Unique staging filename, `Drop` cleanup, `restrict_file_to_owner`, aur metadata size cap; **Test:** Concurrent exports to `a.pqvault` & `a.txt`.
- **BUG-057** (`C-030` | Security/Input Validation): `crates/apm-services/src/ai_assistant.rs:239-251, 396-405, 525-549` — `suggest_secure_password` LLM conversational lines ko password suggestion bana sakta hai, `explain_public_domain_risk` `prompt_is_safe` skip karta hai, aur `call_ollama` `redact_sensitive` nahi chalata; **Fix:** Entropy/charset validation on suggested lines, `prompt_is_safe` check, aur `redact_sensitive` everywhere; **Test:** Pass conversational LLM reply + secret-bearing prompt to `call_ollama`.
- **BUG-058** (`C-031` | Security/Boundaries): `crates/apm-services/src/sanitize.rs:20-34, 87-97` — `DANGEROUS_CMD_RES` me `r"(?i)\bformat\s+c:\\b"` literal `\b` match karta hai, `.rfind('.')` truncation offset guard ke bina `"1."` par collapse kar sakta hai, aur `redact_sensitive` symbol-heavy passwords skip karta hai; **Fix:** Fix regex `\b`, require minimum truncation offset >= 100, aur broader secret heuristics; **Test:** Sanitize `"format c:"`, `"1. " + 600 chars`, aur `"MyS3cr3t!P@ss123"`.
- **BUG-059** (`C-035` | Security/Filesystem): `crates/apm-services/src/shredder.rs:17-40` — Symlink TOCTOU between `symlink_metadata` aur `open()`, aur read-only (`0400`/Windows readonly) key files open par fail hote hain; **Fix:** Shred se pehle readonly attribute clear karein aur platform `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` check use karein; **Test:** Read-only key file shred test.
- **BUG-060** (`C-036` | Security/Capacity): `crates/apm-services/src/sharing.rs:602-614, 766-779` — `install_cloudflared_binary` downloaded binary par SHA-256/signature/size cap verify nahi karta, aur expired 2m OTP shares 28m tak `MAX_ACTIVE_SHARES` slot roke rehte hain; **Fix:** Known release SHA-256 / size cap verify karein aur OTP-expired shares ko active slot count/UI se purge karein; **Test:** Over-quota expired shares create karke new share test karein.
- **BUG-061** (`C-039` | Resource Limits): `crates/apm-services/src/gdrive.rs:705-716` — `download_file_bytes` unbounded Drive response `resp.bytes().await` ke through RAM me load karta hai; **Fix:** Streaming read with max byte limit; **Test:** Oversized response cap test.
- **BUG-062** (`C-054` | Win32 FFI Safety/Leaks): `crates/apm-ui/src-tauri/src/platform/windows_hw.rs:196-240, 281-347` — `dpapi_protect`/`dpapi_unprotect` `out_blob.pbData` non-null check (`!out_blob.pbData.is_null() && out_blob.cbData > 0`) ke bina `from_raw_parts_mut` call karte hain, aur `hello_enroll_slot` post-create error par persisted CNG key leak karta hai; **Fix:** Empty/null slice guard lagayein aur error par `NCryptDeleteKey` cleanup karein; **Test:** Fail finalize/encrypt during mock enroll and verify key cleanup.
- **BUG-063** (`C-063` | Frontend State): `crates/apm-ui/frontend/src/features/passwords/PasswordsWorkspace.tsx:270-301` — New password save ke baad agar `passwords_set_totp` fail ho jaye to `editingId` `null` hi rehta hai, agle Save par false `DUPLICATE_ENTRY` aata hai; **Fix:** `passwords_save` return hote hi `setEditingId(id)` karein; **Test:** Create login with invalid TOTP -> fix TOTP -> Save again.
- **BUG-064** (`C-064` | Frontend UX): `crates/apm-ui/frontend/src/features/passwords/PasswordsWorkspace.tsx:342-354, 1009-1030` & `BackupCodesWorkspace.tsx:82-102, 196-300` — Repair aur backup code modal errors background page par render hote hain, modal ke andar nahi; **Fix:** Modal-local error state dikhayein; **Test:** Submit short repair password or invalid backup platform name.
- **BUG-065** (`C-065` | Frontend State): `crates/apm-ui/frontend/src/features/ai/AiWorkspace.tsx:209-221, 955-985` — `downloadProgress` `"completed"` ya `"failed"` par clear nahi hota, jisse active progress banner aur Cancel button screen par atke rehte hain; **Fix:** Completion/failure handler me `setDownloadProgress(null)` karein; **Test:** Emit `"completed"` / `"failed"` event in AI Model tab.
- **BUG-066** (`C-066` | Frontend Security/State): `crates/apm-ui/frontend/src/App.tsx:38, 88-97` & `AuthScreens.tsx:214-224, 565` — `prefillPassword` `vault-locked` par clear nahi hota, aur `AuthScreens` `backoffSecs`, `recoveryOpen`, aur typed passwords profile switch ke paar carry karta hai; **Fix:** Lock par `setPrefillPassword("")` aur `activeProfileId` change par `AuthScreens` states reset karein; **Test:** Trigger backoff on Profile A, switch to Profile B -> unlock button unlocked hona chahiye.
- **BUG-067** (`C-067` | Frontend Error Handling/State): `SettingsWorkspace.tsx:135-145, 307-316, 1058`, `App.tsx:236-241`, `HealthWorkspace.tsx:14-22`, `ShareWorkspace.tsx:85-89`, `BackupCodesWorkspace.tsx:105-116, 224`, `NotesWorkspace.tsx:103-109, 239`, `PasswordsWorkspace.tsx:331-340, 766, 795` — Uncaught IPC promises silent fail karte hain, aur Settings me non-switching profile creation sidebar profile menu refresh nahi karti; **Fix:** Sabhi handlers me `try/catch` error feedback + `profiles-changed` refresh lagayein; **Test:** Create non-switching profile in Settings and check sidebar dropdown.
- **BUG-068** (`C-084` | Test Audit): `crates/wasm-share/tests/wasm_decrypt.rs:29-79` — Comment `"600k iterations"` ke bajay `1_000` test karta hai aur `wasm_abi` negative/error paths (`iterations == 0`, wrong key, corrupt blob, invalid UTF-8) untested hain; **Fix:** Negative WASM test cases add karein aur comment accurate karein; **Test:** Execute wrong-key and zero-iteration WASM test assertions.

#### 🟢 P3 Nit (Same-context only)
- **BUG-069** (`C-013`): `crates/apm-core/src/db.rs:66-71` — SQLite connections me `PRAGMA busy_timeout` missing hai (concurrent reads/writes par turant `SQLITE_BUSY`).
- **BUG-070** (`C-014`): `crates/apm-core/src/health.rs:67-90`, `backup_codes.rs:186-195`, `hardware_unlock.rs:86, 380` — Plaintext passwords/codes/hardware secrets non-zeroized `String`/`[u8; 32]` me copy hote hain.
- **BUG-071** (`C-015`): `crates/apm-core/src/auth.rs:434-443` — `AuthAttemptTracker::record_failure` unchecked `self.attempts += 1` (`saturating_add(1)` better hai).
- **BUG-072** (`C-037`): `crates/apm-services/src/shamir_recovery.rs:162-193` — Recovery PDF `recovery_slot_v1` DB save se pehle write hota hai.
- **BUG-073** (`C-055`): `crates/apm-ui/src-tauri/src/commands/phishing.rs:30-49` — `phishing_check_url` locked vault par bhi `include_ai=true` se LLM load/call kar sakta hai.
- **BUG-074** (`C-056`): `crates/apm-ui/src-tauri/src/commands/settings.rs:163-188` — `settings_set_capture_protection` OS support check se pehle setting DB/state me `true` save karta hai.
- **BUG-075** (`C-069`): `UiPrimitives.tsx:130-163`, `WorkspaceLayout.tsx:103, 148-188`, `NotesWorkspace.tsx:170` — `Modal` me `Escape` key handler/`type="button"` missing, collapsed rail profile menu clip hota hai, aur edit note heading `"New Secure Note"` dikhata hai.
- **BUG-076** (`C-070`): `crates/apm-ui/frontend/src/lib/ipc.ts:329-349, 450-458` — `SettingsOverview` TS type me unused/missing backend fields (`has_hardware_unlock`, `has_shamir_recovery`) aur `ImportCommitResult` me `skipped_invalid` missing.
- **BUG-077** (`C-078`): `crates/apm-gateway/src/rate_limit.rs:79-116` — `RateLimiter::buckets` expired IP buckets prune nahi karta.
- **BUG-078** (`C-079`): `crates/apm-gateway/src/anonymizer.rs:47-95` — Email regex credentialed-URL regex se pehle run hota hai aur `CREDIT_CARD_RE` sirf 16-digit cards match karta hai.
- **BUG-079** (`C-080`): `crates/apm-gateway/src/server.rs:297-317` — `pem_to_cert_der` sirf first cert decode karta hai (dropping chain intermediates) aur `pem_to_key_der` SEC1 `EC PRIVATE KEY` ko `Pkcs8` maan leta hai.
- **BUG-080** (`C-081`): `crates/apm-cli/src/main.rs:47-93, 153-248` — Password inputs non-zeroizing `String` aur CLI flags me exposed hain.
- **BUG-081** (`C-085`): `crates/apm-services/tests/services_phase3.rs:78-83` — `.unwrap_or(false)` ke kaaran `verify_and_enable` ka `Err` return bhi pass ho jayega.
- **BUG-082** (`C-086`): `crates/apm-core/tests/security_hygiene.rs:74-100` — Test local `[0xA5u8; 32]` zeroization check karta hai, `VaultSession::drop` ki real memory clearing nahi.

## 6. Drift (design vs code)

### 23-fido2-and-windows-hello-unlock-spec.md
* **[High] Unexplained deviation**: Windows Hello silent DPAPI/software KSP use karta hai jabki spec OS consent binding require karta hai (`BUG-001` dekhein).
    * Design: `docs/01-detailed-specs/23-fido2-and-windows-hello-unlock-spec.md:47-48` (`NCRYPT_UI_POLICY` / `KeyCredentialManager` mandatory).
    * Code: `crates/apm-ui/src-tauri/src/platform/windows_hw.rs:257-425` (`MS_KEY_STORAGE_PROVIDER` bina `NCRYPT_UI_POLICY`).
    * Priority: Same-user process bina Hello prompt ke `VaultDEK` unwrap kar sakta hai.
    * Proposed action: Code change

### 15-security-features-master-roadmap.md
* **[High] Missing implementation**: Duress Mode ke andar `share_create` (Cloudflare tunnel) aur `recovery_has_slot` / `hw_login_slots` real-vault behavior hide/disable nahi karte (`BUG-013`).
    * Design: `docs/01-detailed-specs/15-security-features-master-roadmap.md:75`.
    * Code: `crates/apm-ui/src-tauri/src/commands/share.rs:67-179`, `recovery.rs:18-21`, `hardware.rs:40-51`.
    * Priority: Real vault capabilities aur cloudflared tunnel duress mode me leak hote hain.
    * Proposed action: Code change

### 14–26 Detailed Spec Headers
* **[Medium] Unexplained deviation**: Specs `14` se `26` abhi tak status header me `"Not Yet Implemented"` dikhati hain jabki ye sabhi features implement ho chuke hain.
    * Design: `docs/01-detailed-specs/14-behavioral-biometrics-architecture.md:3` through `26-multi-profile-vaults-spec.md:3`.
    * Code: `crates/apm-crypto/src/{shamir,file_cipher}.rs`, `crates/apm-core/src/{audit_log,duress,hardware_unlock,passwords,db}.rs`, `crates/apm-services/src/{behavioral_guard,file_locker,importer,phishing_guard,shamir_recovery,shredder,site_totp}.rs`, `crates/apm-ui/*`.
    * Priority: Stale doc status headers auditors aur contributors ko mislead karte hain.
    * Proposed action: Design correction

### Foundation Docs (`00-foundation/*`) & Spec `13`
* **[Medium] Intentional deviation**: Sharing infrastructure `localhost.run` OpenSSH se badal kar `cloudflared` quick tunnels use karta hai (`docs/00-foundation/ARCHITECTURE_DOC.md:62`, `MVP_TECH_DOC.md:25,59`, `PRD_DOC.md:26,63`, `SYSTEM_DESIGN_DOC.md:29` vs `crates/apm-services/src/sharing.rs:783-842`); `Cargo.toml` crate versions, `apm-cli decrypt-export` subcommand, aur `index.css` contrast-tuned colors + native Segoe UI/Inter font stack (`13-ui-ux-design-system.md:20-41`) bhi update hue hain.
    * Proposed action: Design correction

### 16 / 18 / 19 / 22 Specs Minor Deviations
* **[Low] Missing / Intentional deviations**:
    * `19-tamper-evident-audit-log-spec.md:59`: `win_session_lock` par `WIN_SESSION_LOCK` log hota hai (`state.rs:340-346`), lekin `system_suspend` sleep event par koi audit entry log nahi hoti -> Proposed action: Code change.
    * `18-duress-password-and-decoy-vault-spec.md:27`: `decoy.db` missing hone par dummy Argon2id check run nahi hota (`auth.rs:226-251`) -> Proposed action: Accept deviation.
    * `16-site-authenticator-totp-spec.md:54`: `LiveTotpCode.code` IPC `Serialize` ke liye `String` hai (`site_totp.rs:27-33`, copy time par `Zeroizing`) -> Proposed action: Accept deviation.
    * `22-encrypted-file-document-locker-spec.md:36`: HKDF context Doc 15 aligned `b"vault_file_chunk:{file_id}"` use karta hai (`file_cipher.rs:27-33`) -> Proposed action: Design correction.

## 7. Needs human decision
Koi `UNCLEAR` verification item nahi bacha; sabhi 20 Goldfish runs ne clear `CONFIRMED` ya `REFUTED` verdict diya.

## 8. Rejected candidates
Goldfish independent verification ke dauran 5 overclaimed sub-claims refute hue (unke valid hisse upar `BUG-*` findings me exact scope ke saath rakh diye gaye hain):
- `C-042` (sub-claim): "`ai_local_download_model` holds `RwLock` write guard across `.await` and mutates `LocalLlmService` before `require_session()`" -> **REFUTED by verifier-06**: `ai_local_download_model` (`commands/ai.rs:241-256`) lock drop karne ke baad `spawn` karta hai aur sirf `target_dir` + `ProfilesRegistry`/`profiles.json` pehle mutate karta hai (jabki `ai_local_set_dir`/`ai_local_reset_default_dir` sach me write lock `.await` par hold karte hain — dekhein `BUG-006`).
- `C-043` (sub-claim): "`behavioral_set_mode(\"off\")` cancels active step-up countdown and prevents auto-lock" -> **REFUTED by verifier-06**: `check_stepup_expiry()` `mode == Off` check nahi karta aur `spawn_idle_monitor` phir bhi lock karta hai; sirf `behavioral_reset_profile` countdown cancel karta hai (`BUG-004`).
- `C-049` (sub-claim): "`clear_if_matching` drops `expected_hash` if `backend.set_text(\"\")` fails" -> **REFUTED by verifier-08**: `self.backend.set_text("")?;` line `167` par `?` early return karta hai lines `172-173` se pehle (halanki `clear_now` + auto-clear timer + `get_text()` error path bugs confirmed hain — `BUG-018`).
- `C-019` (sub-claim): "Omitting `validate_website_name` in Bitwarden/KeePass parsers and after `disambiguate_batch_duplicates` breaks validation" -> **REFUTED by verifier-09**: `sanitize_site_label` aur `validate_website_name` (`passwords.rs:98-112`) length check nahi karte aur `sanitize_site_label` pehle hi `< > " ' &` hata deta hai, isliye koi failing trigger nahi hai (`BUG-024` me baaqi confirmed parts rakhe gaye).
- `C-076` (sub-claim): "`apm-cli migrate` calls `VaultSession::unlock(&cfg, ...)` and ignores custom `--db` filenames" -> **REFUTED by verifier-17**: Sirf `Export` `VaultSession::unlock(&cfg)` call karta hai (`main.rs:228`), jabki `Migrate` (`main.rs:157-159`) directly `Database::open(&db)` use karta hai (`BUG-048` me exact scope rakha gaya).

## 9. Systemic patterns
1. **Locks Held or Dropped Unsafe Across Async / Blocking Boundaries (`BUG-006`, `BUG-012`, `BUG-014`, `BUG-015`, `BUG-017`):** Tauri command handlers kabhi `RwLock` network/Argon2/IO `.await` par hold karte hain (blocking `lock_vault_and_wipe`) aur kabhi OS/Cloudflared prompt se pehle lock drop karke wapas aane par `active_profile_id` ya session continuity verify nahi karte.
2. **Pre-Validation / Non-Transactional Mutations (`BUG-006`, `BUG-009`, `BUG-011`, `BUG-021`, `BUG-024`, `BUG-034`, `BUG-048`):** DB writes, schema migrations, model directory updates, aur `remove_file`-before-`rename` patterns preconditions ya single SQLite transactions se pehle side effects commit kar dete hain.
3. **Inconsistent Security Enforcement Across Entry Points (`BUG-002`, `BUG-003`, `BUG-005`, `BUG-013`, `BUG-019`):** Ek path (`hw_unlock` lockout, `auth_status` duress masking, `PasswordsWorkspace` backend clipboard) guarded hai jabki sibling path (`auth_unlock`, `profiles_delete`, `recovery_has_slot`, `ExportWorkspace` clipboard) wahi security control skip kar deta hai.
4. **Raw UTF-8 Byte Slicing & Unbounded Reads/Timeouts (`BUG-007`, `BUG-021`, `BUG-022`, `BUG-033`, `BUG-036`, `BUG-049`):** String byte-index slicing panics, unbounded Argon2id/HTTP/cache memory growth, aur missing stream read timeouts recurring hain.
5. **Frontend Async Effect & Stale Secret State Gaps (`BUG-026`, `BUG-027`, `BUG-028`, `BUG-043`, `BUG-066`):** Same-ID updates par detail refresh miss hona, async IPC promises par cancellation flag na hona, aur StrictMode listener cleanup races multiple workspaces me dikhte hain.

## 10. How this report was produced
- **Method:** Elephant-Goldfish static audit protocol: Phase 0 queue-based tree scope gate, Phase 1 entry-point/manifest Project Map, Phase 2 parallel hunt across 5 read-only subagent partitions (`apm-crypto`+`apm-core`, `apm-services`, `src-tauri`+Win32, `frontend`+IPC contracts, aur `apm-gateway`+`apm-cli`+`wasm-share`+Tests+Spec Drift), Phase 3 independent Goldfish verification across 4 waves (20 fresh-context read-only subagents, including double verification on `BUG-001`), Phase 4 spec-vs-code drift matrix, aur Phase 6 line/verdict self-check.
- **Limits:** Pure static review (`ALLOW_RUNNING_TESTS: no`) — koi bhi Rust tests, clippy, TypeScript build, ya runtime Windows API/tunnel flow execute nahi kiya gaya; static inspection program ke bug-free hone ka proof nahi de sakta. Review ki gayi scope me is report ke alawa aur koi further bugs nahi paye gaye.
