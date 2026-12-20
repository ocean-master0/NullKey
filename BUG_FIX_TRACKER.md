# NullKey (Advanced Password Manager V2) — Bug Fix Tracker & Execution Plan

**Source Report:** [`BUG_REPORT_2026-12-13.md`](./BUG_REPORT_2026-12-13.md)  
**Created:** 2026-12-13 | **Total Tracked Bugs:** 82 (`1 P0`, `28 P1`, `39 P2`, `14 P3`) + Spec Drift Items  
**Current Build Status:** RELEASE READY (Sabhi 82 bugs + Spec Drift sync fix ho kar `cargo test --workspace`, `clippy`, `npm run build`, aur NullKey NSIS production installer build pass ho chuke hain)

---

## Overall Progress Dashboard

| Wave | Scope | Bugs Included | Total | Fixed | Remaining | Status |
| --- | --- | --- | --- | --- | --- | --- |
| **Wave 1** | Critical P0 Security, Auth Lockout, Behavioral & Duress | `BUG-001`, `BUG-062`, `BUG-002`, `BUG-003`, `BUG-042`, `BUG-004`, `BUG-005`, `BUG-006`, `BUG-013` | 9 | 9 | 0 | ✅ Fixed |
| **Wave 2** | Crypto DoS Bounds, Core DB Transactions, Audit & Migration | `BUG-007`–`BUG-011`, `BUG-032`, `BUG-050`–`BUG-054`, `BUG-069`–`BUG-071` | 14 | 14 | 0 | ✅ Fixed |
| **Wave 3** | Async Locks, Multi-Profile Switch, Clipboard & Cloudflared | `BUG-012`, `BUG-014`–`BUG-018`, `BUG-034`, `BUG-041`, `BUG-060`, `BUG-073`, `BUG-074` | 11 | 11 | 0 | ✅ Fixed |
| **Wave 4** | Services: Drive Sync, Local LLM, File Locker, Importer, Export | `BUG-020`–`BUG-025`, `BUG-033`, `BUG-035`–`BUG-040`, `BUG-055`–`BUG-059`, `BUG-061`, `BUG-072` | 20 | 20 | 0 | ✅ Fixed |
| **Wave 5** | React UI Secret Hygiene, Async Races, Listeners & UX | `BUG-019`, `BUG-026`–`BUG-028`, `BUG-043`, `BUG-063`–`BUG-067`, `BUG-075`, `BUG-076` | 12 | 12 | 0 | ✅ Fixed |
| **Wave 6** | Gateway, CLI & Test Suite Hardening | `BUG-029`–`BUG-031`, `BUG-044`–`BUG-049`, `BUG-068`, `BUG-077`–`BUG-082` | 16 | 16 | 0 | ✅ Fixed |
| **Wave 7** | Spec-vs-Code Drift Docs Sync & Final Verification Build | Docs `00-foundation/*`, `13`–`26` + full `cargo test` / `tsc` / Tauri build | — | — | — | ✅ Verified |
| **TOTAL** | **All Bug Report Findings (`BUG-001`–`BUG-082`)** | **82 Bugs + Drift Sync + Production Build** | **82** | **82** | **0** | **✅ 100% Complete (Waves 1–7 Done)** |

---

## Ground Rules (Koi Bug Miss Na Ho)

1. **Wave Order Follow Karein:** Pehle lower-layer (`apm-crypto` -> `apm-core` -> `apm-services` -> `src-tauri` -> `frontend` / `apm-cli` / `apm-gateway`) aur P0 security blockers solve karein taaki UI/Tauri API signatures dobara na badalni padein.
2. **Har Bug Ke Saath Regression Test:** Jis bug ko fix karein uska unit/integration regression test likhein (`BUG-030`, `BUG-031`, `BUG-068`, `BUG-081`, `BUG-082` samet).
3. **Adjacent `MISSED` Edge Cases Include Hai:** Har bug step me Goldfish verifiers dwara pakde gaye sibling paths (`hw_unlock` TOTP tracker reset, `NotesWorkspace` read-view error banner, `create_vault_backup` `.part` leak, etc.) bhi explicitly handle honge.
4. **Immediate Tracker Update:** Jaise hi ek bug fix + verify ho, uska `[ ]` check `[x]` karein aur Dashboard counters update karein.
5. **Final Build Gate Last Me:** Jab tak approved waves complete na hon, installer build mat chalayein; sab complete hone par hi `cargo test --workspace`, `npm run build` (`tsc --noEmit && vite build`), aur `cargo tauri build` run karein.

---

## Wave 1 — Critical Security, Auth Lockout, Behavioral & Duress (`9` Bugs)

**Goal:** Vault unlock gates, Windows Hello OS key protection, behavioral step-up lock, aur Duress plausible deniability ko rock-solid banana.

| ID | Sev | Area / File | Status | Verification Goal |
| --- | --- | --- | --- | --- |
| `BUG-001` | 🔴 P0 | `crates/apm-ui/src-tauri/src/platform/windows_hw.rs:257-425` | [x] Fixed | Same-user process without Windows Hello consent cannot decrypt `VaultDEK` / bypass 2FA |
| `BUG-062` | 🟡 P2 | `crates/apm-ui/src-tauri/src/platform/windows_hw.rs:196-240, 281-347` | [x] Fixed | DPAPI non-null guard on `cbData == 0` + `NCryptDeleteKey` on failed enroll |
| `BUG-002` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/auth.rs:121-157` | [x] Fixed | `auth_unlock` enforces `is_active_locked_out()` + server-side cooldown backoff |
| `BUG-003` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/auth.rs:166-175`, `commands/hardware.rs:213-220` | [x] Fixed | Re-calling `auth_unlock` / `hw_unlock` / `auth_lock` does not reset TOTP throttle |
| `BUG-042` | 🟡 P2 | `crates/apm-ui/src-tauri/src/state.rs:317-323` | [x] Fixed | Idle timeout also wipes `PendingTotpSession` |
| `BUG-004` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/behavioral.rs:165-180` | [x] Fixed | `behavioral_reset_profile` blocked or requires Master Password during active step-up |
| `BUG-005` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/profiles.rs:146-191`, `profiles.rs:433-485` | [x] Fixed | `profiles_delete` uses per-profile `login_trackers`, `spawn_blocking`, single verify, V1 support |
| `BUG-006` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/ai.rs:174-256` | [x] Fixed | `ai_local_*` calls `require_session()` + non-duress check first & drops lock before `.await` |
| `BUG-013` | 🟠 P1 | `commands/recovery.rs:18-21`, `hardware.rs:40-51`, `share.rs:26-179` | [x] Fixed | Duress Mode hides real slots and blocks Cloudflare tunnel installation/launch |

### Kaise Fix Karna Hai (Wave 1 Implementation Guide)
1. **Windows Hello Hardware/OS Consent Binding (`BUG-001` & `BUG-062`):**
   - `windows_hw.rs:275-303` me software `MS_KEY_STORAGE_PROVIDER` par bina policy key finalise karne ke bajay Windows Hello hardware-backed key (`KeyCredentialManager` ya `MS_NGC_KEY_STORAGE_PROVIDER` / TPM `MS_PLATFORM_CRYPTO_PROVIDER` with `NCryptSetProperty` `NCRYPT_UI_POLICY_PROPERTY` `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG`) use karein taaki OS kernel/TPM har decrypt par biometric/PIN require kare aur silent `CryptUnprotectData + NCryptDecrypt` impossible ho.
   - `dpapi_protect` / `dpapi_unprotect` (`windows_hw.rs:196-240`) me `if out_blob.pbData.is_null()` ya `out_blob.cbData == 0` guard lagayein `from_raw_parts_mut` se pehle; aur `hello_enroll_slot` me post-create failure par `NCryptDeleteKey` cleanup run karein.
2. **Auth & TOTP Rate-Limiting Hardening (`BUG-002`, `BUG-003`, `BUG-042`):**
   - `commands/auth.rs` `auth_unlock` ke start me `if st.is_active_locked_out()` return `LOCKED_OUT`, aur `AuthAttemptTracker` (`apm-core/src/auth.rs`) me server-side `locked_until: Option<Instant>` cooldown track karke enforce karein (sirf UI timer par depend mat rahein).
   - `AppState` (`state.rs`) me per-profile `totp_trackers: HashMap<String, TotpAttemptTracker>` rakhein; `auth_unlock` (`auth.rs:171`) aur `hw_unlock` (`hardware.rs:216`) naya tracker banane ke bajay existing profile tracker preserve karein (sirf successful TOTP verify par reset ho).
   - `AppState::is_idle_expired` (`state.rs:317`) me `if self.session.is_none() && self.pending_totp.is_none()` karein taaki 2FA prompt par chhoda vault idle timeout par wipe ho.
3. **Behavioral, Profiles & AI Auth Gates (`BUG-004`, `BUG-005`, `BUG-006`):**
   - `commands/behavioral.rs`: `behavioral_reset_profile` (aur step-up active ho to `behavioral_set_mode`) ke liye `master_password` verification parameter add karein aur agar `rt.status().stepup_active` true ho to bina re-auth reject karein.
   - `commands/profiles.rs`: `profiles_delete` me `login_trackers[&profile_id]` lockout/cooldown check aur failure increment jodein; password verification ko lock hold kiye bina `tokio::task::spawn_blocking` par ek baar run karein (V1 PBKDF2 hash fallback ke saath).
   - `commands/ai.rs`: `ai_local_set_dir`, `ai_local_reset_default_dir`, aur `ai_local_download_model` me sabse upar `let _ = st.require_session()?;` (aur `!session.is_duress` check) lagayein; `Arc::clone(&st.local_llm)` lekar `st` write guard drop karne ke baad `.await` karein, aur `registry.save` error propagate karein.
4. **Duress Plausible Deniability (`BUG-013`):**
   - `recovery_has_slot` (`recovery.rs`) me agar `st.session.as_ref().is_some_and(|s| s.is_duress)` ho to `Ok(false)` return karein; `hw_login_slots` (`hardware.rs`) me duress active hone par `Ok(Vec::new())` return karein.
   - `share_status`, `share_install_cloudflared`, aur `share_create` (`share.rs`) me `session.is_duress` par Cloudflare tunnel install/launch block ya local-only / simulated error return karein.

---

## Wave 2 — Crypto DoS Bounds, Core DB Transactions, Audit & Migration (`14` Bugs)

**Goal:** `apm-crypto` aur `apm-core` ke storage, Argon2id bounds, audit integrity, aur V1-to-V2 migration atomicity defects solve karna.

| ID | Sev | Area / File | Status | Verification Goal |
| --- | --- | --- | --- | --- |
| `BUG-007` | 🟠 P1 | `crates/apm-crypto/src/envelope.rs:129-149`, `lib.rs:117-138` | [x] Fixed | Reject malicious Argon2id `m_cost`/`t_cost`/`p_cost` before allocation & bind AAD |
| `BUG-008` | 🟠 P1 | `crates/apm-core/src/audit_log.rs:72-81, 229-246` | [x] Fixed | Corrupted anchor JSON or forged `mac_hex: null` sets `tamper_detected = true` |
| `BUG-009` | 🟠 P1 | `crates/apm-core/src/auth.rs:144-146, 328-329, 411-413` | [x] Fixed | `master_auth`, `vault_keys`, and `salt` saved inside single atomic SQLite tx |
| `BUG-050` | 🟡 P2 | `crates/apm-core/src/auth.rs:46-52, 175` | [x] Fixed | `unlock` fails cleanly if existing vault lacks `pepper.key`; ACL set safely on create |
| `BUG-051` | 🟡 P2 | `crates/apm-core/src/auth.rs:65-69, 141` | [x] Fixed | Heap-pin `vault_dek` in `Box<Zeroizing<[u8; 32]>>` so `lock_slice`/`unlock_slice` address stays valid |
| `BUG-054` | 🟡 P2 | `crates/apm-core/src/auth.rs:180-184` | [x] Fixed | Propagate `ensure_v3_schema_columns()?` errors instead of `let _ =` |
| `BUG-010` | 🟠 P1 | `crates/apm-core/src/migration.rs:160-193, 261-283` | [x] Fixed | Handle case/whitespace-colliding blind indexes cleanly during V1->V2 migration |
| `BUG-011` | 🟠 P1 | `crates/apm-core/src/migration.rs:118-130`, `db.rs:205-271` | [x] Fixed | Run `ensure_v2_columns_on_conn(&tx)` inside migration transaction |
| `BUG-053` | 🟡 P2 | `crates/apm-core/src/migration.rs:339-343, 393-397` | [x] Fixed | Fix `looks_like_base32` case-folding misclassification & quarantine invalid V1 2FA safely |
| `BUG-032` | 🟡 P2 | `crates/apm-core/src/passwords.rs:385-426`, `migration.rs:228-234` | [x] Fixed | Migrate valid metadata fields individually or allow full field repair on quarantined rows |
| `BUG-052` | 🟡 P2 | `crates/apm-crypto/src/legacy.rs:146-148, 174-184` | [x] Fixed | Decode outer base64 cleanly for `Z0FBQUFB` tokens & avoid plaintext prefix misdetection |
| `BUG-069` | 🟢 P3 | `crates/apm-core/src/db.rs:66-71` | [x] Fixed | Set `PRAGMA busy_timeout = 5000;` on every opened SQLite connection |
| `BUG-070` | 🟢 P3 | `crates/apm-core/src/health.rs:67-90`, `backup_codes.rs:186-195`, `hardware_unlock.rs:86,380` | [x] Fixed | Wrap plaintext secrets (`by_password`, backup codes, `raw_secret`) in `Zeroizing` |
| `BUG-071` | 🟢 P3 | `crates/apm-core/src/auth.rs:434-443` | [x] Fixed | Use `self.attempts.saturating_add(1)` in `AuthAttemptTracker::record_failure` |

### Kaise Fix Karna Hai (Wave 2 Implementation Guide)
1. **Argon2id Bounds (`BUG-007`):** `kdf.rs` me `validate_argon2_bounds(m_cost_kib, t_cost, p_cost)` add karein (min `m >= 8192`, `t >= 1`, `p >= 1`; max e.g. `m <= 524_288`, `t <= 32`, `p <= 16`) aur `decrypt_pq_file` + `unseal_with_password` me `derive_master_kek` se pehle validate karein (saath hi `seal_pq_file` header bytes ko AEAD AAD me include karein with backward-compat check if existing tests expect `PQ_FILE_MAGIC`).
2. **Audit Anchor Integrity (`BUG-008`):** `load_anchor` (`audit_log.rs:80`) `.ok()` hata kar parse failure par `tamper_detected = true` signal karein; anchor pruning ke waqt ya to unsealed cutoff prune na karein ya `mac_hex` mandatory banakar `None` hone par verification fail dikhayein (aur unlock par pending anchor ko retroactive MAC se seal karein).
3. **Atomic Key/Auth Persistence (`BUG-009`, `BUG-050`, `BUG-051`, `BUG-054`, `BUG-069`, `BUG-070`, `BUG-071`):**
   - `db.rs` me transactional helper `save_auth_and_keys_atomic(&self, hash, salt, sealed, optional_salt_hex)` banayein using `conn.transaction()` + `save_master_auth_on_conn` + `save_vault_keys_on_conn`, aur `auth.rs` ke `create_new`, `unlock_from_verified_recovery`, aur `rotate_master_password` teeno me use karein.
   - `auth.rs`: `VaultSession::unlock` me agar `vault_keys` ya V1 DB already exists aur `pepper.key` missing ho to silently naya pepper mat banayein — explicit `MissingPepper` error return karein; `create_new` me pepper generate/write karte waqt restrictive file ACL set karke stack slice zeroize karein; `vault_dek` ko `Box<Zeroizing<[u8; 32]>>` me rakh kar `lock_slice` / `unlock_slice` stable heap pointer par chalayein; line 183 `db.ensure_v3_schema_columns()?;` propagate karein; `attempts.saturating_add(1)` use karein.
   - `db.rs`: `PRAGMA busy_timeout = 5000;` `open`, `validate_vault_backup`, aur `restore_vault_backup` batch pragmas me add karein.
   - `health.rs`, `backup_codes.rs`, `hardware_unlock.rs`: `Zeroizing<String>` / `Zeroizing<[u8; 32]>` use karein.
4. **Migration & Legacy V1 Fixes (`BUG-010`, `BUG-011`, `BUG-032`, `BUG-052`, `BUG-053`):**
   - `migration.rs`: `let tx = conn.transaction()?;` ke **andar** `Database::ensure_v2_columns_on_conn(&tx)?` run karein (taaki rollback DDL ko bhi revert kare); password aur note loops me `seen_site_blind_idxs` / `seen_note_blind_idxs` track karein aur duplicate case/whitespace match hone par site/title ko `"<name> (#<n>)"` se disambiguate karein; row quarantine arm me jo metadata fields cleanly decrypt hue unhe V3 migrate karein (`BUG-032`) aur `repair_password` ko optional metadata + blind index repair support dein; `looks_like_base32` case-sensitive uppercase check + `twofa` error par graceful warning/reset dein; `legacy.rs` me `"Z0FBQUFB"` ke liye pehle base64 decode + `0x02`/`'g'` strict token length/structure verify karein.

---

## Wave 3 — Concurrency, Multi-Profile Switch, Clipboard & Cloudflared (`11` Bugs)

**Goal:** Async mutex/RwLock lifecycle races, `cloudflared` process cleanup, atomic file overwrites, aur OS clipboard wipe reliability fix karna.

| ID | Sev | Area / File | Status | Verification Goal |
| --- | --- | --- | --- | --- |
| `BUG-012` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/hardware.rs:82-141, 165-256` | [x] Fixed | Re-check `active_profile_id` & `is_locked_out` after OS hardware prompt returns |
| `BUG-014` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/sync.rs:135-171` | [x] Fixed | Release `state.0.read()` before awaiting Drive network I/O |
| `BUG-015` | 🟠 P1 | `crates/apm-ui/src-tauri/src/commands/share.rs:141-178` | [x] Fixed | Serialize `share_create` and check session/profile/lock epoch on re-acquire |
| `BUG-016` | 🟠 P1 | `crates/apm-services/src/sharing.rs:123-130, 789-835` | [x] Fixed | Drain `cloudflared` stdout/stderr without `break`, add `.kill_on_drop(true)` & `Drop` |
| `BUG-060` | 🟡 P2 | `crates/apm-services/src/sharing.rs:602-614, 766-779` | [x] Fixed | Verify SHA-256 + max size on `cloudflared` download & purge expired-OTP slots |
| `BUG-017` | 🟠 P1 | `crates/apm-ui/src-tauri/src/state.rs:391-395`, `local_llm.rs:431-435` | [x] Fixed | Clear AI conversation reliably on lock/profile switch with `ai_epoch` |
| `BUG-018` | 🟠 P1 | `crates/apm-ui/src-tauri/src/clipboard.rs:77-94, 116-126, 165-203` | [x] Fixed | Eliminate `copy_secret`/`clear_now` race & retry timer clear on clipboard lock error |
| `BUG-041` | 🟡 P2 | `crates/apm-ui/src-tauri/src/state.rs:225-260, 356`, `commands/profiles.rs:10-40` | [x] Fixed | Re-apply `set_capture_protection` & reset `self.twofa` on profile switch |
| `BUG-034` | 🟡 P2 | `file_locker.rs:494-500`, `db.rs:594-598`, `profiles.rs:291-294` | [x] Fixed | Atomic swap/backup replace without deleting target prematurely + owner ACL + temp cleanup |
| `BUG-073` | 🟢 P3 | `crates/apm-ui/src-tauri/src/commands/phishing.rs:30-49` | [x] Fixed | Gate `include_ai = true` in `phishing_check_url` behind unlocked vault session |
| `BUG-074` | 🟢 P3 | `crates/apm-ui/src-tauri/src/commands/settings.rs:163-188` | [x] Fixed | Check `platform::set_capture_protection` support before saving setting to DB/state |

### Kaise Fix Karna Hai (Wave 3 Implementation Guide)
1. **Prompt & Network Lock Hygiene (`BUG-012`, `BUG-014`, `BUG-015`, `BUG-017`):**
   - `commands/hardware.rs`: Prompt se pehle `expected_profile = st.active_profile_id.clone()`; wapas aane par `if st.active_profile_id != expected_profile` -> abort/log to captured `cfg`, `hw_unlock` par `st.is_active_locked_out()` re-check, aur `hw_enroll_slot` par `st.require_session()` check karein.
   - `commands/sync.rs`: `st_read` scope ke andar sirf `Database::open(db_path)` handle, `UnlockedVaultKeys` clone, aur `backups_dir` lekar lock turant drop karein, phir `gd.upload_pqbak_backup` / `restore_pqbak_from_drive` `.await` karein.
   - `commands/share.rs` & `state.rs`: `AppState` par `lock_epoch: u64` aur dedicated `Arc<Mutex<()>>` (`share_op_lock`) add karein taaki concurrent `share_create` serialize hon; `share_create` ke end par agar `st.session.is_none() || st.lock_epoch != start_epoch || st.active_profile_id != start_profile` ho (error path samet!), to `srv.stop_service().await` chalayein instead of attaching to `st.sharing`.
   - `state.rs`: `lock_vault_and_wipe` me `handles.ai.lock().await` (ya non-blocking `ai_epoch` atomic counter check inside `AiAssistant::chat` before `push_history` + pending clear flag) lagayein aur `apply_profile_switch` par bhi conversation clear karein.
2. **Cloudflared Pipe & Download Security (`BUG-016`, `BUG-060`):**
   - `sharing.rs`: `start_cloudflare_tunnel` me stdout/stderr reader loop se URL send karne ke baad `break` hata kar stream drain karte rahein (EOF tak); `Command` par `.kill_on_drop(true)` set karein aur `impl Drop for SharingService` add karein; `install_cloudflared_binary` me pinned release version SHA-256 verify + 150 MB size cap lagayein; `MAX_ACTIVE_SHARES` check aur OTP gate par OTP-expired entries purge karein.
3. **Clipboard, Profile Switch & Atomic File Saves (`BUG-018`, `BUG-034`, `BUG-041`, `BUG-073`, `BUG-074`):**
   - `clipboard.rs`: `state` update aur OS `set_text` ko serialize karein (ya state lock ke andar pending generation/hash update aur rollback on `set_text` failure); `clear_now` ko `set_text("")?` succeed hone ke baad hi `expected_hash = None` karne dein; auto-clear timer me transient `clear_if_matching` error par short retry (e.g. 3 attempts at 250ms) karein `active: false` emit karne se pehle.
   - `state.rs` & `commands/profiles.rs`: `switch_internal` (aur `profiles_delete` active-fallback branch) me main window par `platform::set_capture_protection(&window, capture_protection_enabled)` run karein, aur `apply_profile_switch` me `self.twofa = TwoFactorService::new()` reset karein.
   - `file_locker.rs`, `db.rs`, `profiles.rs`: Pehle existing destination ko `.old_bak` rename ya rollback-capable replace use karein, `create_vault_backup` output par `restrict_file_to_owner` lagayein, aur failed rename par `.part`/`.tmp` remove karein.
   - `phishing.rs` & `settings.rs`: `include_ai` sirf unlocked session par chalayein; `settings_set_capture_protection` me platform call succeed hone ke baad DB aur `st.capture_protection_enabled` save karein.

---

## Wave 4 — Services: Drive Sync, Local LLM, File Locker, Importer & Export (`20` Bugs)

**Goal:** `apm-services` ke sync blocking, stream bounds, XML/PDF corruption, UTF-8 panics, aur security edge cases fix karna.

| ID | Sev | Area / File | Status | Verification Goal |
| --- | --- | --- | --- | --- |
| `BUG-020` | 🟠 P1 | `crates/apm-services/src/gdrive.rs:139-207` | [x] Fixed | Stage Drive `.db` snapshots in private owner-ACL dir with RAII delete guard |
| `BUG-033` | 🟡 P2 | `crates/apm-services/src/gdrive.rs:211-219` | [x] Fixed | Fix UTF-8 char-boundary panic in `validate_drive_filename` |
| `BUG-037` | 🟡 P2 | `crates/apm-services/src/gdrive.rs:769-775` | [x] Fixed | Offload `create_pqbak_bytes` off mutex/Tokio worker & record `Database::open` errors |
| `BUG-055` | 🟡 P2 | `crates/apm-services/src/gdrive.rs:404-413` | [x] Fixed | Add timeout & max byte cap to OAuth loopback `read_line` |
| `BUG-061` | 🟡 P2 | `crates/apm-services/src/gdrive.rs:705-716` | [x] Fixed | Cap downloaded Drive bytes with bounded stream reader |
| `BUG-021` | 🟠 P1 | `crates/apm-services/src/local_llm.rs:304-308, 479-535, 761-854` | [x] Fixed | Move GGUF hash/disk writes off Tokio workers, add chunk timeout + max bytes, commit config last |
| `BUG-035` | 🟡 P2 | `crates/apm-services/src/local_llm.rs:383-416, 444-590` | [x] Fixed | Acquire `self.inference_gate` in `delete_model`, `set_model_location`, `download_model` |
| `BUG-022` | 🟠 P1 | `crates/apm-services/src/file_locker.rs:54-63` | [x] Fixed | Truncate sanitized filename on valid UTF-8 char boundaries before blob write |
| `BUG-023` | 🟠 P1 | `crates/apm-services/src/importer.rs:488-500, 560` | [x] Fixed | Accumulate KeePass XML `<Key>`/`<Value>` across `Event::Text`, `Event::GeneralRef`, `Event::CData` |
| `BUG-024` | 🟠 P1 | `crates/apm-services/src/importer.rs:387-394, 516-519, 726-837` | [x] Fixed | Single batch SQLite tx for `commit_import`, propagate `set_password_totp` error, trim empty pwds |
| `BUG-025` | 🟠 P1 | `crates/apm-services/src/export.rs:433, 774-787` | [x] Fixed | Preserve newlines & non-ASCII text in AES-256 PDF exports without `'?'` corruption |
| `BUG-056` | 🟡 P2 | `crates/apm-services/src/export.rs:557-567, 745-763` | [x] Fixed | Unique temp export file + cleanup + owner ACL + size cap in `decrypt_exported_file` |
| `BUG-036` | 🟡 P2 | `crates/apm-services/src/breach_check.rs:165-179` | [x] Fixed | Enforce strict `MAX_CACHE_ENTRIES` LRU/oldest eviction inside 30m TTL |
| `BUG-038` | 🟡 P2 | `crates/apm-services/src/phishing_guard.rs:201-216, 412-468` | [x] Fixed | Multi-label suffix / PSL accuracy + `BTreeSet` + no `Warning` early `break` |
| `BUG-039` | 🟡 P2 | `crates/apm-services/src/twofa.rs:104-116, 180-203` | [x] Fixed | Clear `decrypted_secret_b32` & DB secret on `disable()` so re-enroll rotates seed |
| `BUG-040` | 🟡 P2 | `crates/apm-services/src/site_totp.rs:132-151, 223-242` | [x] Fixed | Percent-decode `otpauth://` path label before `split_once(':')` |
| `BUG-057` | 🟡 P2 | `crates/apm-services/src/ai_assistant.rs:239-251, 396-405, 525-549` | [x] Fixed | Validate suggested password lines, add `prompt_is_safe` & `redact_sensitive` in Ollama/domain calls |
| `BUG-058` | 🟡 P2 | `crates/apm-services/src/sanitize.rs:20-34, 87-97` | [x] Fixed | Fix `format\s+c:\b` regex, min sentence cut offset, & symbol-password redaction |
| `BUG-059` | 🟡 P2 | `crates/apm-services/src/shredder.rs:17-40` | [x] Fixed | Clear readonly permissions & harden against symlink TOCTOU before shred |
| `BUG-072` | 🟢 P3 | `crates/apm-services/src/shamir_recovery.rs:162-193` | [x] Fixed | Save `recovery_slot_v1` in DB before writing recovery PDF file |

### Kaise Fix Karna Hai (Wave 4 Implementation Guide)
1. **Google Drive (`BUG-020`, `BUG-033`, `BUG-037`, `BUG-055`, `BUG-061`):**
   - `create_pqbak_bytes` / `restore_vault_from_pqbak_bytes` me shared `std::env::temp_dir()` ke bajay vault `backups_dir` ke andar `restrict_file_to_owner` temp path + `struct TempCleanup(PathBuf)` `Drop` guard use karein (`.part` cleanup samet).
   - `validate_drive_filename`: `name.chars().take(50).collect::<String>()`.
   - `spawn_auto_sync_worker`: `Database::open` + `create_pqbak_bytes` ko `spawn_blocking` me run karein bina `GoogleDriveClient` mutex pakde, aur DB errors `activity_log` me log karein.
   - `run_loopback_oauth_flow`: `timeout(Duration::from_secs(15), reader.take(8192).read_line(...))`; `download_file_bytes`: streaming size cap (e.g. `128 MiB`).
2. **Local LLM (`BUG-021`, `BUG-035`):**
   - `verify_existing_file` aur file write/hash loop ko `tokio::task::spawn_blocking` (ya `tokio::fs` + `BufWriter` in dedicated blocking task) par le jayein; har `resp.chunk().await` par `tokio::time::timeout(Duration::from_secs(30), ...)` aur `file_downloaded <= spec.size_bytes + 4096` cap lagayein; `self.config` sirf tokenizer + GGUF verified rename hone ke baad update karein; `delete_model`, `set_model_location`, aur `download_model` me `inference_gate.lock().await` lein.
3. **File Locker, Importer & Export (`BUG-022`, `BUG-023`, `BUG-024`, `BUG-025`, `BUG-056`):**
   - `file_locker::sanitize_filename`: `.char_indices()` se safe byte boundary truncation (`<= 180` bytes).
   - `importer::parse_keepass_xml`: `val_buf: String` / `key_buf: String` banayein jo `Event::Text`, `Event::GeneralRef` (named XML entities + `&#...;` numeric refs), aur `Event::CData` teeno ko append kare (bina surrounding spaces trim kiye inside `<Value>`), aur `</Value>` par `fields.insert` kare; `parse_bitwarden_json` & `parse_keepass_xml` me `pwd.trim().is_empty()` skip karein; `apm-core` me transactional batch import method add karke `commit_import` ko single transaction me run karein aur `set_password_totp` error propagate karein.
   - `export`: `push_passwords_pdf_lines` me `notes.lines()` split karein, `sanitize_pdf_winansi` me Unicode->ASCII transliteration ya WinAnsi encoding/Identity-H font embed karein (aur header `"NullKey - Vault Export"` / lossy warning clean rakhein); `write_encrypted_export_file` me UUID temp filename + `Drop` cleanup + `restrict_file_to_owner` lagayein aur `decrypt_exported_file` par file-size limit check karein.
4. **Security & Helper Services (`BUG-036`, `BUG-038`, `BUG-039`, `BUG-040`, `BUG-057`, `BUG-058`, `BUG-059`, `BUG-072`):**
   - `breach_check.rs`: Expired entries clean karne ke baad bhi `len > MAX_CACHE_ENTRIES` ho to oldest `inserted_at` entries evict karein.
   - `phishing_guard.rs`: Public suffix / multi-part domain table (`.github.io`, `.netlify.app`, `.herokuapp.com`, `.com.au`, etc.) use karein, `BTreeSet` deterministic order rakhein, aur loop me highest severity (`Critical` > `Warning`) pick karke `Warning` par `break` hata dein.
   - `twofa.rs`: `disable()` me `decrypted_secret_b32 = None` aur DB `SETTING_SECRET`/`SETTING_USERNAME` clear karein.
   - `site_totp.rs`: `percent_encoding::percent_decode_str` se path label decode karein `split_once(':')` se pehle.
   - `ai_assistant.rs` & `sanitize.rs`: Suggested password lines par CSPRNG fallback / strict character validation lagayein, `explain_public_domain_risk` + `call_ollama` me `prompt_is_safe` & `redact_sensitive` run karein, `format\s+c:\b` regex aur `.rfind('.')` offset `>= 120` fix karein.
   - `shredder.rs` & `shamir_recovery.rs`: Shredding se pehle `readonly = false` set karke OS no-follow open use karein; `generate_shamir_recovery_kit` me DB `save_setting` pehle run karein.

---

## Wave 5 — React Frontend Secret Hygiene, Async Races, Listeners & UX (`12` Bugs)

**Goal:** Clipboard auto-wipe bypass band karna, cross-item decrypted secret races rokna, StrictMode listener leaks fix karna, aur TypeScript contract sync karna.

| ID | Sev | Area / File | Status | Verification Goal |
| --- | --- | --- | --- | --- |
| `BUG-019` | 🟠 P1 | `ExportWorkspace.tsx`, `FilesWorkspace.tsx`, `SettingsWorkspace.tsx`, `ShareWorkspace.tsx` | [x] Fixed | Copy secrets/shares/links via Rust `ClipboardManager` (30s auto-wipe + lock wipe) |
| `BUG-026` | 🟠 P1 | `PasswordsWorkspace.tsx:164-202,286-293,345-351`, `NotesWorkspace.tsx:49-58,82-92` | [x] Fixed | Refresh `detail` & `historyMeta` / reset stale state on same-ID edit or repair |
| `BUG-027` | 🟠 P1 | `PasswordsWorkspace.tsx`, `NotesWorkspace.tsx`, `FilesWorkspace.tsx` | [x] Fixed | Cancel/ignore stale reveal responses, clear previous secret on switch/error |
| `BUG-028` | 🟠 P1 | `AiWorkspace.tsx:203-236` (`src/main.tsx:6-10`) | [x] Fixed | StrictMode-safe async Tauri `subscribeEvent` cleanup |
| `BUG-043` | 🟡 P2 | `ShareWorkspace.tsx:28,144-188`, `commands/share.rs:45` | [x] Fixed | Keep active `shareInfo` across tab switches (clear on lock) & real `active_count` |
| `BUG-063` | 🟡 P2 | `PasswordsWorkspace.tsx:270-301` | [x] Fixed | Set `editingId` after new `passwords_save` succeeds so failed TOTP doesn't collide |
| `BUG-064` | 🟡 P2 | `PasswordsWorkspace.tsx:342-354,1009-1030`, `BackupCodesWorkspace.tsx` | [x] Fixed | Show modal validation errors inside active modals |
| `BUG-065` | 🟡 P2 | `AiWorkspace.tsx:209-221,955-985` | [x] Fixed | Clear `downloadProgress` on `completed` and `failed` stages |
| `BUG-066` | 🟡 P2 | `App.tsx:38,88-97`, `AuthScreens.tsx:214-224,565` | [x] Fixed | Clear `prefillPassword`, `backoffSecs`, `recoveryOpen`, & form secrets on lock/switch |
| `BUG-067` | 🟡 P2 | Multiple workspaces + `SettingsWorkspace.tsx` + `App.tsx` | [x] Fixed | Wrap uncaught IPC promises in `try/catch` + emit/refresh sidebar profiles on create |
| `BUG-075` | 🟢 P3 | `UiPrimitives.tsx`, `WorkspaceLayout.tsx`, `NotesWorkspace.tsx` | [x] Fixed | Modal `Escape` handler + `type="button"`, collapsed profile dropdown width, Edit title |
| `BUG-076` | 🟢 P3 | `crates/apm-ui/frontend/src/lib/ipc.ts:329-349, 450-458` | [x] Fixed | Sync `SettingsOverview` & `ImportCommitResult` interfaces with Rust serialization |

### Kaise Fix Karna Hai (Wave 5 Implementation Guide)
1. **Backend-Managed Clipboard Everywhere (`BUG-019`):** `commands/generator.rs` me already secure clipboard helper hai (ya dedicated `security_copy_ephemeral_secret` command banayein jo `ClipboardManager::copy_secret` + 30s pill trigger kare); `ExportWorkspace`, `FilesWorkspace`, `SettingsWorkspace` (Shamir shares), `ShareWorkspace` (URL & OTP), aur `AiWorkspace` me `navigator.clipboard.writeText` replace karein.
2. **Zero-Stale Reveal & Edit Refresh (`BUG-026`, `BUG-027`, `BUG-063`, `BUG-064`):**
   - `PasswordsWorkspace` & `NotesWorkspace` me `refreshTick` counter state add karein aur `useEffect` dependency `[selectedId, focusTrigger, refreshTick]` banayein; har selection/reload ke start me `let cancelled = false; setDetail(null);` lagayein, `catch` me error state dikhayein (aur `NotesWorkspace` read view me `{error && ...}` banner render karein), aur `FilesWorkspace.handlePreview` par request-counter ref (`previewReqRef`) check karein.
   - `handleSave` me `passwords_save` resolve hote hi `setEditingId(id)` karein; repair/backup-code modals ke andar local error banner render karein.
3. **Listeners, Lifecycle & Profile Sync (`BUG-028`, `BUG-043`, `BUG-065`, `BUG-066`, `BUG-067`, `BUG-075`, `BUG-076`):**
   - `AiWorkspace.tsx`: `let active = true;` cleanup flag lagakar `.then((fn) => { if (active) unlisten = fn; else fn(); })` use karein, aur `"completed"`/`"failed"` par `setDownloadProgress(null)` set karein.
   - `App.tsx` & `ShareWorkspace.tsx`: `shareInfo` ko `App.tsx` state me lift karein aur `vault-locked` + `profile-switched` + `share_stop_server` par `null` karein (saath hi `commands/share.rs:45` me real `active_count` return karein); `vault-locked` par `setPrefillPassword("")` aur `AuthScreens` me `key={activeProfileId}` / effect reset lagayein.
   - Missing `try/catch` add karein aur `profiles_create` (`switch_immediately = false`) par sidebar profile list refresh karein (`profiles-changed` event ya callback); `Modal`, collapsed rail dropdown, note Edit heading, aur `ipc.ts` fields polish karein.

---

## Wave 6 — Gateway, CLI & Test Suite Hardening (`16` Bugs)

**Goal:** `apm-gateway`, `apm-cli`, aur workspace test gaps / broken assertions ko complete karna.

| ID | Sev | Area / File | Status | Verification Goal |
| --- | --- | --- | --- | --- |
| `BUG-029` | 🟠 P1 | `crates/apm-cli/src/main.rs:174-191` | [x] Fixed | `pq-keygen` persists password-encrypted secret identity or documents keystore path cleanly |
| `BUG-047` | 🟡 P2 | `crates/apm-cli/src/main.rs:75-94, 240-257` | [x] Fixed | `decrypt-export` accepts `--db` for `.pqvault` and `--iterations` override |
| `BUG-048` | 🟡 P2 | `crates/apm-cli/src/main.rs:117-228` | [x] Fixed | Validate missing `--db` path, adjust dirs before `AppConfig::load`, honor custom filename |
| `BUG-080` | 🟢 P3 | `crates/apm-cli/src/main.rs:47-93, 153-248` | [x] Fixed | Wrap CLI password inputs in `Zeroizing<String>` |
| `BUG-044` | 🟡 P2 | `crates/apm-gateway/src/nvidia.rs:361-374` | [x] Fixed | Allow digits (`is_alphanumeric()`) & bypass prose symbol check for `suggest_password` |
| `BUG-046` | 🟡 P2 | `crates/apm-gateway/src/nvidia.rs:141-181` | [x] Fixed | Strictly allowlist `history[].role` & anonymize `password_metadata` |
| `BUG-049` | 🟡 P2 | `crates/apm-gateway/src/nvidia.rs:189-193, 503-521` | [x] Fixed | Clamp `suggest_password` `length` between `12..=128` |
| `BUG-045` | 🟡 P2 | `crates/apm-gateway/src/rate_limit.rs:42-46` | [x] Fixed | Reject negative timestamps & use `saturating_sub` in `verify_and_record` |
| `BUG-077` | 🟢 P3 | `crates/apm-gateway/src/rate_limit.rs:79-116` | [x] Fixed | Prune stale/empty IP buckets in `RateLimiter::allow` |
| `BUG-078` | 🟢 P3 | `crates/apm-gateway/src/anonymizer.rs:47-95` | [x] Fixed | Run credentialed URL regex before email regex & match 13–19 digit cards |
| `BUG-079` | 🟢 P3 | `crates/apm-gateway/src/server.rs:297-317` | [x] Fixed | Load full PEM cert chain & support SEC1 `EC PRIVATE KEY` blocks |
| `BUG-030` | 🟡 P2 | `crates/apm-gateway/tests/gateway_security.rs:275-298` | [x] Fixed | Replace dead `let _ = (...)` block with real v3.0 PQC roundtrip & replay test |
| `BUG-031` | 🟡 P2 | `crates/apm-cli/tests/cli_smoke.rs` (new) | [x] Fixed | Add integration tests covering all 8 `apm-cli` subcommands |
| `BUG-068` | 🟡 P2 | `crates/wasm-share/tests/wasm_decrypt.rs:29-79` | [x] Fixed | Fix misleading `600k` comment & test negative/error WASM paths |
| `BUG-081` | 🟢 P3 | `crates/apm-services/tests/services_phase3.rs:78-83` | [x] Fixed | Assert `matches!(res, Ok(false))` explicitly instead of `.unwrap_or(false)` |
| `BUG-082` | 🟢 P3 | `crates/apm-core/tests/security_hygiene.rs:74-100` | [x] Fixed | Assert `VaultSession::drop` key clearing behavior directly |

### Kaise Fix Karna Hai (Wave 6 Implementation Guide)
1. **CLI (`BUG-029`, `BUG-047`, `BUG-048`, `BUG-080`):**
   - `pq-keygen`: `rpassword::prompt_password` se passphrase lekar `seal_pq_file` (`pq_secret.enc` + `restrict_file_to_owner`) likhein, taaki public/secret keypair usable ho.
   - `decrypt-export`: `--db <PATH>` (optional, `.pqvault` unlock karke `UnlockedVaultKeys` pass karne ke liye) aur `--iterations <U32>` add karein.
   - `status` / `restore` / `backup` / `verify`: check `!db.exists()` before `Database::open`; `export` & `migrate`: base dir / paths pehle resolve karke `AppConfig` load karein aur custom DB file path pass karein; CLI passwords ko `Zeroizing<String>` me hold karein.
2. **AI Gateway (`BUG-044`, `BUG-045`, `BUG-046`, `BUG-049`, `BUG-077`, `BUG-078`, `BUG-079`):**
   - `nvidia.rs`: `is_readable_response` me `!c.is_alphanumeric()` karein aur `suggest_password` me prose symbol filter skip karein; `build_messages` me `role` sirf `"user" | "assistant"` allow karein, `anonymize_message(&meta.to_string())` run karein, aur `length` ko `.clamp(12, 128)` par cap karein.
   - `rate_limit.rs`: `if timestamp < 0 || timestamp > now + 30 || now.saturating_sub(timestamp) > ...` lagayein aur periodic bucket retention cleanup add karein.
   - `anonymizer.rs` & `server.rs`: Credentialed-URL regex ko email regex se pehle rakhein, `CREDIT_CARD_RE` ko 13–19 digits/separators handle karwayein, multi-PEM cert chain loop aur SEC1 `PrivateKeyDer::Sec1` parse lagayein.
3. **Test Hardening (`BUG-030`, `BUG-031`, `BUG-068`, `BUG-081`, `BUG-082`):**
   - Gateway v3.0 packet + replay test implement karein, `apm-cli` ke liye `tests/cli_smoke.rs` banayein, `wasm-share` me wrong-key/0-iter/corrupt-blob tests jodein, aur `services_phase3.rs` / `security_hygiene.rs` assertions tighten karein.

---

## Wave 7 — Spec-vs-Code Drift Sync & Final Build Verification

- [x] **DRIFT-01 (Code + Design):** Windows Hello OS consent (`BUG-001`) aur Duress hiding/tunnel block (`BUG-013`) verify hone par Spec `23` aur `15` compliance confirm karein.
- [x] **DRIFT-02 (Code):** `main.rs:131-138` & `state.rs:361-384` me `"system_suspend"` sleep lock event par bhi `SYSTEM_SUSPEND_LOCK` sealed audit entry log karein (`19-tamper-evident-audit-log-spec.md:59`).
- [x] **DRIFT-03 (Docs):** `docs/01-detailed-specs/14` se `26` ke status headers ko `"Not Yet Implemented"` se update karke `"Implemented (Audit Verified)"` karein.
- [x] **DRIFT-04 (Docs):** `docs/00-foundation/{ARCHITECTURE_DOC,MVP_TECH_DOC,PRD_DOC,SYSTEM_DESIGN_DOC}.md` me `localhost.run` ke badle `cloudflared` quick tunnel, actual crate versions, aur `apm-cli decrypt-export` update karein.
- [x] **DRIFT-05 (Docs):** `13-ui-ux-design-system.md` (contrast palette + Segoe UI/Inter stack) aur `22-encrypted-file-document-locker-spec.md:36` (`vault_file_chunk:{file_id}`) doc notes sync karein.
- [x] **FINAL GATE (Verified):**
  - [x] `cargo test --workspace` (`87 passed; 0 failed` across all 7 workspace crates)
  - [x] `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings)
  - [x] `crates/apm-ui/frontend`: `npm run build` (`tsc --noEmit && vite build`, `0` TS errors)
  - [x] Full NullKey Tauri production bundle / installer build (`NullKey_2.0.0_x64-setup.exe` + `apm-ui.exe`, `apm-cli.exe`, `apm-gateway.exe`)
