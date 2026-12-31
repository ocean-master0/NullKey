# NullKey Mobile — Phase & Progress Tracker

> **Active Branch:** `mobile/v1` (branched from `main` @ `6c7d99f`, docs commit `c9f539b`)  
> **Strategy:** Build **Mobile codebase first on `mobile/v1`**; defer Desktop-side `M0a` (`v2.3.4` release) and Desktop QR UI until Mobile core/app milestones are ready. *(Safety note: `M0a` MUST ship to Desktop users before anyone opens a `v3` DB on unpatched Desktop `v2.3.3`!)*  
> **Last Updated:** `2026-12-31`  
> **Source Plan:** [`10-development-phases.md`](./01-detailed-specs/10-development-phases.md) · [`05-database-schema.md`](./01-detailed-specs/05-database-schema.md) · [`06-api-contracts.md`](./01-detailed-specs/06-api-contracts.md) · [`12-testing-strategy.md`](./01-detailed-specs/12-testing-strategy.md)

---

## Overall Progress Dashboard

| Phase / Milestone | Scope | Release Target | Status | Progress | Branch | Notes |
| --- | --- | --- | --- | :---: | --- | --- |
| **Docs & Specs (`v2.2`)** | 5 foundation docs + 12 detailed specs (3 independent red-team audits) | Pre-Code | `DONE` | `100%` | `mobile/v1` | Committed & pushed (`c9f539b`) |
| **`M0b / Phase 0`** | Shared Rust core (`apm-crypto`, `apm-core` `v3` + `local_state.db`, `apm-services` mobile split + `sync_p2p`) | `v1.0` | `DONE (CI)` | `100%` | `mobile/v1` | Verified green in [`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334) (`fmt`, `clippy -D warnings`, `mobile` isolation, unit tests) |
| **`M1 / Phase 1`** | `crates/apm-mobile-ffi` (UniFFI `v0.33.0`, NDK `r28+`, `rqrr`, TLS init, 16 KB CI) | `v1.0` | `DONE (CI)` | `100%` | `mobile/v1` | Verified green: `align 2**14`, `initRustlsVerifier`, zero `libc++_shared.so`, `uniffi.toml` `java_8_compatible`, Android 15 `16384` emulator `OK (1 test)` |
| **`M2a / Phase 2a`** | Pixel M3 Expressive UI, Vault CRUD (AAD v4, Trash, Favorites), Site TOTP, Generator, HIBP, Shields | `v1.0` | `DONE (CI)` | `95%` | `mobile/v1` | Live `v3`/AAD v4 CRUD + UI compile/Lint 0 errors verified in CI; physical-device visual/biometric QA pending |
| **`M2b / Phase 2b`** | Dual-epoch rotation, synced 2FA, Emergency codes, Shamir QR, Duress, Profiles, `pepper.key` sheet, Tiles & Shortcuts | `v1.0` | `DONE (CI)` | `95%` | `mobile/v1` | Atomic `FullKeyRotation` + epochs + `decoy.db` `v3` + Tiles/Shortcuts CI green; physical-device QA pending |
| **`M3 / Phase 3`** | `AutofillService`, Chrome 135+ guide, `BrowserCertAllowlist`, `PasswordCredential`, multi-step save | `v1.0` | `DONE (CI)` | `92%` | `mobile/v1` | `autofill_ops.rs` override loader, `AutofillService`, API 34+ `CredentialProviderService` (bools gated) CI green; real-phone Chrome 135+/WebView QA pending |
| **`M4 / Phase 4`** | LAN P2P sync, 1-way `.pqbak`, `-Pfdroid` check, `nullkey-security-audit`, signed `mobile-v1.0.0` APK | `v1.0` | `IN PROGRESS` | `98%` | `mobile/v1` | 4/4 CI green (`19.07 MiB` arm64-v8a), `ANDROID_KEYSTORE_*` secrets & Ed25519 pubkey (`0df263e`) configured; tagging `mobile-v1.0.0` now; physical-device QA pending |
| **`M0a` *(Deferred Desktop)*** | Desktop `v2.3.4` upper-bound `user_version` check (`> MAX_SUPPORTED_SCHEMA_VERSION = 3` reject) | Desktop `v2.3.4` | `IN PROGRESS` | `90%` | `main` (`NullKey-m0a` worktree) | Code + `v4` future-schema test + `2.3.4` version bump ready; awaiting commit/push/tag `v2.3.4` & CI |
| **`Desktop QR UI` *(Deferred)*** | `commands/sync_p2p.rs` + `SyncWorkspace.tsx` QR, opt-in `v3` upgrade & bidirectional CRDT sync | Desktop | `IN PROGRESS` | `95%` | `main` (`NullKey-m0a` worktree) | Real bidirectional `apply_delta_bundle`/`export_delta_bundle` on `v3` vaults + opt-in `sync_p2p_upgrade_to_v3_sync` + safe `v2` fallback + `P3-01` fix + `commands/sync.rs` `0 diff`; awaiting CI/commit/push |
| **`Phase 5A`** | Quantum Safe Mobile (`.nksafe`, `SafeStorage`, Media3, `openProxyFileDescriptor`, Coil 3) | `v1.1` | `DONE (CI)` | `95%` | `mobile/v1` | `unlock_safe_with_storage` + `FdSafeStorage` + `qsafe_unlock_from_saf` + `SafSafeStorageBridge` CI green; physical 4K/OTG detach QA pending |
| **`Phase 5B`** | Global Secure Share Relay (`crates/apm-share-relay`, `wasm-share` HKDF + Web Worker, Admin UI) | `v1.1` | `DONE (CI)` | `92%` | `mobile/v1` | Rebuilt `wasm_share.wasm` (`76,914 B`), `apm-share-relay` clippy/tests CI green; live HTTPS deploy & browser Web Worker E2E pending |
| **`Phase 5C`** | Write-once Syncthing auto-sync (`nk_<profile>_<dev>_<hlc>.pqbak`) | `v1.1` | `DONE (CI)` | `92%` | `mobile/v1` | `syncthing_sync.rs` + `SyncthingSafWorker.kt` (filename-preserving temp staging) CI green; real SAF E2E pending |
| **`Phase 5D`** | Deferred utilities (`import_existing_profile`, local backup, offline AI tools, crash viewer, Update Verifier, zero-secret Glance) | `v1.1` | `DONE (CI)` | `98%` | `mobile/v1` | Offline Ed25519 pubkey pinned (`0df263e`), `fdroid` clean, Glance zero-secret, CI green; real-device widget QA pending |
| **`Phase 6`** | File Locker, Tags/Folders, `otpauth-migration://`, `CXF`/`CXP`, Passkeys, FIDO2 USB-C/NFC, PAKE/mDNS, **iOS Swift 6** | `v1.2+` | `NOT STARTED` | `0%` | `future` | Long-term roadmap |

**Status Legend:** `NOT STARTED` · `IN PROGRESS` · `BLOCKED` · `DEFERRED` · `DONE`

---

## Detailed Phase Checklists

### `M0b / Phase 0` — Shared Rust Core `v3`, `local_state.db` & Mobile Split (`85%` — Awaiting CI)
**`crates/apm-crypto`:**
- [x] Add `signing_fingerprint_v2()` (length-prefixed `SHA3-256`, preserving legacy `pq_fingerprint()`)
- [x] Add `ephemeral_hybrid_kem_generate()`, `ephemeral_hybrid_kem_client_start()`, `ephemeral_hybrid_kem_client_finish()` (fresh per-session `ML-KEM-1024 + X25519` + `was_contributory()`)
- [x] Pin mobile default `Argon2id (m=32_768 KiB, t=5, p=2)` constants + `Argon2ParamsConfig::new_mobile_random()` + `UnlockedVaultKeys::generate_new_mobile()`

**`crates/apm-core`:**
- [x] Implement 12-step SQLite table-rebuild migration (`sync_delta::migrate_db_to_v3_sync_schema()`, `<stem>.pre_aad_v4.db` pre-snapshot, skip `crypto_version == 0`, `PRAGMA foreign_key_check`)
- [x] Add canonical immutable `sync_uuid` (`:= id` for UUID-PK tables; one-time backfill for integer-PK tables) in `v3` rebuild DDL
- [x] Add `updated_hlc` (`NOT NULL DEFAULT '0000000000000000:00000000:00000000'`), `trashed_at_hlc`, `deleted_at_hlc`, frozen `base_hlc`, `sync_rev`, `is_favorite`
- [x] Recreate all 9 original non-unique indexes + 4 partial unique blind indexes (`WHERE deleted_at_hlc IS NULL`) + `idx_custom_fields_parent_sync`
- [x] Upgrade AAD v4 helpers & migration re-encryption for `password_history`, `entry_custom_fields`, `backup_codes.encrypted_code` (row-bound, `GROUP BY platform_id`), and `login_2fa_state.totp_secret_enc` (using exact `b"twofa"` context)
- [x] Add `pwd_wrap_epoch` & `dek_epoch` to `vault_keys` in `v3` rebuild + `get_vault_key_epochs()` / `bump_pwd_wrap_epoch()` *(kept `db.rs::CURRENT_SCHEMA_VERSION = 2` intentionally until Desktop `M0a` / switchover)*
- [x] Create `login_2fa_state`, `login_2fa_recovery_codes` (`recovery_codes.rs`: Crockford Base32, constant-time all-row scan, monotonic epoch), `qsafe_anchors` (64-char hex `TEXT` + `ManifestFork` fail-closed)
- [x] Create separate **`local_state.db`** (`local_state.rs`: `device_meta`, `local_auth_throttle`, `paired_devices` w/ KEM PKs + `resync_psk_enc` + `peer_dek_epoch`, `network_activity_log` `MAX=1_000`/30d, `item_local_usage`, `autofill_exclusions`, `custom_trusted_browsers`)
- [x] Add `sync_delta.rs` (fixed-width hex HLC, `+24h` skew guard, frozen `base_hlc` `classify_divergence()`, 30d Trash -> 180d tombstone GC clearing `backup_codes.password_sync_uuid`, `KeyRotationCert`)
- [x] Complete `QuickRewrap` vs `FullKeyRotation` orchestration (`crates/apm-core/src/full_rotation.rs`: atomic `BEGIN EXCLUSIVE` re-keying of `VaultDEK`, PQ keys, `*_blind_idx`, audit log + external anchor + `ack_mac`, `KeyRotationCert`, P2P signing key + `resync_psk_enc`), live AAD v4 helpers (`upsert_custom_fields_v3_sync`, `save_password_history_aad_v4` w/ `is_conflict_archive = 0` eviction filter, v4-aware reads in `passwords.rs`/`custom_fields.rs`/`backup_codes.rs`), `SealedVaultKeyring` epoch fields, and `decoy.db` `v3` migration trigger
- [x] Add `passwords.rs::save_standalone_totp_entry`, `health.rs::analyze_vault_health_with_totp`, `auth.rs::unlock_from_verified_recovery_optional_reset`, uniform duress collision error, and dummy Argon2id timing flatten

**`crates/apm-services` & Root `Cargo.toml`:**
- [x] Add `[profile.mobile-release]` (`strip = "none"`) in root `Cargo.toml`
- [x] Make desktop-only deps (`axum`, `candle-*`, `lopdf`, `rsa`, `tokenizers`, `tokio-util`, `wasm-share`, `zip`, `reqwest/native-tls`) `optional = true` under `desktop-full` (`default = ["desktop-full"]` preserves existing `ci.yml` desktop test suites; explicit `features = ["desktop-full"]` added to `apm-ui`/`apm-cli`; bounded `zstd` `64 MiB`/`256 MiB` in `gdrive.rs`; `lopdf` gated in `error.rs`/`export.rs`/`shamir_recovery.rs`)
- [x] Fix `breach_check.rs:107,118,134` with `err.without_url()` + `User-Agent: NullKey-Mobile/1.0`
- [x] Add `net_guard.rs` (`OutboundNetGuard`, `strict_offline_mode`, bucketed `bytes_rx_bucket`)
- [x] Add `sync_p2p.rs` (`nk-lan-p2p v2`: `mode: "pair"|"sync"|"paired"`, `mac_init` before PQ KEM, `5s` pre-AEAD timeout, `PreAeadRateLimiter`, ephemeral KEM, 4 directional `HKDF-SHA3-256` keys, monotonic sequence AAD, AEAD-hidden identity + dual sigs, HMAC confirm, CIDR filter w/o `fe80::/10` & IPv4-mapped IPv6, `BootstrapSecrets`, `SyncCommitEnd`, RAM-only `PskReplayGuard`)
- [x] **Exit Gate (Verified in CI [`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334)):** `cargo fmt`, `cargo clippy --all-targets -D warnings`, `cargo check -p apm-services --no-default-features --features mobile`, and unit tests green *(local PC lacks MSVC `link.exe`; `rustfmt` & `cargo tree` also passed locally)*

---

### `M1 / Phase 1` — UniFFI `v0.33.0` Bridge & Android NDK Pipeline (`85%` — Awaiting CI)
- [x] Create `crates/apm-mobile-ffi` (`uniffi = "0.33.0"`, `jni = "0.22.4"` Android-only, `build.rs` 16 KB ELF align flags, `uniffi-bindgen` binary under optional `bindgen` feature, added to root `Cargo.toml`)
- [x] Implement `MobileVaultEngine` (`Vec<u8>` secrets, split `RwLock`, `session_epoch`, `active_sync_cancel`, lazy `tokio`, `MobileEngineConstants`, `types.rs`, `VaultSession::create_new_mobile()` 32 MiB Argon2id)
- [x] Implement `qr_decode.rs` (pure-Rust `rqrr 0.10.1` w/ `row_stride`, `rotation_degrees`, 2M px cap, `255 - y` dark-QR retry, zero `image` crate!)
- [x] Implement `android_tls.rs` (`ring::default_provider().install_default()` → `rustls_platform_verifier::android::init_with_refs` using `jni 0.22.4` `EnvUnowned` + `#[unsafe(no_mangle)]`)
- [x] Vendor **real checksum-verified** `org.rustls:rustls-platform-verifier:0.2.0` AAR+POM (upstream `maven-archive` branch) + `net.java.dev.jna:jna:5.19.1` AAR+POM (Maven Central) in `Mobile_app/android/vendor-maven/` + verified `SHA256SUMS` (all 4 upstream SHA-1 checks `match=True`!)
- [x] Create `Mobile_app/android/` Gradle skeleton (`agp 9.5.3` built-in Kotlin, `compose-bom:2026.11.01`, `compileSdk 37.1`, `targetSdk 36`, `settings.gradle.kts` `uri("vendor-maven")`, `github`/`fdroid` flavors + `UpdaterBridge.kt`, `NullKeyApp.kt`, `MainActivity.kt`, `NativeBridgeSmokeTest.kt`, `proguard-rules.pro`, `AndroidManifest.xml`, `data_extraction_rules.xml`, `network_security_config.xml`)
- [x] Create `.github/workflows/mobile-android.yml` (`sha256sum -c`, `cargo fmt`/`clippy`/`test`, `cargo-ndk` NDK `r28`, `uniffi-bindgen`, unstripped `.so` archive, `llvm-objdump` `align 2**14`, zero `libc++_shared.so`, `nm -D`, Gradle APKs `< 30 MB`, manifest hygiene, Android 15 `google_apis_ps16k` emulator gate)
- [x] **Exit Gate (Verified in CI [`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334)):** `cargo test -p apm-mobile-ffi` green + `align 2**14` + `llvm-nm -D` clean + `getconf PAGE_SIZE == 16384` emulator `NativeBridgeSmokeTest` **`OK (1 test)`** in `4.08s`

---

### `M2a / Phase 2a` — Pixel M3 Expressive UI, Core Vault CRUD, TOTP & Shields (`85%` — Awaiting CI)
- [x] `MaterialExpressiveTheme` (`material3:1.5.0` stable, `MotionScheme.expressive()`, light `#047857` WCAG AA, OLED `#000000` option, Monet toggle, `WindowSizeClass` pill bar / nav rail, reduced motion)
- [x] `AppContainer` (`ProcessLifecycleOwner`, `SuppressAutoLockGuard` 2-min cap, `ACTION_SCREEN_OFF`, `sessionEpoch`, `lockVault()` + `ClipboardShield.clearNow()`)
- [x] `BiometricKeystore` (32B `raw_hw_secret`, `AUTH_BIOMETRIC_STRONG`, `KeyPermanentlyInvalidatedException` catch + `deleteEntry()`, StrongBox/TEE badge, `HardwareSlotKind::AndroidBiometric`)
- [x] Screens `SCR-01`, `SCR-02`, `SCR-04`–`SCR-10`, `SCR-18` (`GeneratorQuickActivity`), `SCR-20`, `SCR-27` (30d Trash & Restore/Purge, Empty States, zero-backdoor checkbox, GitHub↔F-Droid notice; *note: `SCR-03` Step-2 + Conflict diff UI arrive in `M2b`/`M4`!*)
- [x] Vault CRUD (`apm-mobile-ffi/src/vault_ops.rs` + `sync_delta.rs` Trash/Favorite helpers: Passwords, Cards w/ Luhn, Notes, Identities/Wi-Fi QR, Backup Codes, Custom Fields, History + Restore, `is_favorite`, 30s auto-re-mask, discrete copy + configurable clipboard clear timer)
- [x] Site TOTP (`SCR-07`: tabular mono, copy-next `<3s`, manual offset hook, `ACCESSIBILITY_LIVE_REGION_NONE`) + CameraX offline QR (`SCR-08`: `YUV_420_888` `1280x720`, ~6 FPS, pure-Rust `rqrr 0.10.1`)
- [x] Generator + scorer + HIBP (`OutboundNetGuard`, `check_breach_for_entry`/`candidate`) + Phishing URL checker + Audit log (`master_password` Ack, `MAX=2_000`) + Strict Offline (`master_password` to disable, `MAX=1_000`)
- [x] `FLAG_SECURE` on `MainActivity`, `GeneratorQuickActivity`, and `SecureModalDialog` + `setRecentsScreenshotEnabled(false)` (API 33+) + OEM/AdvProtect/PrivateSpace/API 29–32 clipboard notices
- [x] **CI Gate (Verified in [`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334)):** Rust + Kotlin + Compose `material3:1.5.0` + CameraX + Biometric + Android Lint (0 errors) + 16 KB emulator green *(physical-device visual/Paparazzi contrast & biometric QA pending)*

### `M2b / Phase 2b` — Rotation, 2FA, Recovery, Duress, Profiles & Tiles (`85%` — Awaiting CI)
- [x] `SCR-12` Dual-Epoch Rotation (`QuickRewrap` + `bump_pwd_wrap_epoch`; `FullKeyRotation` revokes biometric slots, Shamir slot, and Emergency 2FA codes — *full atomic VaultDEK/PQ/audit-anchor/blind-idx re-keying tracked as pre-`M4` follow-up; `SCR-28` wizard wires in `M4`*)
- [x] `SCR-03` Step-2 Challenge (`pending_twofa`, persisted `local_auth_throttle` cooldown!) + `SCR-13` Synced Login 2FA (`begin`/`verify`/`cancel`/`disable`) + `confirm_twofa_downgrade` FFI + 10 Emergency Recovery Codes (one-time view, `FLAG_SECURE`, Back confirm guard!)
- [x] `SCR-14` / `SCR-14b` Shamir Kit (`master_password` re-auth, Print spooler warning, `unlock_with_shamir` with `optional_new_pw`!)
- [x] `SCR-15` Duress setup (`duress_status()` always `false` inside duress, honest non-forensic scope note) + `SCR-19` Multi-Profile manager (hides siblings in duress, `delete_profile` requires `master_password` + exact name!)
- [x] `SCR-26` `pepper.key` Recovery Export Sheet (SAF `CreateDocument`, `FLAG_SECURE`, `PEPPER_EXPORTED` sealed audit, offline cracking warning!)
- [x] `LockVaultTileService` + `GeneratorTileService` (`PendingIntent` API 34+ `FLAG_IMMUTABLE`) + `LockShortcutActivity` (zero-UI `excludeFromRecents`) + 4 static shortcuts in `res/xml/shortcuts.xml`
- [x] Fixed `audit_log.rs::MAX_AUDIT_ROWS` visibility (`const` → `pub const`)
- [x] **Exit Gate (CI Verified in [`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334)):** Atomic `FullKeyRotation` VaultDEK re-keying + `KeyRotationCert` emission + `SCR-28`/`SCR-29` modal triggers + GitHub Actions CI green *(physical-device QA pending)*

---

### `M3 / Phase 3` — System Autofill (`Chrome 135+`) & Browser Cert Allowlist (`85%` — Awaiting CI)
- [x] `assets/browser_allowlist.json` (embedded in Rust + Android assets): **9 verified release-only browser certs** pulled directly from Google's official `gpm-passkeys-privileged-apps/apps.json` (Chrome, Chrome Beta, Brave, Edge, Firefox, Samsung Internet, Vanadium, Vivaldi, DuckDuckGo; **0 `userdebug` certs**; Cromite & IronFox via audited custom escape hatch!)
- [x] Rust `autofill_ops.rs`: spoof-proof `(caller_package, caller_cert_sha256)` check (no Kotlin trust bool!), `psl::domain()` eTLD+1, `localhost`/LAN IP/port fallback (`is_lan_http_match`), `pkg:`/`dom:` exclusions, minimal-decrypt `autofill_reveal_login`, `add_custom_trusted_browser` (`master_password` + sealed audit)
- [x] `NullKeyAutofillService` (fast cold wake, `FLAG_MUTABLE | FLAG_UPDATE_CURRENT`, `FLAG_DELAY_SAVE | FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE`, zero dead vars) + `BrowserCertAllowlist.kt` (fails closed on multi-signer APKs)
- [x] `NullKeyCredentialProvider` (`PasswordCredential` only in `v1.0`, `res/xml/credential_provider.xml`, `FLAG_MUTABLE | FLAG_UPDATE_CURRENT`)
- [x] `SCR-16` `AutofillSetupScreen` (Chrome 135+ 2-step guide, IME privacy toggle, exclusions manager, custom browser escape hatch) + `SCR-17` `AutofillTrampolineActivity` (unlock, multi-account chooser, password suggest)
- [ ] **Remaining / Exit Gate (Pending CI & Device E2E):** Wire `PendingIntentHandler.setGetCredentialResponse` for API 34+ `EXTRA_PASSWORD_ROW_ID`, verify `InlinePresentation` slice builder if enabled, commit & push `mobile/v1`, run CI + real-device Chrome 135+/Brave/Edge/Firefox + spoofed WebView tests (`AC-13`, `AC-14`)

---

### `M4 / Phase 4` — `v1.0` LAN P2P Launch & Release (`85%` — Awaiting CI & Pre-Release Polish)
- [x] Rust `crates/apm-mobile-ffi/src/sync_ops.rs` + `types.rs` + `lib.rs`: `get_sync_overview`, `list_paired_devices`, `revoke_paired_device` (`master_password` + sealed `PAIRED_DEVICE_REVOKED` audit), staged `bootstrap_profile_from_lan_qr` (`.bootstrap_staging/<uuid>/`, `got_eof` + `SQLITE_MAGIC` + `Database::validate_vault_backup`), `commit_bootstrap` (no silent overwrite of existing DB, unlocks staged DB + `pepper.key`, seals `resync_psk` & device signing key under `VaultDEK`), `discard_bootstrap` (zero-overwrites secret files), `sync_lan_p2p`, `sync_lan_p2p_paired` (`detached_clone()` before network I/O so `lock_vault()` is instant; fails closed on missing/revoked peer), `with_sync_cancel` RAII guard
- [x] 1-way `.pqbak` export/import (`master_password` re-auth, blocks duress, `64 MiB` cap, atomic `0600` temp + `replace_file_safely`, sealed `PQBAK_EXPORTED`/`PQBAK_IMPORTED` audit) + cold `restore_profile_from_pqbak` (raw SQLite + `pepper.key`; honest error for locked `0x04` `.pqbak` without owning keyset)
- [x] Android `LanSyncCoordinator.kt` (`Dispatchers.IO`, `acquireSuppressAutoLock(120_000L)`, `cancelActiveSync()`, typed error mapping) + `SyncScreens.kt` (`SCR-11` Desktop Sync/Firewall/Paired Devices/SAF `.pqbak`, `SCR-28` Incoming Rotation Wizard, `SCR-29` `TWOFA_DISABLED_BY_SYNC` confirm modal wired to `confirmTwofaDowngrade`) + `MainActivity.kt` / `SettingsAndSystemScreens.kt` / `OnboardingAndUnlockScreens.kt` wiring (`27` `.kt` files total)
- [x] Added `mobile-release-manifest` job in `.github/workflows/mobile-android.yml` (`mobile-v*` tag builds GitHub + F-Droid APKs + `SHA256SUMS`, notes production APK Sig v3 secrets)
- [ ] **Remaining / Exit Gate (Pending CI & Pre-Release Hardening):**
  - [x] Commit & push `mobile/v1` to run live GitHub Actions (`cargo test`, `clippy -D warnings`, NDK `r28`, `16 KB` `llvm-objdump`, Gradle `github`+`fdroid` APKs, Android 15 `16kb` emulator) — **4/4 GREEN in [`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334)**
  - [x] Wire row-level CRDT delta exchange payload (`crates/apm-core/src/sync_merge.rs`) inside `sync_lan_p2p` / `sync_lan_p2p_paired` / Syncthing `merge_peer_pqbak_path` alongside Desktop `commands/sync_p2p.rs` (including `qsafe_anchors` fork fail-closed guard)
  - [x] Complete atomic `FullKeyRotation` (`full_rotation.rs`) + `KeyRotationCert` + P2P `resync_psk_enc` re-keying, and `PendingIntentHandler.setGetCredentialResponse` for API 34+ `EXTRA_PASSWORD_ROW_ID`
  - [x] Add `-Pfdroid` offline `cargo vendor` + `gradle --offline assembleFdroidRelease` verification job in `.github/workflows/mobile-android.yml`
  - [x] Run `nullkey-security-audit` pass (`SECURITY_AUDIT_2026-12-31.md`: 0 P0, 5 P1 fixed, 1 P2 fixed, 2 external-secret P2s now resolved via `ANDROID_KEYSTORE_*` + `0df263e`)
  - [x] Provision `ANDROID_KEYSTORE_*` GitHub Actions secrets & offline Ed25519 release pubkey in `github/UpdaterBridge.kt` (`0df263e`)
  - [ ] Run physical-device QA (`Chrome 135+`, WebView spoof reject, StrongBox/TEE, live Desktop ↔ Phone sync, OTG 4K/detach, Syncthing SAF, browser Web Worker share decrypt)

---

### `Phase 5` (`v1.1` Ecosystem — `85%`, Awaiting CI)
- [~] **`5A` Quantum Safe `.nksafe` (`85%`, `mobile/v1`):**
  - [x] `quantum_safe.rs`: `SafeStorage` trait + `LocalFsSafeStorage`, `header_pwd_aad_v3` (length-prefixed full-header auth), `unlock_safe_strict` (mobile Argon2id RAM cap + fail-closed rollback/fork), `read_entry_range_with_storage`, Rust `no_copy` rejection in `export_safe_entries`, + `phase5a_tests`
  - [x] `sync_delta.rs`: `get_qsafe_anchor()` & `list_qsafe_anchors()` helpers
  - [x] `apm-mobile-ffi/src/qsafe_ops.rs` + `types.rs` + `lib.rs` (`Arc<Mutex<UnlockedSafe>>`, duress-hidden vault-stored registry, `4 MiB` range cap, `qsafe_lock_all()` on `lock_vault()`)
  - [x] Android (`libs.versions.toml`: Media3 `1.11.2`, Coil 3 `3.7.0`, zero network extensions!): `SafeChunkRingCache.kt` (`8 MiB` zero-on-evict), `SafeMediaDataSource.kt`, `SafePdfProxyCallback.kt` (`openProxyFileDescriptor`, zero `createPipe()`!), `SafeImageFetcher.kt` (`allowHardware(false)`, caches disabled), `UsbDetachReceiver.kt` (`RECEIVER_NOT_EXPORTED`), `QuantumSafeScreens.kt` (`SCR-21`/`SCR-22`), wired in `AppContainer.kt`/`MainActivity.kt`/`SettingsAndSystemScreens.kt`
  - [ ] Remaining: SAF/USB-C OTG `ParcelFileDescriptor`-backed `SafeStorage` impl (currently POSIX local paths), optional NDK PDFium fallback, row-level `qsafe_anchors` LAN sync wiring, and GitHub Actions CI + device 4K seek/OTG unplug E2E (`AC-18`)
- [~] **`5B` Share Relay (`85%`, `mobile/v1`):**
  - [x] `crates/wasm-share`: v2 client-CSPRNG `salt_b64`, instant `HKDF-SHA256` (`nullkey/share-v2`), v2 `PBKDF2` (`<= 600_000`), `wasm_decrypt_share_v2_hkdf`, + `v2_hkdf_and_pbkdf2_roundtrip_and_bounds` test
  - [x] `crates/apm-share-relay` *(NEW workspace member + non-root `Dockerfile`)*: `POST /v1/shares`, `GET /s/{id}` (Web Worker + `history.replaceState` + `URL.revokeObjectURL` + `no-referrer`/`noindex`/`no-store`/CSP), uniform `GET /status/{id}`, per-`(IP, share_id)` OTP lockout (`429` vs `410`), `PATCH /extend` (`created_at + 24h` cap), `PATCH /otp`, `DELETE`, strict `RELAY_TRUSTED_PROXY_CIDRS`, optional API key & PoW, global share/RAM caps (`503`), + unit/integration tests
  - [x] `apm-mobile-ffi/src/share_ops.rs` + `types.rs` + `lib.rs` (gated by `OutboundNetGuard`, `https://` or private-CIDR `http://`, duress-hidden vault-stored admin tokens)
  - [x] Android `ShareAdminScreen.kt` (`SCR-23`: relay config, link create w/ `FLAG_SECURE` one-time view + wipe, `+1h`, `New OTP`, `Revoke`, `Revoke All`, `Clear History`) + CI jobs in `mobile-android.yml`
  - [ ] Remaining: rebuild committed `wasm_share.wasm` asset (for desktop/WASM parity), reverse-proxy/native `rustls` TLS deployment config, live GitHub Actions CI + browser Web Worker E2E (`AC-19`)
- [~] **`5C` Write-Once Syncthing (`85%`, `mobile/v1`):**
  - [x] `crates/apm-services/src/syncthing_sync.rs` + `lib.rs`: Windows/SAF-safe hex HLC `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak`, idempotent `.stignore` (`*.tmp`), write-once `<name>.tmp` + fsync + single rename (refuses overwrite), own-only pruning (`SYNCTHING_MAX_OWN_FILES = 2`), bounded `open_peer_pqbak_checked` (`64 MiB`/`256 MiB`), + unit tests
  - [x] `crates/apm-mobile-ffi/src/syncthing_ops.rs` + `types.rs` + `lib.rs`: `sync_syncthing_set_dir`, `sync_syncthing_status`, `sync_syncthing_sync_now`, `sync_merge_peer_pqbak_path`
  - [x] Android (`work-runtime-ktx:2.12.0`): `SyncthingSafWorker.kt` (skips when locked, `DocumentsContract.renameDocument` write-once mirroring) + `SCR-11` Syncthing card in `SyncScreens.kt`
  - [ ] Remaining: row-level CRDT delta merge inside `sync_merge_peer_pqbak_path`, SAF-only inbound peer reader, live GitHub Actions CI + SAF mock E2E (`AC-20.1`)
- [~] **`5D` Deferred Utilities (`85%`, `mobile/v1`):**
  - [x] `crates/apm-mobile-ffi/src/utilities_ops.rs` + `types.rs` + `lib.rs` (`ed25519-dalek 3.0.0`, `install_panic_hook` wired in `open()`): `import_existing_profile`, `create_local_backup`, deterministic offline `rewrite_note_offline` / `analyze_password_offline` / `suggest_passwords_offline` / `security_audit_offline`, `list_crash_reports` / `record_frontend_crash_report` / `clear_crash_reports`, `verify_release_update` (Ed25519 + monotonic rollback guard), `update_browser_allowlist` (signed override), + unit tests
  - [x] Flavor-gated `UpdaterBridge.kt`: `github` exposes signed verifier; `fdroid` stays **100% no-op**!
  - [x] Zero-secret `NullKeyQuickWidget.kt` (`androidx.glance:glance-appwidget:1.2.0` + `glance-material3:1.2.0`, ONLY Search + Generator shortcuts — ZERO TOTP/secrets!) + `nullkey_quick_widget_info.xml` + `AndroidManifest.xml` receiver
  - [x] `UtilitiesScreen.kt` (`SCR-24`) wired in `MainActivity.kt` & `SettingsAndSystemScreens.kt`
  - [ ] Remaining: pin real offline Ed25519 release public key in `github/UpdaterBridge.kt`, wire signed allowlist override reading in `autofill_ops.rs`, live GitHub Actions CI + device widget test

### `Phase 6` (`v1.2+` — `0%`)
- [ ] File Locker, synced Tags/Folders, `otpauth-migration://`, `CXF`/`CXP`, Passkeys, USB-C/NFC FIDO2 Unlock, PAKE/mDNS, optional `apm-gateway`/tiny NDK `llama.cpp`/Touch Guard (`SCR-25`), **iOS Swift 6 + SwiftUI**

---

## Deferred Desktop Items (Will Do After Mobile Codebase Ready)
- [~] **`M0a` — Desktop `v2.3.4` Upper-Bound Schema Gate (`85%`, worktree `D:\All Project\NullKey-m0a` on `main`):** Added `VaultError::UnsupportedSchemaVersion`, fail-closed `> CURRENT_SCHEMA_VERSION` checks in `Database::open` (before `WAL`/DDL), `init_base_tables_if_fresh`, `validate_vault_backup`, `VaultSession::unlock`, `migrate_v1_database_if_needed`, Tauri `IpcError` (`UNSUPPORTED_SCHEMA_VERSION`), regression test, and `2.3.3 → 2.3.4` bump. Pending commit/push/tag `v2.3.4` & CI!
- [~] **Desktop LAN P2P Companion UI (`85%`, worktree `D:\All Project\NullKey-m0a` on `main`):** Added `signing_fingerprint_v2`/`ephemeral_hybrid_kem_*` in `apm-crypto`, copied `sync_p2p.rs` verbatim into `apm-services` (`io-util` + `SyncP2p` error), created `commands/sync_p2p.rs` (`sync_p2p_status`, `sync_p2p_start_session`, `sync_p2p_stop_session`, `spawn_blocking` snapshot, `render_qr_png`, duress-safe, cancels on lock), and updated `SyncWorkspace.tsx` with QR + Firewall/AP-isolation/VPN hint card (all 8 Google Drive commands in `commands/sync.rs` untouched!). Awaiting CI + commit/push!

---

## CI & Verification Runs Log
| Date | Phase | Branch / Commit | Command / Workflow | Result | Notes |
| --- | --- | --- | --- | --- | --- |
| `2026-12-31` | Docs `v2.2` | `mobile/v1` / `c9f539b` | Spec consistency scan + push | `PASS` | 17 docs committed & pushed |
| `2026-12-31` | `M0b / Phase 0` | `mobile/v1` *(uncommitted)* | `rustfmt --edition 2024` + `cargo tree` (`mobile` / `desktop-full`) + `unsafe` scan | `PASS (static)` | 0 `unsafe`, 0 desktop crates leaked in mobile graph (except transitive `tokio-util` via `h2`/`hyper`/`reqwest`); `cargo check`/`test` awaiting GitHub Actions (no local MSVC `link.exe`) |
| `2026-12-31` | `M1 / Phase 1` | `mobile/v1` *(uncommitted)* | Upstream SHA-1 AAR verify + `SHA256SUMS` + `rustfmt` + `cargo tree` + `unsafe` scan | `PASS (static)` | All 4 vendored AAR/POM SHA-1 match upstream; awaiting GitHub Actions NDK `r28` + 16 KB emulator run |
| `2026-12-31` | `M2a / Phase 2a` | `mobile/v1` *(uncommitted)* | `rustfmt --edition 2024` + `unsafe` scan + manifest/deps hygiene scan | `PASS (static)` | Rust FFI `vault_ops.rs` + 16 Kotlin files ready; awaiting GitHub Actions Rust + Gradle + Compose compile & runtime verification |
| `2026-12-31` | `M2b / Phase 2b` | `mobile/v1` *(uncommitted)* | `rustfmt` + `cargo tree` + `unsafe` + manifest/tiles scan | `PASS (static)` | Fixed `audit_log::MAX_AUDIT_ROWS` `pub const` & locked-shortcut race; awaiting CI compile/test |
| `2026-12-31` | `M3 / Phase 3` | `mobile/v1` *(uncommitted)* | Google `apps.json` release-only allowlist check + `rustfmt` + `cargo tree` + `FLAG_ONE_SHOT` ban | `PASS (static)` | 9 verified release browsers, 0 `FLAG_ONE_SHOT`, 0 desktop crates leaked; awaiting CI + device E2E |

| `2026-12-31` | `M4 / Phase 4` | `mobile/v1` *(uncommitted)* | `rustfmt` + `cargo tree` + `unsafe` + Android hygiene/manifest scan | `PASS (static)` | 0 desktop crate leaks, 0 TODOs, 27 `.kt` files, `allowBackup="false"`; awaiting CI compile/test, row-level delta merge, `-Pfdroid` offline & audit |

| `2026-12-31` | `Phase 5A` | `mobile/v1` *(uncommitted)* | `rustfmt` + `cargo tree` + `unsafe` + Android `createPipe`/network-ext scan | `PASS (static)` | 0 desktop leaks, 0 `createPipe()`, 0 Coil/Media3 network deps, 33 `.kt` files; awaiting CI + OTG SAF FD adapter |

| `2026-12-31` | `Phase 5B` | `mobile/v1` *(uncommitted)* | `rustfmt` + `cargo tree` + `unsafe` + YAML + route scan | `PASS (static)` | Fixed `r##"..."##` raw string in relay HTML; 0 desktop leaks, 34 `.kt` files, YAML OK; awaiting CI compile/test & browser E2E |

| `2026-12-31` | `Phase 5C` | `mobile/v1` *(uncommitted)* | `rustfmt` + `cargo tree` + `unsafe` + TODO scan | `PASS (static)` | 0 desktop leaks, 0 `unsafe`, 35 `.kt` files, 0 TODOs; awaiting CI & `AC-20.1` SAF mock test |

| `2026-12-31` | `Phase 5D` | `mobile/v1` *(uncommitted)* | `rustfmt` + `cargo tree` + `unsafe` + flavor/Glance/TODO scan | `PASS (static)` | 0 desktop leaks, 0 `unsafe`, 37 `.kt` files, `fdroid` no-op intact, 0 TOTP in Glance, 0 TODOs; awaiting CI |

| `2026-12-31` | Pre-`v1.0` Wiring + Phase 5 Polish | `mobile/v1` + `NullKey-m0a` *(uncommitted)* | `rustfmt` (19 files) + YAML + `commands/sync.rs` 0-diff + `cargo tree` + `nullkey-security-audit` | `PASS (static)` | 0 desktop leaks, 41 `.kt` files, 5 P1 + 1 P2 fixed (`SECURITY_AUDIT_2026-12-31.md`); awaiting CI compile/test, external secrets & real-phone QA |
| `2026-12-31` | **Full Mobile CI Green (`M0b`–`M4` + `5A`–`5D`)** | `mobile/v1` / `dea003f` | GitHub Actions [`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334) | **`PASS (4/4)`** | Rust Core/FFI (`5m5s`), F-Droid Offline (`12m53s`), NDK r28 + Lint + APKs (`19m35s`, `arm64-v8a` = `19,991,578 B`), Android 15 16 KB Emulator (`2m15s`, `PAGE_SIZE=16384`, `OK (1 test)` in `4.08s`) |

---

## Session Changelog
- **`2026-12-31`:** Wired SemVer `-PversionName`/`-PversionCode` on `mobile-v*` tags in `mobile-android.yml`, pinned offline Ed25519 release pubkey (`0df263e`), verified 4/4 `ANDROID_KEYSTORE_*` secrets, synced tracker statuses, and prepared `mobile-v1.0.0` signed release.
- **`2026-12-31`:** **ALL 4/4 `Mobile Android CI (M1+)` jobs GREEN on `mobile/v1` ([`52990028334`](https://github.com/ocean-master0/NullKey/actions/runs/52990028334) @ `dea003f`)!** Fixed across commits `7a0cb43`→`dea003f`: Rust `clippy -D warnings` (`pqc.rs` aliases, `legacy.rs`, `recovery_codes.rs`, `export.rs`, `quantum_safe.rs`, `behavioral_guard.rs`, `utilities_ops.rs`, `qsafe_ops.rs`, `qr_decode.rs`, `lifecycle_ops.rs`, `sync_ops.rs`, `android_tls.rs`, `share_ops.rs`, `apm-share-relay` `KeyInit`/`E0502`), gated 3 `desktop-full` integration tests, fixed `quantum_safe` `no_copy` test fixture, fixed `setup-android@v3` → preinstalled SDK + `llvm-nm` + F-Droid `$CARGO_HOME/config.toml` offline vendor build, bumped Kotlin `2.2.0`→`2.5.0`, fixed `getWindowNodeAt`, `SafSafeStorageBridge` nested KDoc `/*`, `SyncthingSafWorker` `ULong` + filename-preserving staging, `fdroid` `UpdaterBridge`, `QuantumSafeScreens` `onDismissRequest`, R8 JNA `-dontwarn java.awt.*`, Android Lint (`AndroidManifest.xml` API 34 gating + `values/bools.xml` + `values-v34/bools.xml`, `GeneratorQuickActivity` `collectAsState()`, `NullKeyAutofillService` `FLAG_MUTABLE` guard, `CredentialDependency` F-Droid rule, `crates/apm-mobile-ffi/uniffi.toml` `java_8_compatible = true`, `GeneratorTileService` `@SuppressLint`), and Android 15 16 KB emulator single-shell script + `4096M` RAM / `512M` heap (`PAGE_SIZE=16384`, `NativeBridgeSmokeTest` `OK (1 test)`).
- **`2026-12-31`:** Closed ALL 4 remaining real code gaps across `mobile/v1` & `NullKey-m0a` (`main`): (1) wired live `v3` `sync_uuid`/`updated_hlc`/`base_hlc`/`sync_rev`/AAD v4 writes across `passwords.rs` (`save_password_history_aad_v4`), `notes.rs`, `cards.rs`, `identities.rs`, `backup_codes.rs`, and `vault_ops.rs` (`upsert_custom_fields_v3_sync` + fixed swapped `create_backup_platform` args & `add_backup_codes` return cast!), (2) wired USB-C OTG / SD SAF FD bridge end-to-end (`unlock_safe_with_storage`, `MobileSafeHandle`, `qsafe_unlock_from_saf`, `QuantumSafeScreens.kt` SAF `OpenDocumentTree`), (3) wired APK Sig v3 `ANDROID_KEYSTORE_*` signing config in `build.gradle.kts` + base64 decode/`apksigner`/wipe steps in `mobile-android.yml`, (4) ported `sync_delta.rs` + `sync_merge.rs` + `v3`-aware CRUD to `NullKey-m0a` (`MAX_SUPPORTED_SCHEMA_VERSION = 3`, opt-in `sync_p2p_upgrade_to_v3_sync`, real bidirectional CRDT merge in `commands/sync_p2p.rs`, fixed `P3-01` & `Badge tone="warning"`, `commands/sync.rs` `0 diff`).
- **`2026-12-31`:** Completed **Pre-`mobile-v1.0.0` Core Wiring + Phase 5 Polish + Security Audit**: added `sync_merge.rs` (row-level CRDT bundle wired into `sync_lan_p2p`, `sync_lan_p2p_paired`, `syncthing_ops.rs`, and Desktop `NullKey-m0a/.../commands/sync_p2p.rs`), `full_rotation.rs` (atomic `VaultDEK`/PQ/blind-idx/audit-chain/`KeyRotationCert` + P2P key/`resync_psk_enc` re-key), `SealedVaultKeyring` split epochs, live AAD v4 helpers (`upsert_custom_fields_v3_sync`, `save_password_history_aad_v4`, v4-aware reads in `passwords.rs`/`custom_fields.rs`/`backup_codes.rs`), `decoy.db` `v3` trigger, API 34+ `PendingIntentHandler.setGetCredentialResponse`, `FdSafeStorage` + `SafSafeStorageBridge.kt`, `apm-share-relay` `Caddyfile`/`docker-compose.yml` + rebuilt `wasm_share.wasm` (`76,914 B`), SAF-only `importPeerFilesFromSafTree`, signed `browser_allowlist.override.json` loader (monotonic anti-rollback + `certs_sha256` fix), F-Droid offline `cargo vendor` CI job, and `SECURITY_AUDIT_2026-12-31.md` (fixed 5 P1 + 1 P2 real bugs including `docker-compose.yml` env vars, `ULong` epoch mismatch, missing `activeProfileId`, `.gitignore` keystore patterns, `revoke_share` offline lie, and `BiometricKeystore.hasEnrolledAlias()` alias bug).
- **`2026-12-31`:** Implemented **`Phase 5D` — Deferred Utilities** on `mobile/v1` (`utilities_ops.rs`, `install_panic_hook`, `ed25519-dalek` signed update & allowlist verifiers, GitHub-only `UpdaterBridge.kt`, zero-secret `NullKeyQuickWidget.kt` w/ `Glance 1.2.0`, `UtilitiesScreen.kt` `SCR-24`). **All `M0b`–`M4` + `Phase 5A`–`5D` code is now ready on `mobile/v1` for CI!**
- **`2026-12-31`:** Implemented **`Phase 5C` — Write-Once Syncthing Auto-Sync** on `mobile/v1` (`syncthing_sync.rs` w/ Windows-safe hex HLC filenames + `.stignore` + own-only prune `2`, `syncthing_ops.rs` + `sync_merge_peer_pqbak_path`, `SyncthingSafWorker.kt` w/ `work-runtime-ktx:2.12.0`, and `SCR-11` Syncthing card in `SyncScreens.kt`).
- **`2026-12-31`:** Implemented **`Phase 5B` — Global Secure Share Relay** on `mobile/v1` (`wasm-share` v2 HKDF/PBKDF2, `crates/apm-share-relay` w/ Web Worker + `history.replaceState` + per-IP OTP lockout + `created_at + 24h` extend cap + `RELAY_TRUSTED_PROXY_CIDRS` + `Dockerfile`, `share_ops.rs`, `SCR-23` `ShareAdminScreen.kt`, and `mobile-android.yml` CI checks). Caught & fixed `r#"..."#` early termination on `"#"` inside relay HTML (`r##"..."##`), `Dockerfile` workspace copy, and added `URL.revokeObjectURL`.
- **`2026-12-31`:** Implemented **`Phase 5A` — Quantum Safe Mobile (`.nksafe`)** on `mobile/v1` (`SafeStorage` + `header_pwd_aad_v3` + fail-closed `unlock_safe_strict` + Rust `no_copy`, `qsafe_ops.rs` w/ `Arc<Mutex<UnlockedSafe>>`, Media3 `1.11.2`, `openProxyFileDescriptor` PDF, Coil 3 `3.7.0`, `UsbDetachReceiver` w/ `RECEIVER_NOT_EXPORTED`, `SCR-21`/`SCR-22`). Fixed `Arc::make_mut` non-`Clone` `UnlockedSafe` before writing Android! *(Also staged `M0a` `v2.3.4` & `Desktop QR UI` in isolated `main` worktree `D:\All Project\NullKey-m0a`.)*
- **`2026-12-31`:** Completed `M4 / Phase 4` scaffolding (`sync_ops.rs` w/ staged bootstrap, `detached_clone()` lock-free network I/O, `with_sync_cancel`, `sync_lan_p2p`/`sync_lan_p2p_paired`, 1-way `.pqbak` export/import/cold restore; `LanSyncCoordinator.kt`, `SyncScreens.kt` `SCR-11`/`28`/`29`, `MainActivity`/`Settings`/`Onboarding` wiring; `mobile-v*` release-tag `SHA256SUMS` CI job). Fixed `got_eof` snapshot check, `RwLock` network-hold deadlock risk, and `ensure_profile_entry` ordering! Next: **commit & push `mobile/v1` to trigger live GitHub Actions CI!**
- **`2026-12-31`:** Completed `M3 / Phase 3` scaffolding (`autofill_ops.rs` + `psl 2.1`, Google official release-only `browser_allowlist.json` for 9 browsers, `BrowserCertAllowlist.kt`, `NullKeyAutofillService.kt`, `NullKeyCredentialProvider.kt`, `AutofillTrampolineActivity.kt` `SCR-17`, `AutofillSetupScreen.kt` `SCR-16`, XML configs & manifest entries). Next: `M4 / Phase 4` (or commit & push `mobile/v1` for CI first!).
- **`2026-12-31`:** Completed `M2b / Phase 2b` scaffolding (`lifecycle_ops.rs`, Step-2 `pending_twofa` + `local_auth_throttle`, `SecurityLifecycleScreens.kt` covering `SCR-03`/`12`–`15`/`19`/`26`, `LockVaultTileService`, `GeneratorTileService`, `LockShortcutActivity`, `shortcuts.xml`). Fixed `audit_log::MAX_AUDIT_ROWS` visibility and locked-state `nullkey_shortcut` handling. Ready to commit & push `mobile/v1` for CI!
- **`2026-12-31`:** Completed `M2a / Phase 2a` implementation (`vault_ops.rs` + Trash/Favorite/Biometric core helpers, `MaterialExpressiveTheme` `#047857`/OLED/Monet, `AppContainer`, `FlagSecureHelper`, `ClipboardShield`, `BiometricKeystore`, `DeviceSecurityChecks`, `QrScannerScreen`, `SCR-01`/`02`/`04`–`10`/`18`/`20`/`27`, adaptive `MainActivity` extending `FragmentActivity`). Fixed `HardwareKeyProvider::unseal_hw_secret` signature, `HardwareSlotSummary` field names, Python-ism `in 0..100`, ungated `set_strict_offline_mode`, and `ComponentActivity` → `FragmentActivity` before finishing! Ready to commit & push `mobile/v1` for CI!
- **`2026-12-31`:** Scaffolded `M1 / Phase 1` (`crates/apm-mobile-ffi` w/ UniFFI `0.33.0`, `rqrr 0.10.1`, `jni 0.22.4` `EnvUnowned` TLS init, `VaultSession::create_new_mobile()` 32 MiB Argon2id; checksum-verified vendored AARs in `Mobile_app/android/vendor-maven/`; AGP `9.5.3` + `compose-bom:2026.11.01` Gradle skeleton; `.github/workflows/mobile-android.yml` 16 KB CI). Ready to commit & push `mobile/v1` to trigger live CI!
- **`2026-12-31`:** Completed `M0b / Phase 0` core scaffolding (`apm-crypto` ephemeral KEM client/server + `signing_fingerprint_v2` + mobile Argon2id constants, `apm-core` `local_state.rs` / `recovery_codes.rs` / `sync_delta.rs` + surgical fixes, `apm-services` `desktop-full` vs `mobile` split + `lopdf` gating + bounded `zstd` + HIBP `without_url()` + `net_guard.rs` + `sync_p2p.rs`). Caught & fixed `b"twofa"` legacy 2FA context mismatch in `sync_delta.rs`, `clippy::useless_vec`, and `rustfmt` diffs. Ready to commit & push `mobile/v1` for CI verification before finishing remaining `M0b` rotation/CRUD wiring or starting `M1`.
- **`2026-12-31`:** Completed 3 independent red-team audits, locked `v2.2` foundational (5) + detailed (12) specs, created & pushed `mobile/v1` (`c9f539b`), and created this living progress tracker (`MOBILE_PROGRESS_TRACKER.md`).
