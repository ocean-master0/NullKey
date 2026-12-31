# 09 — Engineering Scope Definition (`NullKey Mobile v2.1`)

Clearly locks what IS and IS NOT part of the engineering commitment for **`v1.0` (MVP)** and **`Phase 5 (v1.1)`**, preventing scope creep while protecting future extensibility.

---

## In Scope — Engineering Effort

### `v1.0` MVP (`M0–M4` / `Phases 0–4`)
1. **Shared Rust Core Upgrades:**
   - `apm-crypto`: `signing_fingerprint_v2()` (`SHA3-256`), `ephemeral_hybrid_kem_generate()` (`was_contributory()`).
   - `apm-core`: **12-step SQLite table-rebuild migration** (`user_version = 3`), canonical immutable `sync_uuid`, fixed-width hex HLC + `24h` skew clamp, **AAD v4** (`password_history`, `entry_custom_fields`, `backup_codes`), partial unique blind indexes, `is_conflict_archive = 1`, `pwd_wrap_epoch` / `dek_epoch` + `KeyRotationCert`, `login_2fa_state`, `login_2fa_recovery_codes`, `local_auth_throttle`, `qsafe_anchors`, `paired_devices`, `network_activity_log`, `passwords.rs:244` standalone TOTP fix, `auth.rs:440` duress collision fix, `auth.rs:365` optional pw reset, duress timing flatten & sibling hiding.
   - `apm-services`: make desktop-only deps `optional = true` (explicit `desktop-full` incl. **`"reqwest/native-tls"`** on `apm-ui`/`apm-cli`), keep bounded `zstd` (**`64 MiB` comp / `256 MiB` decomp**), gate `lopdf`, `rustls-platform-verifier 0.7.1`, fix `breach_check.rs` **`err.without_url()` on lines `107, 118, 134`** + `User-Agent`, implement `OutboundNetGuard` + hardened `sync_p2p.rs` (`mac_init`, `resync_psk`, `5s` timeout, AEAD identity, `pepper.key` bootstrap).
   - Desktop companion (`apm-ui`): **`commands/sync_p2p.rs`** (leaves 8 GDrive commands in `commands/sync.rs` untouched!) + `SyncWorkspace.tsx` QR & Windows Firewall hint card + **Desktop `v2.3.4` stepping-stone upper-bound check (`ver > CURRENT_SCHEMA_VERSION`)**!
2. **UniFFI Bridge (`crates/apm-mobile-ffi`):**
   - `UniFFI v0.33.0`, `Vec<u8>` secret APIs, split `RwLock` + `session_epoch: AtomicU64` + `active_sync_cancel`, lazy `tokio`, `jni = "0.22.4"`, `ring::default_provider().install_default()` + `init_with_refs`, pure-Rust `rxing`/`rqrr` (`row_stride` + `rotation_degrees` + inverted retry), `[profile.mobile-release]`, `build.rs` 16 KB align flags.
3. **Android App (`Mobile_app/android/`, `minSdk 29`, `targetSdk 36`, `arm64-v8a` + `x86_64`):**
   - `NullKeyApp`, `AppContainer` (`ProcessLifecycleOwner` + `SuppressAutoLockGuard`), `BiometricKeystore` (32B `raw_hw_secret`, Class 3), `FlagSecure` on all windows/modals, `ClipboardShield`, TalkBack-safe secrets, M3 Expressive `1.5.0` UI + `WindowSizeClass`, all `v1.0` screens (`SCR-01`–`SCR-20`), `AutofillService` + Chrome 135+ guide + `BrowserCertAllowlist` + `PasswordCredential` `CredentialProviderService`, QS Tiles (`PendingIntent` API 34+), 4 static shortcuts, LAN P2P + 1-way `.pqbak` import/export, `github` + `-Pfdroid` flavors (APK Sig v3 lineage).
4. **CI & Testing:** `.github/workflows/mobile-android.yml` (unit/integration/Compose/Autofill/16 KB emulator runtime test/`llvm-objdump`/`nm -D`/unstripped `.so` archive).

### `v1.1` (`Phase 5`)
- **5A:** `quantum_safe.rs` `SafeStorage` trait + Android `Media3` ring cache / `openProxyFileDescriptor` (or PDFium) / `Coil 3` + fail-closed `qsafe_anchors` + `header_pwd_aad_v3`.
- **5B:** `crates/apm-share-relay` + `wasm-share` HKDF/Web Worker/`history.replaceState` + Mobile Share Admin UI.
- **5C:** Write-once `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` Syncthing SAF worker.
- **5D:** `import_existing_profile`, `create_local_backup`, offline Note Polisher/Analyzer/Audit, DB-scoped Crash Report viewer, Signed Update Verifier *(excluded in `-Pfdroid`)*, optional zero-secret `Glance` widget (`search_only`/`quick_actions`), `armeabi-v7a` if demanded.

---

## Out of Scope (Engineering Will NOT Build)
- Desktop-only features: SSH Agent, `apm-cli run`, NTFS `(DE,DC)` shield, `SendInput`, CUDA/`llama-server.exe`, V1 `%APPDATA%` migration, Google Drive OAuth auto-sync on mobile.
- **`Glance` `pinned_totp` Home Widget**.
- Proprietary cloud sync server, accounts, telemetry, Firebase, Sentry, Play Services hard deps.
- Multi-pass flash overwrite claims or offline forensic deniability for `decoy.db`.
- `Phase 6` (`Passkeys`, `CXF`/`CXP`, FIDO2 USB-C/NFC unlock, PAKE/mDNS, `llama.cpp`, Touch Guard, iOS Swift app) during `v1.0`/`v1.1`.

---

## Assumptions
1. **Desktop `v2.3.4` Stepping-Stone Gate:** Existing `v2.3.3` has NO upper-bound `user_version` check (`db.rs:142`) — Desktop `v2.3.4` ships `ver > CURRENT_SCHEMA_VERSION` rejection *before* Mobile `v1.0` / `v3` rollout!
2. Local dev PC lacks MSVC `link.exe` / Android SDK, so full Rust workspace tests and NDK/Gradle APK builds run reliably on **GitHub Actions** (`windows-latest` + `ubuntu-latest`).
3. Users accept Chrome 135+'s mandatory 2-step Autofill toggle when guided clearly in-app.
4. Self-hostable `apm-share-relay` (`v1.1`) runs on a user-chosen VPS/Docker/Worker — NullKey does not operate a mandatory centralized paid server.
5. `rustls-platform-verifier-android:0.2.0` AAR is vendored cleanly into `Mobile_app/android/vendor-maven/` for reproducible F-Droid offline builds.

---

## Dependencies & Risks

| Type | Dependency | Mitigation if Blocked |
| --- | --- | --- |
| **Internal** | `apm-crypto`, `apm-core`, `apm-services` | Feature-gate desktop crates (`optional = true`); never break Desktop CI (`desktop-full`). |
| **External Crate** | `uniffi = "0.33.0"`, `jni = "0.22.4"`, `rxing`/`rqrr` | Pin exact patch versions in `Cargo.lock` + `cargo vendor` offline check. |
| **Android AAR** | `rustls-platform-verifier-android:0.2.0` *(non-Maven Central)* | Vendor from `github.com/rustls/rustls-platform-verifier` `maven-archive` branch (fallback: `webpki-roots` + SPKI pins!). |
| **Toolchain** | Android NDK `r28+`, JDK `17/21`, Rust `1.89+`, Gradle `8.11+` | Pinned in GitHub Actions workflow & Dockerfile. |
| **OS Policy** | F-Droid anti-self-updater & Google Play 16 KB page-size | `-Pfdroid` flavor strips updater; CI verifies ELF `align 2**14` **and** runs 16 KB emulator! |
| **Hardware** | Real Pixel/Samsung testing (StrongBox, CameraX padding, Chrome 135+) | Supplement CI emulators with documented manual device QA checklist before `v1.0` tag. |
