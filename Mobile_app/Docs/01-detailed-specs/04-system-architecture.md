# 04 — System Architecture (`NullKey Mobile v2.1`)

**Companion Docs:** [`05-database-schema.md`](./05-database-schema.md) · [`06-api-contracts.md`](./06-api-contracts.md) · [`07-monorepo-structure.md`](./07-monorepo-structure.md) · [`08-computation_logic-engine-spec.md`](./08-computation_logic-engine-spec.md)

---

## Codebase Audit (Verified Ground Truth — `D:\All Project\NullKey v2.3.3`)

Direct inspection of source files and `Cargo.lock` established these hard constraints (zero assumptions):

1. **Workspace & Rust Toolchain:** Root `Cargo.toml` uses Rust Edition `2024`, MSRV `1.89+`, `[profile.release]` with `strip = true` + `lto = "fat"` → **must add `[profile.mobile-release]` (`strip = "none"`)** so CI archives unstripped `.so` files for `ndk-stack` before running `llvm-strip`.
2. **`crates/apm-crypto`:** Pure-Rust PQ stack (`ml-kem 0.3.7`, `ml-dsa 0.1.3`, `x25519-dalek 3.0.0`, `ed25519-dalek 3.0.0`, `argon2 0.6.0`, `chacha20poly1305 0.11.0`, `aes-gcm 0.11.1`, `shamir`, `nkfile2`).
   - `pq_fingerprint()` (`lib.rs:344`) computes **BLAKE3** 16-hex → add canonical length-prefixed **`SHA3-256`** `signing_fingerprint_v2()`.
   - `HybridKemKeypair` uses static `X25519` → add **`ephemeral_hybrid_kem_generate()`** (`was_contributory()`).
   - `memlock.rs:108` returns `false` on non-Windows → document honest `Zeroizing<T>` + `MADV_DONTDUMP`.
   - `kdf.rs:15-24` defaults to `64 MiB, t=4, p=4` (max `512 MiB`) → mobile-created vaults default to **`32–48 MiB`** for future iOS AutoFill extension (`~50–100 MB` Jetsam) parity.
3. **`crates/apm-core`:** `rusqlite 0.44` (`bundled`, `backup`, **`WAL`** mode → **single-process Android rule**). All 13 tables in `db.rs` audited (full table in Doc `05`):
   - `auth.rs:31` requires device-local **`pepper.key`** (fail-closed!); `hardware_unlock.rs:93-99` & `duress.rs:133` share `pepper.key`; `auth.rs:237` only checks `user_version < 2` (**no upper-bound check — `db.rs:142` opens `v3` silently!**); `auth.rs:365` forces password reset on Shamir unlock; `auth.rs:440` skips duress collision check in duress; `auth.rs:488` stores `AuthAttemptTracker` in RAM only.
   - `passwords.rs:29` (`history_aad`) & `custom_fields.rs:101` (`field_aad`) bind AAD to local integer `id`/`seq`; `custom_fields.rs:120` deletes & re-mints UUIDs on every save; `backup_codes.rs:13` uses table-wide `AAD_BACKUP_CODE` (no `backup_platforms` table; `GROUP BY` splits cards if `password_id` diverges!); `passwords.rs:244` **AND `:328`** reject empty password/username; `health.rs:89-93` penalizes empty password (`missing` — needs `has_totp` exclusion!); `commands/health.rs:14` parses `password_updated_at` strictly as `"%Y-%m-%d %H:%M:%S"` UTC!
   - `db.rs` (`CURRENT_SCHEMA_VERSION = 2`, `lib.rs:36` test!) has inline `UNIQUE` + `NOT NULL` blind indexes & real index names **`idx_passwords_blind_idx`**, **`idx_notes_blind_idx`**; `decoy.db` (`duress.rs:26`) uses same `Database::open()`.
   - `audit_log.rs:20-22,42,154,241` uses **`.{stem}.audit_anchor.json`**, `settings["audit_chain_anchor"]`, `settings["audit_last_acknowledged_mac"]`, and `MAX_AUDIT_ROWS = 2_000`; `shamir_recovery.rs:21-23,33` imports `lopdf` & defines `PersistedRecoverySlot`.
4. **`crates/apm-services` & `Cargo.lock`:**
   - `Cargo.toml:10` has **`default = []`**; `apm-ui/src-tauri/Cargo.toml:20` & `apm-cli/Cargo.toml:12` pass **no features** → add `features = ["desktop-full"]` (moving **`"reqwest/native-tls"`** into `desktop-full`!) when making desktop deps (`candle-*`, `tokenizers`, `axum`, `rsa`, `zip`, `EMBEDDED_WASM_BYTES`) `optional = true`.
   - **`zstd = 0.14.5`** is used unconditionally by `gdrive.rs:185,206` (`.pqbak`) → **keep on `mobile`** with **separate caps (`64 MiB` compressed / `256 MiB` decompressed)** via `Decoder::take()`.
   - **`lopdf = 0.48.0`** imported unconditionally by `shamir_recovery.rs:21-23` → gate behind feature; render Shamir PDF natively in Kotlin `PdfDocument`.
   - **`Cargo.lock` pins `rustls-platform-verifier = 0.7.1`**, **`rustls-platform-verifier-android = 0.2.0`** *(NOT `0.7.1` AAR, hosted on `github.com/rustls/rustls-platform-verifier` `maven-archive` branch!)*, **`jni = 0.22.4`** (avoid `0.21.1`!), and `reqwest 0.13.5` with `rustls-no-provider` → **must call `ring::default_provider().install_default()` BEFORE `init_with_refs(...)`!**
   - **`breach_check.rs:101`** *already* sends `Add-Padding: true`; lines **`107, 118, AND 134`** log `reqwest::Error` with URL (leaking 5-hex SHA-1 prefix!) → fix ALL three with **`err.without_url()`** + update `User-Agent: NullKey-Mobile/1.0`.
   - `commands/sync.rs` **already exists (271 lines, 8 Google Drive OAuth commands)** — keep intact (`[EXISTING-MODIFIED]` or separate `commands/sync_p2p.rs`!).
   - `gdrive.rs:29` uses `PQBAK_AAD = b"apm/v3/gdrive-pqbak"` vs sync `SYNC_PQBAK_AAD = "apm/v3/sync-pqbak:{profile_id}"`.
   - `quantum_safe.rs` (2,609 lines) is hardcoded to POSIX `std::fs` → needs `SafeStorage` trait for Android SAF in `Phase 5A`.
5. **`crates/wasm-share`:** Defaults to `600_000` PBKDF2 iterations (max `5_000_000`) run synchronously on browser main thread → upgrade to **HKDF-SHA256** (instant) for 256-bit CSPRNG `#fragment` keys + Web Worker + `history.replaceState` hash strip in `Phase 5B`.

---

## Components / Services & Responsibilities

| Component | Layer / Runtime | Responsibilities | Key Constraint / Boundary |
| --- | --- | --- | --- |
| **`NullKeyApp`** | Kotlin (`Application`) | Loads `libapm_mobile_ffi.so`, calls Rust startup hook (`ring::default_provider().install_default()` → `rustls_platform_verifier::android::init_with_refs`). | Must finish before any HTTPS call. |
| **`AppContainer`** | Kotlin (Singleton) | Holds `MobileVaultEngine`, `StateFlow` lock/profile state, `ProcessLifecycleOwner` + `SuppressAutoLockGuard` (2-min safety cap), `ACTION_SCREEN_OFF`, calls `ClipboardShield.clearNow()` after `lock_vault()`. | Single process (`NO :autofill` subprocess!). |
| **`BiometricKeystore`** | Kotlin + Keystore | Generates 32B CSPRNG `raw_hw_secret`, seals in `StrongBox`/`TEE` (`AUTH_BIOMETRIC_STRONG`, `AAD = profile_id`), catches `KeyPermanentlyInvalidatedException` before `Cipher.init()` + `deleteEntry()`. | Zero raw `VaultDEK`/PQ SKs enter Kotlin. |
| **`NullKeyAutofillService`** | Android OS Service | Verifies caller pkg + SHA-256 cert vs `BrowserCertAllowlist`; handles `InlinePresentation` (null fallback + IME privacy toggle), trampoline suggest, `FLAG_DELAY_SAVE` multi-step save, `autofill_reveal_login`. | Zero Argon2id on binder (`< 150 ms` wake). |
| **`NullKeyCredentialProvider`** | Android 14+ OS | Implements `CredentialProviderService` (`PasswordCredential` only in `v1.0`; Passkeys `v1.2+`), `FLAG_MUTABLE | FLAG_UPDATE_CURRENT` `PendingIntent`s. | Validates `callingAppInfo.getOrigin()` vs allowlist. |
| **`FlagSecure` / `ClipboardShield` / `TalkBack`** | Kotlin Security | `FLAG_SECURE` on **all Activities + Dialogs/BottomSheets/Popups**, `setRecentsScreenshotEnabled(false)` (33+), `EXTRA_IS_SENSITIVE` (33+ + 29–32 warning), `password()` semantics, `ACCESSIBILITY_LIVE_REGION_NONE`. | Re-auth + audit event to disable `FLAG_SECURE`. |
| **`LockVaultTile` / `GeneratorTile` / `Shortcuts`** | Kotlin (`TileService`) | Lock tile (zero lock-screen info) & stateless locked-safe Generator tile (API 34+ `startActivityAndCollapse(PendingIntent)` `FLAG_IMMUTABLE`); 4 non-exported static shortcuts (`Lock Now` zero-UI trampoline). | Never uses removed `startActivityAndCollapse(Intent)`. |
| **`LanSyncCoordinator`** | Kotlin + CameraX | Feeds CameraX Y-plane (`row_stride`, `rotation_degrees`, `<=1280×720`, 5–10 FPS) to pure-Rust `rxing`/`rqrr`, dispatches `bootstrap_profile_from_lan_qr` / `sync_lan_p2p` / `sync_lan_p2p_paired` / `cancel_active_sync`. | No Play Services; `imageProxy.close()` in `finally`. |
| **`MobileVaultEngine`** | Rust (`apm-mobile-ffi`, UniFFI `v0.33.0`) | Exposes typed `Vec<u8>` APIs; split `RwLock<Option<VaultSession>>` + `session_epoch: AtomicU64` + `active_sync_cancel: AtomicBool` + lazy `OnceLock<tokio::runtime::Runtime>`. | Never holds one coarse `Mutex` across I/O or KDF! |
| **`apm-core` (`Database` + `sync_delta`)** | Rust (`rusqlite 0.44` bundled) | Shared `user_version = 3` schema, AAD v4, split `pwd_wrap_epoch`/`dek_epoch`, canonical `sync_uuid`, `KeyRotationCert`, `local_auth_throttle`, `login_2fa_state`, deterministic HLC merge. | 100% shared verbatim with Windows Desktop. |
| **`apm-services` (`mobile` feature)** | Rust | `sync_p2p` (`mac_init` + AEAD identity + `pepper.key` bootstrap), bounded `zstd`, `OutboundNetGuard`, `breach_check` (`err.without_url()`), `site_totp`, `phishing_guard`, `shamir_recovery`. | No `candle`, `axum`, `openssl-sys`, `lopdf`, `wasm_share.wasm`. |
| **`apm-share-relay`** *(`Phase 5B / v1.1`)* | Rust (`axum 0.8` + `rustls`) | Optional self-hosted stateless HTTPS relay (rate-limit/PoW/`503` cap, per-`(IP, share_id)` lockout, `GET /status/:id`, `created_at + 24h` extend cap, HKDF + Web Worker page). | Zero plaintext / `#fragment` key / user identity stored. |
| **`SafeStorage` + Media3 / PDFium / Coil 3** *(`Phase 5A / v1.1`)* | Rust + Kotlin | Detached SAF FD trait, 1–2 chunk `Zeroizing` ring cache, ExoPlayer `<= 24 MiB` + `surfaceView.setSecure(true)`, `openProxyFileDescriptor` + LRU / PDFium, Coil 3 `allowHardware(false)`. | Fail-closed rollback against synced `qsafe_anchors`. |

---

## Communication Between Components

| Path | Pattern & Protocol | Auth / Protection |
| --- | --- | --- |
| **Kotlin UI / Services ↔ `AppContainer`** | In-process Kotlin Coroutines + `StateFlow` | Single process, `ProcessLifecycleOwner`, `SuppressAutoLockGuard`. |
| **Kotlin ↔ `MobileVaultEngine`** | Synchronous / IO-dispatched UniFFI `v0.33.0` FFI | `Vec<u8>` (`ByteArray`, wiped in `finally`), `expected_epoch: u64`, `active_sync_cancel`. |
| **Phone ↔ Desktop (`v1.0` LAN P2P)** | Ephemeral TCP (`0.0.0.0:0`, 120s TTL), `u32_be`-framed (`<= 16 MiB`) | `mac_init` HMAC DoS shield → ephemeral `ML-KEM-1024 + X25519` + `psk` → 4 directional HKDF keys → AEAD-hidden `signing_vks`/`device_id`/`phone_sig` → `SYNC_COMMIT_END`. |
| **Phone ↔ Desktop (`v1.1` Syncthing)** | User's own Syncthing E2EE transport (immutable write-once files) | `SYNC_PQBAK_AAD = "apm/v3/sync-pqbak:{profile_id}"`, dual PQ sig + AEAD, bounded `zstd`, `<= 64 MiB`. |
| **Phone ↔ HIBP (`api.pwnedpasswords.com`)** | On-demand HTTPS (`rustls` + platform verifier) via `OutboundNetGuard` | 5-hex prefix only, `Add-Padding: true`, `err.without_url()`, `<= 2 MiB`, blocked when `strict_offline_mode = true`. |
| **Phone ↔ Share Relay (`v1.1`)** | HTTPS REST + Bearer `admin_token` (+ optional SPKI pin) | `#fragment` key strictly client-side; `#[serde(deny_unknown_fields)]`; SSRF blocklist for custom relay URLs. |

---

## Architecture Diagram Description

The architecture forms **three strict concentric layers**:
1. **Outer Android Shell (`Mobile_app/android`, single Linux UID process):** Hosts `NullKeyApp` (TLS init), `AppContainer` (lifecycle + session epoch), Material 3 Expressive UI, `AutofillService`/`CredentialProviderService` (guarded by `BrowserCertAllowlist`), `StrongBox` `BiometricKeystore` (producing only 32B `raw_hw_secret`), `TileService`s/`shortcuts.xml`, CameraX capture, and `v1.1` `Media3`/PDFium/`Coil 3` streaming adapters.
2. **Typed FFI Chokepoint (`crates/apm-mobile-ffi`, UniFFI `v0.33.0`):** Isolates Kotlin from all cryptography and SQLite via `Vec<u8>` buffers, split `RwLock` domains, `session_epoch: AtomicU64`, cancellation atomics, pure-Rust `rxing`/`rqrr` QR decoding, and lazy `tokio` init.
3. **Shared NullKey Rust Core (`apm-crypto`, `apm-core`, `apm-services`):** Single source of truth shared verbatim with Windows Desktop (`apm-ui` / `apm-cli`) — identical SQLite `user_version = 3` schema, AAD v4 envelopes, post-quantum hybrid cryptography, LAN P2P transport, and `OutboundNetGuard`.
