# NullKey Mobile — Product Requirements Document (`PRD v2.1`)

**Product:** NullKey Mobile (Android first; iOS-ready shared Rust core)  
**Package ID:** `com.nullkey.vault`  
**Document Version:** `2.1` (Round-2 Verified) | **Status:** Implementation-Ready Spec  
**Companion Docs:** [`NULLKEY_MOBILE_MASTER_PLAN.md`](./NULLKEY_MOBILE_MASTER_PLAN.md) · [`MVP_TECH_D0C.md`](./MVP_TECH_D0C.md) · [`system design doc.md`](./system%20design%20doc.md) · [`architecture doc.md`](./architecture%20doc.md)

---

## Problem Statement & Vision

NullKey Desktop (`v2.3.3`) gives users post-quantum encrypted, zero-telemetry password storage. NullKey Mobile brings that exact cryptographic trust to **Android 10–16 (`targetSdk = 36`)** with a **Google Pixel-caliber Material 3 Expressive (`1.5.0` stable)** UI, **Chrome 135+ native autofill + password suggestions**, **mutually authenticated zero-cloud sync (`v1.0` LAN P2P + `v1.1` write-once Syncthing)**, **Global Zero-Knowledge Share Relay (`v1.1`)**, and **Quantum Safe `.nksafe` streaming (`v1.1`)** — built from day one so a future iOS app reuses the exact same Rust core.

---

## Target Personas

| Persona | Primary Needs |
| --- | --- |
| **P1 — NullKey Desktop Owner** *(Primary)* | Fast QR bootstrap (incl. `pepper.key`), zero-cloud sync with dual-epoch rotation safety, Chrome 135+/Brave/Firefox autofill, USB-C `.nksafe` access (`v1.1`). |
| **P2 — Privacy / De-Googled User** | Zero Play Services, Airplane Mode offline vault, RethinkDNS-verifiable traffic log, `-Pfdroid` reproducible builds, GrapheneOS/CalyxOS compatibility. |
| **P3 — Frequent Sharer (`v1.1`)** | Always-on `1m–24h` OTP-protected global HTTPS links when PC is off, without trusting relay servers with `#fragment` keys. |

---

## Non-Goals (Explicitly Out of Scope)

- Windows Named Pipe SSH Agent, `apm-cli run`, NTFS `(DE,DC)` ACLs, `SendInput` / `Ctrl+Shift+Space`, CUDA / runtime-downloaded `llama-server.exe`, V1 `%APPDATA%` migration.
- Win32 `VirtualLock` page pinning *(non-Windows `memlock.rs` is a no-op; Android uses `Zeroizing<T>` + `MADV_DONTDUMP`, zRAM applies)*.
- **`Glance` `pinned_totp` Home Widget** *(permanently excluded: persisted OS `RemoteViews` + Doze stale codes)*.
- Cloud accounts, telemetry, Firebase, Sentry, Play Services hard dependencies, multi-pass flash overwrite claims, offline forensic claims for `decoy.db`.

---

## `v1.0` Functional Requirements (`M0–M4` / `Phases 0–4`)

### 1. Auth, Biometrics, Dual-Epoch Rotation & Recovery
- **`FR-01` Vault Create, Unlock & Dual-Epoch Rotation:** Default mobile-created vaults use **`Argon2id 32–48 MiB` (+ higher `t_cost`)** so future **iOS AutoFill extensions (~50–100 MB Jetsam cap)** stay compatible! Split:
  - **`QuickRewrap` (`pwd_wrap_epoch++`):** Changes unlock password only; preserves offline Phone edits under same `VaultDEK`; explicitly warns stolen old DB/`.pqbak` is *not* revoked!
  - **`FullKeyRotation` (`dek_epoch++`):** Rotates `VaultDEK` + PQ keys, re-seals `security_audit_log` + `.audit_anchor.json` + `login_2fa_state.totp_secret_enc`, revokes/re-prompts `login_2fa_recovery_codes` + Shamir `recovery_slot_v1` + `hardware_unlock_slots` + `StrongBox`, emits old-key-signed **`KeyRotationCert`**, and guides offline Phone users to merge/export edits before switching!
- **`FR-02` Biometrics (`BIOMETRIC_STRONG` Class 3):** Kotlin creates **32B CSPRNG `raw_hw_secret`**, seals in `StrongBox`/`TEE` (`AUTH_BIOMETRIC_STRONG`, `setInvalidatedByBiometricEnrollment(true)`, `setUnlockedDeviceRequired(true)`, AAD=`profile_id`), catches `KeyPermanentlyInvalidatedException` before `Cipher.init()` + `deleteEntry()`, shows visible TEE-fallback badge.
- **`FR-03` Synced Login 2FA, Shamir & Emergency Recovery Codes:**
  - `login_2fa_state` syncs `totp_enabled`, `totp_username`, `totp_secret_enc`, `totp_epoch` (**user confirm + sealed `TWOFA_DISABLED_BY_SYNC` warning if sync tries to flip `1 -> 0`!**). Step-2 cooldown lives in **non-synced `local_auth_throttle`** (never reset by old snapshots!).
  - **Shamir Recovery Kit (`2 <= M <= N <= 16`):** Requires **`master_password`** re-auth to generate/revoke; TOTP-bypass unlock makes password reset **optional**; **hard `PrintManager` cloud-spooler leak warning** before printing + temp PDF wipe!
  - **Emergency 2FA Recovery Codes:** 10 Crockford Base32 (`XXXX-XXXX-XXXX`, 60b entropy), `HMAC-SHA3-256(HKDF(VaultDEK, batch_id, ...))`, strict monotonic `used_at_unix` & `batch_epoch` latches, Step-2 TOTP bypass **only** (invalidated/re-prompted on `FullKeyRotation`!).
- **`FR-04` Duress & Multi-Profile:** Duress timing flatten, decoy Login TOTP mimic, `duress_status() == false`, uniform errors, DB-scoped metadata, **`list_profiles()` hides sibling profiles in duress**, separate `decoy.db` pepper or explicit re-wrap policy. Multi-profile `delete_profile` requires **`master_password`** re-auth!
- **`FR-05` Lifecycle-Safe Auto-Lock:** **`ProcessLifecycleOwner` + `SuppressAutoLockGuard`** (2-min safety timeout around CameraX, SAF, Print, Share, Biometrics — NOT bare Activity `onStop`!) + `ACTION_SCREEN_OFF` / `isDeviceLocked()`.

### 2. Core Vault CRUD (Sync-Safe AAD v4)
- **`FR-06` Vault CRUD:** Blind-index search, `Vec<u8>`/`ByteArray` reveal, partial unique blind indexes (`WHERE deleted_at_hlc IS NULL`), canonical immutable `sync_uuid`:
  - **Passwords** (metadata info, attach/update/remove Site TOTP — supporting standalone TOTP entries without non-empty password error!, history list/reveal/restore, repair, custom fields)
  - **Payment Cards** (Luhn, masked PAN, expiry, CVV, PIN)
  - **Identities & Wi-Fi** (Gov IDs, addresses, `WIFI:T:WPA;...` QR)
  - **Secure Notes**
  - **Website Backup Codes** (full CRUD, `initial_codes` / additive `backup_platforms`, `password_sync_uuid` FK, row-bound AAD v4!)
  - **Custom Key-Value Fields** (stable `sync_uuid` upsert — text, hidden secret, live TOTP, date)
- **`FR-07` Site TOTP & Pure-Rust QR:** RFC 6238 countdown ring (`ACCESSIBILITY_LIVE_REGION_NONE` for TalkBack!), CameraX + `rxing`/`rqrr` (`row_stride` + `rotation_degrees` + inverted dark-QR retry!).
- **`FR-08` Generator & Scorer:** CSPRNG password/passphrase + live `score_password` (also usable locked via Generator Tile).

### 3. Chrome 135+ Autofill & Security Hub
- **`FR-09` Autofill + Chrome 135+ Dual-Config:** Guided 2-step setup (*System Preferred Service* + *Chrome → Autofill services → "Autofill using another service"* + restart Chrome). **`CredentialProviderService` serves `PasswordCredential` only in `v1.0`** (Passkeys `v1.2`). `InlinePresentation` null fallback + IME privacy toggle.
- **`FR-10` Password Suggestion & Multi-Step Save:** Translucent trampoline (`1 MB` Binder safe), `FLAG_DELAY_SAVE` / `FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE`, manual fallback, grace window before post-fill lock, minimal-decrypt `autofill_reveal_login`.
- **`FR-11` Trusted Browser Cert Allowlist & Anti-Phishing:** `webDomain` trusted **ONLY** for pinned browser package + SHA-256 cert fingerprint; native apps match strictly by `packageName`. Mozilla `psl` homograph check; zero live `assetlinks.json` fetches in Offline Mode.
- **`FR-12` TOTP Auto-Copy:** `EXTRA_IS_SENSITIVE` (API 33+ + API 29–32 clipboard-history warning).
- **`FR-13` Health & HIBP (`err.without_url()`!):** Existing `Add-Padding: true` kept; **log calls use `err.without_url()`** so 5-hex SHA-1 prefix never leaks; `User-Agent: NullKey-Mobile/1.0`; bucketed `bytes_rx`.
- **`FR-14` Audit, Strict Offline & Re-Auth Guards:** Hash-chained audit log + sealed `acknowledge_audit_alerts`; `OutboundNetGuard` (`master_password` required to disable Strict Offline Mode or increase auto-lock timer!); metadata-only `network_activity_log`.
- **`FR-15` Window, Accessibility, OEM & Survivability:**
  - `FLAG_SECURE` on **every Activity + Dialog/BottomSheet/PopupWindow** (`master_password` + audit to disable!), `setRecentsScreenshotEnabled(false)` (33+), `ScreenCaptureCallback` (34+) / `ScreenRecordingCallback` (35+).
  - **TalkBack-safe secrets:** `password()` semantics, opt-in digit readout with speaker warning, reduced-motion respect (`ANIMATOR_DURATION_SCALE == 0`).
  - **Predictive Back confirm guards** during Shamir/Recovery Code reveal & non-interruptible DB commits (`FullKeyRotation`, P2P commit).
  - **Android 15/16 readiness:** `Private Space` isolation note; **`Advanced Protection Mode`** detection/warning (blocks sideloading & USB data while locked!).
  - **OEM battery-killer guidance** (Samsung OneUI, Xiaomi HyperOS, Oppo/OnePlus) + **GitHub ↔ F-Droid signing-key mismatch warning** (APK Signature Scheme v3 lineage from day one!).
- **`FR-16` Tiles & Shortcuts:** `Lock NullKey` tile (zero lock-screen leak + `ClipboardShield.clearNow()`) & locked-safe stateless `Password Generator` tile (`startActivityAndCollapse(PendingIntent)` API 34+!); 4 static non-exported shortcuts (`Lock Now` via zero-UI `excludeFromRecents="true"` `taskAffinity=""` trampoline!).

### 4. `v1.0` Zero-Cloud Sync & `targetSdk = 36` UX
- **`FR-17` Option 1 — Hardened LAN P2P (`mode: "pair" | "sync"`):** `mac_init`-authenticated `ClientHello` (stops CPU DoS!), AEAD-hidden `signing_vks`/`device_id`/`phone_sig`, ephemeral `ML-KEM-1024 + X25519`, 3 HKDF keys + directional `k_confirm_p2d`/`k_confirm_d2p`, `SYNC_COMMIT_END`, private-CIDR IP-literals only (`no DNS`, `<= 8`), **`bootstrap_profile_from_lan_qr`** (locked fresh Phone + `pepper.key` transfer/re-wrap!), `revoke_paired_device` (`master_password` re-auth!), `cancel_active_sync()`, clock-skew hint for `qr.exp`.
- **`FR-18` One-Way `.pqbak` Import/Export:** Cold `restore_profile_from_pqbak` vs unlocked `import_pqbak_file`, bounded `zstd` decompression, explicit `pepper.key` + Google Drive `PQBAK_AAD` note, bucket-padded sizes.
- **`FR-19` Material 3 Expressive (`1.5.0` Stable):** Monet + NullKey Emerald, Dark/Light/System, floating 4-tab pill bar, forced edge-to-edge, forced Predictive Back, `WindowSizeClass` tablets/foldables.

---

## Post-MVP Roadmap (`Phase 5 / v1.1` → `Phase 6 / v1.2+`)

- **`PM-01` (`Phase 5A / v1.1`) Quantum Safe Mobile (`.nksafe`):** `SafeStorage` trait, App-Private + SAF read/stream, `openProxyFileDescriptor` + LRU cache (or PDFium), Media3 1–2 chunk `Zeroizing` ring cache + `<= 24 MiB` + `surfaceView.setSecure(true)`, Coil 3 `allowHardware(false)`, fail-closed rollback + synced 32B `BLOB` `qsafe_anchors`, `header_pwd_aad_v3`, Rust-enforced `no_copy`, Trash/OTG warnings.
- **`PM-02` (`Phase 5B / v1.1`) Global Secure Share Relay (`crates/apm-share-relay`):** Rate-limit/PoW/`503` cap, per-`(IP, share_id)` lockout, `GET /status/{share_id}`, `created_at + 24h` extend cap, **instant HKDF + Web Worker**, `history.replaceState` hash strip, `EXTRA_IS_SENSITIVE` on copied links, VaultDEK-encrypted `admin_token`.
- **`PM-03` (`Phase 5C / v1.1`) Syncthing Write-Once Sync:** `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` (`.tmp` in `.stignore`, bucket-padded, sequential `<= 64 MiB` streaming, zero SAF overwrite!).
- **`PM-04` (`Phase 5D / v1.1`) Deferred Utilities:** `import_existing_profile` (dual SAF DB + `pepper.key`), `create_local_backup`, offline Note Polisher/Analyzer/Audit, DB-scoped Crash Report viewer, Signed Update Verifier (`version_code` rollback check; omitted in `-Pfdroid`), optional zero-secret `Glance` widget (`search_only`/`quick_actions`), `armeabi-v7a` if demanded.
- **`PM-05` (`Phase 6 / v1.2+`):** File Locker, `CXF`/`CXP`, Passkeys (`TYPE_PUBLIC_KEY_CREDENTIAL` w/ browser allowlist), USB-C/NFC FIDO2 Unlock, optional PAKE/mDNS fallback, experimental `apm-gateway`/tiny NDK `llama.cpp`/Touch Guard, **iOS Swift 6 + SwiftUI** (`32–48 MiB` Argon2id + Secure Enclave + `NSFileCoordinator`).

---

## Success Metrics & Non-Functional Requirements

| Metric | Target |
| --- | --- |
| Plaintext leaks (Logcat / Prefs / Backup / HIBP URL / Print temp / `RemoteViews`) | **0** (`nullkey-security-audit` 0 open P0/P1) |
| Offline sync / rotation / clock-skew matrix | **0 lost records** (`pwd_wrap_epoch` + `dek_epoch` + AAD v4!) |
| LAN P2P sync / Cold Autofill wake | **< 2.0 s** p95 / **< 150 ms** p95 (no Argon2id on binder!) |
| Autofill Matrix | **Chrome 135+, Brave, Edge, Firefox** + spoofed WebView blocked |
| Per-ABI `arm64-v8a` R8 APK *(universal ~35–60 MB)* | **< 30 MB** (`v1.0` ~16–24 MB) |
| **16 KB Page-Size Verification** | **100%** `llvm-objdump -p` `align 2**14` **AND** Android 15/16 16 KB emulator runtime test (`getconf PAGE_SIZE == 16384`) + `nm -D` check |
| SDKs / ABIs / Flavors | `minSdk 29`, `compileSdk 36`, `targetSdk 36`, `arm64-v8a` + `x86_64`, `github` + `-Pfdroid` (APK Sig v3 lineage) |
