# 01 — Product Requirements (`NullKey Mobile v2.2`)

**Status:** Final Round-3 Verified Pre-Implementation Spec (No mobile code written)  
**Target:** Android 10–16 (`minSdk 29`, `compileSdk 36`, `targetSdk 36`), `com.nullkey.vault`, iOS-ready shared Rust core  
**Source Foundation:** [`NULLKEY_MOBILE_MASTER_PLAN.md`](../NULLKEY_MOBILE_MASTER_PLAN.md) · [`prd doc.md`](../prd%20doc.md) · [`MVP_TECH_D0C.md`](../MVP_TECH_D0C.md) · [`architecture doc.md`](../architecture%20doc.md) · [`system design doc.md`](../system%20design%20doc.md)

---

## Expanded Problem & Context

NullKey Desktop (`v2.3.3`) delivers a post-quantum encrypted, zero-telemetry Windows password manager (`ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`, `XChaCha20-Poly1305`, `Argon2id`, `Shamir GF(256)`, `NKFILE2`). However, credentials, 2FA codes, Wi-Fi keys, payment cards, and identity docs are used primarily on **smartphones** across browsers (`Chrome 135+`, `Brave`, `Edge`, `Firefox`, `Samsung Internet`) and native apps.

Without a native NullKey Mobile companion, users are forced into three unacceptable compromises:
1. **Cloud Password Managers (Google/Big Tech):** Exposes credentials, sync graph, and metadata to central servers with classical-only encryption.
2. **Manual Copy/Paste or Unencrypted Notes:** Breaks daily ergonomics, encourages weak/reused passwords, exposes secrets to clipboard managers, and offers zero phishing protection.
3. **Ad-Hoc File Sync of Live SQLite Databases:** Causes SQLite WAL corruption, breaks AEAD AAD bindings across devices, and silently loses concurrent offline edits.

**Strategic Product Decision:** Build a **single-process native Android app** (`Kotlin 2.1+` + `Jetpack Compose` + `Material 3 Expressive 1.5.0 Stable`) powered by **NullKey's exact same Rust crates** via **Mozilla UniFFI `v0.33.0`**. Zero crypto is rewritten in Kotlin; zero cloud servers are required; future iOS (`Swift 6 + SwiftUI`) reuses the exact same Rust core.

---

## Detailed User Personas

| ID | Persona | Environment & Devices | Core Goals | Key Frustrations / Constraints |
| --- | --- | --- | --- | --- |
| **P1** | **NullKey Desktop Owner** *(Primary)* | Windows 11 PC (`NullKey v2.3.3+`) + Pixel 7–9 / Android 14–16 phone | Instant QR bootstrap (including `pepper.key`), zero-cloud sync that survives offline edits & password rotation, native Chrome 135+ autofill, USB-C `.nksafe` access (`v1.1`). | Refuses Google Drive / cloud vaults; fears losing data during rotation or APK updates; annoyed by autofill setup friction. |
| **P2** | **Privacy / De-Googled Android User** | GrapheneOS / CalyxOS / AOSP + RethinkDNS / NetGuard + F-Droid / Obtainium | 100% offline vault, zero Play Services dependency, auditable metadata-only network log, reproducible signed builds (`-Pfdroid`), strict OS shields. | Rejects apps with Firebase/Sentry/Play Services, silent DNS/DAL pings, or un-reproducible prebuilt C++ `.so` libs. |
| **P3** | **Frequent Sharer & Consultant** *(`v1.1`)* | Mobile-first workflow; PC often shut down | Share Wi-Fi credentials, client logins, API keys, or PDFs globally with `1m–24h` TTL, 6-digit OTP, and instant revoke — without trusting relay servers with the decryption key. | Cannot run Desktop `cloudflared` tunnel from phone; refuses plaintext share links or links stored in browser history. |
| **P4** | **Accessibility / Multi-Form-Factor User** | Android 15/16 tablet/foldable, TalkBack screen reader, reduced motion, OEM ROM (Samsung OneUI / Xiaomi HyperOS) | Seamless rotation/unfold without locking out, safe screen-reader handling that doesn't speak passwords aloud, reliable autofill despite OEM battery killers. | Countdown rings spamming TalkBack; Activity recreation wiping session; Samsung/Xiaomi killing background services silently. |

---

## Functional Requirements

> **Prioritization Legend:** **`v1.0` (MVP — Phases 0–4)** ships first. **`v1.1` (Phase 5)** and **`v1.2+` (Phase 6)** are explicitly phased, never discarded.

### A. Authentication, Biometrics, Rotation & Recovery (`v1.0`)
- **`FR-01` Vault Create & Unlock:** Create a new NullKey vault or unlock an existing Desktop-compatible vault using Master Password (`Argon2id`; `password_min_length = 8` matching Desktop `config.rs:30`, UI encourages `>= 12`). Default **mobile-created vaults pin `Argon2id (m = 32_768 KiB / 32 MiB, t = 5, p = 2)`** for future iOS AutoFill extension (`~50–100 MB` Jetsam) compatibility. Warn above `64 MiB` and refuse above `256 MiB` (`KdfMemoryTooHigh`).
- **`FR-02` Dual-Mode Master Password Rotation:**
  - **`QuickRewrap` (`pwd_wrap_epoch++`):** Re-wraps `VaultDEK` + PQ keys under new password + `pepper.key`; keeps offline Phone edits under the same `VaultDEK` valid; explicitly warns user that stolen old DB/`.pqbak` files are *not* revoked.
  - **`FullKeyRotation` (`dek_epoch++`):** Generates new `VaultDEK` + `ML-KEM-1024`/`X25519` + `ML-DSA-65`/`Ed25519`, re-encrypts rows atomically (**keeping `sync_uuid` immutable!**), recomputes all `*_blind_idx` columns, re-seals `security_audit_log` + `.{stem}.audit_anchor.json` + `settings["audit_chain_anchor"]` + `settings["audit_last_acknowledged_mac"]` + `login_2fa_state.totp_secret_enc` + `paired_devices.resync_psk_enc` (+ Desktop `vault_files`), revokes `hardware_unlock_slots` + `StrongBox` + Shamir `recovery_slot_v1` + `login_2fa_recovery_codes` (bumping `recovery_batch_epoch`!), emits old-key-signed **`KeyRotationCert`**, and guides offline Phones to merge/export local edits before switching.
- **`FR-03` Biometric Quick Unlock (`BIOMETRIC_STRONG` Class 3):** Kotlin generates a **32B CSPRNG `raw_hw_secret`**, seals it in `StrongBox`/`TEE` (`AUTH_BIOMETRIC_STRONG`, `setInvalidatedByBiometricEnrollment(true)`, `setUnlockedDeviceRequired(true)`, AAD=`profile_id`), catches `KeyPermanentlyInvalidatedException` *before* `Cipher.init()` + deletes alias, passes only `raw_hw_secret` across FFI, and displays a visible badge if hardware fell back from StrongBox to TEE. Supports optional `bypass_totp`.
- **`FR-04` Synced Vault Login 2FA (TOTP):** Full lifecycle (`status`, `begin_enroll`, `verify_enable`, `cancel_enroll`, `disable`) synced across devices via `login_2fa_state` (`totp_enabled`, `totp_username`, `totp_secret_enc`, `totp_epoch`). If sync tries to flip `totp_enabled: 1 -> 0`, require **local user confirmation** and log sealed `TWOFA_DISABLED_BY_SYNC`. Failed Step-2 attempts and cooldown live in **non-synced `local_auth_throttle`**.
- **`FR-05` Shamir Recovery Kit (`M-of-N`, `2 <= M <= N <= 16`):** Requires **`master_password` re-auth** to generate/revoke. TOTP-bypass unlock accepts `optional_new_pw` (does *not* force password reset!). Before printing via `PrintManager`, displays a hard warning about Cloud Print / Mopria / OEM spoolers leaking plaintext shares; deletes temp print PDF immediately.
- **`FR-06` Single-Use Emergency 2FA Recovery Codes:** Generates `count` (`1..=20`, default `10`) Crockford Base32 codes (`XXXX-XXXX-XXXX`, 60-bit entropy each), shown **once**. Stored strictly as `HMAC-SHA3-256(HKDF(VaultDEK, batch_id, "nullkey/2fa-recovery-v1"), norm_code)`. Bypasses **Step-2 TOTP only** (never Master Password!). Uses constant-time full-table scan and strict monotonic `used_at_unix` & `batch_epoch` latches; explicitly revoked/re-prompted on `FullKeyRotation`.
- **`FR-07` Duress Password & Plausible Deniability:** Full lifecycle (`status`, `configure`, `disable`). Always runs a **dummy 2nd Argon2id verify** when `decoy.db` is absent to flatten timing; mimics Step-2 TOTP prompt if real vault uses TOTP; returns `duress_status() == false` and uniform errors in duress; hides sibling profiles in `list_profiles()`; keeps metadata DB-scoped; uses separate decoy pepper or explicit re-wrap policy. Honest scope: *casual/coercive glance defense only, NOT offline disk forensics*.
- **`FR-08` Multi-Profile Vaults:** `list`, `create`, `switch`, `rename`, `delete` (`master_password` re-auth + confirm name!). Every async/background call verifies monotonic `session_epoch: AtomicU64`.
- **`FR-09` Lifecycle-Safe Auto-Lock:** Observes **`ProcessLifecycleOwner`** (NOT bare Activity `onStop`!) with scoped **`SuppressAutoLockGuard`** (2-min safety cap around CameraX, SAF, Print, Share, Biometrics), plus `ACTION_SCREEN_OFF` / `KeyguardManager.isDeviceLocked()` and manual Lock button.

### B. Core Vault CRUD, Site TOTP, Generator & Health (`v1.0`)
- **`FR-10` Vault Records (Shared `db.rs` `user_version = 3` + AAD v4 + 30-Day Trash):**
  - **Passwords:** List (`is_favorite` synced + `last_used_at` local-only), blind-index search, metadata-only `get_password_info`, reveal (`Vec<u8>`/`ByteArray`, **30s auto-re-mask!**), save, **30-day Trash (`trashed_at_hlc`) before tombstone GC**, attach/update/remove Site TOTP (**allowing standalone TOTP entries without non-empty password/username error AND excluding them from Health `missing` penalty!**), password history list/reveal/1-tap restore, corrupt entry repair.
  - **Payment Cards:** Masked PAN, Luhn validation, brand, expiry (`< 30d` warning in Health!), CVV, PIN, notes.
  - **Identities & Wi-Fi:** Gov IDs, passports, driver's licenses, addresses, Wi-Fi + `WIFI:T:WPA;...` shareable QR.
  - **Secure Notes:** Long-form encrypted notes + blind-index search.
  - **Website Backup Codes:** Full CRUD (`initial_codes` required on platform creation or atomic add), `password_sync_uuid` FK, row-bound AAD v4, explicit LWW `is_used`, low-remaining (`<= 2`) Health badge.
  - **Custom Key-Value Fields:** Full CRUD with stable `sync_uuid` upsert (`text`, `hidden`, `totp` live OTP, `date`, `url`).
- **`FR-11` Site TOTP Authenticator & Pure-Rust QR:** RFC 6238 (`SHA-1/256/512`, `6/8` digits, `30s`/`60s` periods), animated countdown ring (`ACCESSIBILITY_LIVE_REGION_NONE`), **clock-drift warning (`|delta| > 15s` vs Desktop) + local manual offset (`-300s..+300s`)**, **copy-next-code preview when `< 3s` remain**, CameraX + pure-Rust **`rxing`/`rqrr`** (`row_stride`, `rotation_degrees`, inverted dark-mode QR retry, `<=1280x720`, 5–10 FPS), manual Base32 entry.
- **`FR-12` Generator & Strength Scorer:** CSPRNG password (12–64 chars, strict-site safe symbols) + Diceware passphrase + live `score_password` crack-time meter. Works **even while locked** for the Generator Tile.
- **`FR-13` Vault Health & HIBP k-Anonymity:** Weak/fair/strong/reused/stale/missing score (+ expiring cards & low backup codes!); optional entry **and pre-save candidate** breach check sending only 5-char SHA-1 prefix + `Add-Padding: true` (`User-Agent: NullKey-Mobile/1.0`, **`err.without_url()` on lines `107, 118, 134`**, bucketed `bytes_rx`).

### C. System Autofill, Chrome 135+ & Security Shields (`v1.0`)
- **`FR-14` AutofillService + Chrome 135+ Onboarding:** Guided 2-step setup (*System Preferred Service* + **Chrome `Settings → Autofill services → "Autofill using another service"` + restart Chrome**). API 30+ `InlinePresentation` with null/cap fallback + **IME privacy disable toggle**. **Per-app/domain `autofill_exclusions` blocklist** + **`localhost`/LAN IP/port matching fallback** + optional `linked_packages[]` & `uri_match_mode`! `CredentialProviderService` serves **`PasswordCredential` only** in `v1.0` (`FLAG_MUTABLE | FLAG_UPDATE_CURRENT`, never `FLAG_ONE_SHOT`).
- **`FR-15` Password Suggestion & Multi-Step Save:** Translucent trampoline `Activity` (`1 MB` Binder safe — no large `CLIENT_STATE`), **multiple-accounts same-domain chooser**, `FillContext` history + `FLAG_DELAY_SAVE` / `FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE`, manual add/update fallback, grace window before post-fill lock, minimal-decrypt **`autofill_reveal_login`**.
- **`FR-16` Versioned Trusted Browser Allowlist & Anti-Phishing:** **Rust** verifies `(caller_package, caller_cert_sha256)` against versioned **`browser_allowlist.json`** (Chrome, Brave, Edge, Firefox, Samsung Internet, **Vanadium, Cromite, Vivaldi, IronFox, DuckDuckGo** + user-initiated `Ed25519`-signed out-of-band update + audited *"Trust Custom Browser"* escape hatch!); native apps match strictly on `packageName`. Mozilla `psl` eTLD+1 + IDN homograph warnings. Zero live `assetlinks.json` fetches in Strict Offline Mode.
- **`FR-17` TOTP Auto-Copy & Configurable Clipboard Shield:** `ClipDescription.EXTRA_IS_SENSITIVE` (API 33+; explicit plaintext-history warning on API 29–32), **configurable clear timer (default `30s` passwords / `60s` TOTP / Never)** + `"Copied — Clears in 30s [Clear]"` snackbar + clear-on-lock (`ClipboardShield.clearNow()`).
- **`FR-18` Window, Audit, Offline Mode & Re-Auth Guards:** `FLAG_SECURE` on **every Activity + Dialog/ModalBottomSheet/PopupWindow** (`master_password` + audit to disable!), `setRecentsScreenshotEnabled(false)` (33+), `ScreenCaptureCallback` (34+) / `ScreenRecordingCallback` (35+), `allowBackup="false"` (+ backup reminder + **explicit `export_pepper_key` Recovery Export Sheet** + GitHub ↔ F-Droid signing-key mismatch warning + **forgotten Master Password zero-backdoor acknowledgment**!), `acknowledge_audit_alerts(last_seq)` (`MAX_AUDIT_ROWS = 2_000` parity + Export Audit Log!), **`OutboundNetGuard`** Strict Offline Mode (`master_password` to disable; also required to increase auto-lock timer!), `network_activity_log` (`MAX_NET_LOG_ROWS = 1_000` / 30d + Clear/Export).
- **`FR-19` Quick Settings Tiles & App Icon Shortcuts:** `LockVaultTileService` (zero lock-screen leak) & `GeneratorTileService` (API 34+ `startActivityAndCollapse(PendingIntent)` `FLAG_IMMUTABLE`, stateless locked-safe!); 4 static non-exported `shortcuts.xml` entries (`${applicationId}` placeholder; *Lock Now* uses zero-UI `excludeFromRecents="true"` `taskAffinity=""` trampoline!).
- **`FR-20` Zero-Cloud Sync (`v1.0` — LAN P2P + 1-Way `.pqbak`):**
  - **Option 1 (LAN P2P):** `mode: "pair" | "sync" | "paired"`, **`mac_init`**-authenticated `ClientHello` (never `[0u8; 32]`!; `5s` pre-AEAD read timeout!), ephemeral `ML-KEM-1024 + X25519` (`was_contributory()`), **AEAD-hidden `signing_vks`/`device_id`/`phone_sig`**, HMAC `k_confirm_p2d`/`k_confirm_d2p`, `SYNC_COMMIT_END`, private-CIDR IP-literals only (`no DNS`, `<= 8`, no `fe80::/10`!), **staged** locked `bootstrap_profile_from_lan_qr` (**`pepper.key` transfer + `integrity_check`!**), configurable Desktop *"Accept Paired Sync"* port for `sync_lan_p2p_paired`, `cancel_active_sync()`, `revoke_paired_device` (`master_password`!), clock-skew hint, **Windows Firewall / AP-isolation troubleshooting UI**.
  - **One-way `.pqbak` Import/Export:** Cold `restore_profile_from_pqbak` (`allow_gdrive_archive` opt-in!) vs unlocked `import_pqbak_file`, **separate `zstd` caps (`64 MiB` compressed / `256 MiB` decompressed)**, bucket-padded sizes, **`export_pepper_key`** recovery sheet!
- **`FR-21` Pixel M3 Expressive UI & Platform Readiness:** `material3:1.5.0` stable, Dynamic Color + NullKey Emerald, Dark/Light/System, floating 4-tab pill bar, forced edge-to-edge, forced Predictive Back (**with confirm guards** on Shamir/Recovery reveal & DB commits!), `WindowSizeClass` foldable/tablet layouts, TalkBack-safe secrets, reduced-motion respect, OEM battery-killer guide, Android 15 `Private Space` note, Android 16 `Advanced Protection Mode` detection.

### D. Phase 5 (`v1.1`) & Phase 6 (`v1.2+`) Requirements
- **`PM-01` (`Phase 5A / v1.1`) Quantum Safe Mobile (`.nksafe`):** `SafeStorage` trait, App-Private Sandbox + SAF read/stream, `openProxyFileDescriptor` + LRU block cache (or PDFium), Media3 1–2 chunk `Zeroizing` ring cache (`<= 24 MiB`, `surfaceView.setSecure(true)`), Coil 3 `allowHardware(false)` + downsampling, fail-closed rollback + synced 32B `BLOB` `qsafe_anchors`, `header_pwd_aad_v3`, Rust-enforced `no_copy`, full registry/folder/rename/hex/eject/tamper ops.
- **`PM-02` (`Phase 5B / v1.1`) Global Secure Share Relay (`crates/apm-share-relay`):** Rate-limit/PoW/`503` global cap, per-`(IP, share_id)` lockout, `GET /status/{share_id}`, `created_at + 24h` extend cap, instant **HKDF + Web Worker**, `history.replaceState` hash strip, `EXTRA_IS_SENSITIVE` on copied links, VaultDEK-encrypted `admin_token`, full admin controls (`extend`, `regenerate_otp`, `revoke`, `revoke_all`, `clear_history`).
- **`PM-03` (`Phase 5C / v1.1`) Syncthing Immutable Write-Once Sync:** Per-device `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` (`.tmp` in `.stignore`, bucket-padded, `<= 64 MiB` sequential streaming, zero SAF overwrite!).
- **`PM-04` (`Phase 5D / v1.1`) Deferred Utilities:** `import_existing_profile` (dual SAF DB + `pepper.key`), `create_local_backup`, offline Note Polisher/Analyzer/Audit, DB-scoped Crash Report viewer, Signed Update Verifier (`version_code` rollback guard; omitted in `-Pfdroid`), optional zero-secret `Glance` widget (`search_only`/`quick_actions`), `armeabi-v7a` if demanded.
- **`PM-05` (`Phase 6 / v1.2+`):** Encrypted File Locker, **synced Tags/Folders** (symmetric Desktop + Mobile schema), **`otpauth-migration://`** Google Auth bulk import, `.pqvault`/PDF/CSV/JSON + **FIDO `CXF`/`CXP`**, **Passkeys (`TYPE_PUBLIC_KEY_CREDENTIAL`)**, USB-C/NFC FIDO2 Unlock, optional **PAKE/mDNS** fallback, experimental `apm-gateway`/tiny NDK `llama.cpp`/Touch Guard, **iOS Swift 6 + SwiftUI**.

---

## Non-Functional Requirements

| ID | Category | Requirement & Measurable Target |
| --- | --- | --- |
| **`NFR-01`** | Performance | Cold `AutofillService` wake `< 150 ms` p95 (zero Argon2id / zero `tokio` startup on binder); LAN P2P delta sync (200 items, 5 edits) `< 2.0 s` p95. |
| **`NFR-02`** | Security | `0` open P0/P1 in `nullkey-security-audit`; `0` secret leaks in Logcat/Prefs/Backup/HIBP URL/Print temp; `Vec<u8>` FFI secrets; APK Signature Scheme v3 lineage. |
| **`NFR-03`** | Offline Reliability | 100% of Vault, TOTP, Autofill, Generator, Health, QR, Tiles, and LAN P2P operate cleanly in Airplane Mode. |
| **`NFR-04`** | Footprint & ABI | Per-ABI `arm64-v8a` R8-minified APK `< 30 MB` (`v1.0` target ~16–24 MB); `100%` `.so` aligned to `2**14` **AND** verified on Android 15/16 16 KB page-size emulator. |
| **`NFR-05`** | Accessibility | WCAG AA contrast (**light-mode accent `#047857` ≥ 5.4:1 — NOT `#10B981` `2.54:1`!**), TalkBack-safe `password()` semantics, `ACCESSIBILITY_LIVE_REGION_NONE` on timers, `200%` font scaling, reduced-motion honored. |
| **`NFR-06`** | Compatibility | `minSdk 29`, `compileSdk 36`, `targetSdk 36`; exact `db.rs` `user_version = 3` parity with Desktop; Chrome 135+, Brave, Edge, Firefox E2E. |
| **`NFR-07`** | Reproducibility | Zero Play Services hard deps; `-Pfdroid` flavor builds fully offline from `cargo vendor` + vendored `rustls-platform-verifier-android:0.2.0`; `--remap-path-prefix`; archived unstripped `.so`. |
| **`NFR-08`** | UX Honesty | Explicit honest notices for API 29–32 clipboard history, `PrintManager` spooler, non-forensic Duress, zRAM/no-`mlock`, GitHub ↔ F-Droid signing mismatch, and relay metadata. |

---

## Explicit Out-of-Scope List

- Windows Named Pipe SSH Agent (`\\.\pipe\openssh-ssh-agent`), `apm-cli run`, NTFS `(DE,DC)` ACLs, `SendInput` / `Ctrl+Shift+Space`, CUDA / runtime-downloaded `llama-server.exe`, V1 `%APPDATA%` migration.
- Guaranteed Win32 `VirtualLock` page pinning / Job Objects.
- **`Glance` `pinned_totp` Home Widget** (persisted `RemoteViews` + Doze stale-code leak!).
- Cloud accounts, subscriptions, telemetry, analytics SDKs, Firebase, Sentry, Google Play Services hard dependencies.
- Multi-pass flash overwrite claims & offline disk-forensic deniability claims for `decoy.db`.
