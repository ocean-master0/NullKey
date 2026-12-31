# 02 — User Stories & Acceptance Criteria (`NullKey Mobile v2.1`)

**Traceability Rule:** Every story maps to FR IDs (`01`), schema (`05`), APIs (`06`), and test cases (`12`). Every AC uses testable **Given / When / Then** format and carries a unique **`AC-XX.Y`** ID.

---

## Epic 1 — Onboarding, Unlock, Biometrics & Recovery (`v1.0`)

### US-01: Create a New Mobile Vault (`FR-01`)
As a **new Android user (P2)**, I want to create a local post-quantum vault with a strong Master Password, so that my credentials stay encrypted exclusively on my phone.
- **AC-01.1 (Happy):** Given no vault exists on device, when I accept the *"Zero backdoor — forgotten Master Password cannot be reset"* notice and enter a valid Master Password (`>= 8` chars, policy `config.rs:30`; warns `< 12`), then Rust creates `passwords.db` (`user_version = 3`) + `local_state.db` + 32B `pepper.key` with pinned `Argon2id (m=32_768 KiB, t=5, p=2)` and opens Vault Home (`Unlocked { is_duress: false }`).
- **AC-01.2 (Edge — Weak / Mismatch / RAM Ceiling):** Given passwords don't match, fail policy, or Desktop KDF `m_cost > 262_144 KiB`, then creation/unlock is blocked (`KdfMemoryTooHigh` for `>256 MiB`, warning banner for `>64 MiB`) with zero corrupt DB files.
- **AC-01.3 (Security):** Given creation finishes or throws, when inspecting Logcat / `SharedPreferences` / Android Auto Backup (`adb backup` dry-run), then zero plaintext password or `pepper.key` bytes appear and `ByteArray.fill(0)` runs in `finally {}`.

### US-02: Bootstrap Fresh Phone From Desktop QR (`FR-20`)
As a **NullKey Desktop Owner (P1)**, I want to scan one QR code on my PC to pull my entire encrypted vault (including `pepper.key`) onto my fresh phone, so that both devices share the exact same data without cloud storage.
- **AC-02.1 (Happy — Staged Bootstrap):** Given Desktop opens *"Sync with Phone"* (`mode="pair"`) and Phone has no matching profile, when I scan the QR, then Phone stages DB + `pepper.key` under `.bootstrap_staging/<tmp_uuid>/`, verifies `SHA3-256` `qr.fp`, `mac_init`, `SYNC_COMMIT_END`, `integrity_check`, `user_version == 3`, and never transfers `decoy.db`. Only after confirmation/unlock is the profile committed to `profiles.json`.
- **AC-02.2 (Edge — Wrong Clock / Expired QR):** Given `qr.exp` has passed due to skewed Phone clock while Desktop socket is still open (or closed), when I scan, then Phone shows a clear *"QR expired or phone clock skewed"* hint without corrupting local state.
- **AC-02.3 (Security — Bad `mac_init` / Public IP / Link-Local):** Given a tampered QR containing `8.8.8.8`, `127.0.0.1`, `169.254.169.254`, `fe80::1`, or a DNS hostname, when scanned, then Phone rejects it immediately before opening any socket.

### US-03: Enable & Use Class 3 Biometric Quick Unlock (`FR-03`)
As a **daily mobile user (P1/P2)**, I want to unlock NullKey with my fingerprint or Class 3 face unlock without typing my Master Password every time, while staying protected if someone adds a new fingerprint.
- **AC-03.1 (Happy):** Given I re-enter my Master Password, when I enable Biometrics, then Kotlin creates a 32B CSPRNG `raw_hw_secret`, seals it in `StrongBox` (or `TEE` with visible fallback badge) with `AUTH_BIOMETRIC_STRONG` + `setInvalidatedByBiometricEnrollment(true)` + `AAD = profile_id`, and Rust wraps vault keys in `hardware_unlock_slots`. Subsequent unlocks open Vault Home in one tap.
- **AC-03.2 (Edge — New Fingerprint Enrolled / OEM Bug):** Given a new fingerprint is enrolled in Android Settings, when I trigger biometric unlock, then `KeyPermanentlyInvalidatedException` is caught *before* `Cipher.init()`, the stale Keystore alias is deleted (`deleteEntry()`), no crash loop occurs, and the app prompts for Master Password.
- **AC-03.3 (Security):** Given I inspect `unlock_with_biometric_secret`, then zero `VaultDEK` or PQ secret key bytes cross JNI — only the 32B `raw_hw_secret`.

### US-04: Dual-Mode Master Password Rotation (`FR-02`)
As a **security-conscious owner (P1)**, I want to choose between a quick password change (`QuickRewrap`) and a full cryptographic key rotation (`FullKeyRotation`), so that I understand whether stolen old backups are revoked and never strand offline phone edits.
- **AC-04.1 (Happy — `QuickRewrap`):** Given I change my password with `QuickRewrap`, when complete, then `pwd_wrap_epoch` increments, an explicit banner states *"Old stolen DB/.pqbak files are NOT revoked"*, `StrongBox` blob invalidates, and unsynced offline edits on my second device merge cleanly under the unchanged `VaultDEK`.
- **AC-04.2 (Happy — `FullKeyRotation`):** Given I run `FullKeyRotation`, when complete, then `dek_epoch` increments, `KeyRotationCert` is signed by the *old* `signing_keypair`, `security_audit_log` + `.audit_anchor.json` + `login_2fa_state.totp_secret_enc` are re-sealed (zero false tamper alert!), `hardware_unlock_slots` + `StrongBox` + `recovery_slot_v1` + `login_2fa_recovery_codes` are revoked, and the UI prompts me to regenerate Shamir & Recovery Codes.
- **AC-04.3 (Edge — Offline Phone With Unsynced Edits):** Given Phone holds unsynced edits under `old_dek_epoch` when Desktop performed `FullKeyRotation`, when Phone connects, then Phone verifies `KeyRotationCert` and prompts *"Export/merge local edits before switching to new key epoch"* instead of silently discarding edits.

### US-05: Synced Login 2FA TOTP & Downgrade Protection (`FR-04`)
As a **vault owner (P1)**, I want Login TOTP 2FA synced between Desktop and Phone without allowing a stale peer to silently disable 2FA or reset brute-force lockouts.
- **AC-05.1 (Happy):** Given I enable Login 2FA on Phone (`twofa_begin_enroll` → `twofa_verify_enable`), when I sync with Desktop, then `login_2fa_state` syncs and Desktop prompts for the 6-digit code on next unlock.
- **AC-05.2 (Edge — Cancel Mid-Enroll):** Given I tap Predictive Back during `twofa_begin_enroll` before verifying, then `twofa_cancel_enroll` clears the pending secret from RAM immediately.
- **AC-05.3 (Security — Sync Downgrade & Throttle Reset):** Given a peer sends `totp_enabled = 0` while local is `1`, when merging, then the app requires explicit **local user confirmation** and logs sealed `TWOFA_DISABLED_BY_SYNC`. Replaying an old snapshot never resets `local_auth_throttle.failed_step2_attempts` or `step2_cooldown_until_unix`.

### US-06: Single-Use Emergency 2FA Recovery Codes (`FR-06`)
As a **user who lost my TOTP phone (P1/P2)**, I want 10 one-time emergency codes that bypass Step-2 TOTP (never Master Password) and cannot be replayed across devices.
- **AC-06.1 (Happy):** Given I enter my Master Password and generate 10 codes, when generated, then 10 `XXXX-XXXX-XXXX` Crockford Base32 codes display **once** under `FLAG_SECURE`, stored strictly as `HMAC-SHA3-256(HKDF(VaultDEK, batch_id, ...))`. Entering a valid code (lowercase/missing hyphens normalized) unlocks Step-2 TOTP, marks `used_at_unix`, logs an audit event, and displays remaining count.
- **AC-06.2 (Edge — Replay Across Offline Devices):** Given code `#3` is used on Phone offline and synced with an older Desktop snapshot where `#3` is unused, when merged, then `min_non_null(used_at_unix)` keeps `#3` permanently spent and rejects replay.
- **AC-06.3 (Security — Old Batch / Wrong Step):** Given batch `1` is superseded by batch `2` (`recovery_batch_epoch = 2`), entering a batch-1 code fails permanently; entering a valid code at Step 1 (Master Password) is rejected.

### US-07: Shamir Recovery Kit & Safe Print Warning (`FR-05`)
As a **user preparing disaster recovery (P1)**, I want to generate an M-of-N (`2 <= M <= N <= 16`) Shamir Kit and recover my vault without being forced to overwrite my Master Password if I only lost my TOTP phone.
- **AC-07.1 (Happy):** Given I re-enter my Master Password, when I generate a `2-of-3` kit, then 3 shares render inside `FLAG_SECURE` with a **Predictive Back confirm guard** preventing accidental dismissal. Tapping *"Print PDF"* first shows a hard warning about Cloud Print / Mopria / OEM spoolers leaking plaintext shares; temp PDF is deleted immediately after printing.
- **AC-07.2 (Happy — Multi-Share QR & Optional Reset):** Given I scan `M` shares via progressive QR scanner (`"Share 1 of M ✓"`, rejecting duplicates/mismatched `set_id`, manual paste fallback) and leave `optional_new_pw = None`, when unlocked, then I bypass lost TOTP without altering my existing Master Password.
- **AC-07.3 (Security):** Given I am inside duress or pending-2FA state, calling `recovery_generate_kit` is rejected.

### US-08: Duress Password & Plausible Deniability (`FR-07`)
As a **user under coercion (P2)**, I want a secondary duress password that opens a realistic decoy vault with identical login timing and no obvious giveaways.
- **AC-08.1 (Happy):** Given Duress is configured, when I enter the duress password, then `decoy.db` opens transparently with `is_duress = true`, `duress_status()` returns `false`, `list_profiles()` hides sibling profiles, and Autofill serves only decoy items.
- **AC-08.2 (Security — Timing & TOTP Mimic):** Given Duress is *not* configured, unlock still executes a dummy 2nd Argon2id verify (matching 2× duration); if real vault requires Login TOTP, duress unlock mimics the Step-2 prompt.

### US-09: Multi-Profile Switching & Lifecycle-Safe Auto-Lock (`FR-08`, `FR-09`)
As a **user separating Personal & Work vaults (P1)**, I want to switch/delete profiles safely and never get locked out mid-QR-scan or mid-file-picker.
- **AC-09.1 (Happy):** Given I switch from `Personal` to `Work`, then `session_epoch` increments, old keys zeroize, stale `AutofillService` / sync threads get `StaleSession` and abort cleanly. Deleting a profile requires `master_password` + exact profile name confirmation.
- **AC-09.2 (Edge — System Intent Open):** Given Auto-Lock is set to `Immediate`, when NullKey launches CameraX permission dialog, SAF picker, `PrintManager`, or Share sheet, then `SuppressAutoLockGuard` prevents premature locking (capped at 2 min safety timeout), while `ACTION_SCREEN_OFF` still locks immediately.

---

## Epic 2 — Core Vault CRUD, Site TOTP & Health (`v1.0`)

### US-10: Manage Passwords, History, Repair & Standalone TOTP (`FR-10`, `FR-11`)
As a **vault user (P1/P2)**, I want full password CRUD, 1-tap history restore, corrupt-entry repair, and standalone Site TOTP entries without needing dummy passwords.
- **AC-10.1 (Happy):** Given I save a login, search via blind index, view metadata (`get_password_info` without secret decrypt), rotate its password, and tap *"Restore History"*, then the old password becomes active again and the previous one stays preserved in `password_history`.
- **AC-10.2 (Happy — Standalone TOTP):** Given I scan an `otpauth://` QR (`add_totp_from_uri`) for a site with no saved password, then it saves cleanly into `passwords` without triggering an empty-password validation error, and displays a live ticking countdown ring (`ACCESSIBILITY_LIVE_REGION_NONE` for TalkBack).
- **AC-10.3 (Edge — Tombstone Re-Create):** Given I delete `github.com` (soft tombstone) and later create a brand-new `github.com` login, then partial unique index `WHERE deleted_at_hlc IS NULL` allows clean re-creation without `UNIQUE constraint failed`.
- **AC-10.4 (Edge — Dark/Rotated/Padded QR):** Given a Pixel/Samsung CameraX Y-plane with `rowStride > width`, `rotationDegrees = 90`, or white-on-black OLED QR, then `decode_qr_luma` succeeds via stride handling, rotation, and `255 - y` inverted retry.

### US-11: Cards, Identities, Wi-Fi QR, Secure Notes, Backup Codes & Custom Fields (`FR-10`)
As a **vault user (P1/P2)**, I want all Desktop record types on my phone with exact AAD v4 compatibility.
- **AC-11.1 (Happy — Card / Identity / Wi-Fi QR):** Given I enter an invalid Luhn card number, an inline warning shows; saving a Wi-Fi identity lets me display a scannable `WIFI:T:WPA;...` QR code under `FLAG_SECURE`.
- **AC-11.2 (Happy — Backup Codes):** Given I create a platform with `initial_codes` (non-empty), toggle code #1 as used, and sync with Desktop, then `is_used` matches identically and AAD v4 row-binding decrypts cleanly.
- **AC-11.3 (Happy — Custom Fields):** Given I edit an existing login's note without touching its custom fields, then existing `entry_custom_fields.sync_uuid` rows remain untouched (NO delete-and-reinsert!), and any `totp` custom field serves live 6-digit codes.

### US-12: Password Generator & HIBP k-Anonymity Breach Check (`FR-12`, `FR-13`)
As a **security-conscious user (P2)**, I want to generate strong passwords (even while locked) and check leaks safely without exposing my password or 5-hex SHA-1 prefix.
- **AC-12.1 (Happy):** Given the vault is locked, when I open the Generator Tile, then `generate_password` produces CSPRNG output + live `score_password` meter with zero SQLite reads and copies via `EXTRA_IS_SENSITIVE`.
- **AC-12.2 (Happy — Pre-Save & Entry Breach Check):** Given Strict Offline Mode is OFF, when I tap *"Check Leaks"* (`check_breach_for_entry` or `check_breach_for_candidate`), then only the 5-hex prefix + `Add-Padding: true` is sent, and `network_activity_log` records bucketed `bytes_rx` only.
- **AC-12.3 (Security — Error Logging & Offline):** Given HIBP fails with HTTP/DNS error, then `err.without_url()` ensures zero 5-hex prefix appears in logs. Given Strict Offline Mode is ON, `OfflineModeBlocked` returns immediately with 0 outbound packets.

---

## Epic 3 — System Autofill (`Chrome 135+`), Shields & Shortcuts (`v1.0`)

### US-13: Chrome 135+ Dual-Config Autofill & Browser Allowlist (`FR-14`, `FR-16`)
As a **mobile browser user (P1/P2)**, I want NullKey to autofill reliably in Chrome 135+, Brave, Edge, and Firefox while blocking malicious apps pretending to be websites.
- **AC-13.1 (Onboarding):** Given I tap *"Enable Autofill"*, then a 2-step guide walks me through (1) Android Preferred Service **and** (2) Chrome's *"Autofill using another service"* + restart Chrome.
- **AC-13.2 (Happy — Inline & Fallback):** Given the vault is unlocked and a verified browser focuses `github.com`, then inline chips render (or dropdown when `InlineSuggestionsRequest == null` or IME privacy toggle disables inline). Filling calls `autofill_reveal_login` in `< 150 ms` p95 (zero Argon2id on binder!) and copies live TOTP if attached.
- **AC-13.3 (Security — WebView Spoofing):** Given an unknown Android app embeds a WebView asserting `webDomain = "github.com"`, when `onFillRequest` fires, then `BrowserCertAllowlist` sees an untrusted signing cert, ignores `webDomain`, and returns **zero** GitHub credentials.
- **AC-13.4 (Security — Locked & Offline):** Given the vault is locked, then only `"Unlock NullKey"` shows (zero usernames/counts); zero live `assetlinks.json` requests fire in Strict Offline Mode.

### US-14: Signup Password Suggestion & Multi-Step Save (`FR-15`)
As a **user creating accounts on my phone (P1)**, I want NullKey to suggest strong passwords during signup and capture multi-step logins reliably.
- **AC-14.1 (Happy):** Given a verified browser focuses `NewPassword`, when I tap *"Suggest strong password"*, then a translucent trampoline `Activity` (`1 MB` Binder safe) fills both password fields and triggers `FLAG_DELAY_SAVE` / `onSaveRequest` (preserving old password in history on password update), protected by a post-fill lock grace window.
- **AC-14.2 (Edge — SPA Miss):** Given an SPA login fails to trigger `onSaveRequest`, then a quick *"Add/Update manually"* action inside the app remains available.

### US-15: OS Privacy Shields, TalkBack, Re-Auth & Shortcuts (`FR-17`, `FR-18`, `FR-19`, `FR-21`)
As a **privacy-first user (P2/P4)**, I want bulletproof screenshot/clipboard/re-auth shields, safe TalkBack behavior, and fast lock/generator tiles.
- **AC-15.1 (Modal `FLAG_SECURE`):** Given `FLAG_SECURE` is ON, when opening any Activity, `ModalBottomSheet`, `Dialog`, or `PopupWindow`, then screenshots/screen-recordings/recents thumbnails stay black (`setRecentsScreenshotEnabled(false)`). Disabling `FLAG_SECURE`, disabling Strict Offline Mode, or increasing Auto-Lock timer requires `master_password` + logs a sealed audit event.
- **AC-15.2 (Clipboard API 29–32 vs 33+):** On API 33+, `EXTRA_IS_SENSITIVE` hides copied secrets; on API 29–32, Settings displays an honest plaintext-clipboard-history warning.
- **AC-15.3 (Tiles & Shortcuts):** Tapping `GeneratorTile` on API 34+ uses `startActivityAndCollapse(PendingIntent)` (`FLAG_IMMUTABLE`) and never crashes; tapping *Lock Now* shortcut locks + calls `ClipboardShield.clearNow()` via zero-UI trampoline (`excludeFromRecents="true"`, `taskAffinity=""`).
- **AC-15.4 (TalkBack & Form Factors):** With TalkBack ON, TOTP rings do not spam announcements, secret fields use `password()` semantics (opt-in digit readout warns about speaker!), and rotating/unfolding on Android 16 (`targetSdk 36`) preserves unlocked session state cleanly.

---

## Epic 4 — Zero-Cloud Sync & Survivability (`v1.0`)

### US-16: Repeat LAN P2P Sync & Revoked Device Blocking (`FR-20`)
As a **Desktop Owner (P1)**, I want fast (~1 s) mutually authenticated LAN sync with zero identity leak to Wi-Fi sniffers and instant revocation if a phone is lost.
- **AC-16.1 (Happy):** Given Phone is already paired, when I sync via QR (`mode="sync"`) or QR-less `sync_lan_p2p_paired`, then `signing_vks`/`device_id`/`phone_sig` travel strictly inside AEAD, `SYNC_COMMIT_END` verifies completion, offline edits from both devices merge with **0 lost records**, and conflicting passwords are saved with `is_conflict_archive = 1` (never evicted by `MAX_PASSWORD_HISTORY = 5`).
- **AC-16.2 (Security — DoS & Revoke):** Given a LAN flood sends bogus `ClientHello` packets, Desktop rejects `mac_init` before running `ML-KEM-1024`/`ML-DSA-65`. Given Phone is revoked (`revoked = 1`), sync aborts immediately.
- **AC-16.3 (Edge — Clock Skew):** Given Phone's clock is jumped 4 years forward, Desktop clamps/rejects `wall_ms > local_now + 24h` and prompts clock correction.

### US-17: One-Way `.pqbak` Export/Import & APK Upgrade Warnings (`FR-20`, `FR-21`)
As a **user switching phones or flavors (P1/P2)**, I want manual `.pqbak` backup/restore and clear warnings before an incompatible APK change wipes my data.
- **AC-17.1 (Happy):** Given I export `.pqbak` (`master_password` re-auth, bucket-padded) and `pepper.key` via `SCR-26`, when cold-restoring on another phone with `master_password` + `pepper.key` (and `allow_gdrive_archive = false` rejects GDrive-AAD `.pqbak` while `true` imports read-only), then bounded `zstd` (`64 MiB` compressed / `256 MiB` decompressed) extracts safely and `local_state.db` preserves local throttle/revoked devices!
- **AC-17.2 (Edge — Backup Reminder, Signing Key & Desktop Gate):** With zero backups/pairs, a non-blocking banner reminds the user (`allowBackup="false"`). Docs/Settings clearly warn that switching **GitHub ↔ F-Droid** APKs requires exporting `.pqbak` + `pepper.key` first, and Desktop **`v2.3.4+`** refuses `v3` DBs cleanly on older builds.

### US-21: Trash (30-Day Restore), Conflict Review & `pepper.key` Export (`FR-10`, `FR-18`)
As a **vault user (P1/P2)**, I want a 30-day Trash safety net, a clear Conflict Resolution screen, and an explicit `pepper.key` export sheet so I never permanently lose data.
- **AC-21.1 (Trash):** Deleting an item sets `trashed_at_hlc` (hidden from Search/Autofill/TOTP, restorable for 30 days via *Recently Deleted*); expiry converts cleanly to tombstone (`deleted_at_hlc`).
- **AC-21.2 (Conflict Review):** `is_conflict_archive = 1` passwords and `(Conflict <id>)` siblings appear in `SCR-27` allowing diff, promote, or dismiss.
- **AC-21.3 (`pepper.key` Sheet):** `SCR-26` requires `master_password`, exports `pepper.key` under `FLAG_SECURE`, logs sealed `PEPPER_EXPORTED`, and warns DB + `pepper.key` enables offline cracking.

---

### US-22: Autofill Exclusions, LAN IP Logins, TOTP Drift & Auto-Re-Mask (`FR-10`, `FR-11`, `FR-14`, `FR-17`)
As a **daily power user (P1/P4)**, I want autofill exclusions, router/LAN logins, TOTP clock-drift protection, and automatic secret re-masking.
- **AC-22.1 (Autofill Exclusions & LAN IP):** Excluded packages/domains never trigger autofill; `192.168.1.1`, `127.0.0.1:8080`, and `nas.local` match via exact-host/IP(+port) fallback (non-blocking LAN HTTP badge).
- **AC-22.2 (TOTP Drift & Copy-Next):** `|delta| > 15s` vs Desktop shows a clock-drift banner + manual offset (`-300s..+300s`); `< 3s` remaining offers *"Copy next code"*.
- **AC-22.3 (Re-Mask & Clipboard Timer):** Revealed secrets auto-re-mask after `30s`; copied passwords clear after configurable timer (`30s` default / `60s` TOTP / Never) with countdown snackbar.

## Epic 5 — `Phase 5 (v1.1)` Stories (Quantum Safe, Share Relay, Syncthing)

### US-18: Stream Quantum Safe `.nksafe` Safely Without Temp Disk (`PM-01`)
As a **Desktop Owner with an encrypted USB-C drive (P1)**, I want to unlock and stream videos/PDFs/images without writing plaintext to flash, with fail-closed anti-rollback protection.
- **AC-18.1 (Happy):** Given I open a `.nksafe` on App-Private storage or USB-C OTG (`SafeStorage` trait), when I seek a 4K video (`Media3` ring cache `<= 24 MiB`, `surfaceView.setSecure(true)`) or read a PDF (`openProxyFileDescriptor` + LRU / PDFium — never `createPipe()`!), then zero plaintext temp files touch disk and `MediaSession` hides filenames.
- **AC-18.2 (Security — Rollback & `no_copy`):** Given an attacker substitutes an older `manifest.nkidx`, then unlock **fails closed** against synced 32B `BLOB` `qsafe_anchors`. When `no_copy = true`, Rust rejects `qsafe_export_entries` & copy. Unplugging USB-C immediately locks and zeros `SMK`.

### US-19: Create Global Zero-Knowledge Share Link From Mobile (`PM-02`)
As a **frequent sharer (P3)**, I want global `1m–24h` OTP-protected share links even when my PC is off, without leaking `#fragment` keys into browser history or relay logs.
- **AC-19.1 (Happy):** Given I create a link (`1h`, 1 view), then `#<key>` never leaves client devices; recipient decrypts instantly via **HKDF** inside a **Web Worker**, `history.replaceState` strips `#<key>` immediately, `GET /status/:id` polls uniformly, and I can Extend (`<= created_at + 24h`), Rotate OTP, Revoke, Revoke All, or Clear History.
- **AC-19.2 (Security — Relay Abuse):** Flooding `POST /v1/shares` hits rate-limit/PoW/`503` global cap; 5 bad OTP attempts lock out only the attacker `(IP, share_id)` without blocking the real recipient.

### US-20: Automatic Background Sync via Write-Once Syncthing (`PM-03`)
As a **privacy user (P1/P2)**, I want automatic background PC ↔ Phone sync via Syncthing without Android SAF overwriting or corrupting files.
- **AC-20.1 (Happy):** Given a paired SAF Syncthing folder (with `*.tmp` in `.stignore`), when changes occur, then each device writes `.tmp` and renames once to a unique **`nk_<profile_id>_<device_id>_<hlc_hex>.pqbak`**, reads peer files sequentially (`<= 64 MiB`, bounded `zstd`), merges cleanly, and deletes only its own older files beyond latest 2.
