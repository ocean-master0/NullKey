# 10 — Development Phases (`M0–M4` / `Phase 0–6`)

Each phase ends with a **hard, verifiable Exit Gate** — the next phase does not begin until every gate criterion passes cleanly.

---

## Sequencing & Dependency Graph

```mermaid
flowchart LR
    P0A["M0a: Desktop v2.3.4<br/>Upper-Bound Schema Gate"] --> P0["M0b / Phase 0<br/>Shared Rust Core v3 & AAD v4"]
    P0 --> P1["M1 / Phase 1<br/>UniFFI v0.33.0 & NDK r28+"]
    P1 --> P2A["M2a / Phase 2a<br/>UI, Vault CRUD, TOTP & Shields"]
    P2A --> P2B["M2b / Phase 2b<br/>Rotation, 2FA, Shamir, Duress & Tiles"]
    P2B --> P3["M3 / Phase 3<br/>Autofill (Chrome 135+)"]
    P0 --> P4["M4 / Phase 4<br/>LAN P2P Launch (v1.0)"]
    P3 --> P4
    P4 --> P5A["Phase 5A (v1.1)<br/>Quantum Safe .nksafe"]
    P4 --> P5B["Phase 5B (v1.1)<br/>Share Relay"]
    P4 --> P5C["Phase 5C (v1.1)<br/>Write-Once Syncthing"]
    P4 --> P5D["Phase 5D (v1.1)<br/>Utilities (after M4 manifest!)"]
    P5A & P5B & P5C & P5D --> P6["Phase 6 (v1.2+)<br/>Passkeys, CXF, Tags & iOS"]
```

---

## Phase Breakdown

### `M0a` — Desktop `v2.3.4` Stepping-Stone Gate *(Before Any `v3` DB Exists!)*
- Add `if ver > CURRENT_SCHEMA_VERSION { return Err(VaultError::UnsupportedSchemaVersion { found: ver, max: CURRENT_SCHEMA_VERSION }); }` in `db.rs` / `auth.rs:237` and release Desktop `v2.3.4` so older Desktop users never silently mis-decrypt `v3` vaults.

### `M0b / Phase 0` — Shared Rust Core, Schema `v3`, `local_state.db` & Desktop QR Prep
- **Goal:** Make existing workspace crates mobile-ready, sync-safe, and backward-safe without breaking Desktop `v2.3.3` tests/releases.
- **Deliverables:**
  1. `apm-crypto`: `signing_fingerprint_v2()` (`SHA3-256`) + `ephemeral_hybrid_kem_generate()` (`was_contributory()`).
  2. `apm-core`: **12-step SQLite rebuild** (`passwords.pre_aad_v4.db`, `user_version = 3`), canonical `sync_uuid`, **AAD v4** (`password_history`, `entry_custom_fields`, `backup_codes`), partial unique blind indexes, `pwd_wrap_epoch`/`dek_epoch` + `KeyRotationCert`, `login_2fa_state`, `login_2fa_recovery_codes`, `local_auth_throttle`, `qsafe_anchors`, `passwords.rs:244` standalone TOTP fix, `auth.rs:365/440` fixes, duress timing flatten & sibling hiding.
  3. `apm-services`: desktop deps `optional = true` (explicit `desktop-full` on `apm-ui`/`apm-cli`), keep bounded `zstd`, gate `lopdf`, `rustls-platform-verifier 0.7.1`, `breach_check.rs` **`err.without_url()`** + `User-Agent`, `OutboundNetGuard`, `sync_p2p.rs` (`mac_init` + AEAD identity + `pepper.key` bootstrap!).
  4. `apm-ui`: Desktop `sync_p2p_start_session` / `sync_p2p_cancel_session` + `SyncWorkspace.tsx` QR card.
- **Exit Criteria:** `cargo test --workspace` green; `cargo check -p apm-services --no-default-features --features mobile` green; migration test on `v2` golden fixture verifies 0 data loss + `PRAGMA foreign_key_check` clean; Desktop CI green.

### `M1 / Phase 1` — UniFFI `v0.33.0` Bridge & Android NDK Pipeline
- **Goal:** Cross-compile a panic-safe, 16 KB aligned Rust `.so` loadable from Kotlin with working TLS and pure-Rust QR decoding.
- **Deliverables:** `crates/apm-mobile-ffi`, `[profile.mobile-release]` (`strip = "none"`), `jni = "0.22.4"`, `ring::install_default()` → `init_with_refs`, vendored `rustls-platform-verifier-android:0.2.0` AAR, `rxing`/`rqrr` (`row_stride`, `rotation_degrees`, inverted retry), `.github/workflows/mobile-android.yml` skeleton.
- **Exit Criteria:** `llvm-objdump -p` confirms `align 2**14` (zero `libc++_shared.so`); `nm -D` clean; **Android 15/16 16 KB emulator boots & loads `.so` (`getconf PAGE_SIZE == 16384`)**; Kotlin JVM/instrumented test unlocks a real Desktop `v3` DB + `pepper.key` fixture.

### `M2a / Phase 2a` — Pixel M3 Expressive UI, Core Vault CRUD, TOTP & Shields
- **Goal:** Complete offline-first vault (`SCR-01`–`SCR-10`, `SCR-18`, `SCR-20`, `SCR-27` Trash/Conflicts).
- **Deliverables:** `MaterialExpressiveTheme` (`#047857` light-mode AA!), `WindowSizeClass`, `ProcessLifecycleOwner` + `SuppressAutoLockGuard`, `BiometricKeystore` (32B `raw_hw_secret`, Class 3), Vault CRUD (AAD v4, `is_favorite`, `trashed_at_hlc`, `30s` auto-re-mask), Site TOTP (drift + copy-next!), Generator + scorer, HIBP (`err.without_url()`), Audit ack (`MAX_AUDIT_ROWS = 2_000`), Strict Offline (`MAX_NET_LOG_ROWS = 1_000`), modal `FLAG_SECURE`, TalkBack & OEM guides.

### `M2b / Phase 2b` — Dual-Epoch Rotation, 2FA, Recovery, Duress, Profiles & Tiles
- **Goal:** Security lifecycle complete (`SCR-12`–`SCR-15`, `SCR-19`, `SCR-26`, `SCR-28`, `SCR-29`).
- **Deliverables:** `QuickRewrap` vs `FullKeyRotation` (`KeyRotationCert`, `SCR-28`), synced 2FA + `SCR-29` downgrade modal + `local_auth_throttle`, Emergency codes, Shamir progressive QR scanner (`SCR-14b`) + Print spooler warning, Duress, Profiles, `SCR-26` `pepper.key` export, QS Tiles (`PendingIntent` API 34+), 4 static shortcuts.
- **Exit Criteria (`M2a + M2b`):** All `AC-01`–`AC-12`, `AC-15`, `AC-21`, `AC-22` tests green; Airplane Mode 100%; `targetSdk 36` foldable/Back tests pass; `arm64-v8a` R8 APK `< 30 MB`; unstripped `.so` archived.

### `M3 / Phase 3` — System Autofill (`Chrome 135+`) & Browser Cert Allowlist
- **Goal:** Daily-driver autofill across browsers and native apps with spoof-proof domain matching.
- **Deliverables:** `NullKeyAutofillService`, `NullKeyCredentialProvider` (`PasswordCredential` only), `BrowserCertAllowlist`, `SCR-16` Chrome 135+ 2-step onboarding, `InlinePresentation` privacy toggle + null fallback, `SCR-17` trampoline password suggest (`1 MB` Binder safe), `FLAG_DELAY_SAVE` multi-step saves, `autofill_reveal_login` (`< 150 ms` p95).
- **Exit Criteria:** `AC-13` & `AC-14` green across Chrome 135+, Brave, Edge, Firefox; spoofed WebView app returns 0 credentials; cold wake `< 150 ms` p95.

### `M4 / Phase 4` — `v1.0` LAN P2P Launch & Security Sign-Off
- **Goal:** Ship `mobile-v1.0.0` (signed APK via GitHub Actions + APK Signature Scheme v3 lineage).
- **Deliverables:** `LanSyncCoordinator`, `bootstrap_profile_from_lan_qr`, `sync_lan_p2p`, `sync_lan_p2p_paired`, `cancel_active_sync`, 1-way `.pqbak` export/import + cold restore (`allow_gdrive_archive`), `-Pfdroid` flavor verification, full `nullkey-security-audit` pass, SHA-256 + `Ed25519` signed release manifest.
- **Exit Criteria:** `AC-16` & `AC-17` green; dual-offline edit/delete/rotation/clock-skew matrix loses **0 records**; bogus `ClientHello` rejected pre-PQ; revoked device blocked; `0` P0/P1 findings; tagged `mobile-v1.0.0`!

### `Phase 5` — `v1.1` Ecosystem Expansion *(Note Dependencies!)*
- **5A (Quantum Safe `.nksafe`):** *(Requires `v1.0` LAN P2P or `5C` for cross-device `qsafe_anchors` sync!)* `SafeStorage` trait, `openProxyFileDescriptor` + LRU / PDFium, Media3 ring cache (`<= 24 MiB`), Coil 3 `allowHardware(false)`, fail-closed `qsafe_anchors` (64-char hex `TEXT` + `manifest_fork`), `header_pwd_aad_v3`, Rust `no_copy` (`SCR-21`, `SCR-22`, `AC-18`).
- **5B (Global Share Relay):** `crates/apm-share-relay`, `wasm-share` client `salt_b64` + HKDF + Web Worker + `history.replaceState`, Mobile Admin UI (`SCR-23`, `AC-19`).
- **5C (Write-Once Syncthing):** `syncthing_sync.rs` + `SyncthingSafWorker` (`AC-20`).
- **5D (Deferred Utilities):** *(Update Verifier depends on `M4`'s finalized `Ed25519` manifest schema!)* `import_existing_profile`, `create_local_backup`, Note Polisher/Analyzer/Audit, Crash viewer, Update Verifier *(omitted in `-Pfdroid`)*, optional zero-secret `Glance` widget, `armeabi-v7a` if demanded (`SCR-24`).

### `Phase 6` — `v1.2+` Portability, Passkeys & iOS
- Encrypted File Locker, **synced Tags/Folders**, **`otpauth-migration://` bulk import**, `CXF`/`CXP`, Passkeys (`TYPE_PUBLIC_KEY_CREDENTIAL` w/ allowlist), USB-C/NFC FIDO2 Unlock, optional PAKE/mDNS fallback, experimental `apm-gateway`/tiny NDK `llama.cpp`/Touch Guard (`SCR-25`), and **iOS Swift 6 + SwiftUI** (`32 MiB` Argon2id + Secure Enclave + `NSFileCoordinator`).
