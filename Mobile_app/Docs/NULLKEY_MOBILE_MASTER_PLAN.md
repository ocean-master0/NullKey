# NullKey Mobile App — Master Architecture & Implementation Plan (`v2.1`)

> **Status:** Round-2 Red-Team Verified (`v2.1` — Implementation-Ready; no mobile code written yet)  
> **Location:** `D:\All Project\NullKey\Mobile_app\Docs\NULLKEY_MOBILE_MASTER_PLAN.md`  
> **Target:** **Android 10–16 (API 29–36)** first (`arm64-v8a` primary, `x86_64` emulator/ChromeOS; `armeabi-v7a` optional `v1.1`), with a **zero-rewrite future iOS path** sharing the exact same Rust core.  
> **Companion Docs:** [`prd doc.md`](./prd%20doc.md) · [`MVP_TECH_D0C.md`](./MVP_TECH_D0C.md) · [`architecture doc.md`](./architecture%20doc.md) · [`system design doc.md`](./system%20design%20doc.md)

---

## 1. Architecture Overview (Future-Proof Android + iOS Core)

```mermaid
flowchart TD
    subgraph UI["Android Native Layer (Kotlin 2.1+ + Jetpack Compose)"]
        M3["Material 3 Expressive (1.5.0 Stable)<br/>(Dynamic Color + Reduced Motion + TalkBack Safe)"]
        AF["AutofillService + CredMgr (PasswordCredential v1.0)<br/>(Chrome 135+ Dual-Config + Browser Cert Allowlist)"]
        BIO["BiometricPrompt (Class 3 Strong) + StrongBox/TEE<br/>(32B raw_hw_secret + ProcessLifecycleOwner)"]
        QR["CameraX + Pure-Rust rxing/rqrr<br/>(rowStride + rotation + inverted dark QR)"]
        SYNC_UI["Sync Coordinator<br/>(QR-PSK / IK+PSK LAN P2P + Write-Once Syncthing v1.1)"]
    end

    subgraph FFI["Typed Bridge (Mozilla UniFFI v0.33.0)"]
        BRIDGE["crates/apm-mobile-ffi<br/>(Vec&lt;u8&gt; secrets · RwLock + session_epoch · cancel)"]
    end

    subgraph RUST["Shared NullKey Rust Core (Same Code as Desktop!)"]
        CRYPTO["apm-crypto<br/>(ML-KEM-1024, ML-DSA-65, X25519, Ed25519,<br/>XChaCha20-Poly1305, Argon2id, Shamir, NKFILE2)"]
        CORE["apm-core<br/>(SQLite WAL 12-Step Rebuild, AAD v4, pwd_wrap_epoch + dek_epoch,<br/>immutable sync_uuid, local_auth_throttle)"]
        SVC["apm-services (feature = mobile; desktop-full explicit)<br/>(rustls ring + platform-verifier-android 0.2.0, zstd bounded,<br/>HIBP err.without_url(), sync_p2p, OutboundNetGuard)"]
    end

    UI --> BRIDGE
    BRIDGE --> CRYPTO
    BRIDGE --> CORE
    BRIDGE --> SVC
```

### Exact Tech Stack (`2026` Verified Against Live `Cargo.lock`)

| Layer | Technology / Pinned Reality | Rationale |
| --- | --- | --- |
| **Android UI** | **Kotlin `2.1+` + Jetpack Compose + M3 Expressive `1.5.0` Stable** | Pixel motion, forced edge-to-edge, forced Predictive Back (`BackHandler`), `WindowSizeClass` foldable/tablet layouts, TalkBack-safe secret semantics (`ACCESSIBILITY_LIVE_REGION_NONE` on countdown rings!). |
| **System Autofill** | **`AutofillService` + `CredentialProviderService` (`PasswordCredential` in `v1.0`; Passkeys `v1.2`)** | Native Chrome 135+, Brave, Edge, Firefox support with **pinned browser package + SHA-256 cert allowlist** blocking malicious WebView `webDomain` / Passkey `origin` spoofing. |
| **Biometrics & Keystore** | **`BiometricPrompt` (`BIOMETRIC_STRONG` Class 3) + StrongBox/TEE** | Kotlin creates **32B CSPRNG `raw_hw_secret`** sealed in Keystore (`AUTH_BIOMETRIC_STRONG`, `setInvalidatedByBiometricEnrollment(true)`, `setUnlockedDeviceRequired(true)`, AAD=`profile_id`); Rust wraps vault keys in `hardware_unlock_slots`! |
| **Core Bridge** | **Mozilla `UniFFI v0.33.0`** + **pure-Rust `rxing`/`rqrr`** | All secrets use **`Vec<u8>` (`ByteArray`)**, split `RwLock` + `session_epoch: AtomicU64`, `decode_qr_luma` takes `row_stride` + `rotation_degrees` + inverted retry. Zero `libc++_shared.so`! |
| **Database** | **`rusqlite 0.44` (`bundled`, `WAL`, single-process)** | Full **12-step table-rebuild migration** (`PRAGMA user_version` bumped, `passwords.pre_aad_v4.db` snapshot) replacing inline `UNIQUE` / `NOT NULL` blind-index constraints cleanly! |
| **TLS & Decompression** | **`rustls 0.23` (`ring` provider installed FIRST!) + `rustls-platform-verifier 0.7.1` + `rustls-platform-verifier-android = 0.2.0` + `jni ^0.22.4` + bounded `zstd`** | **Verified `Cargo.lock` reality:** Android companion AAR is **`0.2.0`** (hosted on `rustls-platform-verifier`'s `maven-archive` branch — NOT Maven Central; vendor for F-Droid!). Call `ring::default_provider().install_default()` **before** `init_with_refs(...)`! |
| **Build & CI** | **Gradle `8.11+` + `cargo-ndk` + NDK `r28+` + `[profile.mobile-release]` (`strip = "none"`)** | Archive unstripped `.so` before `llvm-strip`; `llvm-objdump -p` (`align 2**14`), **`nm -D`** symbol check, **Android 15/16 16 KB page-size runtime emulator CI test** (`getconf PAGE_SIZE == 16384`), **`-Pfdroid`** flavor, **APK Signature Scheme v3 lineage**! |

### Future iOS Path (Crucial Planning Note — Caught in Round-2!)
Because iOS **`ASCredentialProviderViewController` extensions face a ~50–100 MB Jetsam RAM ceiling**, mobile-created vaults should default to **`Argon2id` `32–48 MiB` (with higher `t_cost`)** — NOT `64–256 MiB`! Extensions must unlock via **Secure Enclave (`ECIES P-256` wrapping our 32B `raw_hw_secret`)** with zero Argon2id inside the extension, and use **App Groups + `NSFileCoordinator`** single-writer SQLite coordination.

---

## 2. Smart Phased Feature Scope (Consistent Labels Across All 5 Docs)

### A. `v1.0` Core MVP (`M0–M4` / `Phases 0–4`)
- **Vault Records (AAD v4, `sync_uuid := id` on UUID-PK tables; single canonical backfill on integer-PK tables!):**
  - **Passwords** (metadata info, attach/update/remove Site TOTP — *fixing `passwords.rs:244` empty-password rejection for standalone TOTP entries!*, history list/reveal/1-tap restore, corrupt entry repair, custom fields)
  - **Payment Cards** (Luhn check, masked PAN, expiry, CVV, PIN)
  - **Identities & Wi-Fi** (Gov IDs, passports, licenses, addresses, `WIFI:T:WPA;...` QR)
  - **Secure Notes** (encrypted notes + blind-index search)
  - **Website Backup Codes** (full CRUD; `initial_codes` required OR additive `backup_platforms` table — aligned with `backup_codes.rs`!; `password_sync_uuid` FK + AAD v4 row binding!)
  - **Custom Key-Value Fields** (stable `sync_uuid` upsert — text, hidden secret, live TOTP, date)
- **Generator & Health:** CSPRNG password/passphrase generator + live `score_password`; Health Score; **HIBP k-Anonymity** (*already* sends `Add-Padding: true` — **fix `err.without_url()` in `breach_check.rs:107,118` so 5-hex prefix never hits logs!**); Mozilla `psl` phishing/homograph guard.
- **Auth, Dual-Epoch Rotation, 2FA & Recovery:**
  - **Split `pwd_wrap_epoch` vs `dek_epoch`:**
    - `QuickRewrap` bumps **`pwd_wrap_epoch`** only (does *not* invalidate offline Phone edits under same `VaultDEK` — warns old DB/`.pqbak` not revoked!).
    - `FullKeyRotation` bumps **`dek_epoch`** (rotates `VaultDEK` + PQ keys, re-seals `security_audit_log` + `.audit_anchor.json` + `login_2fa_state.totp_secret_enc`, revokes/re-prompts `login_2fa_recovery_codes` + Shamir `recovery_slot_v1` + `hardware_unlock_slots` + `StrongBox`, emits old-key-signed **`KeyRotationCert`**, guides offline Phone to merge/export edits before switching!).
  - **Biometrics (`32B raw_hw_secret`, Class 3 `AUTH_BIOMETRIC_STRONG`)** + visible TEE-fallback badge.
  - **Synced Login 2FA (`login_2fa_state` with `totp_username` + `totp_epoch` + user-confirm on `1 -> 0` sync downgrade!)** + **non-synced `local_auth_throttle`** table for Step-2 brute-force cooldown!
  - **Shamir Kit (M-of-N):** `master_password` re-auth required; **optional password reset** (so TOTP-bypass unlock doesn't forcibly overwrite Master Password like `auth.rs:365`!); **hard `PrintManager` cloud-spooler leak warning** + temp PDF wipe!
  - **Single-Use Emergency 2FA Recovery Codes:** 10 Crockford Base32 (`XXXX-XXXX-XXXX`, 60b entropy), `HMAC-SHA3-256(HKDF(VaultDEK, batch_id, ...))` (explicitly revoked/regenerated on `FullKeyRotation`!), strict monotonic `used_at_unix` & `batch_epoch` latches, Step-2 TOTP bypass **only**.
  - **Duress (`decoy.db`):** Honest non-forensic scope (*casual/coercive glance defense only*); dummy Argon2id timing flatten, decoy Login TOTP mimic, `duress_status() == false`, DB-scoped metadata (note: `list_profiles()` hides sibling profiles while `is_duress == true`!), and separate `decoy.db` pepper or explicit re-wrap policy!
  - **Multi-Profile Vaults:** `list`/`create`/`switch`/`rename`/`delete` (`master_password` re-auth on `delete`!), `session_epoch: AtomicU64`.
  - **OS Shields & Productivity:** `ProcessLifecycleOwner` + `SuppressAutoLockGuard`, `FLAG_SECURE` on **every Activity + Dialog/BottomSheet/PopupWindow** (`master_password` + audit to disable), `setRecentsScreenshotEnabled(false)` (33+), `EXTRA_IS_SENSITIVE` (33+ + API 29–32 warning), `allowBackup="false"` (+ backup reminder + **GitHub ↔ F-Droid incompatible-signing-key warning!**), **Quick Settings Tiles** (`Lock NullKey` + locked-safe stateless `Generator` via API 34+ `startActivityAndCollapse(PendingIntent)`), **4 static non-exported Shortcuts** (`Lock Now` uses zero-UI `excludeFromRecents="true"` `taskAffinity=""` trampoline!).
  - **OEM / Android 15–16 Readiness:** OEM battery-killer guidance (Samsung/Xiaomi/Oppo), TalkBack-safe secrets, **Predictive Back confirm guards** on Shamir/Recovery reveal & DB commits, Android 15 **`Private Space`** isolation note, Android 16 **`Advanced Protection Mode`** detection/warning (blocks sideloading & USB data while locked!).
- **`v1.0` Zero-Cloud Sync:**
  - **Option 1: Hardened LAN P2P (`mode: "pair" | "sync"`, `mac_init`-authenticated `ClientHello`, AEAD-hidden `phone_sig` & `signing_vks`!)** + dedicated **`bootstrap_profile_from_lan_qr`** (callable while locked!) + **`pepper.key`** E2EE bootstrap transfer/re-wrap + optional QR-less `sync_lan_p2p_paired`!
  - **One-way `.pqbak` Import/Export** (cold `restore_profile_from_pqbak` vs unlocked `import_pqbak_file`; bounded `zstd` decompression; explicit `pepper.key` + Google Drive `PQBAK_AAD` compatibility note!).

### B. `v1.1` Expansions (`Phase 5`)
- **Phase 5A — Quantum Safe Mobile (`.nksafe`):** `SafeStorage` trait refactor, App-Private Sandbox + SAF read/stream, **`openProxyFileDescriptor` + LRU cache** (or NDK **PDFium**), Media3 1–2 chunk `Zeroizing` ring cache + `<= 24 MiB` + `surfaceView.setSecure(true)`, Coil 3 `allowHardware(false)` + downsampling, fail-closed rollback + synced `qsafe_anchors` (raw 32B `BLOB` `manifest_sha256`), `header_pwd_aad_v3`, Rust-enforced `no_copy`, Trash/OTG honesty.
- **Phase 5B — Global Secure Share Relay (`crates/apm-share-relay`):** Rate-limit/PoW/`503` global cap, per-`(IP, share_id)` lockout, `GET /status/{share_id}`, `created_at + 24h` extend cap, **instant HKDF + Web Worker**, `history.replaceState` hash strip, `EXTRA_IS_SENSITIVE` on copied links, VaultDEK-encrypted `admin_token`.
- **Phase 5C — Syncthing Immutable Write-Once Sync:** `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` (bucket-padded, `.tmp` in `.stignore`, zero SAF overwrite!), sequential streaming (`<= 64 MiB`), bounded `zstd`.
- **Phase 5D — Deferred Utilities:** `import_existing_profile` (dual SAF DB + `pepper.key` picker), `create_local_backup`, offline Note Polisher / Analyzer / Audit, DB-scoped Crash Report viewer, Signed Release Update Verifier (**omitted in `-Pfdroid`**), optional zero-secret `Glance` widget (`search_only`/`quick_actions` only!), `armeabi-v7a` if demanded.

### C. `v1.2+` & Explicitly Excluded (`Phase 6`)
- File Locker, `.pqvault`/PDF/CSV/JSON + **FIDO `CXF`/`CXP`**, **Passkeys (`TYPE_PUBLIC_KEY_CREDENTIAL` w/ browser cert allowlist)**, USB-C/NFC FIDO2 Unlock, optional **PAKE (`CPace`/`SPAKE2`) + 6-digit mDNS**, experimental `apm-gateway` / tiny NDK `llama.cpp` / Touch Behavioral Guard, **iOS Swift 6 + SwiftUI**.
- **Excluded:** SSH Named Pipe Agent, `apm-cli run`, NTFS `(DE,DC)` ACLs, `SendInput`, CUDA/`llama-server.exe`, Win32 `VirtualLock` *(non-Windows `memlock.rs` is a no-op; Android zRAM applies — `Zeroizing<T>` + `MADV_DONTDUMP` best-effort)*, **`Glance` `pinned_totp` widget**, V1 `%APPDATA%` migration.

---

## 3. Desktop ↔ Mobile Zero-Cloud Sync Rules (`v2.1` Proof-Checked)

- **Canonical `sync_uuid` (NO `HMAC(vault_dek, blind_idx)`!):**
  - UUID-PK tables (`vault_cards`, `vault_identities`, `entry_custom_fields`): **`sync_uuid := id`** (matches existing AAD!).
  - Integer-PK tables (`passwords`, `secure_notes`, `backup_codes`, `password_history`): backfilled **once** on canonical DB before Phone bootstrap; Phone **inherits** exact `sync_uuid`s — **immutable forever** (never recomputed on `FullKeyRotation` or rename!).
- **12-Step SQLite Table-Rebuild Migration:** Pre-migration snapshot `passwords.pre_aad_v4.db`, removes inline `UNIQUE` on `website`/`title`/`website_blind_idx`/`title_blind_idx`/`(password_id, seq)`/`(parent_kind, parent_id, seq)`, makes blind-idx nullable for tombstone scrubbing, replaces **`idx_passwords_blind_idx`** / **`idx_notes_blind_idx`** with **partial unique indexes (`WHERE deleted_at_hlc IS NULL`)**, sets `updated_hlc NOT NULL DEFAULT '0000000000000000:00000000:00000000'`, skips `crypto_version == 0` quarantined rows, bumps `PRAGMA user_version` so Desktop `v2.3.3` fails safely instead of mis-decrypting!
- **Sync-Safe AAD v4:** Covers `password_history`, `entry_custom_fields`, **and `backup_codes.encrypted_code`** (replacing table-wide `AAD_BACKUP_CODE` with row `sync_uuid`!).
- **Clock Skew & Ordering:** Fixed-width hex HLC `{wall_ms:016x}:{counter:08x}:{device_id}`; reject/clamp `wall_ms > local_now + 24h`; unified rule `live iff deleted_at_hlc IS NULL || updated_hlc > deleted_at_hlc`; `is_conflict_archive = 1` exempt from `MAX_PASSWORD_HISTORY = 5`.
- **Google Drive `.pqbak` Compatibility:** `gdrive.rs` uses `PQBAK_AAD = b"apm/v3/gdrive-pqbak"` while sync uses `SYNC_PQBAK_AAD = "apm/v3/sync-pqbak:{profile_id}"` — Mobile `restore_profile_from_pqbak` may explicitly accept `gdrive` archives as read-only import with a clear label (never mixing into auto-sync!).
- **100% Exact Shared Desktop Schema (Zero Separate Mobile DB!):** Mobile does **NOT** create a Room/Kotlin schema — both Desktop and Mobile compile and run **`crates/apm-core/src/db.rs` (`PRAGMA user_version = 3`)** directly, keeping all 13 existing tables' exact column names unchanged (full column-by-column parity table in [`system design doc.md`](./system%20design%20doc.md)!). During merge, parent rows insert **first** so `password_sync_uuid` / `parent_sync_uuid` resolve cleanly to local SQLite integer FKs!

### Option 1 LAN P2P QR Payload (`v2.1` — `mac_init` + AEAD-Hidden Identity!)
```json
{
  "v": 2,
  "mode": "pair",
  "proto": "nk-lan-p2p",
  "suite": "mlkem1024-x25519-mldsa65-ed25519-xchacha20",
  "profile_id": "<immutable-uuid>",
  "profile_label": "Personal Vault",
  "hosts": ["192.168.1.42", "10.8.0.2"],
  "port": 51873,
  "psk": "<base64url 32B CSPRNG one-time PSK — NEVER sent in cleartext!>",
  "fp": "<hex length-prefixed SHA3-256 of Desktop signing keys>",
  "exp": 1798650400
}
```
- `qr.exp` is **secondary** defense (Desktop ephemeral socket already dies at 120s — show clear clock-skew hint rather than silently blaming QR!).
- **`mac_init`** authenticates `ClientHello` **before** Desktop allocates `ML-KEM-1024` / signs `ML-DSA-65` (kills CPU DoS + `server_sig` oracle!).
- **`psk` marked consumed (`SHA3-256(psk)`) ONLY after `k_confirm_p2d`/`k_confirm_d2p` succeed.**
- **`signing_vks`, `device_id`, and `phone_sig` travel strictly INSIDE AEAD** after `ClientKem` key derivation (passive LAN identity hiding!).
- `hosts[]`: **IP literals only (`no DNS`, `<= 8`)**, private/WireGuard CIDR allowlist only.

---

## 4. Chrome 135+ Autofill & UI Highlights (Summary)
- Mandatory 2-step **Chrome 135+** guide (*System Preferred Service* + *Chrome → Autofill services → "Autofill using another service"* + restart Chrome).
- **Pinned trusted-browser package + SHA-256 cert allowlist** (blocks fake WebView `webDomain` + Passkey `origin`).
- `InlinePresentation` null/cap fallback + **IME privacy toggle**; translucent trampoline password suggest (`1 MB` Binder safe); `FLAG_DELAY_SAVE` multi-step saves; `autofill_reveal_login` minimal decrypt.
- **Material 3 Expressive `1.5.0` Stable**, `WindowSizeClass` tablets/foldables, `targetSdk 36` edge-to-edge/Predictive Back (with confirm guards on critical flows!).

---

## 5. Implementation Roadmap (`M0–M4` / `Phase 0–6` Aligned)

| Milestone / Phase | Scope | Exit Gate |
| --- | --- | --- |
| **M0 / Phase 0** | `signing_fingerprint_v2`, `ephemeral_hybrid_kem_generate`, 12-step **AAD v4** migration, `pwd_wrap_epoch`/`dek_epoch`, `KeyRotationCert`, `local_auth_throttle`, `apm-ui`/`apm-cli` explicit `desktop-full`, `zstd` bounded, `lopdf` gated, `breach_check` `err.without_url()`, `sync_p2p` (`mac_init` + AEAD identity) | `cargo test --workspace` + `cargo check -p apm-services --no-default-features --features mobile` + Desktop QR modal |
| **M1 / Phase 1** | `apm-mobile-ffi` (UniFFI `v0.33.0`, `jni ^0.22.4`, `ring::install_default()`, `platform-verifier-android 0.2.0`, `rxing`/`rqrr` stride+rot+invert, `[profile.mobile-release]`) | `llvm-objdump` `align 2**14` + `nm -D` clean + **16 KB emulator runtime test** + Kotlin unlocks Desktop DB + `pepper.key` |
| **M2 / Phase 2** | M3 Expressive `1.5.0`, `StrongBox` `raw_hw_secret`, dual-epoch rotation, synced 2FA + Emergency codes, Shamir re-auth + print warning, Duress, Profiles, Shields, Tiles/Shortcuts, TalkBack & OEM hints | Airplane Mode 100%, `FLAG_SECURE` modals, `arm64-v8a` R8 `< 30 MB`, unstripped `.so` archived |
| **M3 / Phase 3** | Autofill (`Chrome 135+` onboarding, Browser Cert Allowlist, `InlinePresentation` toggle, trampoline, multi-step save, `PasswordCredential` CredMgr) | Chrome 135+, Brave, Edge, Firefox E2E + spoofed WebView blocked |
| **M4 / Phase 4** | LAN P2P (`bootstrap_profile_from_lan_qr` + `sync_lan_p2p` + `pepper.key` re-wrap + `KeyRotationCert`) + 1-way `.pqbak` import/export | Dual-offline/rotation/clock-skew = **0 lost records**; DoS/MITM/replay/CIDR blocked; `nullkey-security-audit` clean |
| **Phase 5 (`v1.1`)** | **5A** Quantum Safe (`SafeStorage` + `openProxyFileDescriptor`/PDFium) · **5B** Share Relay · **5C** Write-once Syncthing · **5D** Deferred utilities + `-Pfdroid` | Cross-device `.nksafe` + relay DoS/ZK + reproducible F-Droid check |
| **Phase 6 (`v1.2+`)** | File Locker, `CXF`/`CXP`, Passkeys, USB-C/NFC FIDO2, PAKE/mDNS, optional iOS Swift app (`32–48 MiB` Argon2id!) | Platform E2E + security audit |
