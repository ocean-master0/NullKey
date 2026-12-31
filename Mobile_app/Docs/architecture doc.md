# NullKey Mobile — Technical Architecture Document (`v2.1`)

**Document Version:** `2.1` (Round-2 Verified) | **Status:** Implementation-Ready  
**Target:** Android 10–16 (API 29–36) Native + Shared Rust Core (iOS Zero-Rewrite Ready)  
**Companion Docs:** [`NULLKEY_MOBILE_MASTER_PLAN.md`](./NULLKEY_MOBILE_MASTER_PLAN.md) · [`prd doc.md`](./prd%20doc.md) · [`MVP_TECH_D0C.md`](./MVP_TECH_D0C.md) · [`system design doc.md`](./system%20design%20doc.md)

---

## Verified Workspace & `Cargo.lock` Ground Truth (`v2.3.3`)

| Crate | Readiness | Verified Findings (Rounds 1 + 2) |
| --- | --- | --- |
| `crates/apm-crypto` | **+2 helpers** | `pq_fingerprint()` (`lib.rs:344`) uses **`BLAKE3`** → add canonical length-prefixed **`SHA3-256`** `signing_fingerprint_v2()`. Add `ephemeral_hybrid_kem_generate()` (`was_contributory()`). `memlock.rs:108` is a no-op on non-Windows. Default `Argon2id` is `64 MiB` (mobile-created vaults should default to **`32–48 MiB`** for future **iOS AutoFill extension 50–100 MB Jetsam safety!**). |
| `crates/apm-core` | **12-Step Rebuild + Split Epochs** | `rusqlite 0.44` (`bundled`, `WAL` single-process). `db.rs` has inline `UNIQUE` + `NOT NULL` on `passwords.website`/`website_blind_idx`, `secure_notes.title`/`title_blind_idx`, `vault_cards`/`vault_identities`, `UNIQUE(password_id, seq)`, `UNIQUE(parent_kind, parent_id, seq)`; real index names are **`idx_passwords_blind_idx`** & **`idx_notes_blind_idx`**! `backup_codes.rs:13` uses table-wide `AAD_BACKUP_CODE` and has no `backup_platforms` table. `passwords.rs:244` rejects empty password (needs fix for standalone TOTP!). `auth.rs:365` forces pw reset on Shamir unlock; `auth.rs:440` skips duress collision check; `auth.rs:482` keeps Step-2 throttle in RAM; `hardware_unlock.rs:102` & `duress.rs:133` share `pepper.key`; `audit_log.rs:34,251` MACs under `VaultDEK`; `shamir_recovery.rs:34` wraps old keys. |
| `crates/apm-services` | **Exact `Cargo.lock` Fixes!** | `Cargo.toml:10` has `default = []`; `apm-ui/src-tauri/Cargo.toml:20` & `apm-cli/Cargo.toml:12` declare **no features** — add `features = ["desktop-full"]` when gating desktop deps (`candle-*`, `tokenizers`, `axum`, `rsa`, `zip`, `native-tls` → `openssl-sys 0.9.118`, `EMBEDDED_WASM_BYTES`). **KEEP `zstd` on mobile** (fix unbounded `decode_all`!) and gate **`lopdf`** (render PDF in Kotlin `PdfDocument`). **`Cargo.lock` pins `rustls-platform-verifier = 0.7.1` + `rustls-platform-verifier-android = 0.2.0`** (NOT `0.7.1` AAR, and hosted on `github.com/rustls/rustls-platform-verifier` `maven-archive` branch, NOT Maven Central!) + **`jni = 0.22.4`** (avoid `0.21.1`!). **`breach_check.rs:101`** *already* sends `Add-Padding: true` — **fix lines `107,118` with `err.without_url()`**! `gdrive.rs:29` uses `PQBAK_AAD = b"apm/v3/gdrive-pqbak"`. `quantum_safe.rs` (2,609 lines) needs `SafeStorage` trait for `Phase 5A`. |
| `crates/wasm-share` | **Phase 5B Upgrade** | Move PBKDF2 (`<= 600k`) to Web Worker; use instant **HKDF-SHA256** for 256-bit CSPRNG `#fragment`; strip hash via `history.replaceState`. |
| Root `Cargo.toml` | **Profile Addition** | `[profile.release]` sets `strip = true` + `lto = "fat"` → add **`[profile.mobile-release]` (`strip = "none"`)** so CI archives unstripped `.so` *before* `llvm-strip`! |

**Verified `db.rs` Tables (13 existing):** `passwords`, `secure_notes`, `master_auth`, `vault_keys`, `backup_codes`, `settings`, `password_history`, `security_audit_log`, `vault_files` *(local-only)*, `hardware_unlock_slots`, `vault_cards`, `vault_identities`, `entry_custom_fields`. *(New additive tables: `login_2fa_state`, `local_auth_throttle`, `login_2fa_recovery_codes`, `qsafe_anchors`, `paired_devices`, `network_activity_log`.)*

---

## Tech Stack (`2026` Verified)

| Component | Version / Detail | Key Requirement |
| --- | --- | --- |
| **Kotlin / Compose / M3 Expressive** | Kotlin `2.1+`, `material3:1.5.0` **Stable** | `WindowSizeClass`, forced edge-to-edge, forced Predictive Back (confirm guards on Shamir/Recovery reveal & DB commits!), TalkBack-safe secrets (`ACCESSIBILITY_LIVE_REGION_NONE` on rings). |
| **SDKs / ABIs / Flavors** | `minSdk 29`, `compileSdk 36`, `targetSdk 36`; `arm64-v8a`, `x86_64`; `github` / `fdroid` | APK Signature Scheme v3 lineage; `-Pfdroid` drops self-updater; Android 15 `Private Space` + Android 16 `Advanced Protection Mode` aware; OEM battery-killer guide. |
| **Rust ↔ Kotlin** | **Mozilla `UniFFI v0.33.0`** + **`jni ^0.22.4`** + **NDK `r28+`** | `Vec<u8>` secrets, split `RwLock`, `session_epoch: AtomicU64`, `active_sync_cancel`, lazy `tokio`. |
| **TLS Stack** | **`rustls 0.23` (`ring`) + `rustls-platform-verifier 0.7.1` + AAR `0.2.0`** | **Call `ring::default_provider().install_default()` FIRST**, then JNI `init_with_refs(...)` in `NullKeyApp.onCreate()`! Vendor `maven-archive` AAR for F-Droid offline builds. |
| **QR** | **CameraX `1.4+` + pure-Rust `rxing` / `rqrr`** | `decode_qr_luma(width, height, row_stride, rotation_degrees, y_plane)` + inverted dark-QR retry; throttle 5–10 FPS, `STRATEGY_KEEP_ONLY_LATEST`, `<= 1280×720`, `imageProxy.close()` in `finally {}`. |
| **Quantum Safe (`Phase 5A`)** | `Media3 1.5+` + **`openProxyFileDescriptor` / PDFium** + `Coil 3.1+` | Rust 1–2 chunk `Zeroizing` ring cache, ExoPlayer `<= 24 MiB`, `surfaceView.setSecure(true)`, Coil `allowHardware(false)` + downsampling. |

---

## Architecture Diagram & Boundary Rules

```mermaid
flowchart TB
    subgraph Android["Mobile_app/android (Single Process — NO :autofill!)"]
        APP["NullKeyApp (loadLibrary -> ring::install_default -> init_with_refs)"]
        CONT["AppContainer (ProcessLifecycleOwner, SuppressAutoLockGuard, session_epoch)"]
        UI["ui/ (M3 Expressive 1.5.0, WindowSizeClass, TalkBack-safe, FLAG_SECURE modals)"]
        AF["autofill/ (Chrome 135+, PasswordCredential v1.0, BrowserCertAllowlist)"]
        SEC["security/ (StrongBox 32B raw_hw_secret, ClipboardShield, AdvProtectionCheck)"]
        TILES["tiles/ (LockVaultTile, GeneratorTile PendingIntent, zero-UI Lock shortcut)"]
        SYNC_C["sync/ (LanSyncCoordinator · Phase 5C Write-Once Syncthing)"]
        QSAFE_C["qsafe/ Phase 5A (Media3 RingCache, openProxyFileDescriptor/PDFium, Coil3)"]
    end

    subgraph FFI["crates/apm-mobile-ffi (UniFFI v0.33.0, jni 0.22.4)"]
        API["MobileVaultEngine (Vec&lt;u8&gt; · RwLock · rxing/rqrr · cancel handle)"]
    end

    subgraph Core["Shared Rust Workspace"]
        SVC["crates/apm-services (mobile feature; desktop-full explicit)<br/>sync_p2p (mac_init + AEAD identity) | bounded zstd | HIBP without_url()<br/>net_guard | site_totp | phishing_guard | Phase 5 SafeStorage + relay"]
        CORE["crates/apm-core<br/>SQLite WAL 12-step rebuild | AAD v4 | pwd_wrap_epoch + dek_epoch<br/>local_auth_throttle | login_2fa_state | qsafe_anchors"]
        CRYPTO["crates/apm-crypto<br/>signing_fingerprint_v2 (SHA3-256) | ephemeral_hybrid_kem_generate<br/>ML-KEM-1024 | ML-DSA-65 | XChaCha20 | Argon2id (32-48 MiB mobile default)"]
    end

    APP --> CONT
    UI & AF & SEC & TILES & SYNC_C & QSAFE_C --> CONT --> API
    API --> SVC & CORE & CRYPTO
```

### CI / Release Pipeline (`.github/workflows/mobile-android.yml`)
1. `cargo test --workspace` + `cargo check -p apm-services --no-default-features --features mobile` + `cargo check -p apm-ui` / `apm-cli` (`desktop-full` explicit!).
2. `cargo ndk -t arm64-v8a -t x86_64` with **`--profile mobile-release` (`strip = "none"`)** + `--remap-path-prefix`.
3. Archive unstripped `.so` artifacts for `ndk-stack`, then run `llvm-strip`.
4. **`llvm-objdump -p`** (`align 2**14` — zero `libc++_shared.so`!) + **`nm -D`** unexpected-symbol check.
5. **Android 15/16 16 KB page-size runtime emulator job** (`getconf PAGE_SIZE == 16384` — catches hardcoded `4096` assumptions in `rusqlite`/`zstd-sys`/`ring`/`MADV_DONTDUMP`!).
6. Build both `github` (APK Sig v3 lineage) and **`-Pfdroid`** (offline `cargo vendor`, vendored `rustls-platform-verifier-android:0.2.0` AAR) + run `nullkey-security-audit`.
