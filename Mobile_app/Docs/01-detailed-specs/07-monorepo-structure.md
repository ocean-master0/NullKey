# 07 — Monorepo Structure (`NullKey Desktop + Mobile`)

NullKey Mobile lives inside the **existing `D:\All Project\NullKey` monorepo** so Desktop and Mobile share exact Rust crates, CI/CD, and security auditing with zero forked cryptography.

---

## Folder Tree (Post-Implementation Target)

```text
NullKey/
├── Cargo.toml                         # + workspace members: apm-mobile-ffi, apm-share-relay
│                                      # + [profile.mobile-release] (strip = "none")
├── Cargo.lock                         # Pinned: uniffi 0.33.0, jni 0.22.4, rustls-platform-verifier 0.7.1,
│                                      #   rustls-platform-verifier-android 0.2.0
├── .github/workflows/
│   ├── ci.yml                         # Existing Desktop CI
│   ├── release.yml                    # Existing Windows signed release
│   └── mobile-android.yml             # NEW: cargo-ndk, 16KB objdump + emulator, github & fdroid APKs
├── crates/
│   ├── apm-crypto/                    # EXISTING (+ signing_fingerprint_v2, ephemeral_hybrid_kem_generate)
│   ├── apm-core/                      # EXISTING (+ sync_delta.rs, 12-step AAD v4 migration, v3 DDL,
│   │                                  #   pwd_wrap_epoch/dek_epoch, KeyRotationCert, local_auth_throttle,
│   │                                  #   login_2fa_state, login_2fa_recovery_codes, qsafe_anchors)
│   ├── apm-services/                  # EXISTING (optional desktop deps; desktop-full explicit in callers;
│   │   ├── Cargo.toml                 #   keep zstd bounded, gate lopdf, mobile = rustls-platform-verifier)
│   │   └── src/
│   │       ├── breach_check.rs        # FIX: err.without_url() (lines 107,118,134) + User-Agent
│   │       ├── net_guard.rs           # NEW: OutboundNetGuard (strict_offline_mode + bucketed log)
│   │       ├── sync_p2p.rs            # NEW: NKpsk0/XX/IK LAN P2P (mac_init + AEAD identity)
│   │       ├── syncthing_sync.rs      # Phase 5C: write-once nk_<profile>_<dev>_<hlc>.pqbak
│   │       ├── share_relay_client.rs  # Phase 5B: HTTPS relay client + SPKI pin + SSRF blocklist
│   │       └── quantum_safe.rs        # Phase 5A: + SafeStorage trait for detached SAF FDs
│   ├── apm-gateway/                   # EXISTING (unchanged)
│   ├── apm-cli/                       # EXISTING (+ explicit features = ["desktop-full"] in Cargo.toml)
│   ├── apm-ui/                        # EXISTING (+ desktop-full + commands/sync_p2p.rs / [EXISTING-MODIFIED] sync.rs)
│   │   └── src-tauri/src/commands/sync_p2p.rs
│   ├── wasm-share/                    # Phase 5B: + instant HKDF + Web Worker + history.replaceState
│   ├── apm-share-relay/               # NEW (Phase 5B): axum 0.8 + rustls ephemeral relay + Dockerfile
│   └── apm-mobile-ffi/                # NEW (M1): UniFFI v0.33.0 cdylib/staticlib + rxing/rqrr QR
│       ├── Cargo.toml                 # uniffi = "0.33.0", jni = "0.22.4", ring, zeroize
│       ├── build.rs                   # -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384
│       └── src/
│           ├── lib.rs                 # MobileVaultEngine + canonical UniFFI exports
│           ├── types.rs               # *Bytes / *View records + MobileError + MobileEngineConstants
│           ├── qr_decode.rs           # pure-Rust rxing/rqrr (stride, rotation, inverted retry)
│           └── android_tls.rs         # JNI init_with_refs + ring::default_provider().install_default()
└── Mobile_app/
    ├── Docs/
    │   ├── NULLKEY_MOBILE_MASTER_PLAN.md   # Foundation v2.1
    │   ├── prd doc.md                      # Foundation v2.1
    │   ├── MVP_TECH_D0C.md                 # Foundation v2.1
    │   ├── architecture doc.md             # Foundation v2.1
    │   ├── system design doc.md            # Foundation v2.1
    │   └── 01-detailed-specs/              # These 12 implementation-ready specs
    └── android/
        ├── settings.gradle.kts
        ├── build.gradle.kts
        ├── gradle/libs.versions.toml       # Pinned Compose BOM, material3:1.5.0, CameraX, Media3, Coil3
        ├── vendor-maven/                   # Vendored rustls-platform-verifier-android:0.2.0 AAR + SHA256SUMS + JNA AAR
        └── app/
            ├── build.gradle.kts            # flavors: github / fdroid; APK Sig v3 lineage; R8 full-mode
            ├── proguard-rules.pro          # Keep org.rustls.platformverifier.** + com.sun.jna.** + UniFFI hooks
            └── src/
                ├── main/
                │   ├── AndroidManifest.xml # allowBackup=false, single-process, FLAG_MUTABLE CredProv
                │   ├── assets/browser_allowlist.json  # Versioned trusted browsers + Ed25519 updateable!
                │   ├── res/xml/
                │   │   ├── autofill_service.xml
                │   │   ├── credential_provider.xml
                │   │   ├── data_extraction_rules.xml
                │   │   ├── network_security_config.xml
                │   │   └── shortcuts.xml   # ${applicationId} placeholder; 4 non-exported shortcuts
                │   └── java/com/nullkey/vault/
                │       ├── NullKeyApp.kt           # loadLibrary -> ring init -> initRustlsVerifier
                │       ├── MainActivity.kt         # Single Activity, edge-to-edge, FLAG_SECURE, WindowSizeClass
                │       ├── AppContainer.kt         # ProcessLifecycleOwner, SuppressAutoLockGuard, session_epoch
                │       ├── ui/
                │       │   ├── theme/              # MaterialExpressiveTheme (Monet + Emerald + reduced motion)
                │       │   ├── components/         # PillBar, NavRail, TotpRing, SecureModal, SecretField
                │       │   └── screens/            # onboarding, unlock, step2, vault, detail, edit, totp,
                │       │                           #   qr, security, settings, sync, rotation, twofa,
                │       │                           #   shamir, duress, autofill_guide, profiles, oem
                │       ├── autofill/               # NullKeyAutofillService, NullKeyCredentialProvider,
                │       │                           #   BrowserCertAllowlist, AutofillTrampolineActivity
                │       ├── security/               # BiometricKeystore (32B raw_hw_secret), FlagSecureHelper,
                │       │                           #   ClipboardShield, AdvProtectionChecker, PrintSpoolWarn
                │       ├── tiles/                  # LockVaultTileService, GeneratorTileService,
                │       │                           #   GeneratorQuickActivity, LockShortcutActivity
                │       ├── sync/                   # LanSyncCoordinator (+ Phase 5C SyncthingSafWorker)
                │       ├── qsafe/                  # Phase 5A: NkSafeDataSource, PdfProxyReader, Coil3Fetcher
                │       ├── share/                  # Phase 5B: ShareAdminRepository & UI
                │       ├── qr/                     # CameraX ImageAnalysis -> Rust decode_qr_luma
                │       └── rust/                   # Auto-generated UniFFI v0.33.0 Kotlin bindings (gitignored/CI)
                ├── github/java/.../UpdaterBridge.kt    # Flavor-only (optional Phase 5D update check)
                ├── fdroid/java/.../UpdaterBridge.kt    # No-op stub (F-Droid anti-self-updater compliant!)
                ├── test/                               # JVM unit tests (allowlist, HLC, state holders)
                └── androidTest/                        # Instrumentation / Compose UI / Autofill / 16KB tests
```

---

## Naming Conventions

| Area | Convention | Example |
| --- | --- | --- |
| Rust crates & modules | `kebab-case` crate / `snake_case` module | `apm-mobile-ffi`, `sync_p2p.rs` |
| UniFFI secret structs | `*Bytes` suffix (`Vec<u8>`) | `PasswordInputBytes`, `ItemDetailBytes` |
| Kotlin packages / files | lowercase package / `PascalCase.kt` | `com.nullkey.vault.autofill.BrowserCertAllowlist.kt` |
| Compose screens | `<Name>Screen.kt` + `<Name>UiState.kt` | `VaultHomeScreen.kt`, `VaultHomeUiState.kt` |
| SQLite tables / indexes | `snake_case` / `idx_<table>_<desc>` | `login_2fa_recovery_codes`, `idx_passwords_blind_idx` |
| Syncthing files (`v1.1`) | `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` | `nk_default_pixel9_019412ab3c000001.pqbak` |
| Gradle flavors | `github`, `fdroid` | `assembleGithubRelease`, `assembleFdroidRelease` |

---

## "New Code Goes Here" Pointer Table

| Feature / Responsibility | Exact Path |
| --- | --- |
| Length-prefixed `SHA3-256` fp & ephemeral KEM | `crates/apm-crypto/src/{lib,pqc}.rs` |
| 12-step AAD v4 rebuild & `v3` shared schema | `crates/apm-core/src/{db,sync_delta}.rs` |
| `pwd_wrap_epoch` / `dek_epoch` & `KeyRotationCert` | `crates/apm-core/src/auth.rs` + `db.rs` |
| Synced 2FA, emergency codes & `local_auth_throttle` | `crates/apm-core/src/{twofa,recovery_codes}.rs` |
| Standalone TOTP empty-password fix | `crates/apm-core/src/passwords.rs` |
| `OutboundNetGuard` & HIBP `err.without_url()` | `crates/apm-services/src/{net_guard,breach_check}.rs` |
| `NKpsk0`/`XX`/`IK` LAN P2P + `pepper.key` bootstrap | `crates/apm-services/src/sync_p2p.rs` |
| Desktop QR modal & Tauri commands | `crates/apm-ui/src-tauri/src/commands/sync_p2p.rs` *(keeps `sync.rs` GDrive intact!)* + `SyncWorkspace.tsx` |
| UniFFI `v0.33.0` bridge & pure-Rust QR decoder | `crates/apm-mobile-ffi/src/{lib,types,qr_decode,android_tls}.rs` |
| Android TLS init (`ring` → `init_with_refs`) | `Mobile_app/android/app/src/main/java/com/nullkey/vault/NullKeyApp.kt` |
| `ProcessLifecycleOwner` & `SuppressAutoLockGuard` | `Mobile_app/android/app/src/main/java/com/nullkey/vault/AppContainer.kt` |
| Class 3 `StrongBox` 32B `raw_hw_secret` wrapper | `Mobile_app/android/app/src/main/java/com/nullkey/vault/security/BiometricKeystore.kt` |
| Trusted Browser cert allowlist & Autofill | `Mobile_app/android/app/src/main/java/com/nullkey/vault/autofill/BrowserCertAllowlist.kt` |
| QS Tiles & zero-UI *Lock Now* trampoline | `Mobile_app/android/app/src/main/java/com/nullkey/vault/tiles/` |
| `Phase 5A` Quantum Safe `openProxyFileDescriptor` | `Mobile_app/android/app/src/main/java/com/nullkey/vault/qsafe/` |
| `Phase 5B` Ephemeral Share Relay server | `crates/apm-share-relay/` |
| `Phase 5C` Write-once Syncthing worker | `crates/apm-services/src/syncthing_sync.rs` + `android/.../sync/SyncthingSafWorker.kt` |
