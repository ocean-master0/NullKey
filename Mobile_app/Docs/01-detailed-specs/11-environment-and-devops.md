# 11 — Environment & DevOps (`NullKey Mobile v2.1`)

---

## Environments

| Environment | Runner / Host | Purpose | Signing / Keys |
| --- | --- | --- | --- |
| **Local Dev** | Developer Windows/Linux/macOS (`Rust 1.89+`, `JDK 17/21`, `NDK r28+` optional) | Editing Rust/Kotlin, Desktop unit work, emulator checks (note: current dev PC lacks MSVC `link.exe`, so full CI runs on GitHub Actions!) | Debug keystore (auto-generated, never committed) |
| **CI Verification** | GitHub Actions (`ubuntu-latest` for Android/NDK + `windows-latest` for Desktop parity) | Every PR/push: tests, lint, 16 KB ELF + runtime emulator check, `-Pfdroid` offline vendor check | Unsigned / ephemeral debug artifacts |
| **Staging / Pre-Release** | GitHub Pre-Release (`mobile-v1.0.0-rc*`) | Real-device QA (Pixel/Samsung CameraX, Chrome 135+, StrongBox, Foldable) | Signed release APK (`github` flavor) |
| **Production Release** | GitHub Releases (`mobile-v*`) + F-Droid / Obtainium | Public signed APKs + SHA-256 + `Ed25519` manifest | Hardware/Secret-backed Release Keystore (**APK Sig v3 lineage!**) |
| **Optional Relay (`5B`)** | Self-hosted Docker container (`crates/apm-share-relay`) or Cloudflare Worker | Ephemeral zero-knowledge HTTPS links | User-managed TLS cert (`Let's Encrypt` / reverse proxy) |

---

## Config & Secrets (Names Only — NEVER Values!)

### GitHub Actions Secrets (Repository-Level)
- `ANDROID_KEYSTORE_BASE64` — Base64-encoded release `.jks`/`.p12` (APK Signature Scheme v3 enabled from release #1 for future key rotation!)
- `ANDROID_KEYSTORE_PASSWORD` — Store password
- `ANDROID_KEY_ALIAS` — Signing key alias
- `ANDROID_KEY_PASSWORD` — Key password
- `NULLKEY_RELEASE_ED25519_PRIV` — Signs `(version_code, version_name, sha256, issued_at_unix, min_version_code)` release manifest (independent of Desktop Tauri signing key!)
- `TAURI_SIGNING_PRIVATE_KEY` / `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` — Existing Desktop release secrets (unchanged)

### Build-Time / Gradle Flags
- `-Pfdroid` — Switches flavor to `fdroid` (compiles no-op `UpdaterBridge.kt`, uses **vendored `rustls-platform-verifier-android:0.2.0` AAR + `SHA256SUMS`**, verifies offline `cargo vendor`).
- `ORG_GRADLE_PROJECT_versionCode` / `ORG_GRADLE_PROJECT_versionName` — Strictly monotonic release numbering (blocks rollback attacks!).

### Optional Relay Env Vars (`Phase 5B`, `crates/apm-share-relay`)
- `RELAY_BIND_ADDR` (default `0.0.0.0:8443`), `RELAY_MAX_ACTIVE_SHARES`, `RELAY_MAX_RAM_BYTES`, `RELAY_RATE_LIMIT_PER_IP`, `RELAY_TRUSTED_PROXY_CIDRS` *(never trust arbitrary `X-Forwarded-For`!)*, `RELAY_API_KEY_SHA256` *(optional)*, `RELAY_POW_DIFFICULTY` *(optional)*, `RELAY_TLS_CERT_PATH`, `RELAY_TLS_KEY_PATH`.

---

## Vendoring `rustls-platform-verifier-android:0.2.0` & JNA (Offline / F-Droid Safe)
1. **Verified Fact:** `Cargo.lock` pins `rustls-platform-verifier-android = 0.2.0` — hosted on `github.com/rustls/rustls-platform-verifier` `maven-archive` branch, **NOT Maven Central**.
2. Commit the checksum-pinned AAR + POM **and `net.java.dev.jna:jna@aar`** inside `Mobile_app/android/vendor-maven/` with `vendor-maven/SHA256SUMS`, and declare **`maven { url = uri("vendor-maven") }`** *(inside `Mobile_app/android/settings.gradle.kts` — NOT `../vendor-maven`!)*.
3. Add R8/ProGuard keep rules: `-keep,includedescriptorclasses class org.rustls.platformverifier.** { *; }` **and** `-keep class com.sun.jna.** { *; }`.
4. Verify `sha256sum -c vendor-maven/SHA256SUMS`, `cargo vendor --offline`, and `./gradlew --offline assembleFdroidRelease` in CI!

---

## CI/CD Pipeline (`.github/workflows/mobile-android.yml`)

1. **Workspace & Feature-Split Check:**
   - `cargo test --workspace` + **`cargo check -p apm-ui` / `apm-cli` (`desktop-full`!) on `windows-latest`** *(avoids Linux GTK/webkit2gtk deps!)*
   - `cargo check -p apm-services --no-default-features --features mobile` on `ubuntu-latest`
2. **Rust Unit & Sync Fuzz Tests:** `cargo test -p apm-core -- sync_delta` · `cargo test -p apm-services --no-default-features --features mobile` · `cargo test -p apm-mobile-ffi` *(+ `apm-share-relay` in Phase 5B)*.
3. **NDK Cross-Compile, `uniffi-bindgen` & Symbol Archive (`NDK r28+`):**
   - Verify `sha256sum -c Mobile_app/android/vendor-maven/SHA256SUMS`.
   - Build `arm64-v8a` & `x86_64` using **`--profile mobile-release` (`strip = "none"`)** + **`RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=$PWD=/src"`**.
   - Run **`cargo run --bin uniffi-bindgen generate --library target/aarch64-linux-android/mobile-release/libapm_mobile_ffi.so --language kotlin --out-dir Mobile_app/android/app/src/main/java`**.
   - **Archive unstripped `.so` files** privately (for `ndk-stack`), then run `llvm-strip` into `app/src/main/jniLibs/<abi>/`.
4. **Binary Hygiene Gates (Hard Fail on Violation):**
   - **`llvm-objdump -p libapm_mobile_ffi.so | grep LOAD`**: assert every `LOAD` segment shows **`align 2**14`** (16 KB!).
   - Assert **zero `libc++_shared.so`** shipped in `jniLibs/`.
   - **`nm -D --defined-only libapm_mobile_ffi.so`**: verify only expected UniFFI + `initRustlsVerifier` symbols exported (no accidental collisions!).
5. **Gradle Build, Lint & Unit Tests:**
   - `./gradlew lint testGithubDebugUnitTest assembleGithubRelease assembleFdroidRelease`
   - Verify `android:allowBackup="false"`, zero `MANAGE_EXTERNAL_STORAGE` / `SCHEDULE_EXACT_ALARM`, zero Firebase/Sentry/Play Services in `./gradlew dependencies` graph!
   - Assert per-ABI `arm64-v8a` release APK size **`< 30 MB`**.
6. **16 KB Page-Size Runtime Emulator Gate:**
   - Boot Android 15/16 **16 KB page-size system image** (`x86_64`), confirm `adb shell getconf PAGE_SIZE` == **`16384`**, install release APK, run smoke instrumentation suite (create vault, unlock, QR decode, Autofill service bind, `zstd` `.pqbak` round-trip!).
7. **Release Signing & Manifest (Tag `mobile-v*`):**
   - Sign `github` APK using APK Signature Scheme v3 lineage.
   - Generate `SHA-256` checksums + `Ed25519`-signed JSON manifest `(version_code, version_name, sha256, issued_at_unix, min_version_code)`.
   - Publish to GitHub Releases + retain unstripped symbols privately keyed by release tag.

---

## Deployment & Rollback Strategy

- **Progressive Rollout:** Tag `-rc1` pre-release → complete manual real-device QA checklist (Pixel 8/9, Samsung OneUI, GrapheneOS/AOSP, Chrome 135+, Firefox, USB-C OTG in `5A`) → promote `mobile-v1.0.0`.
- **Android Downgrade Reality:** Android blocks installing a lower `versionCode` over a higher one — **always ship forward-fix patch releases** (`1.0.1` with bumped `versionCode`), and retain pre-migration `passwords.pre_aad_v4.db` snapshots so users can recover if a schema bug ever appears!
- **Key Rotation (APK):** **APK Signature Scheme v3 lineage** allows rotating the signing key seamlessly without forcing uninstall/data wipe.
- **GitHub ↔ F-Droid Notice:** Different signing keys prevent in-place switch — users must export `.pqbak` + `pepper.key` before uninstalling one flavor to install the other!
- **Relay Rollback (`Phase 5B`):** Immutable tagged Docker images (`apm-share-relay:vX.Y.Z`); zero persistent secret DB means instant blue/green swap (with brief notice that active RAM shares expire cleanly on restart).
