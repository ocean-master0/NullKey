# NullKey Mobile & Sync Security Audit — 2026-12-31

Evidence-only security, leak, crypto, IPC, and code-quality audit executed under the `nullkey-security-audit` playbook covering the uncommitted `mobile/v1` stack (`M0b`–`Phase 5D` + CRDT merge + `FullKeyRotation` + Phase 5 polish) and the isolated Desktop QR/M0a worktree (`D:\All Project\NullKey-m0a`).

## 1. Summary & Severity Counts

| Severity | Found | Fixed in Same Pass | Open (Requires External Input / Follow-Up) |
| --- | ---: | ---: | ---: |
| **P0** (Blocker) | 0 | 0 | 0 |
| **P1** (Defect) | 5 | 5 | 0 |
| **P2** (Polish / Pre-Release Gate) | 3 | 1 | 2 |
| **P3** (Nit) | 1 | 0 | 1 |

---

## 2. Coverage Table

| Scope | Status | Notes |
| --- | --- | --- |
| `crates/apm-core/src/sync_merge.rs` | Read | Full file written & inspected |
| `crates/apm-core/src/full_rotation.rs` | Read | Full file written & inspected |
| `crates/apm-core/src/audit_log.rs` | Read | Lines 1–791 (`rekey_audit_log_on_conn` added) |
| `crates/apm-core/src/custom_fields.rs` | Read | Lines 1–380 + AAD v4 upsert/read paths |
| `crates/apm-core/src/backup_codes.rs` | Read | Lines 1–278 + AAD v4 read path |
| `crates/apm-core/src/passwords.rs` | Read | Lines 1–914 + AAD v4 history helper |
| `crates/apm-mobile-ffi/src/sync_ops.rs` | Read | Full file inspected + delta merge wired |
| `crates/apm-mobile-ffi/src/syncthing_ops.rs` | Read | Full file inspected + CRDT merge wired |
| `crates/apm-mobile-ffi/src/share_ops.rs` | Read | Full file inspected |
| `crates/apm-mobile-ffi/src/autofill_ops.rs` | Read | Full file inspected + override allowlist wired |
| `crates/apm-mobile-ffi/src/utilities_ops.rs` | Read | Lines 1–120, 200–300, 350–471 |
| `crates/apm-mobile-ffi/src/android_tls.rs` | Read | Full file inspected |
| `crates/apm-share-relay/src/main.rs` & `lib.rs` | Partial | `main.rs` full, `lib.rs` lines 1–175 + pattern scan |
| `crates/apm-share-relay/docker-compose.yml` & `Caddyfile` | Read | Full files inspected |
| `crates/apm-services/src/quantum_safe.rs` | Partial | Lines 1–100, 240–440 (`FdSafeStorage`), 2550–2923 |
| `Mobile_app/android/app/src/...` | Scanned + Targeted Reads | `AndroidManifest.xml`, `AppContainer.kt`, `BiometricKeystore.kt`, `BrowserCertAllowlist.kt`, `AutofillTrampolineActivity.kt`, `NullKeyCredentialProvider.kt`, `SyncthingSafWorker.kt`, `SafSafeStorageBridge.kt`, `github/UpdaterBridge.kt` + regex scan |
| `D:\All Project\NullKey-m0a/.../commands/sync_p2p.rs` | Read | Full file inspected |
| `.gitignore` | Read | Full file inspected (no secrets opened) |
| Desktop React UI (`crates/apm-ui/frontend/src/`) | Not Read | Unchanged except previously verified `SyncWorkspace.tsx` |
| Host Cargo tests / Android Gradle build | Not Run Locally | No MSVC `link.exe`, `cargo-ndk`, or Android SDK on host; deferred to GitHub Actions CI |

Secret-file existence check (`*.env`, `*.key`, `*.jks`, `*.keystore`, depth 3) returned **zero** files inside `D:\All Project\NullKey`.

---

## 3. Verified Findings

### P1-01 — Self-Hosted Share Relay `docker-compose.yml` Env Var Mismatch *(FIXED)*
- **Location:** `crates/apm-share-relay/docker-compose.yml:13-16` vs `crates/apm-share-relay/src/main.rs:8` & `crates/apm-share-relay/src/lib.rs:141`
- **Quoted code (before fix):**
  ```yaml
  RELAY_BIND: "0.0.0.0:8080"
  RELAY_MAX_TOTAL_BYTES: "268435456"
  ```
- **Trigger:** Running `docker compose up` with Caddy reverse-proxying to `relay:8080`.
- **Impact:** `main.rs` read `RELAY_BIND_ADDR` (defaulting to `0.0.0.0:8443`) and `lib.rs` read `RELAY_MAX_RAM_BYTES`, causing immediate `502 Bad Gateway` and ignoring the 256 MiB RAM cap.
- **Fix:** Renamed env keys to `RELAY_BIND_ADDR` and `RELAY_MAX_RAM_BYTES`.

### P1-02 — `AutofillTrampolineActivity` Session Epoch Type Mismatch *(FIXED)*
- **Location:** `Mobile_app/android/app/src/main/java/com/nullkey/vault/autofill/AutofillTrampolineActivity.kt:229` vs `AppContainer.kt:40`
- **Quoted code (before fix):**
  ```kotlin
  private fun tryReturnCredentialResponse(epoch: Long, passwordRowId: Long): Boolean
  ```
- **Trigger:** Compiling the Android app (`container.sessionEpoch.value` is `ULong`, not `Long`).
- **Impact:** Kotlin compile failure blocking API 34+ Credential Manager response delivery.
- **Fix:** Changed parameter type to `epoch: ULong`.

### P1-03 — `SyncthingSafWorker` Referenced Missing `container.activeProfileId` *(FIXED)*
- **Location:** `Mobile_app/android/app/src/main/java/com/nullkey/vault/sync/SyncthingSafWorker.kt:49`
- **Quoted code (before fix):**
  ```kotlin
  val profileId = container.activeProfileId.value
  ```
- **Trigger:** Compiling the Android app (`AppContainer` does not expose `activeProfileId`).
- **Impact:** Kotlin compile failure breaking SAF-only peer `.pqbak` ingestion.
- **Fix:** Resolved active `profileId` directly from `container.engine.getSyncOverview(epoch).profileId`.

### P1-04 — `.gitignore` Missing Android Signing Keystore & Artifact Patterns *(FIXED)*
- **Location:** `.gitignore:23-27`
- **Quoted code (before fix):**
  ```gitignore
  *.pem
  *.key
  drive_token.json
  ```
- **Trigger:** Placing a release `.jks`/`.keystore`/`keystore.properties` or built `.apk`/`.aab` inside the repo directory.
- **Impact:** Accidental commit of production APK Sig v3 signing material or release binaries.
- **Fix:** Added `*.jks`, `*.keystore`, `keystore.properties`, `*.apk`, and `*.aab`.

### P1-05 — `share_ops::revoke_share` / `revoke_all_shares` Reported Revoked Offline *(FIXED)*
- **Location:** `crates/apm-mobile-ffi/src/share_ops.rs:460-485`
- **Quoted code (before fix):**
  ```rust
  let _ = runtime.block_on(async { client.delete(&endpoint).bearer_auth(&tok).send().await });
  rec.status = "revoked".into();
  save_records(session, &records)?;
  ```
- **Trigger:** User clicks Revoke while offline, relay returns `5xx`, or admin token is rejected.
- **Impact:** UI falsely showed `"revoked"` even though the secret remained live on the relay server.
- **Fix:** Only mark `"revoked"` on HTTP `2xx`, `404`, or `410`; otherwise return `MobileError::SyncFailed` clearly stating the share may still be active.

### P2-01 — `BiometricKeystore.hasEnrolledAlias()` Checked Wrong KeyStore Alias *(FIXED)*
- **Location:** `Mobile_app/android/app/src/main/java/com/nullkey/vault/security/BiometricKeystore.kt:42-45`
- **Quoted code (before fix):**
  ```kotlin
  fun hasEnrolledAlias(): Boolean {
      val slot = activeSlotId() ?: return false
      return runCatching { keyStore.containsAlias(aliasFor(slot)) }.getOrDefault(false)
  }
  ```
- **Trigger:** Checking biometric enrollment after `prepareEnrollCipher()` stored the hardware AES key under `aliasFor("primary")`.
- **Impact:** Always returned `false`, breaking enrolled biometric unlock detection.
- **Fix:** Kept `activeSlotId() != null` check and inspected `aliasFor(PENDING_ALIAS_SUFFIX)` matching `prepareEnrollCipher()` and `prepareUnlockCipher()`.

### P2-02 — Release Ed25519 Public Key Pin Empty *(OPEN — External Secret Required)*
- **Location:** `Mobile_app/android/app/src/github/java/com/nullkey/vault/updater/UpdaterBridge.kt:13`
- **Quoted code:**
  ```kotlin
  const val PINNED_RELEASE_ED25519_PUBKEY_B64: String = ""
  ```
- **Trigger:** Calling `UpdaterBridge.verifySignedManifest(...)` without an override pubkey.
- **Impact:** Correctly fails closed (`error("Release Ed25519 public key pin is not configured yet.")`); requires the real offline Ed25519 release public key before cutting `mobile-v1.0.0`.
- **Fix:** Generate an offline Ed25519 keypair, store private key strictly offline / CI secret, and embed the base64 32-byte public key here.

### P2-03 — Production APK Sig v3 Keystore Secrets Not Configured *(OPEN — External Secret Required)*
- **Location:** `Mobile_app/android/app/build.gradle.kts:49`
- **Quoted code:**
  ```kotlin
  signingConfig = signingConfigs.getByName("debug") // Overridden by CI APK Sig v3 signing on tags.
  ```
- **Trigger:** Tagging `mobile-v*` without `ANDROID_KEYSTORE_*` GitHub Actions secrets configured.
- **Impact:** Release APK falls back to debug signing until CI secrets are provisioned.
- **Fix:** Provision `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` secrets and configure release `signingConfigs` for `mobile-v*` tags.

### P3-01 — Infallible Literal `.parse().unwrap()` in Desktop `sync_p2p.rs` *(OPEN — Nit)*
- **Location:** `D:\All Project\NullKey-m0a\crates\apm-ui\src-tauri\src\commands\sync_p2p.rs:294`
- **Quoted code:**
  ```rust
  "0.0.0.0".parse().unwrap()
  ```
- **Trigger:** Never fails at runtime (constant literal); flagged solely for zero-`unwrap()` discipline.
- **Fix:** Replace with `IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)`.

---

## 4. What Is Already Strong (Factual)

- Zero `println!`, `dbg!`, `TODO`, `FIXME`, `unimplemented!`, `Log.d/v/i/e`, `WebView`, `MODE_WORLD`, `MANAGE_EXTERNAL_STORAGE`, `SCHEDULE_EXACT_ALARM`, or `createPipe()` calls in mobile production code.
- `android:allowBackup="false"`, `android:fullBackupContent="false"`, `FLAG_MUTABLE | FLAG_UPDATE_CURRENT` (no `FLAG_ONE_SHOT`), and `RECEIVER_NOT_EXPORTED` on dynamic broadcast receivers.
- Only 2 intentional `#[allow(unsafe_code)]` sites across mobile Rust crates (`android_tls.rs` JNI export + `quantum_safe.rs` Unix `FromRawFd` wrapper).
- All secrets across UniFFI use `Vec<u8>` (`ByteArray`) and `Zeroizing`, never immutable JVM `String`.
- `browser_allowlist.override.json` enforces Ed25519 signature verification, `certs_sha256` 64-hex validation, and monotonic `version >= bundled_version` anti-rollback.
- `sync_merge.rs` decouples child FKs via `*_sync_uuid`, archives conflicting passwords (`is_conflict_archive = 1`), enforces monotonic recovery-code latches, and fails closed on `qsafe_anchors` forks.
- `full_rotation.rs` executes inside one SQLite `BEGIN EXCLUSIVE` transaction, re-seals the audit chain + external anchor, re-wraps P2P signing keys and paired resync PSKs, and emits an old-key-signed `KeyRotationCert`.
- Rebuilt `crates/apm-services/assets/wasm_share.wasm` exports `wasm_decrypt_share_v2_hkdf` (`76,914 B`, SHA-256 `a6462eefb7ec5ee4caab8905488443db77593580dd37790f54b969b438908737`).

---

## 5. Exact Dynamic Checks (Run in GitHub Actions CI / Physical Hardware)

```bash
cargo fmt --all -- --check
cargo clippy -p apm-services --no-default-features --features mobile --all-targets -- -D warnings
cargo clippy -p apm-mobile-ffi --all-targets -- -D warnings
cargo clippy -p apm-share-relay --all-targets -- -D warnings
cargo test -p apm-crypto
cargo test -p apm-core -- sync_delta sync_merge full_rotation recovery_codes local_state
cargo test -p apm-services --no-default-features --features mobile --lib
cargo test -p wasm-share
cargo test -p apm-share-relay
cargo test -p apm-mobile-ffi
```

Pending physical-device QA: Chrome 135+/Brave/Edge/Firefox Autofill, spoofed WebView rejection, 4K `.nksafe` video seek + USB-C detach zeroization, and browser Web Worker share decrypt.
