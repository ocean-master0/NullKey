# 12 — Testing Strategy (`NullKey Mobile v2.1`)

Every Acceptance Criterion (`AC-XX.Y`) in [`02-user-stories-and-acceptance-criteria.md`](./02-user-stories-and-acceptance-criteria.md) maps directly to automated unit, integration, E2E, security, or runtime-emulator tests below.

---

## Test Pyramid & Execution Layers

| Layer | Tools | Runs In | What It Proves |
| --- | --- | --- | --- |
| **Rust Unit & Property Tests** | `cargo test` + `proptest` | `M0` / Every PR | Crypto (`signing_fingerprint_v2`, `was_contributory`, AAD v4), HLC math & clock-skew clamp, Crockford norm, constant-time recovery scan, `BrowserCertAllowlist` / `psl`, `zstd` bomb bound, `err.without_url()`. |
| **SQLite Migration & Parity Tests** | `rusqlite` golden `v2` fixtures | `M0` / Every PR | 12-step rebuild (`passwords.pre_aad_v4.db`, partial unique indexes, quarantined `crypto_version == 0` skip, `PRAGMA foreign_key_check`), fresh Desktop vs Mobile `user_version = 3` byte-equal schema! |
| **LAN P2P & Sync Fuzz Matrix** | `tokio` loopback harness | `M0` / `M4` | `mac_init` DoS reject pre-PQ, AEAD-hidden identity check (packet capture regex finds zero VKs/device IDs pre-AEAD!), MITM fp tamper, replay PSK, revoked device block, CIDR reject, offline dual-edit + `QuickRewrap` vs `FullKeyRotation` + `KeyRotationCert`, `is_conflict_archive = 1` immunity! |
| **Kotlin JVM Unit Tests** | JUnit 5 + `kotlinx-coroutines-test` + MockK | `M1–M4` / Every PR | `AppContainer` `session_epoch` race guard, `SuppressAutoLockGuard` 2-min timeout, `BrowserCertAllowlist` parsing, ViewModel state transitions, API 29–32 vs 33+ clipboard branching. |
| **Compose UI & Accessibility** | Compose Test Rule + Robolectric / Emulator | `M2–M3` | `FLAG_SECURE` on Dialogs/ModalBottomSheets, TalkBack semantics (`password()`, `ACCESSIBILITY_LIVE_REGION_NONE`), `200%` font scaling, `WindowSizeClass` tablet/foldable rotation preserves unlocked state, Predictive Back confirm guards. |
| **16 KB Page-Size Runtime Emulator** | Android 15/16 16 KB `x86_64` system image | `M1+` / Every PR | `getconf PAGE_SIZE == 16384`, `.so` load, vault create/unlock, `zstd` `.pqbak` round-trip, `decode_qr_luma`, Autofill service bind! |
| **Real-Device QA Matrix** | Pixel (Stock), Samsung (OneUI), GrapheneOS/AOSP | Pre-Release (`-rc*`) | Class 3 StrongBox enrollment/invalidation, Pixel/Samsung padded/rotated/OLED CameraX QR, Chrome 135+ 2-step Autofill, Brave, Edge, Firefox, OEM battery survival, Android 16 `Advanced Protection Mode`, USB-C OTG `.nksafe` (`5A`). |
| **Security & Static Audit** | `nullkey-security-audit`, `llvm-objdump`, `nm -D`, RethinkDNS | `M4` / Pre-Release | `0` P0/P1 findings, `0` Logcat/Prefs/Backup/URL/Print leaks, `align 2**14`, zero `libc++_shared.so`, Airplane Mode packet capture = **0 outbound packets**. |

---

## Critical Test Cases (Full `AC-XX.Y` Traceability Matrix)

| AC ID(s) | Test Layer | Concrete Assertion |
| --- | --- | --- |
| `AC-01.1`, `AC-01.2`, `AC-01.3` | Rust + Android Instr + Static | Fresh vault starts at `user_version = 3` + `32–48 MiB` Argon2id + 32B `pepper.key`; weak pw fails with 0 files created; Logcat/Prefs/Backup contain 0 secrets; `ByteArray` zeroed. |
| `AC-02.1`, `AC-02.2`, `AC-02.3` | Loopback P2P + Instr | `bootstrap_profile_from_lan_qr` inherits exact `sync_uuid`s + `pepper.key` re-wrap; skewed `qr.exp` gives clock-skew hint; QR with `8.8.8.8`/`127.0.0.1`/`169.254.169.254`/DNS rejected before socket open. |
| `AC-03.1`, `AC-03.2`, `AC-03.3` | Real Device + Unit | Class 3 `AUTH_BIOMETRIC_STRONG` seals 32B `raw_hw_secret` (AAD=`profile_id`); mock `KeyPermanentlyInvalidatedException` caught pre-`Cipher.init()` + `deleteEntry()` (no crash loop); JNI trace shows 0 vault DEK bytes. |
| `AC-04.1`, `AC-04.2`, `AC-04.3` | Rust Integration | `QuickRewrap` bumps `pwd_wrap_epoch` & merges offline Phone edits cleanly; `FullKeyRotation` bumps `dek_epoch`, verifies `KeyRotationCert`, re-seals audit/anchor/2FA (no false tamper alert!), revokes slots/Shamir/recovery codes, and triggers `RotationConflict` for unsynced offline Phone edits! |
| `AC-05.1`, `AC-05.2`, `AC-05.3` | Rust + UI | Synced `login_2fa_state` enables Desktop prompt; `twofa_cancel_enroll` wipes pending secret; sync flip `1 -> 0` requires user confirm + logs `TWOFA_DISABLED_BY_SYNC`; old snapshot never resets `local_auth_throttle`! |
| `AC-06.1`, `AC-06.2`, `AC-06.3` | Rust Property + Sync | 10 Crockford codes normalize lowercase/no-hyphen; offline use `#3` + merge w/ older snapshot stays spent (`min_non_null`); batch `1` dead after batch `2`; fails at Step 1; constant-time scan visits ALL rows! |
| `AC-07.1`, `AC-07.2`, `AC-07.3` | UI + Rust | `recovery_generate_kit` requires `master_password`, rejects duress/pending-2FA; Print shows spooler warning + deletes temp PDF; `optional_new_pw = None` keeps existing Master Password! |
| `AC-08.1`, `AC-08.2` | Rust + Timing Stat | Duress returns `is_duress = true`, `duress_status() == false`, hides sibling profiles; dummy 2nd Argon2id keeps absent-decoy timing within statistical tolerance of present-decoy; Step-2 TOTP mimicked. |
| `AC-09.1`, `AC-09.2` | Coroutines + Instr | Concurrent call during `switch_profile` fails with `StaleSession`; `delete_profile` rejects missing `master_password`; `SuppressAutoLockGuard` keeps session alive during CameraX/SAF/Print (`<= 2m`), while `ACTION_SCREEN_OFF` locks immediately. |
| `AC-10.1`, `AC-10.2`, `AC-10.3`, `AC-10.4` | Rust + SQLite + QR Corpus | History restore round-trips; standalone TOTP saves cleanly with empty password; deleted `github.com` re-created cleanly (partial unique index); `decode_qr_luma` passes padded `rowStride`, 90/180/270° rotated, and inverted OLED QR fixtures! |
| `AC-11.1`, `AC-11.2`, `AC-11.3` | Rust + UI | Luhn catches typos; Wi-Fi QR decodes back verbatim; `backup_codes` AAD v4 row-binding syncs `is_used`; editing note leaves `entry_custom_fields.sync_uuid` unchanged; live TOTP custom field matches RFC 6238 vector. |
| `AC-12.1`, `AC-12.2`, `AC-12.3` | Rust + Mock HTTP | `generate_password` works with DB unopened; mock HIBP asserts `Add-Padding: true`, `User-Agent: NullKey-Mobile/1.0`, bucketed `bytes_rx`; forced HTTP 500 log asserts **0 occurrences of 5-hex prefix** (`err.without_url()`); Strict Offline blocks with 0 packets. |
| `AC-13.1`, `AC-13.2`, `AC-13.3`, `AC-13.4` | E2E + Spoof App | Chrome 135+ guide flow; Chrome/Brave/Edge/Firefox autofill `< 150 ms` p95; malicious test APK embedding WebView w/ `webDomain="github.com"` receives **0 credentials**; locked returns only `"Unlock NullKey"`; zero live `assetlinks.json`. |
| `AC-14.1`, `AC-14.2` | E2E Browser | Signup `NewPassword` launches trampoline (`< 1 MB` Binder), fills both fields, captures multi-step `FLAG_DELAY_SAVE` save & password-history update; manual add fallback works. |
| `AC-15.1`, `AC-15.2`, `AC-15.3`, `AC-15.4` | Compose + Instr + Device | `FLAG_SECURE` verified on Activity **and** `ModalBottomSheet`/`Dialog`/`PopupWindow`; disabling `FLAG_SECURE`/Offline Mode/longer auto-lock rejects without `master_password`; API 29 vs 33 clipboard UI; `GeneratorTile` API 34+ `PendingIntent` launch succeeds; TalkBack silent on ring; foldable unfold retains session. |
| `AC-16.1`, `AC-16.2`, `AC-16.3` | Loopback + Pcap + Fuzz | PCAP proves `signing_vks`/`device_id`/`phone_sig` absent pre-AEAD; 1,000 bogus `ClientHello`s allocate 0 PQ ops; revoked phone rejected; `is_conflict_archive = 1` survives >5 rotations; `+4y` skewed clock rejected! |
| `AC-17.1`, `AC-17.2` | Rust + Manual | Cold restore w/ `.pqbak` + `pepper.key` + `allow_gdrive_archive = true`; `zstd` 500 MB bomb aborted at `64 MiB + 1`; backup banner visible when 0 pairs/exports; GitHub ↔ F-Droid note & AdvProtect check verified. |
| **AC-18.1`, `AC-18.2** *(`5A`)* | Instr + OTG | 4K video seek `< 24 MiB` + 0 temp files + `surfaceView.setSecure(true)`; `openProxyFileDescriptor` + LRU; rolled-back / forked `manifest_sha256` **fails closed** vs `qsafe_anchors`; `no_copy` blocks export; unplug zeros `SMK`. |
| `AC-19.1`, `AC-19.2` *(`5B`)* | Relay Int + Browser | `#fragment` absent from logs & stripped via `history.replaceState`; client `salt_b64` + HKDF Web Worker `< 50 ms`; flood hits `429`/`503`; 5 bad OTPs lock only attacker `(IP, share_id)`; unknown ID returns uniform `410`; `extend` capped at `created_at + 24h`. |
| `AC-20.1` *(`5C`)* | SAF Mock + Sync Test | Write-once `nk_<profile>_<dev>_<hlc>.pqbak` never triggers `renameTo()` collision; sequential merge `<= 64 MiB`; own old files pruned keeping latest 2. |
| `AC-21.1`, `AC-21.2`, `AC-21.3` | Rust + UI | Trash hides from Search/Autofill/TOTP & restores within 30d; Conflict Review promotes/dismisses `is_conflict_archive = 1` & siblings; `export_pepper_key` requires `master_password`, `FLAG_SECURE`, logs `PEPPER_EXPORTED`. |
| `AC-22.1`, `AC-22.2`, `AC-22.3` | Rust + E2E | Excluded pkg/domain never prompts; `192.168.1.1`/`127.0.0.1:8080`/`nas.local` match cleanly; TOTP drift `> 15s` warns + manual offset + copy-next `< 3s`; 30s auto-re-mask + configurable clipboard timer. |

## Additional Negative & NFR Verification Matrix (`NFR-01`–`NFR-08`)

| Scenario / NFR | Verification Test |
| --- | --- |
| **Desktop `v2.3.4+` Upper-Bound Gate** | Unpatched `v3` DB rejected cleanly by `v2.3.4+` with `UnsupportedSchemaVersion` & zero writes. |
| **Disk Full (`SQLITE_FULL` / `ENOSPC`)** | Mid-save, mid-rotation, mid-`v2->v3` rebuild leaves original DB & `passwords.pre_aad_v4.db` intact. |
| **WCAG AA Contrast (`NFR-05`)** | Automated `Paparazzi`/`Roborazzi` + luminance check asserts light-mode accent **`#047857`** `>= 4.5:1` text / `>= 3.0:1` UI (catches `#10B981` `2.54:1` fail!) + OLED `#000000` mode. |
| **Biometric Cancel / Lockout** | Cancel, `ERROR_LOCKOUT`, `LOCKOUT_PERMANENT`, `HW_UNAVAILABLE`, `NONE_ENROLLED` all fall back gracefully to Master Password. |
| **`-1y` Clock Rollback & `SIGKILL`** | Turning clock back `-1y` cannot bypass `local_state.db` cooldown; `SIGKILL` mid-`FullKeyRotation` / pre-`SYNC_COMMIT_END` / mid-print sweeps temp files on restart with 0 partial commits. |
| **Locale, Traversal & Multi-Window** | Turkish `tr_TR` `I`/`i` Crockford & domain lowercasing; `../` profile names rejected; split-screen/cast virtual display `FLAG_SECURE`; `adb backup` dry-run confirms 0 data extracted; `APK Sig v3` key rollover & `min_version_code` downgrade rejected. |
| **`NFR-01`–`NFR-08` Gate** | `NFR-01` latency bench (`<150 ms` Autofill, `<2s` sync), `NFR-03` Airplane Mode pcap = 0 packets, `NFR-04` `<30 MB` APK + 16 KB emulator, `NFR-07` offline `cargo vendor`, `NFR-08` all 6 honest notices present! |

---

## Coverage Targets

| Module / Suite | Target | Enforcement |
| --- | --- | --- |
| `apm-crypto` (new helpers) | **>= 95%** line coverage | `cargo llvm-cov` |
| `apm-core::sync_delta` + `recovery_codes` + `login_2fa_state` + migration | **>= 90%** branch/line + proptest fuzz | CI gate |
| `apm-services::sync_p2p` + `net_guard` + `breach_check` | **>= 85%** + adversarial negative tests | CI gate |
| `apm-mobile-ffi` (`qr_decode` + API guards) | **>= 80%** + QR corpus fixtures | CI gate |
| Android `security/` + `autofill/BrowserCertAllowlist` + `AppContainer` | **>= 85%** JVM unit tests | Gradle `jacoco` |
| `Mobile_app` Compose UI & Critical E2E | **100%** of `AC-01`–`AC-17`, `AC-21`, `AC-22` pre-`v1.0` · `AC-18`–`AC-20` pre-`v1.1` | Release gate |
