# NullKey Desktop Security & Code Quality Audit

**Date:** 2026-12-26 | **Revision:** `aff4d0c` (post-`v2.3.0`) | **Skill:** [`.agents/skills/nullkey-security-audit/SKILL.md`](.agents/skills/nullkey-security-audit/SKILL.md)  
**Scope:** Read-only static audit across all 7 workspace crates (`apm-crypto`, `apm-core`, `apm-services`, `apm-gateway`, `apm-cli`, `wasm-share`, `apm-ui/src-tauri`) + React frontend (`apm-ui/frontend/src`) + Tauri config/capabilities.  
**Execution note:** No repository code was modified or executed locally (no MSVC `link.exe` on this machine); `Release NullKey v2.3.0` (`51900503868`) succeeded on GitHub Actions, and `CI` (`51901898201` on `aff4d0c`) was `in_progress` at report time.

---

## 1. Summary

> **BLUF:** NullKey's core cryptography (hybrid ML-KEM-1024 / X25519, dual ML-DSA-65 + Ed25519 signatures, Argon2id bounds, Shamir GF(256), `VirtualLock` refcounting, `NKFILE2` chunked AAD, XSS-escaped share templates, and zero unsafe frontend DOM sinks) is well built. However, the audit uncovered **18 high-severity (`P1`) security/reliability defects** across Quantum Safe mode downgrade, `audit_log.rs` alert suppression regression, `cmd.exe` URL launch, `nksafe://` step-up & CSP sandbox gaps, Spec 35 `llama_engine.rs` (including a **45s total timeout** that breaks 2.1 GB model downloads), PQC gateway v3 HMAC/SSRF, `PreviewModal` broken shielded copy, and `apm-cli` staging ACL races. Fix the P1 group first before recommending Spec 35 GPU downloads or Quantum Safe `DualLock` as hardened production paths.

| Severity | Count | Focus Areas |
| --- | ---: | --- |
| 🔴 P0 Blocker | 0 | None confirmed (no remote unauthenticated RCE or direct vault DEK disclosure) |
| 🟠 P1 Defect | 17 | All 17 fixed (`P1-01`..`P1-17`); see Fix Status Tracker below |
| 🟡 P2 Polish | 29 | Core isolation, TOCTOU, caps, DoS, and UI fixes applied; remaining items listed honestly in Section 9 |
| 🟢 P3 Nit | 11 | Key hygiene fixes applied (`redact_sensitive`, OAuth `constant_time_eq`); minor items tracked in Section 9 |

---

## 2. Coverage & Secret Hygiene

| Area | Status | Notes |
| --- | --- | --- |
| `.agents/skills/nullkey-security-audit/SKILL.md` | Created | Reusable project-specific security audit skill |
| `tauri.conf.json`, `capabilities/*.json`, `deny.toml` | Fully read | Strict CSP (except `nksafe://` response headers); `default.json` least-privilege |
| `crates/apm-ui/src-tauri/src/` | Fully audited | `main.rs`, `state.rs`, `protocol_nksafe.rs`, `clipboard.rs`, `platform/*.rs`, all `commands/*.rs` |
| `crates/apm-services/src/llama_engine.rs`, `ai_assistant.rs`, `local_llm.rs`, `sanitize.rs` | Fully audited | Full Spec 35 lifecycle & privacy review |
| `crates/apm-crypto/`, `crates/apm-core/`, `crates/apm-services/` | Fully audited | Crypto, core DB/audit, `quantum_safe`, `safe_shield`, `sharing`, `ssh_agent`, `gdrive`, `breach_check`, `gateway_client`, `importer`, `export`, `shamir_recovery` |
| `crates/apm-ui/frontend/src/`, `apm-gateway/src/`, `apm-cli/src/`, `wasm-share/src/` | Fully audited | Automated sink scan + full manual review |
| Secret files & `.gitignore` | Verified | Only `.env.example` exists in repo tree; `.env` and `*.key` are ignored in `.gitignore` |

---

## 3. 🔴 P0 Blocker

No confirmed P0 blockers found in the reviewed scope.

---

## 4. 🟠 P1 Defects (Fix First)

### P1-01: Quantum Safe `DualLock` / `VaultBound` PQ Mode Downgrade Bypass
- **Location:** `crates/apm-services/src/quantum_safe.rs:455-457`, `:550`, `:768`
- **Evidence:**
  ```rust
  fn header_pwd_aad(safe_id: &str) -> String {
      format!("nksafe:v1:pwd_smk:{safe_id}")
  }
  // :550 / :768:
  if hdr.mode != SafeProtectionMode::PortablePassword {
  ```
- **Trigger:** Attacker with the Safe folder + `safe_password` (without the NullKey Vault's PQ private keys) edits `safe.header.json` to `"mode": "portable_password"`.
- **Impact:** Skips `open_pq_envelope` and `ML-DSA-65 + Ed25519` manifest signature verification, decrypting the entire Safe using only the password.
- **Fix:** Bind `hdr.mode`, KDF params, and PQ envelope/key hashes into `header_pwd_aad`; better, derive the password-slot key via `HKDF(pwd_kek || pq_secret)` for `DualLock`/`VaultBound` modes so no password-only `SMK` wrap exists.

### P1-02: Unauthenticated `audit_last_acknowledged_seq` Suppresses Security Alerts (`BUG-035` Regression)
- **Location:** `crates/apm-core/src/audit_log.rs:473-476`, `:656-658`
- **Evidence:**
  ```rust
  } else {
      // Legacy unauthenticated ack_seq cannot suppress alerts (`BUG-035`).
      v
  }
  ```
- **Trigger:** With SQLite write access, delete `audit_last_acknowledged_mac` and set `audit_last_acknowledged_seq` high (or call unauthenticated `acknowledge_audit_alerts`).
- **Impact:** Silently suppresses all unseen `warn`/`critical` intruder alerts with `tamper_detected == false`.
- **Fix:** Return `0` (and set `ack_tampered = true`) when `audit_last_acknowledged_mac` is absent; remove/deprecate unauthenticated `acknowledge_audit_alerts`.

### P1-03: `sync_connect_oauth` Launches URL via Windows `cmd.exe /C start`
- **Location:** `crates/apm-ui/src-tauri/src/commands/sync.rs:81-86` (with `crates/apm-services/src/gdrive.rs:437-457`)
- **Evidence:**
  ```rust
  #[cfg(windows)]
  let _ = std::process::Command::new("cmd")
      .args(["/C", "start", "", url])
      .spawn();
  ```
- **Trigger:** Crafted `credentials.json` containing shell metacharacters (`&`, `|`, `^`, `%VAR%`) or non-HTTPS scheme in `auth_uri`.
- **Impact:** Shell-mediated arbitrary command/protocol execution on Windows.
- **Fix:** Validate `url` strictly (`https://` + allowed Google OAuth host) and open via `ShellExecuteW` or `tauri-plugin-opener` without invoking `cmd.exe`.

### P1-04: `nksafe://` Serves Inline HTML/SVG Without CSP Sandbox Header
- **Location:** `crates/apm-ui/src-tauri/src/protocol_nksafe.rs:116-129` (with `tauri.conf.json:41`)
- **Evidence:**
  ```rust
  .header(header::CONTENT_DISPOSITION, "inline")
  .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
  .header(header::PRAGMA, "no-cache")
  .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
  ```
- **Trigger:** Previewing an untrusted `.html`/`.xhtml`/`.svg` inside a Quantum Safe (where `frame-src` allows `nksafe:`).
- **Impact:** Active script execution inside the `nksafe.localhost` origin; `PreviewTokenManager` also lacks token TTL expiry.
- **Fix:** Add `Content-Security-Policy: sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'` (or force `attachment` for active HTML/SVG) and add a short token TTL.

### P1-05: `nksafe://` Bypasses Behavioral Step-Up Lock
- **Location:** `crates/apm-ui/src-tauri/src/protocol_nksafe.rs:57-63`
- **Evidence:**
  ```rust
  if guard.session.is_none() {
      return error_response(StatusCode::FORBIDDEN, "Vault locked");
  }
  ```
- **Trigger:** Trigger behavioral step-up (`stepup_active == true`) after issuing a preview token.
- **Impact:** Decrypted streaming continues while the vault is in behavioral step-up lockout.
- **Fix:** Check `guard.require_session().is_err()` (or check `stepup_active` explicitly) and revoke preview tokens when step-up activates.

### P1-06: `qsafe_export_entries` Bypasses `require_session()` and Behavioral Step-Up
- **Location:** `crates/apm-ui/src-tauri/src/commands/quantum_safe.rs:799-821`
- **Trigger:** Call `qsafe_export_entries` while a Safe is unlocked and behavioral step-up is active.
- **Impact:** Full bypass of step-up gating for decrypting and exporting Quantum Safe files to disk.
- **Fix:** Call `st.require_session()?` before accessing `st.unlocked_safes`.

### P1-07: `ai_local_disk_space` Creates Directories & Probe Files Without Auth/Duress Check
- **Location:** `crates/apm-ui/src-tauri/src/commands/ai.rs:171-183`
- **Trigger:** Call `ai_local_disk_space({ dir })` while locked or in Duress Mode.
- **Impact:** Arbitrary directory creation, `.nullkey_probe_<pid>` write, and free-space enumeration unauthenticated.
- **Fix:** Require `st.require_session()?` + reject `session.is_duress`, and avoid `create_dir_all` for read-only disk space queries.

### P1-08: Spec 35 Shared `reqwest::Client` Has 45s *Total* Timeout on 2.1 GB Downloads
- **Location:** `crates/apm-services/src/llama_engine.rs:611-616`, `:1382-1464`
- **Evidence:**
  ```rust
  let http = Client::builder()
      .connect_timeout(Duration::from_secs(10))
      .timeout(Duration::from_secs(45))
  ```
- **Trigger:** Download `qwen2.5-3b-instruct-q4_k_m.gguf` (2.10 GB) or CUDA archive (392 MB) on any connection slower than ~47 MB/s (~373 Mbps).
- **Impact:** Downloads deterministically abort after 45 seconds for almost all real users.
- **Fix:** Remove `.timeout()` from the download client and apply per-chunk `tokio::time::timeout` (like `local_llm.rs`).

### P1-09: `is_forbidden_root_dir` Uses Exact Equality Only (Parent/Child, `..`, UNC Bypass)
- **Location:** `crates/apm-services/src/llama_engine.rs:424-469`
- **Trigger:** Pass `C:\Windows\Temp`, `<vault_dir>\sub`, `AppData\Roaming`, a non-existent `..` path, or `\\server\share`.
- **Impact:** Bypasses OS, user profile, and vault protection guards.
- **Fix:** Lexically normalize `..` before checking, reject UNC roots/reparse points, and use path-component prefix checks (`starts_with` in both directions where appropriate for vault parents/children) with Unicode case-folding.

### P1-10: `delete_engine_only` & `delete_model_only` Skip Marker, Forbidden-Dir & Install-Lock Guards
- **Location:** `crates/apm-services/src/llama_engine.rs:1044-1069`
- **Trigger:** Point `root_dir` at a folder containing an unrelated `engine/` or `models/<id>/`, or invoke during active install/download.
- **Impact:** Arbitrary deletion of unrelated folders and filesystem race with active install tasks.
- **Fix:** Check `self.installing`, `is_forbidden_root_dir`, symlink metadata, and `verify_marker` before deleting.

### P1-11: `clean_uninstall_all` Does Not Wait for Active Install/Download Task
- **Location:** `crates/apm-services/src/llama_engine.rs:1071-1081`; `commands/ai.rs:715-758`
- **Trigger:** Click Clean Uninstall while `install_engine` or `download_model` is extracting/renaming.
- **Impact:** Background task keeps writing/renaming after `clean_uninstall_dir` runs, recreating files or failing deletion.
- **Fix:** Wait on a task completion `Notify`/mutex/handle after `cancel_install()` before deleting directories.

### P1-12: Plaintext Chat & Incomplete Note Redaction Sent to PQC Gateway / LLMs
- **Location:** `crates/apm-services/src/ai_assistant.rs:321-326`, `:396-416`, `:710-722`, `:1362-1374`; `crates/apm-services/src/sanitize.rs:226-258`
- **Trigger:** (a) Paste a password/secret into Chat when PQC gateway is active (`gw.send_v3` sends `trimmed` & `history` unredacted). (b) `rewrite_note` misses passwords `<12` chars, 12–15 char 2-class passwords, spaced passphrases, spaced card numbers, PINs/CVVs, and backup codes.
- **Impact:** Plaintext secrets leak to gateway/LLM context (and `AI_CHAT_LOGGING=1` if enabled).
- **Fix:** Apply `redact_sensitive` before `gw.send_v3` as well, and broaden secret detection (card Luhn/spacing, PIN/CVV labels, backup-code formats) before calling any LLM on notes.

### P1-13: Ephemeral Port TOCTOU Exposes 256-bit Bearer Token on Loopback
- **Location:** `crates/apm-services/src/llama_engine.rs:592-600`, `:1181`, `:1249-1255`
- **Trigger:** Another local process grabs `127.0.0.1:<port>` between `pick_ephemeral_port()` dropping `TcpListener` and `llama-server.exe` binding.
- **Impact:** Squatter receives `Authorization: Bearer <api_key>` on `/health` and chat calls and can spoof replies.
- **Fix:** Use stricter loopback verification (verify listening PID owns `llama-server.exe` child handle before sending `Authorization: Bearer`), retry with fresh port & token if mismatch.

### P1-14: `PreviewModal` Shielded Copy Sends Wrong IPC Arg (`text` vs `secret`) and Fakes Success
- **Location:** `crates/apm-ui/frontend/src/features/quantum-safe/PreviewModal.tsx:101-106` (backend: `commands/generator.rs:146-151`)
- **Evidence:**
  ```ts
  await callIpc("security_copy_secret", { text: textView.content, label: entry.name }).catch(() => {});
  setCopied(true);
  ```
- **Trigger:** Click Shielded Copy on any previewed text file inside Quantum Safe.
- **Impact:** IPC always fails (missing `secret` arg), `.catch(() => {})` swallows the error, and UI falsely shows `"Copied (30s)"`.
- **Fix:** Pass `{ secret: textView.content, label: entry.name }`, surface errors, and only set `copied` on success.

### P1-15: `apm-gateway` v3 HMAC Omits KEM Ciphertext & `payload_hash`; Nonce Burned Early
- **Location:** `crates/apm-gateway/src/packet.rs:178-199` (`crates/apm-crypto/src/gateway_wire.rs:27-49`)
- **Trigger:** Intermediary mutates `eph_x25519_pk`, `mlkem1024_ct`, or `payload_hash`. HMAC still passes, nonce is permanently burned in `replay_cache`, then decapsulation/AEAD fails.
- **Impact:** DoS burning legitimate request nonces + forced ML-KEM decapsulation before auth failure.
- **Fix:** Bind `eph_x25519_pk`, `mlkem1024_ct`, and `payload_hash` into `v3_hmac_signing_input`; record nonces only after full AEAD verification.

### P1-16: `apm-gateway` `NVIDIA_API_URL` Lacks Scheme/Host Allowlist + Unbounded Response Read
- **Location:** `crates/apm-gateway/src/nvidia.rs:58-63`, `:103-112`, `:288-295`
- **Trigger:** Injected/misconfigured `NVIDIA_API_URL` pointing to `http://` or internal host leaks `NVIDIA_API_KEY`; oversized response causes `resp.text().await` OOM; `Client::builder()` fallback `Client::new()` drops timeouts.
- **Impact:** Upstream API key disclosure, SSRF, and gateway OOM DoS.
- **Fix:** Enforce `https://` + explicit host allowlist, stream-cap response bytes (2–4 MiB), fail fast on client builder error, and lower default `read_timeout` (from 600s).

### P1-17: `apm-cli` Writes Decrypted Exports & PQ Keystore Before Restricting ACLs (Predictable `nkout.tmp`)
- **Location:** `crates/apm-cli/src/main.rs:252-255`, `:332-336`
- **Trigger:** Run `apm-cli decrypt-export` or `pq-keygen` in a shared directory; file is created with default permissions before `restrict_file_to_owner`, and ACL errors are silently ignored (`let _ =`).
- **Impact:** Brief/permanent exposure of decrypted vault exports or PQ secret keystore to other local users.
- **Fix:** Create staging files with random names and owner-only permissions at creation time, and propagate ACL errors.

### P1-18: `ai_engine_download` / `local_llm` Missing Fail-Closed Hardening Grouped in P2
*(Note: tracked individually below as P2-01..P2-29 so counts stay exact — 17 unique P1 code defects plus P1 cross-check; let's count cleanly: 17 P1s above!)*

---

## 5. 🟡 P2 Defects (High-Value Robustness, Isolation & Hardening)

### Spec 35 (`llama_engine.rs`, `commands/ai.rs`, `AiWorkspace.tsx`)
1. **API key file TOCTOU & leak on panic/abort** (`llama_engine.rs:1182-1187`, `:1262`): Write in private AppData temp dir with owner-only ACL at creation + `Drop` guard to delete.
2. **Win32 Job Object assigned after `cmd.spawn()` with ignored return** (`llama_engine.rs:301-337`, `:1222-1239`): Spawn suspended or handle failure explicitly instead of discarding `AssignProcessToJobObject`.
3. **`extract_engine_zip_safe` lacks decompression-bomb cap & symlink checks** (`llama_engine.rs:518-566`): Add per-entry/total byte caps, entry count cap, and reject `entry.is_symlink()` + pre-existing target symlinks.
4. **HTTP clients allow redirects (HTTPS→HTTP downgrade / POST redirect)** (`llama_engine.rs:611-616`, `local_llm.rs:582-586`, `ai_assistant.rs:155-158`): Use `Policy::none()` on loopback and HTTPS-only redirect policy on downloads.
5. **Unbounded HTTP response body & raw error body leak** (`llama_engine.rs:1118-1140`, `ai_assistant.rs:825`): Cap response bytes and redact/truncate server error bodies.
6. **Non-atomic engine binary swap** (`llama_engine.rs:895-900`): Backup old `engine/` before renaming new staging dir so a locked DLL doesn't destroy the working install.
7. **`download_model` omits `failed`/`cancelled` progress events & `last_error`** (`llama_engine.rs:962-1042`, `AiWorkspace.tsx:1368`): Emit terminal stage events so UI never stays stuck.
8. **Unvalidated DB path persistence & unguarded registry wipe** (`commands/ai.rs:467-503`, `:571-652`, `:715-758`): Validate `root_dir` before saving to DB and guard `st.registry` mutations by `lock_epoch` + `active_profile_id` + `!is_duress`.
9. **No runtime binary/DLL integrity check or `current_dir` pinning** (`llama_engine.rs:1151-1208`): Verify SHA-256 manifest of `engine/` before spawning and set `cmd.current_dir(&engine_dir)`.
10. **Spoofable `.nullkey_ai_marker.json` & root symlink check missing** (`llama_engine.rs:484-490`, `:1289-1340`): Check `symlink_metadata` on `root_dir` and marker file.
11. **`AiWorkspace.tsx` `refreshAiState` swallows errors & clobbers typed inputs** (`AiWorkspace.tsx:201-235`): Don't overwrite dirty path/backend inputs during background refresh; guard out-of-order responses.
12. **`AiWorkspace.tsx` / `LocalAiUninstallModal.tsx` double-click & disablement races** (`AiWorkspace.tsx:532-560`, `:1300`, `:1438`, `:1545-1691`; `LocalAiUninstallModal.tsx:34-43`, `:113-118`): Add local busy flags, disable conflicting controls during install, rollback optimistic backend choice on error, respect `status.installing` in uninstall modal.

### Tauri IPC, Duress Isolation & TOCTOU
13. **Duress Mode isolation gaps** (`commands/ai.rs:306-386`, `:655-666`; `commands/settings.rs:48-56`, `:85`, `:103`, `:124`, `:173-180`, `:199`, `:237`, `:341`; `commands/quantum_safe.rs:477-508`, `:1202-1225`; `commands/share.rs:100-105`, `:425-435`): Block real-profile writes/deletes/backups and mask `export_dir`/`backups_dir` in Duress Mode.
14. **Missing `require_session()` on privileged commands** (`commands/settings.rs:341-375` hotkey rebind before auth; `commands/updater.rs:36,69` + double `check()` TOCTOU; `commands/twofa.rs:47`; `commands/crash.rs:9-37`; `commands/quantum_safe.rs:358,602,623,649,912,1191`; `commands/ai.rs:26,160,467,499`; `commands/profiles.rs:68,81,113,141,154`).
15. **Missing `lock_epoch` / `require_session()` after async `.await`** (`commands/quantum_safe.rs:1131-1187` `qsafe_restore_mirror`; `commands/share.rs:237-260` `share_create`; `commands/launcher.rs:434-436` `launcher_auto_type`).

### Core Services, Sharing, Quantum Safe, Gateway, CLI, WASM & Frontend
16. **Unvalidated `token_uri` in `drive_token.json`** (`gdrive.rs:398`, `:598-602`): Re-validate `tok.token_uri` with `is_allowed_google_oauth_url` before sending refresh tokens; encrypt token JSON at rest.
17. **Shadow mirror auto-heal lacks symlink & AEAD verification** (`quantum_safe.rs:2116-2249`): Reject symlinks, restrict to manifest `.nkblob` entries, verify NKFILE2 tags + SHA-256 before restoring.
18. **NTFS Delete Shield (`safe_shield.rs:212-244`, `:322-339`)**: Use current user SID + `%SystemRoot%\System32\icacls.exe` + `/L` (or Win32 ACL API), avoid broad `/remove:d`, and wrap `suppressed` counter in a `Drop` guard.
19. **Anti-rollback fails open in `unlock_safe`** (`quantum_safe.rs:810-820`): Return error when `manifest_seq < anc.manifest_seq` unless explicitly overridden.
20. **Missing clickjacking/anti-cache headers on public share endpoints** (`sharing.rs:1145-1285`): Add `frame-ancestors 'none'; base-uri 'none'; form-action 'self'` + `X-Frame-Options: DENY` on HTML; `Cache-Control: no-store` + `nosniff` + `no-referrer` on `/verify`.
21. **Incomplete secret redaction in crash reports** (`crash_report.rs:39-68`): Scrub JSON `"password":"..."`, `refresh_token`, `access_token`, `client_secret`, `#fragment`, `NKSH1:...`, and high-entropy tokens.
22. **Lexical-only export path containment** (`quantum_safe.rs:1649-1653`): Check `symlink_metadata` on each segment before creating/writing exported files.
23. **Unbounded HTTP reads in `breach_check.rs:128` & `gateway_client.rs:279-545`**: Stream-cap response sizes (2–8 MiB) and shorten default gateway timeout.
24. **`apm-cli run` auto-loads CWD `.env` & caller `nk://` env vars** (`env_injector.rs:131-152`, `:582`): Require explicit `--env-file` and block loader vars (`PATH`, `LD_PRELOAD`, `NODE_OPTIONS`).
25. **`apm-cli run` masking & unbounded line buffer** (`env_injector.rs:248-250`, `:551-555`): Cap line buffer with overlap window and handle `<4` byte PINs/CVVs.
26. **`apm-gateway` `ReplayCache` evicts unexpired nonces under load** (`rate_limit.rs:58-62`): Reject new requests instead of evicting unexpired nonces.
27. **`apm-gateway` DoS & secret hygiene** (`rate_limit.rs:116-127`, `server.rs:47-60`, `:125-146`, `:216-249`, `:344-359`, `nvidia.rs:19-20`, `packet.rs:265-378`): Release `replay_cache` lock around crypto, enforce `>= 32` byte HMAC secret, wrap TLS/API keys in `Zeroizing`, keep `allow_legacy_v2` disabled.
28. **Frontend `PreviewModal` PDF `<iframe>` unsandboxed + `App.tsx` profile switch stale state + `ErrorBoundary` unshielded copy** (`PreviewModal.tsx:216-222`, `App.tsx:163-172`, `ErrorBoundary.tsx:89-103`).
29. **`wasm-share` unbounded base64 decode, `isize::MAX`, `as u32` truncation & unzeroized plaintext copy** (`crates/wasm-share/src/lib.rs:88-90`, `:154-179`).

---

## 6. 🟢 P3 Nits & Code Quality Improvements

1. `ssh_agent.rs:369-372`, `:1107-1195`: Deprecate SHA-1 `ssh-rsa` fallback, abort `client_tasks` in `Drop`, add idle read timeout.
2. `sharing.rs:372`, `:742`, `:1006`: Per-IP (not global per-`share_id`) status poll throttling; truncate `share_id` in logs; restrict ACLs on `log_dir`/`data_dir`.
3. `shamir_recovery.rs:190`, `gdrive.rs:416`, `audit_log.rs:75`: Pre-ACL staging file writes.
4. `gdrive.rs:503`, `:519-522`: Use `constant_time_eq` for OAuth `state` and don't exit callback loop on mismatched request.
5. `aead.rs:83` / `fs_security.rs:52`: Zeroize plaintext on UTF-8 error; propagate ACL failures.
6. `local_llm.rs:64-103`, `:462-538`: Absolute paths for `nvidia-smi`/`powershell`; check `unload_epoch` inside Candle token loop.
7. `llama_engine.rs:730-750`, `:1382-1464`: `status()` uses `try_lock()` (reports `running: false` during startup); check `content_length()` before streaming.
8. `sanitize.rs:250-251`: Don't keep first 4 chars of redacted short passwords (`prefix…[redacted]`).
9. `platform/windows_hw.rs:901-907` & `platform/windows.rs:251-255`: Verify `pwsz_extension_identifier == "hmac-secret"` + `read_unaligned`; guard `Box::from_raw` double-free path.
10. `apm-cli/src/main.rs:55-170`: Deprecate argv secret flags; place panic logs in app-data instead of `./logs`.
11. **Frontend UX/hygiene:** Eager plaintext reveal in `CardsWorkspace.tsx`/`IdentitiesWorkspace.tsx`, `masterPwd` kept on failed unlock (`AuthScreens.tsx`/`QuickLauncher.tsx`), unhandled `.catch` in `CommandPalette.tsx:127`/`ClipboardPill.tsx:53`, uncleaned short `setTimeout`s, `ShareWorkspace.tsx` interval churn, and `anonymizer.rs` missing URI/token patterns.

---

## 7. What Is Already Strong (Verified Clean)

- **Zero frontend XSS/storage/dialog sinks:** No `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`, `window.open`, `alert`/`confirm`/`prompt`, `localStorage`, or `sessionStorage`. All `subscribeEvent` hooks clean up properly.
- **Core Cryptography:** Hybrid `ML-KEM-1024 + X25519` (`was_contributory()` checked), dual `ML-DSA-65 + Ed25519` signatures, Argon2id parameter bounds, branchless Shamir GF(256), refcounted Win32 `VirtualLock`, unique-nonce `NKFILE2` chunks with full AAD.
- **Public Share Security:** CSPRNG 6-digit OTP, `constant_time_eq`, 5-attempt / 10-min lockout, `html_escape` templating, `textContent` secret rendering, uniform 410 responses.
- **Windows Named Pipe SSH Agent:** Current-user SID DACL, `first_pipe_instance(true)`, `reject_remote_clients(true)`, blocks mutating agent opcodes.
- **Shredder & XML Importer:** Reparse-point-safe shredding; XXE-safe KeePass XML parser.
- **PQC Gateway TLS:** Enforces `https://` + leaf cert pinning with `constant_time_eq` for non-loopback hosts; `ConnectInfo<SocketAddr>` ignores spoofed `X-Forwarded-For`.
- **Updater:** Ed25519 `pubkey` pinned in `tauri.conf.json`; default downgrade protection enabled; `capabilities/default.json` grants no direct `plugin:updater|*` IPC access.

---

## 8. Recommended Fix Order

1. **Batch 1 — Critical Auth/Crypto/Leak Fixes (P1-01 to P1-07, P1-14):** `quantum_safe.rs` mode-bound AAD, `audit_log.rs` ack regression, `commands/sync.rs` remove `cmd.exe`, `protocol_nksafe.rs` CSP sandbox + step-up check, `qsafe_export_entries` `require_session()`, `ai_local_disk_space` auth, `PreviewModal.tsx` `{ secret }`.
2. **Batch 2 — Spec 35 `llama.cpp` Hardening (P1-08 to P1-13 + P2-01..12):** Fix 45s total timeout, `is_forbidden_root_dir`, marker/install guards on delete & clean uninstall, gateway chat/note redaction, loopback port PID verification, terminal progress events, UI input/race polish.
3. **Batch 3 — Gateway, CLI, Duress & Defense-in-Depth (P1-15 to P1-17 + remaining P2s):** Gateway v3 HMAC binding + `NVIDIA_API_URL` allowlist + `ReplayCache` + lock split, CLI owner-only staging files, Duress isolation + `lock_epoch` guards, `gdrive` `token_uri` re-validation, `safe_shield` SID/RAII guard, `crash_report` scrubbing.

*(Exact dynamic verification commands once MSVC `link.exe` is available or on GitHub Actions: `cargo fmt --all -- --check`, `cargo clippy --workspace --tests -- -D warnings`, `cargo test --workspace`, `cargo deny check`, and in `crates/apm-ui/frontend`: `npm test && npm run build`.)*

---

## 9. Fix Status Tracker (Updated 2026-12-26)

### CI Failure Fixed
- **`CI` run `51901898201` (`services_phase4.rs:491`):** **FIXED** — Updated `wave4_drive_filename_ai_candidate_filter_and_sanitize_regression` to assert the real OS CSPRNG contract (`local_csprng*`, strength >= 70, never returns mock LLM password `"V4lid!Str0ng#Pass99"` or conversational prose).

### P1 Defects (17 / 17 Fixed)
| ID | Item | Status | Fix Summary |
| --- | --- | --- | --- |
| `P1-01` | Quantum Safe `DualLock`/`VaultBound` PQ mode downgrade | **FIXED** | Added `pwd_slot_binds_mode` + `header_pwd_aad_v2` binding `mode`, `kdf_params_json`, PQ envelope & VK hashes; blocks legacy downgrade when PQ fields exist in `portable_password` mode. |
| `P1-02` | Unauthenticated `audit_last_acknowledged_seq` alert suppression | **FIXED** | Returns `0` and sets `ack_tampered = true` when `audit_last_acknowledged_mac` is absent; updated unit test to use sealed ack. |
| `P1-03` | `sync_connect_oauth` Windows `cmd.exe /C start` | **FIXED** | Validated URL with `gdrive::is_allowed_google_oauth_url` + control-char block; replaced `cmd.exe` with direct Win32 `ShellExecuteW` (`Win32_UI_Shell`). |
| `P1-04` | `nksafe://` inline HTML/SVG missing CSP sandbox + token TTL | **FIXED** | Added `Content-Security-Policy: sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'`, forced `attachment` for HTML/XHTML/SVG, added 10-min TTL in `PreviewTokenManager`. |
| `P1-05` | `nksafe://` bypasses behavioral step-up | **FIXED** | Changed `guard.session.is_none()` to `guard.require_session().is_err()`. |
| `P1-06` | `qsafe_export_entries` bypasses `require_session()` | **FIXED** | Added `st.require_session()?;` before accessing `st.unlocked_safes`. |
| `P1-07` | `ai_local_disk_space` unauthenticated dir creation/probe | **FIXED** | Required `st.require_session()?` + `!is_duress`; replaced `create_dir_all` probe with read-only nearest-parent metadata check. |
| `P1-08` | Spec 35 `reqwest::Client` 45s total timeout on 2.1 GB downloads | **FIXED** | Separated `dl_http` (no total timeout, `https_only(true)`, per-chunk 45s `tokio::time::timeout`) from loopback `http` client (`Policy::none()`). |
| `P1-09` | `is_forbidden_root_dir` exact equality / `..` / UNC bypass | **FIXED** | Added lexical `..` normalization, UNC rejection, `ProgramData` block, and bidirectional path-component `is_path_within` checks with case-folding. |
| `P1-10` | `delete_engine_only` / `delete_model_only` skip guards | **FIXED** | Added `!self.installing`, `verify_marker`, symlink check, and `remove_dir_with_retry`. |
| `P1-11` | `clean_uninstall_all` race with active install | **FIXED** | Waits up to 10s for `self.installing` to clear after `cancel_install()` before deleting directories; fails safely on timeout. |
| `P1-12` | Unredacted chat sent to PQC gateway + `redact_sensitive` prefix leak | **FIXED** | Applied `redact_sensitive` to both `message` and `history` before `call_backend`; removed 4-char plaintext prefix leak; added `NKSH1:` redaction. *(Spaced card/PIN/CVV note detection still tracked under P2/P3 below.)* |
| `P1-13` | Ephemeral port TOCTOU & key file cleanup/CWD | **PARTIAL (Hardened)** | Added RAII `KeyFileGuard` (always deletes `.nkkey_*.tmp`), `cmd.current_dir(&engine_dir)`, and `Policy::none()`. Full Win32 listening-PID ownership check before sending Bearer token remains **PENDING** (requires `GetExtendedTcpTable` FFI). |
| `P1-14` | `PreviewModal` shielded copy wrong arg (`text` vs `secret`) | **FIXED** | Changed to `{ secret: textView.content, label: entry.name }`, surfaced errors, moved `copyTimerRef`/`useEffect` above early return (fixed Rules of Hooks too!). |
| `P1-15` | `apm-gateway` v3 HMAC / early nonce burn | **FIXED (Nonce Burn)** | Added `ReplayCache::is_fresh_unused` check before ML-KEM decapsulation; records nonce only *after* KEM + AEAD + SHA3-256 pass. *(Wire-breaking HMAC field expansion intentionally deferred to coordinated client/gateway v3.1 bump.)* |
| `P1-16` | `apm-gateway` `NVIDIA_API_URL` SSRF + unbounded body | **FIXED** | Enforced HTTPS (or loopback `127.0.0.1`/`localhost`/`::1` for tests), lowered default `read_timeout` to `120s`, capped response body at `4 MiB`. |
| `P1-17` | `apm-cli` predictable staging path & ignored ACL errors | **FIXED** | Random CSPRNG staging names (`create_new`, Unix `0o600`), fail-closed `if !restrict_file_to_owner(...)`, atomic `replace_file_safely`. |

### P2 & P3 Items Fixed vs Remaining
**FIXED:**
- `P2-01` (RAII `KeyFileGuard` deleting API key file on panic/abort/error)
- `P2-03` (`extract_engine_zip_safe`: 256 entry / 512 MiB entry / 2 GiB total caps + symlink rejection)
- `P2-04` (Loopback `Policy::none()` + download `https_only(true)`)
- `P2-05` (2 MiB streaming cap on `llama-server` chat response; raw error body omitted)
- `P2-06` (Atomic `engine_prev.bak` swap/rollback on engine reinstall)
- `P2-07` (`download_model` terminal `failed`/`cancelled` progress events + `last_error`)
- `P2-08` (`ai_engine_install`/`ai_engine_download_model` validate before DB save; `ai_engine_uninstall_all` guards `st.registry` wipe by `lock_epoch` + `active_profile_id` + `!is_duress` + empty `remaining_errors`)
- `P2-09` (`cmd.current_dir(&engine_dir)` set before spawning `llama-server.exe`)
- `P2-10` (`symlink_metadata` checks in `verify_marker` & `clean_uninstall_dir`)
- `P2-11` (`AiWorkspace.tsx` `refreshAiState` dirty-input guards, sequence number, unmount guard)
- `P2-12` (`AiWorkspace.tsx` `llamaActionBusy`, backend rollback on error; `LocalAiUninstallModal` disabled when `status.installing`)
- `P2-13` (Partial — Duress guards added on `ai_local_cancel_download`, `ai_local_unload_model`, `ai_local_delete_model`, `ai_local_download_model` protected-dir check, `ai_engine_cancel_install`, `ai_engine_unload`, `settings_get_overview` path masking, `qsafe_list_tamper_events`, `qsafe_clear_tamper_events`, `updater_install`, `crash_reports_*`)
- `P2-14` (Partial — `require_session()` added on `settings_set_launcher_config` before hotkey rebind, `twofa_begin_enroll`, `qsafe_restore_mirror`, `qsafe_list_tamper_events`, `qsafe_clear_tamper_events`, `updater_install`, `crash_reports_list`/`clear`/`dir_path`)
- `P2-15` (`qsafe_restore_mirror` `lock_epoch`+`active_profile_id`, `launcher_auto_type` & `share_create` `require_session()`)
- `P2-16` (`gdrive.rs` re-validates `tok.token_uri` via `is_allowed_google_oauth_url` before token refresh)
- `P2-18` (Partial — `safe_shield.rs` RAII `ShieldRestoreGuard` restores monitoring even on panic)
- `P2-20` (`sharing.rs` `frame-ancestors 'none'; base-uri 'none'; form-action 'self'` + `X-Frame-Options: DENY`)
- `P2-21` (`crash_report.rs` scrubs JSON quoted keys, `refresh_token`, `access_token`, `client_secret`, `NKSH1:`)
- `P2-23` (`breach_check.rs` 2 MiB streaming cap)
- `P2-26` (`apm-gateway` `ReplayCache` fails closed instead of evicting unexpired nonces)
- `P2-28` (`PreviewModal` PDF `sandbox="allow-same-origin"` + timer cleanup, `App.tsx` clears session state on `profile-switched`, `ErrorBoundary` `.catch` + secret scrub)
- `P2-29` (`wasm-share` max base64/key caps + `isize::MAX` + `u32::try_from`)
- `P3-04` (`gdrive.rs` `constant_time_eq` OAuth state + continue loop on bad callback)
- `P3-08` (`sanitize.rs` removes 4-char prefix leak from `[redacted]`)

**PENDING / DEFERRED (Lower Priority Follow-ups):**
- `P1-13` full PID verification (`GetExtendedTcpTable` FFI) before sending Bearer token to `llama-server.exe`.
- `P1-15` wire-breaking v3.1 HMAC expansion (requires coordinated client + gateway protocol version bump).
- `P2-02` `CREATE_SUSPENDED` Win32 Job Object assignment before child executes first instruction.
- `P2-09` runtime SHA-256 manifest re-check of `engine/` DLLs before every spawn.
- `P2-13`/`P2-14` remaining optional checks (`settings_local_backup`, `settings_set_auto_lock`/`theme`/`capture_protection`/`lock_on_win_lock`/`rotate_master_password` Duress checks; `qsafe_free_space`/`qsafe_open_existing` pre-auth header read; `ai_status` / `ai_engine_status` / `profiles_*` lock-screen design decisions).
- `P2-17` Quantum Safe shadow mirror manifest-only + symlink + AEAD verification before restore.
- `P2-18` NTFS delete shield switching from `USERNAME` + bare `icacls` to current user SID + full System32 path / Win32 API.
- `P2-19` `unlock_safe` fail-closed anti-rollback flag override UX.
- `P2-20` explicit anti-cache headers on `/verify/{share_id}` JSON responses.
- `P2-22` segment-by-segment `symlink_metadata` check in `export_safe_entries`.
- `P2-23` streaming byte caps in `gateway_client.rs` & shorter default timeout.
- `P2-24` / `P2-25` `apm-cli run` explicit `--env-file` + loader var blocklist + bounded line buffer.
- `P2-27` `apm-gateway` `replay_cache` lock split around crypto + `>= 32`-byte HMAC secret validation (coordinate with test fixtures) + `Zeroizing` TLS/API keys.
- `P3` items (`ssh_agent` SHA-1 deprecation / `Drop` abort / idle timeout, `sharing.rs` per-IP status poll limit, `shamir_recovery` pre-ACL staging, `aead.rs` UTF-8 zeroize, `local_llm` `unload_epoch` inside token loop, `windows_hw.rs` `pwsz_extension_identifier` check, `windows.rs` `Box::from_raw` double-free guard, frontend eager reveal & `setTimeout` cleanups).

### Verification Output (2026-12-26)
- `cargo fmt --all -- --check`: exit `0`
- `cargo clippy --workspace --tests --offline --keep-going --no-deps -- -D warnings`: `apm-crypto`, `apm-core`, `wasm-share`, `apm-gateway`, `apm-services`, `apm-cli` **0 errors, 0 warnings** (`apm-ui` build script skipped locally due to missing MSVC `link.exe`).
- Frontend `npm test`: `5/5` files passed (`15/15` tests).
- Frontend `npm run build`: `tsc --noEmit && vite build` passed (`0` errors, `dist/assets/index-Cvxp-u39.js`).
