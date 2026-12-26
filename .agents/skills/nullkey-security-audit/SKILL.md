---
name: nullkey-security-audit
description: >
  Deep security, leak, crypto, IPC, and code-quality audit skill tailored specifically
  for the NullKey desktop password manager (Tauri v2 + Rust workspace + React/TypeScript
  + Post-Quantum Crypto + local llama.cpp engine + Quantum Safe external vaults).
  Use whenever auditing NullKey code, before releases, after adding new specs/features,
  or when checking for security flaws, secret leaks, memory/zeroization gaps, or code
  improvements.
---

# NullKey Desktop Security & Code Quality Audit

A focused, evidence-only audit playbook for NullKey (`D:\All Project\NullKey`). Every reported
finding MUST include `file:line`, the exact quoted code (<= 8 lines), a concrete trigger or
attack scenario, real impact, severity (`P0` / `P1` / `P2` / `P3`), and a prose fix.

---

## Audit Rules

1. **Read-only audit.** Never modify application code during an inspection pass unless asked.
2. **Evidence or silence.** Never infer a bug from a name alone — read the actual implementation,
   callers, and error paths. If a search finds nothing, name the exact search.
3. **Never inspect secrets.** Never open `.env`, `*.key`, or credential stores; report existence
   and `.gitignore` coverage only. Redact any hardcoded secret literal as `[REDACTED]`.
4. **Honest coverage.** Explicitly list what was fully read, partly scanned, and not read.

---

## Phase 1 — Tauri v2 Desktop Trust Boundary

Check:
- `crates/apm-ui/src-tauri/tauri.conf.json`
  - Strict `app.security.csp` (no `'unsafe-eval'`, tight `connect-src`, `img-src`, `script-src`, `object-src 'none'`).
  - `dangerousDisableAssetCspModification` absent/false.
  - `updater` endpoint uses HTTPS only and pinned public key (`pubkey`) is valid.
  - Custom protocols (e.g., `nksafe://`) enforce auth/session, size caps, safe `Content-Type` / `nosniff`, and reject traversal.
- `crates/apm-ui/src-tauri/capabilities/*.json`
  - Least-privilege permissions (no wildcard `fs:allow-read` / `shell:allow-execute`).
  - Remote URLs never granted IPC access.
- `crates/apm-ui/src-tauri/src/main.rs` & `state.rs`
  - Every mutating or secret-reading IPC command checks `require_session()` and blocks/isolates Duress Mode where required.
  - `lock_epoch` / `active_profile_id` TOCTOU guards on async commands that await outside the state lock.
  - Vault lock (`Ctrl+L`), sleep/suspend, Windows lock, and idle timeout wipe DEKs, stop `llama-server.exe`, unload `candle` weights, close Quantum Safe handles, and clear clipboard.

---

## Phase 2 — Cryptography, Memory Hygiene & Key Handling

Scan `crates/apm-crypto/`, `crates/apm-core/`, `crates/apm-services/`:
- KDF (`Argon2id`): non-blocking (`spawn_blocking`) outside global write locks; validated parameters.
- AEAD (`XChaCha20-Poly1305` / `AES-256-GCM`): unique CSPRNG nonces, domain-separated AAD, zero hardcoded keys/IVs.
- PQC (`ML-KEM-1024`, `ML-DSA-87`): proper encapsulation/verification; fail-closed on invalid tags/signatures.
- Memory hygiene: `Zeroizing<T>` on keys/passwords/decrypted buffers; avoid cloning secrets into `String`/`Vec<u8>` unnecessarily; no plaintext secrets passed to React unless explicitly revealed.
- Constant-time comparisons (`subtle::ConstantTimeEq`) for OTPs, HMACs, API tokens, and password checks.
- Audit `#[allow(unsafe_code)]` blocks (Win32 FFI, Job Objects, ACLs, `VirtualLock`, IPC pipes) for handle leaks, double-close, invalid pointer casts, and missing error checks.

---

## Phase 3 — Secret Leaks & Side Channels

Grep and manually inspect:
- Logging/stdout: `println!`, `eprintln!`, `dbg!`, `tracing::*`, `log::*`, `console.log`/`warn`/`error` — confirm no passwords, OTPs, share tokens, API keys, DEKs, raw URLs with query secrets, or decrypted note bodies are emitted.
- Error messages returned across IPC: must not leak stack traces, secret values, or raw internal credentials.
- Process spawning (`std::process::Command` / `tokio::process::Command`):
  - No secrets passed in argv (`Command::arg`) where local process inspection (`Get-CimInstance Win32_Process`) can read them.
  - Ephemeral secret files (e.g. `--api-key-file`) created in private temp dirs, deleted immediately once consumed, and never world-readable.
  - `CREATE_NO_WINDOW` set on Windows GUI child processes.
  - Absolute/validated binary paths (no PATH hijacking).
- Clipboard & temp files: auto-clear countdown uses generation counter; decrypted previews never written to disk unnecessarily.

---

## Phase 4 — Filesystem, Network & Subprocess Hardening

Check `llama_engine.rs`, `local_llm.rs`, `quantum_safe.rs`, `safe_shield.rs`, `sharing.rs`, `importer.rs`, `export.rs`, `gdrive.rs`, `breach_check.rs`, `gateway_client.rs`, `ssh_agent.rs`:
- **Path safety:** canonicalize & block `..` traversal, symlinks/reparse points, protected vault/AppData directories, and drive roots before recursive delete or extract.
- **Archive extraction:** Zip-Slip checks, symlink rejection, decompression bomb / max extracted byte caps, and SHA-256 verification *before* extraction or execution.
- **Localhost servers (`llama-server`, share server):** bind to `127.0.0.1:0` (not `0.0.0.0`), require constant-time auth token, disable web UI (`--no-webui`), enforce body size limits and timeouts, kill on lock & exit via Win32 Job Object.
- **Outbound HTTPS:** pinned TLS / redirect validation / SSRF protection on user-supplied URLs / timeouts / max response body caps.
- **Download integrity:** TLS + pinned SHA-256 + atomic staging rename.
- **Anti-rollback & tamper monitoring:** atomic writes, shadow mirrors, external anchors, ACL restoration via RAII guards.

---

## Phase 5 — Concurrency, Panics & Code Quality

- No `.unwrap()` / `.expect()` / unchecked indexing on IPC inputs, files, network responses, or LLM outputs.
- No global `RwLock`/`Mutex` held across `.await` network/disk/KDF calls.
- Cancel flags respected during downloads, clean uninstall, and long loops.
- Duplication / dead code / monolithic files / missing test coverage on high-risk security paths.

---

## Phase 6 — Frontend (`crates/apm-ui/frontend/src/`)

- Zero `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `eval`, `new Function`, or unsafe `javascript:`/`data:` `href`/`src` sinks.
- No `window.prompt`, `window.confirm`, or `window.alert` (use accessible in-app modals).
- `useEffect` listeners (`subscribeEvent`, DOM/window listeners, timers) properly cleaned up on unmount.
- No stale closures over active IDs/epochs across async IPC calls.
- Sensitive data (passwords, API keys, recovery shares) never stored in `localStorage`/`sessionStorage` or left in React state after lock/close.
- Light & dark theme contrast and text selection legibility.

---

## Phase 7 — Report Format

Write findings to `SECURITY_AUDIT_<YYYY-MM-DD>.md` at repo root with:
1. Summary & Severity Counts (`P0` Blocker, `P1` Defect, `P2` Polish, `P3` Nit)
2. Coverage Table (Read / Scanned / Not Read)
3. Verified Findings (with `file:line`, quoted code, trigger, impact, prose fix)
4. Codebase & Architecture Improvements (prioritized)
5. What Is Already Strong (factual, no hype)
6. Exact commands for dynamic checks (if not run locally)
