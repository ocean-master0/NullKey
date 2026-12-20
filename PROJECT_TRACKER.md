# Project Tracker — Advanced Password Manager V2 (Rust + Post-Quantum)

> **Workspace Path:** `D:\All Project\Advanced Password Manager V2\`
> **Current Stage:** `Phase 7 Complete — Production Release Ready (All Phases 0–7 Done)`
> **Legacy Reference:** `D:\All Project\Advanced Password Manager\` *(Python V1 — untouched)*
> **Last Updated:** 2026-12-12

---

## 1. High-Level Stage Gate Status

| Stage | Description | Status | Completion | Notes |
|---|---|---|---|---|
| **Stage 0** | Python V1 Full Codebase Audit & PQC/Rust Blueprint | ✅ DONE | 100% | Audited in V1 (`RUST_PQ_REWRITE_PLAN.md`) |
| **Stage 1** | Foundation Docs (4) + Detailed Engineering & UX Specs (13) | ✅ DONE | 100% | Approved by user |
| **Phase 0** | Cargo Workspace Init + Golden Python Test Vectors | ✅ DONE | 100% | `cargo fmt/clippy/test/deny` green; `python_vectors.json` & `v1_sample.db` exported |
| **Phase 1** | `apm-crypto` (ML-KEM-1024, ML-DSA-65, X25519, AEAD, Legacy) | ✅ DONE | 100% | 8/8 crypto & golden tests pass; `clippy -D warnings` & `cargo deny` green |
| **Phase 2** | `apm-core` + `apm-cli` (SQLite v2, Migrator, Health, CRUD) | ✅ DONE | 100% | 7/7 core/parity/migration tests pass; real V1 DB lossless migration verified |
| **Phase 3** | `apm-services` Offline/Local (2FA, Export, HIBP, Sharing + WASM) | ✅ DONE | 100% | TOTP/QR, HIBP cache, AES-256 PDF/TXT/PQVault, `axum` OTP share + Node WASM decrypt pass |
| **Phase 4** | `apm-gateway` + Cloud Sync (`X25519MLKEM768` TLS, Drive `.pqbak`) | ✅ DONE | 100% | `X25519MLKEM768` TLS, PQC `v3.0` + `ML-DSA-65`, 19-pattern Luhn PII anonymizer, pinned client, Ollama, Drive `.pqbak` pass |
| **Phase 5** | `apm-ui` (Tauri v2 Desktop + 3-Pane UI + 10 Workspaces + `Ctrl+K`) | ✅ DONE | 100% | 12 IPC modules, `ClipboardManager` 30s SHA-256 clear, Win32 `WM_POWERBROADCAST` suspend lock, React 19 + Tailwind v4 3-pane UI built cleanly |
| **Phase 6** | Security Audit, Fuzzing, `cargo audit`, Memory-Wipe Check | ✅ DONE | 100% | Windows ACLs (`fs_security`), `pqc.rs` key-temp zeroize, WCAG AA palette, `fuzz/` + 8,500+ mutation fuzz cases pass |
| **Phase 7** | Release Build, Windows Installer & V1→V2 Cutover Test | ✅ DONE | 100% | LTO release `apm-ui.exe`, `apm-cli.exe`, `apm-gateway.exe`, `Advanced Password Manager V2_2.0.0_x64-setup.exe` (5.69 MiB), `docs/MIGRATION_GUIDE.md` & CLI cutover verified |

---

## 2. Completed Deliverables (What Has Been Built So Far)

### Foundational Docs (`docs/00-foundation/`)
- [x] `PRD_DOC.md` — Product vision, personas, goals, non-goals, MVP scope, success metrics
- [x] `MVP_TECH_DOC.md` — Technical MVP definition, deferred hooks, risks, V1 dependencies
- [x] `SYSTEM_DESIGN_DOC.md` — Components, end-to-end flows, key design trade-offs
- [x] `ARCHITECTURE_DOC.md` — Exact Rust + Tauri v2 crate stack, module boundaries, infra shape

### Detailed Engineering & UX Specs (`docs/01-detailed-specs/`)
- [x] `01-product-requirements.md` — 15 numbered functional requirements (`FR-01`..`FR-15`) + NFRs
- [x] `02-user-stories-and-acceptance-criteria.md` — 14 testable user stories (`US-01`..`US-14`)
- [x] `03-information-architecture.md` — Screen inventory, 3-pane navigation map, data groupings
- [x] `04-system-architecture.md` — V1 audit summary, service ring isolation, IPC/HTTP boundaries
- [x] `05-database-schema.md` — Full SQLite `user_version = 2` schema (`vault_keys`, blind indexes)
- [x] `06-api-contracts.md` — Tauri IPC commands, Sharing HTTP API, PQC Gateway `v3.0` API
- [x] `07-monorepo-structure.md` — Feature-isolated workspace layout & pointer table
- [x] `08-computation-logic-engine-spec.md` — PQC KDF/KEM math, strength/health formulas, state machines
- [x] `09-engineering-scope-definition.md` — In/out of scope, assumptions, crate/API dependencies
- [x] `10-development-phases.md` — Phase 0–7 breakdown & exit criteria
- [x] `11-environment-and-devops.md` — Env vars, CI/CD workflow, rollback strategy
- [x] `12-testing-strategy.md` — Unit/integration/E2E/fuzzing plan & `TC-01`..`TC-12` AC traceability
- [x] `13-ui-ux-design-system.md` — Researched 2025/2026 Dark-Neutral Obsidian design system & anti-AI-slop rules

---

## 3. Feature & Module Implementation Backlog (What Remains)

### Phase 0 — Scaffold & Golden Vectors
- [x] Initialize root `Cargo.toml` workspace + `deny.toml` + `.env.example` + `.gitignore`
- [x] Set up `.github/workflows/ci.yml`
- [x] Create 5 compileable crate skeletons (`apm-crypto`, `apm-core`, `apm-services`, `apm-gateway`, `apm-cli`)
- [x] Export Python V1 golden crypto & SQLite fixtures into `tests/golden/` (`python_vectors.json`, `v1_sample.db`)
- [x] Verify `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `cargo deny check`

### Phase 1 — `crates/apm-crypto`
- [x] `kdf.rs`: `Argon2id (64 MiB)` + `pepper.key` + `HKDF-SHA3-256` + V1 PBKDF2-600k
- [x] `pqc.rs`: Hybrid `ML-KEM-1024 + X25519` & Hybrid `ML-DSA-65 + Ed25519`
- [x] `aead.rs` & `blind_index.rs`: `XChaCha20-Poly1305`, `AES-256-GCM`, `AES-256-GCM-SIV`, `BLAKE3` blind index
- [x] `envelope.rs`: `0x04` PQ-sealed envelope & `APMPQ1` encrypted file format
- [x] `legacy.rs`: `0x01`, `0x02` (rand + deterministic), Fernet (`gAAAA`), V1 Argon2id/PBKDF2 verifiers
- [x] `memlock.rs`: `ZeroizeOnDrop` + Windows `VirtualLock` + CSPRNG + constant-time eq
- [x] Golden vector (`python_vectors.json`) & `proptest` suites passing (`8 passed; 0 failed`)

### Phase 2 — `crates/apm-core` & `crates/apm-cli`
- [x] `config.rs`, `error.rs`, `logging.rs` (with `SENSITIVE_KEYS` redaction)
- [x] `db.rs`: SQLite WAL, online `Backup` API, `user_version = 2` DDL & idempotent V1 alter
- [x] `auth.rs` & `vault.rs`: Login backoff, 5-attempt lockout, Two-Tier `VaultSession`, master password rotation, lock wipe
- [x] `passwords.rs`, `notes.rs`, `backup_codes.rs` (per-feature isolated modules)
- [x] `password_utils.rs` & `health.rs` (exact V1 score parity + `password_updated_at` stale check)
- [x] `migration.rs`: Atomic V1→V2 migrator + `.bak` snapshot + quarantine (`crypto_version = 0`)
- [x] `apm-cli`: `status`, `verify`, `migrate`, `backup`, `restore`, `pq-keygen`, `export`, `decrypt-export`

### Phase 3 — `crates/apm-services` (Offline/Local) & `crates/wasm-share`
- [x] `twofa.rs`: TOTP (`totp-rs`) + QR PNG + encrypted setting + lock wipe + 5-try 30s throttle
- [x] `breach_check.rs`: HIBP k-anonymity + `Add-Padding: true` + 30-min cache + offline fallback
- [x] `export.rs`: Master-password-gated `APMPQ1` TXT, AES-256 (`V5/R6`) PDF, `.pqvault`, V1/V2 Decrypt & Preview
- [x] `sharing.rs` & `wasm-share`: `axum` `127.0.0.1:8000`, SSH tunnel (`15s` timeout), OTP 5-try 10m lock, atomic delete, compiled `wasm_share.wasm` E2EE decryptor HTML

### Phase 4 — `crates/apm-gateway` & Cloud Services
- [x] `apm-gateway`: `tokio-rustls` (`X25519MLKEM768`), `v3.0` ML-KEM-1024 + ML-DSA-65 + `--allow-legacy-v2`, replay cache, rate limiter, 19-pattern PII anonymizer, NVIDIA NIM SSE client
- [x] `gateway_client.rs` & `ai_assistant.rs`: Hybrid PQC client + cert pinning + Ollama fallback + sanitizer
- [x] `gdrive.rs`: Google OAuth2 + `zstd` + `0x04` `vault_backup.pqbak` upload & verified restore

### Phase 5 — `crates/apm-ui` (Tauri v2 + Modern Desktop UI)
- [x] `src-tauri`: IPC commands (`commands/*.rs` per feature), auto-lock timer, Windows `WM_POWERBROADCAST` hook, 30s hash-checked clipboard clear
- [x] Frontend Shell: 3-pane Master-Detail layout, Obsidian Dark / Crisp Light themes, `Ctrl+K` Command Palette, 30s clipboard countdown pill
- [x] All 10 Feature Views (`src/features/<feature>/`):
  - [x] `auth` (Create Vault, Unlock, 2FA TOTP modal)
  - [x] `passwords` (List, Inspector, Inline Generator, HIBP check, Repair modal)
  - [x] `notes` (List, Editor/Inspector, Search)
  - [x] `generator` (Studio, Strength meter, AI Analysis modal)
  - [x] `health` (Score ring, KPI tiles, Click-to-fix table)
  - [x] `backup-codes` (Platform tree, Code cards, Used toggle)
  - [x] `share` (Multi-select, Share Everything, Link + OTP modal)
  - [x] `export` (TXT/PDF/PQVault export + Decrypt & Preview panel)
  - [x] `sync` (Google Drive connect, Auto-sync, Backup/Restore, Files modal, Log)
  - [x] `ai` (Analysis, Suggestions, Audit, Chat)
  - [x] `settings` & `twofa` (QR enrollment, Master Password rotation, Auto-lock, PQ Fingerprints)

### Phase 6 — Hardening, Fuzzing & Supply-Chain Audit
- [x] `cargo audit` (0 vulns / 638 deps) + `cargo deny check` (`bans ok, licenses ok, sources ok`) + `npm audit` (0 vulns)
- [x] `fuzz/` crate (`libfuzzer-sys` targets for Linux CI) + deterministic mutation fuzz suites (`apm-crypto` 4,000, `apm-gateway` 2,000, `apm-services` 2,500 inputs)
- [x] Windows NTFS DACL restriction (`fs_security::restrict_file_to_owner` via `SetFileSecurityW`) on `pepper.key`, `passwords.db`, & `drive_token.json`
- [x] Memory-wipe & lock-lifecycle checks + log redaction verification (`security_hygiene.rs`) + `pqc.rs` stack-temp zeroize
- [x] WCAG 2.1 AA contrast check & CSS token hardening in `index.css` & `UiPrimitives.tsx`

### Phase 7 — Release & Cutover
- [x] Optimized fat-LTO stripped release binaries: `apm-ui.exe`, `apm-gateway.exe`, `apm-cli.exe`
- [x] Windows NSIS installer bundle: `Advanced Password Manager V2_2.0.0_x64-setup.exe` (5.69 MiB) + `tauri.conf.json` `beforeBuildCommand` fix
- [x] [Migration & Cutover Guide](docs/MIGRATION_GUIDE.md) + updated `.github/workflows/ci.yml`
- [x] Clean V1→V2 cutover smoke test verified end-to-end with release `apm-cli.exe` + `apm-gateway.exe`

---

## 4. Decision Log

| Date | Decision | Rationale |
|---|---|---|
| 2026-12-12 | Clean-slate folder `Advanced Password Manager V2/` | Isolates Rust rewrite completely from Python V1 codebase |
| 2026-12-12 | Tauri v2 + React 19 + Tailwind v4 + Phosphor Icons | Native desktop 3-pane polish, WebView2 small footprint, strict Rust secret isolation |
| 2026-12-12 | Two-Tier KEK/DEK + `0x03` AEAD + `0x04` Hybrid PQC (`ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`) | Avoids per-row PQ bloat while protecting transport, backups, exports, and key rotation against quantum attacks |
| 2026-12-12 | Feature-sliced directories in both Rust & React | Any future upgrade (Passkeys, Windows Hello, S3 sync) plugs in without breaking core |
