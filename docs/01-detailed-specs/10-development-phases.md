# 10 — Development Phases

## Phase Breakdown & Sequencing

### Phase 0: Workspace Scaffold & Cross-Language Golden Vectors
- **Goal:** Create Cargo workspace in `Advanced Password Manager V2/`, configure `deny.toml` & CI, and freeze Python V1 golden crypto + SQLite fixtures.
- **Deliverables:** `Cargo.toml`, `deny.toml`, `tests/golden/python_vectors.json`, `tests/golden/v1_sample.db`.
- **Exit Criteria:** `cargo check --workspace` succeeds; Python V1 test suite generates verified golden fixtures.

### Phase 1: `apm-crypto` (Post-Quantum + Classical + Legacy Readers)
- **Goal:** Build and harden the zero-I/O cryptographic core.
- **Deliverables:** `kdf.rs`, `aead.rs`, `pqc.rs` (`ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`), `blind_index.rs`, `envelope.rs` (`0x03`, `0x04`), `legacy.rs` (`0x01`, `0x02`, Fernet), `memlock.rs`.
- **Exit Criteria:** 100% golden-vector pass against Python V1 ciphertexts; tamper/wrong-key/AAD tests pass; `cargo-fuzz` clean.
- **Unblocks:** Phase 2 (`apm-core`) and Phase 4 (`apm-gateway`).

### Phase 2: `apm-core` & `apm-cli` (Vault Engine & Lossless Migrator)
- **Goal:** Implement SQLite schema (`user_version = 2`), auth/lock lifecycle, all CRUD/health/generator logic, V1→V2 migration, and CLI tools.
- **Deliverables:** `crates/apm-core`, `crates/apm-cli`.
- **Exit Criteria:** End-to-end migration test converts copy of real V1 `passwords.db` with 100% plaintext checksum parity; `calculate_password_strength` & `analyze_vault_health` match V1 scores identically.
- **Unblocks:** Phase 3 (`apm-services`) and Phase 5 (`apm-ui`).

### Phase 3: `apm-services` — Offline & Local Services
- **Goal:** Build 2FA TOTP, Export/Decrypt (TXT/PDF/PQVault), HIBP Breach Check, and Secure Sharing (`axum` + SSH tunnel + `wasm-share`).
- **Deliverables:** `twofa.rs`, `export.rs`, `breach_check.rs`, `sharing.rs`, `crates/wasm-share`.
- **Exit Criteria:** TOTP matches `pyotp` vectors; AES-256 PDF opens with password; sharing OTP brute-force lockout & browser WASM decryption tests pass.

### Phase 4: `apm-gateway` & Cloud Sync (`gdrive.rs` + `ai_assistant.rs`)
- **Goal:** Build standalone `apm-gateway` binary (`X25519MLKEM768` TLS + `v3.0` Hybrid PQC + PII anonymizer + NVIDIA NIM), client integration, Ollama fallback, and Google Drive `.pqbak` sync.
- **Deliverables:** `crates/apm-gateway`, `gateway_client.rs`, `ai_assistant.rs`, `gdrive.rs`.
- **Exit Criteria:** Full E2E encrypted Client ↔ Gateway roundtrip with replay/tamper rejection; `.pqbak` upload/verify/restore roundtrip test passes.

### Phase 5: `apm-ui` — Flagship Tauri v2 Desktop App
- **Goal:** Implement Tauri backend commands, Windows `WM_POWERBROADCAST` suspend lock, 30s clipboard auto-clear, and React/TS 3-pane Master-Detail UI + `Ctrl+K` Command Palette across all 10 workspaces.
- **Deliverables:** `crates/apm-ui/src-tauri`, `crates/apm-ui/frontend`.
- **Exit Criteria:** All 14 User Stories (`US-01`..`US-14`) pass manual & automated E2E tests; memory wipe verified on lock.

### Phase 6: Security Hardening, Fuzzing & Supply-Chain Audit
- **Goal:** Perform security audit across entire workspace.
- **Deliverables:** Fuzzing runs, `cargo audit`, `cargo deny`, memory dump verification while locked, WCAG AA contrast check.
- **Exit Criteria:** Zero high/critical advisories, zero clippy warnings, zero plaintext key remnants post-lock.

### Phase 7: Release Packaging & V1→V2 User Cutover
- **Goal:** Build optimized release binaries (`lto = true`), Windows installer/portable `.exe`, and verified upgrade test from V1 vault.
- **Deliverables:** `AdvancedPasswordManager.exe`, `apm-gateway.exe`, `apm-cli.exe`, Migration Guide.
- **Exit Criteria:** Clean Windows 11 machine installs V2, migrates V1 vault automatically, and passes full smoke checklist.
