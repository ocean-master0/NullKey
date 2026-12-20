# SYSTEM_DESIGN_DOC — NullKey (Advanced Password Manager V2)

> **Status:** Implemented v2.0 (Audit Verified)
> **Purpose:** Explains end-to-end system behavior, component responsibilities, primary data flows, and architectural trade-offs.

---

## High-Level Overview

Advanced Password Manager V2 is a local-first, zero-knowledge desktop security suite split into a **Tauri v2 desktop application** (stateless React/TypeScript frontend + hardened Rust core), a **standalone Post-Quantum AI Gateway daemon**, and a **maintenance CLI**, all sharing pure-Rust core libraries (`apm-crypto`, `apm-core`, `apm-services`). All cryptographic keys, SQLite storage, OS security hooks, and network transports execute exclusively inside Rust memory protected by `ZeroizeOnDrop` and `VirtualLock`; the UI layer receives only masked summaries and explicit, short-lived single-item plaintext views.

---

## Major Components & Responsibilities

### 1. `apm-crypto` (Pure-Rust Cryptographic Engine)
- Derives `Master KEK` via `Argon2id` + `pepper.key` binding.
- Manages the Two-Tier Key Hierarchy (`Vault DEK`, `ML-KEM-1024 + X25519` identity pair, `ML-DSA-65 + Ed25519` signing pair).
- Provides `0x03` randomized field AEAD (`XChaCha20-Poly1305`), `BLAKE3` keyed blind indexing, `0x04` Hybrid PQC envelopes, and read-only V1 legacy decryptors (`0x01`, `0x02`, Fernet, PBKDF2-SHA256).

### 2. `apm-core` (Vault Domain, Storage & Migration Engine)
- Owns SQLite lifecycle (`rusqlite` bundled, WAL mode, `PRAGMA foreign_keys = ON`, explicit `BEGIN`/`SAVEPOINT` transactions, `Backup` snapshots).
- Implements domain services per file: `passwords.rs`, `notes.rs`, `backup_codes.rs`, `password_utils.rs`, `health.rs`, `migration.rs`.
- Enforces fail-closed error semantics via `thiserror` (`VaultError`) and redacted `tracing` logging.

### 3. `apm-services` (Integrations & Local Background Daemons)
- **`twofa.rs`:** TOTP generation/verification (`totp-rs`) + QR PNG bytes (`qrcode`).
- **`breach_check.rs`:** Async HIBP k-anonymity lookup with 30-minute TTL cache.
- **`sharing.rs`:** Embedded `axum` localhost server (`127.0.0.1`) + async `cloudflared` quick-tunnel manager + OTP brute-force lockout + WASM E2EE web payload.
- **`export.rs`:** Encrypted TXT (`APMPQ1`), AES-256 encrypted A4 PDF, `.pqvault` archive, and V1/V2 file decryption.
- **`gdrive.rs`:** OAuth 2.0 desktop flow + `zstd` + `0x04` PQ-encrypted `vault_backup.pqbak` cloud upload/restore.
- **`gateway_client.rs` & `ai_assistant.rs`:** Hybrid TLS + `v3.0` ML-KEM-1024/X25519 client with local Ollama fallback and prompt/response sanitization.

### 4. `apm-gateway` (Standalone PQC AI Proxy Binary)
- Terminates Hybrid PQC TLS (`X25519MLKEM768`) and `v3.0` encrypted packets (optional `--allow-legacy-v2`).
- Enforces per-IP rate limiting, 300s timestamp window, bounded replay nonce LRU, and HMAC-SHA3-256 verification.
- Runs 19-pattern PII/Luhn anonymizer before calling NVIDIA NIM API with server-side `NVIDIA_API_KEY`.

### 5. `apm-ui` (Tauri v2 Desktop Shell + Feature-Sliced UI)
- **`src-tauri`:** Holds `AppState` (`Arc<RwLock<Option<UnlockedVault>>>`), registers typed IPC commands per feature, runs inactivity auto-lock timer, installs Win32 `WM_POWERBROADCAST` suspend hook, and manages 30s hash-verified clipboard wiping.
- **`frontend`:** 3-pane Master-Detail desktop UI + `Ctrl+K` Command Palette + 10 isolated feature views.

### 6. `apm-cli` (Admin & Migration CLI)
- Headless binary sharing `apm-core` and `apm-services` for automated backups, integrity verification, V1-to-V2 migration, encrypted export/decrypt (`decrypt-export`), and PQ key generation.

---

## Data Flow (Primary Use Cases End-to-End)

### Flow 1: Vault Unlock & Master-Detail Inspection
1. User enters Master Password in `AuthView`. Frontend invokes `auth_unlock(password)`.
2. Rust (`apm-core::auth`) verifies password against `master_auth` (Argon2id constant-time verify, or legacy PBKDF2-SHA256 if migrating). On mismatch, increments failure counter, applies `min(2^(n-1), 30)s` exponential backoff, and exits on 5th failure.
3. If `twofa_enabled == true`, Rust returns `AuthChallenge::TotpRequired` (without unlocking vault data yet) until `auth_verify_totp(code)` passes (max 5 tries, 30s lockout).
4. Rust derives `Master KEK` (`Argon2id` + `pepper.key`), unwraps `Vault DEK` + PQ keys from `vault_keys` into `VirtualLock`-pinned `Zeroizing` memory.
5. If `PRAGMA user_version < 2`, Rust triggers the atomic **V1 → V2 PQC Migration** (after taking `.pre_pqc_migration.bak` snapshot).
6. Rust decrypts only `website` and `username` metadata for the sidebar list and sends lightweight `VaultEntrySummary[]` to the frontend. Passwords remain encrypted in memory or inside `Zeroizing` cache and are only sent on explicit `passwords_reveal(id)` or copied directly from Rust to OS clipboard (`passwords_copy(id)` — plaintext never even touches JS!).

### Flow 2: Secure Copy with 30s Auto-Clear
1. User clicks **Copy Password** (or presses `Ctrl+C` on selected entry).
2. Frontend invokes `passwords_copy(id)`.
3. Rust decrypts password into `Zeroizing<String>`, computes `SHA-256(secret)`, writes to OS clipboard via `arboard`, drops `Zeroizing<String>`, and emits `clipboard://countdown { seconds: 30 }`.
4. Background `tokio` timer sleeps 30s; on wakeup, hashes current clipboard content and clears clipboard *only* if `SHA-256(current) == stored_digest`.

### Flow 3: Hybrid Post-Quantum AI Request
1. User triggers Password Analysis / Audit / Chat. Frontend sends metadata (never raw passwords) via `ai_analyze(metadata)`.
2. `ai_assistant.rs` runs `PromptFilter`, checks gateway config.
3. `gateway_client.rs` creates ephemeral `X25519` keypair + `ML-KEM-1024` encapsulation against server PQ public key → derives `K_req` / `K_resp` via `HKDF-SHA3-256` → encrypts payload with `XChaCha20-Poly1305` → signs with `HMAC-SHA3-256` → sends over `X25519MLKEM768` TLS 1.3.
4. `apm-gateway` verifies rate limit, replay cache, timestamp, HMAC → decapsulates `SS_hybrid` → decrypts → anonymizes PII → calls NVIDIA NIM → encrypts response with `K_resp` + signs with `ML-DSA-65 + Ed25519`.
5. Client verifies signature, decrypts, sanitizes output, and renders in UI.

---

## Key Design Decisions & Trade-offs

| Decision | Choice Made | Alternatives Considered | Why This Choice Wins |
|---|---|---|---|
| **Desktop UI Stack** | **Tauri v2 (Rust backend + React/TS UI)** | Pure-Rust `egui` / `Slint`; Electron | `egui` struggles with crisp Windows typography & complex multi-pane tables; Electron bloats RAM/binary (>150 MB). Tauri v2 gives native WebView2 polish (~10 MB), strict Rust crypto isolation, and web code reuse for the share UI. |
| **Crypto Granularity** | **Two-Tier KEK/DEK + `0x03` AEAD per field + `0x04` PQ envelope for keys/archives** | `ML-KEM` envelope on every DB row; Full-file-only encryption | Per-row ML-KEM would bloat DB 50× (~2 KB ciphertext per field). Two-tier gives instant master password rotation, compact fast SQLite queries via `BLAKE3` blind indexes, and full PQC protection on backups/exports/transport. |
| **Database Engine** | **SQLite (`rusqlite` bundled, WAL) + Field AEAD (+ optional SQLCipher)** | Flat encrypted JSON/CBOR file | Flat files risk corruption on partial writes and require loading the entire vault to update one row. SQLite `WAL` + `SAVEPOINT` + `Backup` API guarantees ACID durability and instant partial queries. |
| **PQC Approach** | **Hybrid (`ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`)** | Pure PQC only; Classical RSA/ECC only | Hybrid guarantees security even if either classical ECC *or* lattice PQC has an unforeseen cryptanalytic break. |
| **Clipboard Isolation** | **Rust-direct copy (`passwords_copy`)** | Passing plaintext to JS `navigator.clipboard` | Keeping copy inside Rust prevents plaintext passwords from ever entering WebView JS heap/GC. |
