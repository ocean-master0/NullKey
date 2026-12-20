# MVP_TECH_DOC — NullKey (Advanced Password Manager V2)

> **Status:** Implemented v2.0 (Audit Verified)
> **Purpose:** Translates `PRD_DOC.md` into concrete technical commitments, deferred boundaries, risks, and V1 migration dependencies.

---

## MVP Definition (What Ships in v1, in Technical Terms)

Advanced Password Manager V2 (**NullKey**) ships as a **multi-crate Rust Workspace** (`Edition 2024`, MSRV `1.89+`) producing three native binaries plus an embedded WASM share-decryptor:

1. **`AdvancedPasswordManager.exe` (`apm-ui` — Tauri v2 Desktop App):**
   - **Rust Backend (`src-tauri`):** Holds `Arc<RwLock<VaultSession>>`, SQLite connection (`rusqlite` bundled + WAL + `PRAGMA user_version = 2`), all cryptographic operations (`apm-crypto`), background services (`tokio`), Win32 `WM_POWERBROADCAST` suspend hook (`windows` crate), and 30s hash-verified clipboard clear (`arboard`).
   - **Frontend (`frontend/` — React 19 + TypeScript + Tailwind v4 + `@phosphor-icons/react`):** Strictly stateless/zero-secret presentation layer communicating via typed Tauri IPC commands (`invoke`) and events (`listen`). Never caches `VaultDek` or `MasterKek`.
   - **Feature-Sliced Modules:** Each of the 10 workspaces lives in its own isolated Rust service module and its own frontend `src/features/<feature>/` folder.

2. **`apm-gateway.exe` (`apm-gateway` — Standalone Rust HTTPS AI Proxy):**
   - Replaces Python `start_gateway.py` + `tools/ai_gateway_server.py`.
   - Uses `axum` + `tokio-rustls` + `rustls-post-quantum` (`X25519MLKEM768` TLS 1.3), `v3.0` Hybrid PQC packet protocol (`ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`, `HMAC-SHA3-256`), 19-pattern PII/Luhn anonymizer, and NVIDIA NIM SSE streaming client.

3. **`apm-cli.exe` (`apm-cli` — Maintenance & Migration CLI):**
   - Replaces all Python scripts in `tools/` and `migrate.py` (`clap` subcommands: `migrate`, `verify`, `status`, `backup`, `restore`, `export`, `decrypt-export`, `pq-keygen`).

4. **Embedded Share Decryptor (`wasm-share`):**
   - Compiled to `wasm32-unknown-unknown` and inlined into the HTML page served by `apm-services::sharing` (`127.0.0.1` + optional `cloudflared` HTTPS quick tunnel) so recipients decrypt shared secrets in any modern browser without installing the app.

### Technical Crypto Commitments for MVP
- **KDF:** `Argon2id` (`m=65536 KiB`, `t=4`, `p=4`) + `32B` salt + `32B` `pepper.key` (`HMAC-SHA3-256`).
- **Key Hierarchy:** `Master KEK` unwraps random `Vault DEK (32B)` and PQ identity keys (`ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`).
- **Field AEAD (`0x03`):** `XChaCha20-Poly1305` (24B random nonce) with domain-separated `HKDF-SHA3-256` subkeys + AAD (`table || column || row_version`).
- **Blind Indexing:** Keyed `BLAKE3` (`website_blind_idx`, `title_blind_idx`) for `UNIQUE` constraints without deterministic nonce reuse.
- **PQ Sealed Envelope (`0x04`):** `ML-KEM-1024 + X25519` KEM + `XChaCha20-Poly1305` + `ML-DSA-65 + Ed25519` dual signature for `.pqbak` cloud backups, `.pqvault` exports, and recovery kits.
- **Legacy Reader (`apm-crypto::legacy`):** Full read-only decryption for V1 `0x01` (AES-256-GCM), `0x02` (HKDF field AES-256-GCM), `gAAAA`/`Z0FBQUFB` (Fernet), and PBKDF2-SHA256 (`600,000` iterations).

---

## Deferred to Later Phases

| Deferred Item | Target Phase | Architectural Hook Reserved in MVP |
|---|---|---|
| **Windows Hello / DPAPI Biometric Unlock** | Phase 2 | `KeyUnwrapper` trait in `apm-crypto` accepts alternate KEK providers alongside `PasswordKdf`. |
| **Browser Extension Native Messaging / Auto-fill** | Phase 2 | `VaultQueryService` exposes domain-normalized lookup API without UI coupling. |
| **FIDO2 / Passkey Storage & Hardware Key Unlock** | Phase 2 | `vault_entries` schema & `vault_keys` supports adding `entry_type` / `webauthn_credential` rows cleanly. |
| **3rd-Party Importers (1Password, Bitwarden, CSV)** | Phase 2 | `VaultImporter` trait in `apm-core::migration` designed for pluggable source parsers. |
| **Multi-Cloud Sync (S3, WebDAV)** | Phase 3 | `CloudStorageProvider` trait in `apm-services` abstracts Google Drive behind `upload/download/list/delete`. |
| **macOS / Linux Native Keychain & Suspend Hooks** | Phase 3 | `platform::power` & `platform::perms` modules use `#[cfg(target_os = "...")]` cleanly. |

---

## Key Technical Risks & Assumptions

| Risk / Assumption | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **PQC Crate API Churn (`ml-kem` / `ml-dsa` RC versions)** | Medium | Medium | Wrap all PQC operations behind `apm-crypto::pqc::{HybridKem, HybridSigner}` traits; pin exact versions in `Cargo.lock` and verify against NIST ACVP test vectors. |
| **PQC Payload Size Bloat in DB** | High (if misused) | High | **Never** store ML-KEM/ML-DSA blobs per row. Per-row fields use compact `0x03` (`XChaCha20-Poly1305`, +40B overhead); `0x04` PQ envelopes wrap only the Vault DEK, cloud `.pqbak` archives, exports, and Gateway sessions. |
| **Corrupted / Multi-Password Rows in V1 Vaults** | Medium | High | During migration, isolate undecryptable legacy rows as `crypto_version = 0` (`quarantined`) instead of aborting migration; expose them in the UI's **Repair** workflow. |
| **Tauri WebView2 Memory Retention** | Medium | Medium | Never send `VaultDek`, `MasterKek`, or bulk plaintext vault to JS. Send only `(id, website, username, tags, strength_summary)` to the list; fetch single decrypted password on-demand with auto-mask timer and wipe frontend store on `vault://locked`. |
| **WebView2 Availability on Windows** | Low | Medium | Windows 11 ships WebView2 built-in; Tauri's WiX/NSIS installer includes the small evergreen bootstrapper fallback for Windows 10. |
| **Tunnel Flakiness (`cloudflared` Quick Tunnel)** | Medium | Low | Asynchronous `tokio::process` with SHA-256 verified binary download, strict `trycloudflare.com` URL match, and automatic fallback to local `http://127.0.0.1` link. |

---

## Dependencies on Existing Systems (Python V1 Assets & External APIs)

1. **V1 Local Data Artifacts (Read-Only Source for Migration):**
   - `data/passwords.db` (SQLite `user_version = 1`, tables: `passwords`, `secure_notes`, `master_auth`, `settings`, `backup_codes`)
   - `data/salt.bin` (16B salt), `data/pepper.key` (32B HMAC pepper), `data/master_password.hash` (optional legacy)
   - `data/twofa_settings.json`, `data/sync_settings.json`, `data/credentials.json`, `data/drive_token.json`
   - Legacy `passwords.json` / `secure_notes.json` (if user never ran V1 SQL migration)
2. **External Services (Unchanged Endpoints):**
   - **Have I Been Pwned (HIBP) v3 Range API:** `https://api.pwnedpasswords.com/range/{prefix}` (SHA-1 5-char prefix, `Add-Padding: true`).
   - **Google Drive API v3 + Google OAuth 2.0:** Scope `https://www.googleapis.com/auth/drive.file`, folder `"Secure Password Manager"`.
   - **NVIDIA NIM API:** `https://integrate.api.nvidia.com/v1/chat/completions` (called strictly by `apm-gateway`, never by desktop client).
   - **Local Ollama Server (Optional):** `http://127.0.0.1:11434` (`OLLAMA_HOST`).
   - **Cloudflare Tunnel (`cloudflared`):** Optional verified quick-tunnel binary for public temporary HTTPS sharing links (`*.trycloudflare.com`).
