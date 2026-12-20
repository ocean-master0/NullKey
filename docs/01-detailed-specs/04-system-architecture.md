# 04 — System Architecture

## Codebase Audit (Python V1 Reference Audit)

Before designing V2, the existing Python V1 codebase at `D:\All Project\Advanced Password Manager\` was audited in full:
- **Entry & UI:** `app.py` → `password_manager/ui/main_window.py` → `app_backup.py` (6,742 lines Tkinter monolith + `HealthTabMixin` pilot in `password_manager/ui/tabs/health_tab.py`).
- **Core:** `encryption.py` (`PBKDF2-600k`, `HKDFExpand`, `AES-256-GCM` `\x01` & `\x02` field encryption, deterministic HMAC-nonce lookup, legacy Fernet), `database.py` (SQLite WAL, explicit `SAVEPOINT` transactions, `passwords`, `secure_notes`, `master_auth`, `settings`, `backup_codes`), `storage.py` (Argon2id + PBKDF2 fallback, `pepper.key`, `salt.bin`, online `Connection.backup`), `password_utils.py`.
- **Services:** `twofa.py` (`pyotp` + `qrcode`), `breach_check.py` (HIBP range API), `password_health.py`, `sharing_service.py` (`http.server` on `127.0.0.1:8000` + `ssh` `localhost.run` + WebCrypto), `google_drive.py` (OAuth2 JSON token), `ai_assistant.py` + `secure_gateway_client.py` + `tools/ai_gateway_server.py` (RSA-2048-OAEP + AES-256-GCM + HMAC-SHA256 + NVIDIA NIM / Ollama).
- **Conventions & Security Fixes Preserved:** `AUD-003` (field-level encryption), `AUD-004` (SQLite online backup), `AUD-005` (atomic transactions), `AUD-006` (opt-in redacted AI logging), `AUD-008` (clean UI rebuild on lock/unlock), `AUD-009` (non-blocking 15s SSH tunnel), `AUD-010` (hash-checked main-thread clipboard clear), `AUD-012` (fail-closed decryption).

---

## Components / Services & Responsibilities

1. **`apm-crypto`:** Zero-I/O cryptographic core. Handles KDF (`Argon2id` + `pepper`), `VaultKeyHierarchy` (`MasterKEK`, `VaultDEK`, `ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`), `0x03` AEAD, `BLAKE3` blind indexing, `0x04` PQ envelopes, V1 legacy readers, and `VirtualLock`/`Zeroize`.
2. **`apm-core`:** Owns `Database` (`rusqlite`), `VaultSession`, `AuthService`, `PasswordService`, `NoteService`, `BackupCodeService`, `PasswordUtils`, `HealthService`, `MigrationService`, `Config`, and redacted `Tracing`.
3. **`apm-services`:** Async service modules on `tokio`: `TwoFaService`, `BreachCheckService`, `SharingServer` (`axum` + `cloudflared` + `wasm-share`), `ExportService` (TXT/PDF/PQVault), `GoogleDriveService`, `GatewayClient`, `LocalLlmService` (`candle`), and `AiAssistantService`.
4. **`apm-gateway`:** Standalone HTTPS server binary with Hybrid TLS (`X25519MLKEM768`), `v3.0` ML-KEM-1024 + ML-DSA-65 packet handler, replay cache, rate limiter, PII anonymizer, and NVIDIA NIM proxy.
5. **`apm-cli`:** `clap` CLI binary for headless vault status, verify, V1→V2 migrate, backup, restore, export, `decrypt-export`, and PQ keygen.
6. **`apm-ui` (Tauri v2):** Native Windows shell, IPC command router, Win32 `WM_POWERBROADCAST` suspend listener, `arboard` clipboard timer, and feature-sliced React/TS frontend.

---

## Communication Between Components

- **Frontend ↔ Rust (`apm-ui`):** Synchronous/async typed Tauri IPC (`invoke<T>(cmd, args)`) + Rust→UI push events (`vault://locked`, `clipboard://countdown`, `sync://progress`, `share://status`). All IPC DTOs use `serde` with zero raw key material ever serialized.
- **`apm-ui` ↔ `apm-core` / `apm-services`:** Direct in-process Rust trait calls guarded by `tokio::sync::RwLock<AppState>`.
- **`apm-services::gateway_client` ↔ `apm-gateway`:** HTTPS (`rustls` with `X25519MLKEM768` + optional SHA-256 cert pin) carrying JSON `v3.0` Hybrid PQ packets.
- **`apm-services::sharing` ↔ Recipient Browser:** Local `127.0.0.1:8000` HTTP (tunneled via `ssh` TLS) serving static HTML+WASM + `POST /verify/:share_id` JSON.

---

## Diagram Description

The system forms a strict concentric security boundary:
- **Innermost Trusted Ring (`apm-crypto` + `apm-core` VaultSession):** Locked in physical RAM via `VirtualLock`, holding `VaultDEK` and `PQ Secret Keys`. Only this ring touches SQLite ciphertext and plaintext secrets.
- **Middle Service Ring (`apm-services`):** Receives decrypted single items only on explicit user action (Copy, Share, Export, HIBP check), executes network/file I/O asynchronously, and wipes temporary `Zeroizing` buffers immediately.
- **Outer Presentation Ring (`apm-ui` WebView2):** Displays masked summaries, renders the 3-pane UI, and triggers Rust actions via typed commands.
- **External Boundary (`apm-gateway` & Cloud):** Sees only PQ-encrypted envelopes (`0x04` `.pqbak` on Drive, `v3.0` `ML-KEM-1024` packets to Gateway, anonymized metadata to NVIDIA).
