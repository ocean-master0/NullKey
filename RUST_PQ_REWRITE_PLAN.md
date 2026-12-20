# Advanced Password Manager — Complete System Documentation & Rust + Post-Quantum Cryptography (PQC) Rewrite Blueprint

> **Document Purpose:** Complete technical documentation of the existing Python/Tkinter **Advanced Password Manager (v2.0)** codebase and a zero-feature-loss, zero-data-loss engineering plan to rewrite the entire system in **Rust** with **NIST-standardized Post-Quantum Cryptography (PQC)** protection.
> **Scope:** Planning & Architecture Specification only (no source code modified yet).

---

## Table of Contents

1. [Executive Summary & Rewrite Goals](#1-executive-summary--rewrite-goals)
2. [Part A — Complete Documentation of Current Python Codebase (As-Is)](#2-part-a--complete-documentation-of-current-python-codebase-as-is)
   - [2.1 Repository Inventory & Entry Points](#21-repository-inventory--entry-points)
   - [2.2 Configuration, Exceptions & Logging](#22-configuration-exceptions--logging)
   - [2.3 Current Cryptographic Architecture & Wire Formats](#23-current-cryptographic-architecture--wire-formats)
   - [2.4 SQLite Database Schema & Transaction Model](#24-sqlite-database-schema--transaction-model)
   - [2.5 Services Layer](#25-services-layer)
   - [2.6 Desktop UI Layer (All 10 Tabs, Dialogs & Security Hooks)](#26-desktop-ui-layer-all-10-tabs-dialogs--security-hooks)
   - [2.7 AI Gateway Server (`tools/ai_gateway_server.py`)](#27-ai-gateway-server-toolsai_gateway_serverpy)
   - [2.8 CLI & Maintenance Tools (`tools/`)](#28-cli--maintenance-tools-tools)
   - [2.9 Existing Test Suite & CI/CD](#29-existing-test-suite--cicd)
3. [Part B — Zero-Feature-Loss Parity Matrix (Python → Rust)](#3-part-b--zero-feature-loss-parity-matrix-python--rust)
4. [Part C — Post-Quantum Cryptography (PQC) Upgrade Design](#4-part-c--post-quantum-cryptography-pqc-upgrade-design)
   - [4.1 Threat Model: Why Classical Crypto Must Be Upgraded](#41-threat-model-why-classical-crypto-must-be-upgraded)
   - [4.2 Target Hybrid PQC Primitive Stack](#42-target-hybrid-pqc-primitive-stack)
   - [4.3 Two-Tier Key Hierarchy (Master KEK + Vault DEK + PQ Wrapping)](#43-two-tier-key-hierarchy-master-kek--vault-dek--pq-wrapping)
   - [4.4 New Vault Record Formats (`v3` / `v4`) & Deterministic Blind Indexing](#44-new-vault-record-formats-v3--v4--deterministic-blind-indexing)
   - [4.5 PQC Upgrade for AI Gateway Transport (`v3.0` Protocol + Hybrid TLS)](#45-pqc-upgrade-for-ai-gateway-transport-v30-protocol--hybrid-tls)
   - [4.6 PQC Upgrade for Cloud Sync Backups (`vault_backup.pqbak`)](#46-pqc-upgrade-for-cloud-sync-backups-vault_backuppqbak)
   - [4.7 PQC Upgrade for Secure Sharing Service](#47-pqc-upgrade-for-secure-sharing-service)
   - [4.8 PQC Upgrade for File Exports (Encrypted TXT / PDF / `.pqvault`)](#48-pqc-upgrade-for-file-exports-encrypted-txt--pdf-pqvault)
   - [4.9 Memory Hardening & Secret Lifecycle in Rust](#49-memory-hardening--secret-lifecycle-in-rust)
5. [Part D — Target Rust Workspace Architecture](#5-part-d--target-rust-workspace-architecture)
   - [5.1 Cargo Workspace Layout](#51-cargo-workspace-layout)
   - [5.2 Crate Stack Selection & Justification](#52-crate-stack-selection--justification)
   - [5.3 Desktop GUI Framework Decision (`Tauri v2` vs Pure-Rust `egui`/`Slint`)](#53-desktop-gui-framework-decision-tauri-v2-vs-pure-rust-eguisint)
   - [5.4 Evolved SQLite Schema (`PRAGMA user_version = 2`)](#54-evolved-sqlite-schema-pragma-user_version--2)
   - [5.5 Windows Native Integration (Power Suspend Hook, Clipboard, Permissions)](#55-windows-native-integration-power-suspend-hook-clipboard-permissions)
6. [Part E — Zero-Data-Loss Migration Plan (Python Vault → Rust PQC Vault)](#6-part-e--zero-data-loss-migration-plan-python-vault--rust-pqc-vault)
   - [6.1 Backward Compatibility Guarantees](#61-backward-compatibility-guarantees)
   - [6.2 Step-by-Step Automated Migration Pipeline](#62-step-by-step-automated-migration-pipeline)
   - [6.3 Cross-Language Golden Test Vectors](#63-cross-language-golden-test-vectors)
   - [6.4 Rollback & Disaster Recovery](#64-rollback--disaster-recovery)
7. [Part F — Phased Execution Roadmap & Verification Gates](#7-part-f--phased-execution-roadmap--verification-gates)
   - [7.1 Phase-by-Phase Build Plan (Phases 0–7)](#71-phase-by-phase-build-plan-phases-07)
   - [7.2 Verification, Fuzzing & Security Audit Strategy](#72-verification-fuzzing--security-audit-strategy)
   - [7.3 Known Pitfalls & Mitigations](#73-known-pitfalls--mitigations)

---

## 1. Executive Summary & Rewrite Goals

The existing **Advanced Password Manager** is a full-featured desktop security suite built in Python 3.10+ (tested on 3.13) using Tkinter, SQLite, `cryptography`, `argon2-cffi`, Flask, and Google Drive APIs. Over multiple security-hardening iterations (`AUD-003` through `AUD-013`), it has accumulated strong defenses—field-level encryption, atomic SQLite transactions, fail-closed decryption, TOTP 2FA, Windows sleep-lock hooks, 30s clipboard auto-clear, k-anonymity HIBP breach checks, and an encrypted AI Gateway.

### Why Rewrite in Rust + Post-Quantum Cryptography?
1. **Memory Safety & Secret Zeroization:** Python strings (`str`) and `bytes` are immutable and garbage-collected; clearing `self.master_password = None` does not guarantee immediate physical memory erasure. Rust provides deterministic ownership, `ZeroizeOnDrop`, `SecretBox<T>`, and OS memory locking (`VirtualLock` / `mlock`).
2. **Eliminate Python Runtime & Dependency Attack Surface:** Replaces PyInstaller + CPython + 30+ transitive Python packages with statically compiled, audited Rust binaries (`cargo audit`, `cargo deny`).
3. **Post-Quantum Resilience ("Harvest Now, Decrypt Later" Mitigation):**
   - Currently, the AI Gateway uses **RSA-2048-OAEP** and TLS without PQC hybrid key exchange. A quantum adversary recording traffic or stealing cloud backups today could decrypt them once a Cryptographically Relevant Quantum Computer (CRQC) arrives.
   - Upgrading to **Hybrid ML-KEM-1024 (FIPS 203) + X25519**, **Hybrid ML-DSA-65 (FIPS 204) + Ed25519**, **Argon2id (64 MiB)**, and **256-bit AEAD (`XChaCha20-Poly1305` / `AES-256-GCM`)** provides ≥128-bit post-quantum security across storage, cloud sync, AI transport, exports, and sharing.
4. **Performance & Concurrency:** Eliminates GIL bottlenecks during Argon2id/PBKDF2 key derivation, bulk vault decryption, health scoring, and local HTTP/SSH tunnel handling via `tokio`.

### Non-Negotiable Constraints
- **Zero Feature Loss:** Every single tab, button, workflow, CLI utility, and security control in the Python app must exist in Rust.
- **Zero Data Loss:** Existing Python vaults (`data/passwords.db`, `salt.bin`, `pepper.key`, `twofa_settings.json`, `sync_settings.json`, legacy `\x01`/`\x02`/Fernet blobs, and legacy JSON files) must decrypt seamlessly and upgrade atomically with rollback snapshots.

---

## 2. Part A — Complete Documentation of Current Python Codebase (As-Is)

### 2.1 Repository Inventory & Entry Points

| File / Path | Role | Notes |
|---|---|---|
| `app.py` | Primary Desktop Entry Point | Sets up logging, checks Python ≥3.8, validates config, launches `tk.Tk()` with `PasswordManagerApp` from `password_manager.ui` (falls back to `app_backup`). |
| `app_backup.py` | UI Monolith (6,742 lines) | Implements `CustomStyle`, `PasswordManagerApp(HealthTabMixin)`, login/signup screens, all 9 inline tabs + `HealthTabMixin`, dialogs, Windows power hook, clipboard clear, PDF/TXT export. |
| `password_manager/ui/main_window.py` | Modular UI Wrapper | Subclasses `app_backup.PasswordManagerApp` as incremental extraction entrypoint. |
| `password_manager/ui/tabs/health_tab.py` | Extracted UI Tab (`HealthTabMixin`) | Step-1 modular extraction pilot for the Password Health tab. |
| `config.py` | Configuration Dataclasses | `SecurityConfig`, `PathConfig`, `GoogleDriveConfig`, `UIConfig`, `AppConfig`, `validate_config()`, `.env` loading via `python-dotenv`. |
| `exceptions.py` | Exception Hierarchy | `PasswordManagerError` base → `CryptographyError`, `AuthenticationError` (`MasterPasswordError`, `TwoFactorAuthError`), `StorageError`, `ValidationError` (`PasswordStrengthError`), `GoogleDriveError`, `ConfigurationError`. |
| `logger.py` | Security-Aware Logging | `RotatingFileHandler` (`logs/password_manager.log`, 5 MB × 3 backups), console (`WARNING+`), `SENSITIVE_KEYS` automatic `***REDACTED***` masking (`log_security_event`, `log_sensitive_operation`), Python 3.13 `logging.logAsyncioTasks = False` segfault guard. |
| `start_gateway.py` | AI Gateway Launcher | CLI (`--host`, `--dev`), prompts/loads `NVIDIA_API_KEY` and `AI_GATEWAY_HMAC_SECRET`, requires `AI_GATEWAY_CERT_PATH`/`AI_GATEWAY_KEY_PATH` unless `--dev` (ad-hoc TLS), starts Flask HTTPS server from `tools/ai_gateway_server.py`. |
| `migrate.py` | Root Migration Wrapper | Invokes `tools/migrate_to_sql.py` via subprocess. |
| `password_manager.spec` | PyInstaller Spec | Packages `app.py` into windowed `AdvancedPasswordManager.exe` with hiddenimports and optional vault assets. |
| `pyproject.toml` / `requirements.txt` | Packaging & Dependencies | Python ≥3.10, `cryptography>=50`, `argon2-cffi>=23.1`, `pyperclip`, `flask`, `waitress`, `reportlab`, `pypdf`, `pyotp`, `qrcode`, `Pillow`, `requests`, `google-api-python-client`, `ollama` (optional). |

### 2.2 Configuration, Exceptions & Logging

- **Environment Variables (`.env` / `.env.example`):**
  - Security & Paths: `PBKDF2_ITERATIONS` (default `600000`), `AUTO_LOCK_MINUTES` (default `10`), `DATA_DIR` (default `./data`), `EXPORT_DIR` (default `./Advanced Password Manager`), `LOG_DIR` (default `./logs`).
  - Google Drive: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, fallback `data/credentials.json`, token `data/drive_token.json` (JSON only; legacy `.pickle` refused for safety).
  - AI Gateway Client: `AI_GATEWAY_URL`, `AI_GATEWAY_HMAC_SECRET` (or `AI_GATEWAY_API_KEY`), `AI_GATEWAY_PUBLIC_KEY_PEM` / `AI_GATEWAY_PUBLIC_KEY_PATH`, `AI_GATEWAY_CERT_SHA256` (mandatory for non-loopback hosts), `AI_GATEWAY_VERIFY_TLS`, `AI_GATEWAY_TIMEOUT` (`700`s), `AI_GATEWAY_CONNECT_TIMEOUT` (`10`s), `AI_GATEWAY_ENDPOINT` (`/api/v1/ai`), `AI_MODEL` (`kimi-k2.6`), `OLLAMA_MODEL` (`llama3.2`), `AI_CHAT_LOGGING` (`0` by default; `AUD-006` opt-in with redaction).
  - AI Gateway Server: `AI_GATEWAY_HOST` (`127.0.0.1`), `AI_GATEWAY_PORT` (`8443`), `AI_GATEWAY_KEY_PASSWORD`, `AI_GATEWAY_PRIVATE_KEY_PATH`, `AI_GATEWAY_CERT_PATH`, `AI_GATEWAY_KEY_PATH`, `AI_GATEWAY_DEV`, `AI_GATEWAY_RATE_LIMIT` (`60`/min), `NVIDIA_API_KEY`, `NVIDIA_API_URL`, `NVIDIA_MODEL`, `NVIDIA_MAX_TOKENS` (`4096`), `NVIDIA_TEMPERATURE`, `NVIDIA_TOP_P`, `NVIDIA_STREAM`, `NVIDIA_THINKING`, `NVIDIA_THINKING_OPERATIONS`, `NVIDIA_CONNECT_TIMEOUT`, `NVIDIA_READ_TIMEOUT`.
  - Sharing: `SHARING_PBKDF2_ITERATIONS` (default `600000`).

### 2.3 Current Cryptographic Architecture & Wire Formats

Implemented in `password_manager/core/encryption.py` and `password_manager/core/storage.py`:

1. **Master Key Derivation (`generate_key_from_password`):**
   - `PBKDF2-HMAC-SHA256` with `600,000` iterations, `16-byte` random salt (`data/salt.bin` and `settings['salt']` hex), output `32 bytes` (`master_key`).
   - If `context != b"vault"` (e.g., `b"2fa"`), applies `HKDFExpand(SHA-256, len=32, info=context)` on `master_key`.
2. **Master Password Verification (`create_master_password_hash` / `verify_master_password`):**
   - **Primary (new vaults):** `Argon2id` PHC string via `argon2-cffi` (`$argon2id$...`) stored in `master_auth.password_hash`.
   - **Legacy fallback:** `SHA-256(urlsafe_b64encode(PBKDF2_key))` (32 bytes, or 48 bytes `[16B salt + 32B hash]`, or 64 bytes `[32B salt + 32B hash]`), verified with `hmac.compare_digest`.
3. **Pepper Key (`load_or_create_pepper`):**
   - 32-byte random file `data/pepper.key`; `apply_pepper()` computes `HMAC-SHA256(pepper_key, password_hash)`.
4. **Password Blob Format (`v1` AES-256-GCM & Legacy Fernet):**
   - **v1 (`\x01`):** `0x01 || nonce (12B) || AES-256-GCM(key=master_key, nonce, plaintext, aad=None) [ct || 16B tag]`, base64-encoded ASCII in `passwords.password` and `backup_codes.encrypted_code`.
   - **Legacy Fernet:** Raw UTF-8 or base64 starting with `gAAAA` (or `Z0FBQUFB` when b64-wrapped). Transparently decrypted; `save_passwords` / repair can upgrade.
5. **Vault Field Encryption Format (`v2` — `AUD-003`):**
   - Domain-separated keys: `field_key = HKDFExpand(SHA-256, len=32, info=b"field/" + context)` over `master_key`.
   - Contexts: `b"website"`, `b"username"`, `b"notes"`, `b"note-title"`, `b"note-content"`.
   - **Randomized (`encrypt_field`):** `0x02 || nonce (12B random) || AES-256-GCM(field_key, nonce, plaintext, aad=context)`. Used for `username`, `notes`, `note-content`.
   - **Deterministic (`encrypt_field_deterministic`):** `nonce = HMAC-SHA256(field_key, plaintext)[:12]`, then `0x02 || nonce || AES-256-GCM(field_key, nonce, plaintext, aad=context)`. Used for `website` and `note_title` so SQLite `UNIQUE` / `ON CONFLICT` deduplication works without exposing plaintext.
   - **Fail-Closed (`AUD-012`):** Any value carrying `0x01`, `0x02`, or `gAAAA`/`Z0FBQUFB` that fails AEAD verification raises `StorageError` rather than returning ciphertext as plaintext.
6. **File Encryption Format (`encrypt_file_content` / `decrypt_file_content`):**
   - `0x01 || salt (16B) || nonce (12B) || AES-256-GCM(key=PBKDF2(password, salt), nonce, content, aad=None)`.
   - Legacy fallback: `salt (16B) || Fernet_token`.
7. **2FA Secret Encryption (`encrypt_2fa_secret` / `decrypt_2fa_secret`):**
   - Derives `context=b"2fa"` key via HKDFExpand from `master_key`, encrypts Base32 TOTP secret using `v1` (`0x01`) AES-256-GCM, base64-stored in `settings` under `twofa_secret_key`.

### 2.4 SQLite Database Schema & Transaction Model

Implemented in `password_manager/core/database.py` (`PasswordDatabase`, thread-safe via `threading.RLock`, `isolation_level = None` explicit transactions, `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, `PRAGMA user_version=1`):

1. **`passwords`:** `id (PK AI)`, `website (TEXT NOT NULL UNIQUE)`, `username (TEXT NOT NULL)`, `password (TEXT NOT NULL)`, `notes (TEXT)`, `created_at`, `updated_at`. Indexes: `idx_passwords_website`, `idx_passwords_created_at`, `idx_passwords_updated_at`.
2. **`secure_notes`:** `id (PK AI)`, `title (TEXT NOT NULL UNIQUE)`, `content (TEXT NOT NULL)`, `created_at`, `updated_at`. Indexes: `idx_notes_title`, `idx_notes_created_at`.
3. **`master_auth`:** `id (PK CHECK id=1)`, `password_hash (TEXT b64)`, `salt (TEXT b64)`, `updated_at`.
4. **`settings`:** `key (TEXT PK)`, `value (TEXT JSON-encoded)`, `updated_at`. Keys used: `salt` (hex), `twofa_enabled`, `twofa_secret_key`, `twofa_username`, `sync_auto_sync`, `sync_sync_interval`, `sync_last_sync`, `sync_drive_authenticated`, `sync_last_backup_size`.
5. **`backup_codes`:** `id (PK AI)`, `platform_id (TEXT UUID)`, `platform_name (TEXT)`, `password_id (INTEGER NULL FK → passwords(id) ON DELETE SET NULL)`, `encrypted_code (TEXT b64)`, `is_used (INTEGER 0/1)`, `used_at`, `created_at`, `updated_at`. Indexes: `idx_backup_codes_platform`, `idx_backup_codes_password_id`.
6. **Atomic Transactions (`AUD-005`) & Online Backup (`AUD-004`):**
   - `db.transaction()` uses `BEGIN`/`COMMIT`/`ROLLBACK` and nested `SAVEPOINT`s so vault-wide saves (deletes + inserts) are all-or-nothing.
   - `create_vault_backup()`, `validate_vault_backup()` (checks `PRAGMA integrity_check == "ok"`, all 5 required tables, `master_auth` non-empty), `restore_vault_backup()` (pre-restore snapshot + `sqlite3.Connection.backup` + post-restore row-count verification).

### 2.5 Services Layer

1. **Password Utilities (`password_utils.py`):**
   - `generate_password(length=20, upper, lower, digits, special)`: minimum 12 chars enforced, guaranteed 2–3 chars per enabled class, `secrets.choice` + `secrets.SystemRandom().shuffle`.
   - `calculate_password_strength(password)` (0–100): length points (up to 40), character class variety (up to 40), unique-char diversity ratio (up to 15), penalties for ASCII sequences (`abc`/`123`), keyboard walks (`qwerty`/`asdfg`/`zxcvb` forward & reverse), repeated chars, and 20 common dictionary terms; hard caps for `<8` (20), `<10` (25), `<12` (55).
   - `calculate_strength_from_metadata(...)`: metadata-only scoring without plaintext.
2. **Password Health (`services/password_health.py`):**
   - Pure offline `analyze_vault_health(vault)` returning `{score, total, weak, reused, missing, breakdown}` (`weak <40`, `fair 40..69`, `strong >=70`, penalties `-10` if any reused group and `-5 * missing` capped at `30`).
3. **Breach Check (`services/breach_check.py`):**
   - Have I Been Pwned (HIBP) v3 Range API (`https://api.pwnedpasswords.com/range/{prefix}`), k-anonymity (only first 5 uppercase SHA-1 hex chars sent, `Add-Padding: true` header), 30-minute thread-safe in-memory cache (`max 1000` entries).
4. **Two-Factor Authentication (`services/twofa.py`):**
   - `TwoFactorAuth`: `pyotp` TOTP (6 digits, 30s period, `valid_window=1`), `qrcode` PNG generation (`otpauth://totp/...` issuer `"Secure Password Manager"`), encrypted secret at rest, legacy Base32 migration on verified login, `clear_secret()` wipe on lock, `reload_settings()` on re-auth.
5. **Google Drive Cloud Sync (`services/google_drive.py`):**
   - `GoogleDriveManager`: OAuth 2.0 `InstalledAppFlow` (`drive.file` scope), JSON token persistence (`data/drive_token.json`, `0o600`), creates/finds `"Secure Password Manager"` folder, resumable upload/download of `vault_backup.db`, file listing & deletion, regex-validated filenames.
6. **Secure Sharing Service (`services/sharing_service.py`):**
   - Local HTTP server bound strictly to `127.0.0.1:8000` (`SharingHandler`, routes `GET /view/<uuid>`, `POST /verify/<uuid>`).
   - Optional public HTTPS exposure via subprocess `ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_localhostrun -R 80:127.0.0.1:8000 nokey@localhost.run` with 15s bounded wait (`AUD-009`) and regex extraction only from `"tunneled with tls"` lines.
   - E2EE design: 32-byte URL-safe secret placed in `#fragment` (never sent to server); server stores `salt(16B) || nonce(12B) || AES-256-GCM(PBKDF2-600k(key, salt), plaintext)`.
   - Security: max 100 active shares (`MAX_ACTIVE_SHARES`), 30-min link expiry, 2-min OTP expiry (6-digit CSPRNG), constant-time `hmac.compare_digest`, 5 failed OTP attempts → 10-min lockout, atomic single-use deletion on success, HTML escaping, client-side WebCrypto `PBKDF2 + AES-GCM` decryption UI with animated OTP boxes, countdown ring, and per-field Copy buttons.
7. **AI Assistant & Secure Gateway Client (`services/ai_assistant.py`, `services/secure_gateway_client.py`, `services/_sanitize.py`):**
   - Prompt injection/secret filter (`prompt_is_safe`), response HTML/command sanitization & 500-char sentence-bounded truncation (`sanitize_ai_response`), optional redacted conversation log (`AI_CHAT_LOGGING=1`).
   - Operations: `chat` (with last 10–20 turns history), `analyze_password` (metadata only + HIBP breach check + crack time), `suggest_password` (local + AI candidates), `security_audit` (vault metadata counts + 3 priorities).
   - Transport (`SecureGatewayClient`): Packet `v2.0` — random 32B AES session key wrapped with server `RSA-2048-OAEP (SHA-256)`, payload encrypted with `AES-256-GCM`, signed with `HMAC-SHA256(secret, timestamp:nonce:b64_payload)`, SHA-256 `payload_hash`, mandatory TLS + SHA-256 leaf cert pinning for non-loopback hosts, rejects unencrypted responses, falls back to local Ollama (`OLLAMA_HOST`).

### 2.6 Desktop UI Layer (All 10 Tabs, Dialogs & Security Hooks)

Implemented in `app_backup.py` & `password_manager/ui/tabs/health_tab.py`:

- **Auth & Lifecycle:**
  - First-time **Create Master Password** screen (live strength meter, confirm password, creates `salt.bin` + Argon2id hash).
  - **Login** screen with exponential backoff (`login_backoff_seconds`: `1, 2, 4, 8, 16, 30s`), button countdown throttle, exit on 5 failed attempts.
  - **2FA Verification Dialog** (`prompt_2fa_code`) with 5-attempt cap + 30s throttle.
  - **Auto-Lock Timer** (`AUTO_LOCK_MINUTES`, reset on mouse/key/action) + **Windows Power Suspend Hook** (`install_power_event_hook` intercepting `WM_POWERBROADCAST` / `PBT_APMSUSPEND` via `SetWindowLongPtrW`).
  - **Memory Wipe on Lock/Logout** (`lock_app` clears `master_key`, `master_password`, `passwords`, `notes`, `twofa.clear_secret()`; `_clear_main_interface` prevents widget leaks across lock/unlock cycles).
  - **Clipboard Security** (`_copy_to_clipboard_safe`: `pyperclip` + Tkinter fallback, auto-clears after 30s on main thread only if clipboard still matches copied secret).
- **The 10 Main Tabs:**
  1. **🔑 Passwords:** Search & clear, Treeview list + count badge, Add/Update form (duplicate confirmation, HTML-char sanitization, short-password warning, inline Generate + Show toggle), View Details dialog (toggle visibility, copy, async **HIBP Check Breach** button), Copy, Delete, Manual Backup, **Repair Corrupted Password** dialog, auto-sync trigger on save/delete.
  2. **📝 Notes:** Search filter, list selection, Add/Edit/Save/Delete/Copy note content, encrypted in `secure_notes`.
  3. **⚡ Generate:** Slider (8–64), checkboxes (Upper/Lower/Digits/Special), Generate, Copy, "Use in Password Form", "🤖 AI Analysis" button (opens modal with strength/vulnerabilities/recommendations/breach status), live strength progressbar.
  4. **🔗 Share:** Multi-select Passwords listbox (with Select All), Multi-select Notes listbox (with Select All), "Share Selected Passwords", "Share Selected Notes", "Share Everything", async link + SSH tunnel creation, result dialog displaying public/local link, 6-digit OTP, countdowns, and copy buttons.
  5. **📤 Export:** Format radio (`PDF` / `TXT`), Export All or selective checkboxes for Passwords & Notes, Export Password options (`Generate New` or `Custom`), Master Password verification prompt before export; **Decrypt File** section (browse file, enter password, toggle visibility, Preview Decrypted Content modal, Decrypt & Save to TXT, Clear button). PDF uses `reportlab` A4 table + `pypdf` password encryption (for passwords) or `encrypt_file_content` (for encrypted TXT/notes).
  6. **🛡️ 2FA:** Status indicator, Username input, Generate QR Code (200×200 PNG), Verify 6-digit code to enable, Disable 2FA (requires Master Password + confirmation).
  7. **☁️ Cloud:** Google Drive Connect/Disconnect, Auto-sync toggle + interval slider (5–120 min), Manual Backup Now (`vault_backup.db`), Manual Restore from Cloud (validates artifact + saves pre-restore local snapshot + reloads passwords/notes/2FA), View Cloud Files modal, live Sync Activity log (last 100 lines).
  8. **🤖 AI Assistant:** Vertical sub-navigation for 4 modes: Password Analysis, Smart Suggestions (with context & length), Security Audit (scans vault metadata), AI Security Chat (multi-turn conversation), plus setup instructions banner when unconfigured.
  9. **Backup Codes:** Platform tree + search filter, remaining/used/total counts, Add Platform + paste recovery codes (one per line or comma-separated, deduplicated), Add More Codes to Platform, Delete Platform, right-hand scrollable cards per code with Copy & Mark Used/Unused toggle.
  10. **🩺 Health:** Offline health score (`X/100`), summary breakdown (`strong`, `moderate`, `weak`, `missing`), scrollable Treeview listing Weak, Reused, and Missing entries, Recompute button, auto-refresh on tab change.

### 2.7 AI Gateway Server (`tools/ai_gateway_server.py`)

- Flask HTTPS server (`127.0.0.1:8443`), endpoints: `GET /health`, `GET /api/v1/public-key`, `POST /api/v1/ai`.
- Manages RSA-2048 PKCS#8 keypair (`data/server_private.pem`, `data/server_public.pem`, optional password encryption, `0o600`).
- Per-IP sliding-window rate limiter (default 60 req/60s), timestamp freshness (`<=300s`), `OrderedDict` nonce replay cache (max 10,000 nonces, 300s TTL), HMAC-SHA256 verification, RSA-OAEP session key decryption, AES-256-GCM payload decryption, SHA-256 `payload_hash` check.
- Server-side **PII/Secret Anonymizer** (`_anonymize_message` with 19 regexes + Luhn credit-card check: private keys, certs, JWTs, API keys, crypto addresses, emails, URLs, IPs, phones, SSNs, Aadhaar, AWS keys, Slack tokens, Discord webhooks).
- Proxies to NVIDIA NIM API (`moonshotai/kimi-k2.6`) with SSE streaming & non-stream retry, `<think>` tag stripping, garbled-response quality heuristic, anti-think reinforcement, and graceful local fallbacks (`fallback_ai_response`) encrypted back with the request's `session_key`.

### 2.8 CLI & Maintenance Tools (`tools/`)

- `tools/migrate_all.py`: Full JSON (`passwords.json`, `secure_notes.json`, `master_password.hash`) → SQLite migration with `.old` backup/rollback.
- `tools/migrate_to_sql.py`: Interactive SQL migration including sync/2FA settings.
- `tools/migrate_master_hash.py`: Migrates `master_password.hash` to `master_auth` table.
- `tools/migrate_notes.py` / `tools/encrypt_existing_notes.py`: Migrates/encrypts legacy plaintext notes.
- `tools/database_status.py` / `tools/verify_database.py`: CLI diagnostics for DB tables, hash/salt sizes, counts.
- `tools/scan_mojibake.py` / `tools/fix_all_mojibake.py`: Text encoding diagnostics/repair utilities.

### 2.9 Existing Test Suite & CI/CD

- GitHub Actions (`.github/workflows/ci.yml` on `windows-latest`, Python 3.13): `ruff check .`, `pytest` (with branch coverage `--cov-fail-under=20`), `pip-audit`.
- 14 test suites in `tests/`: `test_atomic_saves.py`, `test_breach_check.py`, `test_clipboard_clear.py`, `test_master_password_auth.py`, `test_migration_tools.py`, `test_note_decryption_fail_closed.py`, `test_password_health.py`, `test_password_utils.py`, `test_secure_gateway_client.py`, `test_security.py`, `test_sharing_service.py`, `test_storage_roundtrip.py`, `test_twofa_service.py`, `test_vault_backup_restore.py`, `test_vault_field_encryption.py`, `test_app_backup_smoke.py`.

---

## 3. Part B — Zero-Feature-Loss Parity Matrix (Python → Rust)

Every single Python capability maps 1-to-1 to a Rust module so **zero features are dropped**:

| # | Python Feature / Module | Rust Target Crate & Module | Parity Notes & Upgrades |
|---|---|---|---|
| 1 | Master password create / login / exponential backoff / 5-attempt lockout | `apm-core::auth` + `apm-ui` | Exact `min(2^(attempts-1), 30)` backoff + Argon2id (`m=64MiB, t=4, p=4`) + legacy verifier migration |
| 2 | Pepper key (`pepper.key`) + Salt (`salt.bin` / DB `settings`) | `apm-crypto::kdf` + `apm-core::vault` | Preserves `pepper.key` binding; binds into HKDF-SHA3-256 key schedule |
| 3 | Vault field encryption (`\x01`, `\x02`, Fernet legacy, fail-closed) | `apm-crypto::aead` + `apm-crypto::legacy` | Reads `\x01`, `\x02`, and Fernet (`gAAAA`); writes `\x03`/`\x04` PQC-wrapped records |
| 4 | SQLite storage (`passwords`, `secure_notes`, `master_auth`, `settings`, `backup_codes`) + WAL + SAVEPOINTs | `apm-core::db` (`rusqlite` bundled + SQLCipher option) | Exact schema parity + `user_version=2` PQ columns; atomic `Transaction`/`Savepoint` |
| 5 | Passwords tab (CRUD, search, duplicate prompt, view dialog, repair dialog, manual backup) | `apm-ui` + `apm-core::passwords` | Full parity including Repair Corrupted Password flow & HTML-char input validation |
| 6 | Secure Notes tab (CRUD, search, copy, encrypted storage) | `apm-ui` + `apm-core::notes` | Full parity with domain-separated PQ-backed field encryption |
| 7 | Password Generator & Strength Analyzer + Metadata Audit | `apm-core::password_utils` | Exact CSPRNG (`rand_core::OsRng`) + identical 0–100 scoring rules & penalties |
| 8 | Offline Password Health tab (score/100, weak/reused/missing, tab-switch refresh) | `apm-core::health` + `apm-ui` | Pure in-memory plaintext snapshot over `Zeroizing<String>`, zero network I/O |
| 9 | HIBP k-Anonymity Breach Check (SHA-1 prefix, 30m cache, async View button) | `apm-services::breach_check` | `sha1` + `reqwest` (`Add-Padding: true`) + `tokio` async cache |
| 10 | 2FA TOTP (QR generation, verify, enable, disable with master password, lock-wipe) | `apm-services::twofa` | `totp-rs` + `qrcode` + `image`, encrypted secret, 5-attempt cap |
| 11 | 2FA Backup Codes tab (platform CRUD, deduplication, used/unused toggle, copy) | `apm-core::backup_codes` + `apm-ui` | Individual per-code AEAD encryption + optional `password_id` FK |
| 12 | Export & Decrypt tab (Encrypted TXT, Password-Protected PDF, selective checkboxes, preview) | `apm-services::export` | Pure Rust PDF (`printpdf`/`genpdf`) + AES-256 PDF encryption (`lopdf`) + `.pqvault`/`.txt` AEAD |
| 13 | Google Drive Cloud Sync (OAuth2, auto-sync timer, `vault_backup.db` snapshot, pre-restore snapshot, view files) | `apm-services::gdrive` | `yup-oauth2` / `reqwest` + `rusqlite::backup::Backup` wrapped in `.pqbak` PQ envelope |
| 14 | Secure Sharing Service (localhost HTTP, OTP 2-min/5-attempt lockout, 30-min link, max 100 shares, SSH tunnel, E2EE web UI) | `apm-services::sharing` | `axum` on `127.0.0.1:8000` + `tokio::process` SSH tunnel (`15s` timeout) + WebCrypto/WASM PQ UI |
| 15 | AI Assistant (Chat, Analyze, Suggest, Audit, Ollama fallback, prompt/response sanitization) | `apm-services::ai` | `PromptFilter`, `ResponseSanitizer`, `ollama` HTTP client + `GatewayClient` |
| 16 | Secure AI Gateway Client & Server (`start_gateway.py`, `ai_gateway_server.py`, PII anonymizer, NVIDIA NIM) | `apm-gateway` + `apm-services::gateway_client` | Replaces RSA-2048 with **Hybrid ML-KEM-1024 + X25519**, **ML-DSA-65 + Ed25519**, and **Hybrid TLS** |
| 17 | Windows Power Suspend Lock (`WM_POWERBROADCAST`) & 30s Clipboard Auto-Clear | `apm-ui::platform::windows` + `apm-ui::clipboard` | `windows` crate `SetWindowLongPtrW` + `arboard` clipboard with hash-checked 30s clear |
| 18 | CLI Maintenance & Migration Tools (`tools/*.py`, `migrate.py`) | `apm-cli` (`clap`) | Subcommands: `migrate`, `verify`, `status`, `backup`, `restore`, `export`, `keygen-pq` |

---

## 4. Part C — Post-Quantum Cryptography (PQC) Upgrade Design

### 4.1 Threat Model: Why Classical Crypto Must Be Upgraded

| Cryptographic Layer | Current Python Primitive | Quantum Vulnerability | Post-Quantum Solution |
|---|---|---|---|
| **Master KDF** | PBKDF2-HMAC-SHA256 (600k) / Argon2id | Grover's algorithm reduces $2^{256}$ symmetric search to $2^{128}$ (still infeasible), **but** PBKDF2 is GPU/ASIC-weak | **Argon2id** (`m=64 MiB, t=4, p=4`, 32B salt) + `pepper.key` → 256-bit Master KEK (≥128-bit PQ security) |
| **Data-at-Rest Symmetric AEAD** | AES-256-GCM (256-bit key) | Grover's halves effective symmetric security to **128-bit** (AES-256 remains NIST Level 5 / PQ-safe) | **AES-256-GCM** & **XChaCha20-Poly1305** (256-bit keys, 192-bit nonce eliminates random nonce collisions) |
| **Deterministic Lookup Fields** | AES-256-GCM with HMAC-SHA256 96-bit nonce | 96-bit truncated nonce has only 48-bit birthday bound if plaintext varies, though deterministic per value | **AES-256-GCM-SIV** (`aes-gcm-siv`) or **BLAKE3 Keyed Blind Index** + randomized `XChaCha20-Poly1305` ciphertext |
| **AI Gateway Key Exchange** | **RSA-2048-OAEP** | **BROKEN by Shor's algorithm** in polynomial time (HNDL risk!) | **Hybrid ML-KEM-1024 (FIPS 203) + X25519** combined via `HKDF-SHA3-256` |
| **Gateway / Backup Signatures & Auth** | HMAC-SHA256 (symmetric only; no non-repudiation) | Symmetric HMAC-SHA256 is PQ-safe (128-bit against Grover), but lacks asymmetric verification | **Hybrid ML-DSA-65 (FIPS 204) + Ed25519** for server/backup/export signatures + HMAC-SHA3-256 |
| **Transport TLS (Gateway / Drive / HIBP)** | Classical TLS 1.2/1.3 (ECDHE) | **ECDHE broken by Shor's** | **TLS 1.3 with Hybrid `X25519MLKEM768`** (`rustls` + `rustls-post-quantum`) + cert SHA-256 pinning |
| **Cloud Backup (`vault_backup.db`)** | Raw SQLite file with field-level encryption (table structure/counts visible) | Metadata/schema & future key-recovery exposure if Drive is breached | **PQ-Hybrid Encrypted Archive (`.pqbak`)**: entire SQLite snapshot encrypted under **ML-KEM-1024 + X25519** + **XChaCha20-Poly1305** + **ML-DSA-65** signature |

### 4.2 Target Hybrid PQC Primitive Stack

We adopt **Defense-in-Depth Hybrid Cryptography** (combining battle-tested classical ECC with NIST-standardized lattice PQC). Even if a flaw were ever discovered in ML-KEM or ML-DSA, security still holds at the classical X25519/Ed25519 level, and against a quantum computer, security holds at the NIST Level 3–5 ML-KEM/ML-DSA level.

- **KEM (Key Encapsulation):** `ML-KEM-1024` (NIST FIPS 203, Category 5, `ml-kem` RustCrypto crate) **+** `X25519` (`x25519-dalek`)
  - Shared secret combiner:
    $$SS_{\text{hybrid}} = \text{HKDF-SHA3-256}(\text{ikm} = SS_{\text{ML-KEM}} \parallel SS_{\text{X25519}} \parallel ct_{\text{ML-KEM}} \parallel pk_{\text{X25519}}, \text{info} = \text{"apm-hybrid-kem-v3"})$$
- **Digital Signatures:** `ML-DSA-65` (NIST FIPS 204, Category 3, `ml-dsa` RustCrypto crate) **+** `Ed25519` (`ed25519-dalek`)
  - Dual-signature verification: BOTH signatures must verify.
- **KDF & Hashing:** `Argon2id` (`argon2` crate), `HKDF-SHA3-256` (`hkdf` + `sha3`), `BLAKE3` (`blake3` crate for fast keyed blind indexing and streaming file integrity).
- **Symmetric AEAD:** `XChaCha20-Poly1305` (`chacha20poly1305`, 256-bit key, 192-bit nonce) and `AES-256-GCM` (`aes-gcm`, hardware AES-NI) + `AES-256-GCM-SIV` (`aes-gcm-siv`) for deterministic legacy-compatible slots.

### 4.3 Two-Tier Key Hierarchy (Master KEK + Vault DEK + PQ Wrapping)

In the Python version, `master_key` (derived directly from PBKDF2) encrypts every row directly, making master-password rotation painful (every row and 2FA secret must be re-encrypted) and preventing asymmetric public-key sealing for backups/exports.

In Rust, we introduce a **Two-Tier Key Hierarchy**:

```
User Master Password + Salt (32B) + Pepper (32B)
   │
   ▼ Argon2id (m=64MiB, t=4, p=4) + HMAC-SHA3-256(pepper, ...)
Master KEK (32 bytes, in Zeroizing<SecretBox>)
   │
   ├──► Decrypts Vault Identity Keypair:
   │      - ML-KEM-1024 Secret Key (3,168B) + X25519 Secret Key (32B)
   │      - ML-DSA-65 Signing Key (4,032B) + Ed25519 Signing Key (32B)
   │
   └──► Unwraps Vault DEK (32 bytes random CSPRNG) via:
          1. Direct KEK AEAD wrap (for local unlock speed)
          2. Hybrid ML-KEM-1024 + X25519 sealed envelope (for PQ cloud backup / offline recovery key)

Vault DEK (32 bytes, in Zeroizing<SecretBox>)
   │
   ├── HKDF-SHA3-256(DEK, "apm/v3/field/website")      ──► Website key
   ├── HKDF-SHA3-256(DEK, "apm/v3/field/username")     ──► Username key
   ├── HKDF-SHA3-256(DEK, "apm/v3/field/password")     ──► Password key
   ├── HKDF-SHA3-256(DEK, "apm/v3/field/notes")        ──► Password notes key
   ├── HKDF-SHA3-256(DEK, "apm/v3/field/note-title")   ──► Note title key
   ├── HKDF-SHA3-256(DEK, "apm/v3/field/note-content") ──► Note content key
   ├── HKDF-SHA3-256(DEK, "apm/v3/field/backup-code")  ──► Backup codes key
   └── HKDF-SHA3-256(DEK, "apm/v3/field/twofa")        ──► 2FA TOTP secret key
```

**Major Benefits:**
1. **Instant Master Password Rotation:** Changing the master password only re-wraps the Vault DEK and Vault Identity secret keys—zero risk of partial row re-encryption corruption.
2. **Offline Post-Quantum Recovery Key:** User can export a printed/QR **PQ Recovery Kit** (or wrap the Vault DEK under an offline ML-KEM-1024 public key).
3. **Zero-Knowledge Cloud Backups:** Background auto-sync can seal snapshots using the **Vault ML-KEM-1024 + X25519 Public Key** even *without* holding the Master KEK in memory!

### 4.4 New Vault Record Formats (`v3` / `v4`) & Deterministic Blind Indexing

To preserve backward compatibility while upgrading security:

| Version Byte | Format | Algorithm | Usage |
|---|---|---|---|
| `gAAAA...` / `Z0FBQUFB` | Legacy Fernet | AES-128-CBC + HMAC-SHA256 | Read-only migration support |
| `0x01` | Python `v1` | `0x01 || nonce(12B) || AES-256-GCM` | Read-only migration support |
| `0x02` | Python `v2` | `0x02 || nonce(12B) || AES-256-GCM(HKDF field key, AAD=context)` | Read-only migration support |
| **`0x03`** | **Rust `v3` Field AEAD** | `0x03 || nonce(24B) || XChaCha20-Poly1305(field_key, nonce, pt, aad=context || table || row_version)` | All newly written passwords, usernames, notes, backup codes, 2FA secrets |
| **`0x04`** | **Rust `v4` PQ-Sealed Envelope** | `0x04 || eph_x25519_pk(32B) || mlkem1024_ct(1568B) || nonce(24B) || XChaCha20-Poly1305(hybrid_ss, pt, aad) || mldsa65_sig || ed25519_sig` | Cloud backups (`.pqbak`), exported vaults (`.pqvault`), PQ share payloads, recovery envelopes |

**Upgrading Deterministic `website` / `note_title` Lookups:**
- In Python, `website` used deterministic AES-GCM (`HMAC-SHA256(field_key, website)[:12]`) as the `UNIQUE` column.
- In Rust (`user_version = 2`), we separate **uniqueness** from **encryption**:
  - Add column `website_blind_idx TEXT UNIQUE` = `BLAKE3_keyed(blind_key, normalize(website))` (32-byte hex).
  - Store `website` encrypted with **randomized** `0x03` (`XChaCha20-Poly1305` with random 24-byte nonce), so identical/edited records never leak nonce reuse! Same for `secure_notes.title_blind_idx`.

### 4.5 PQC Upgrade for AI Gateway Transport (`v3.0` Protocol + Hybrid TLS)

Replaces RSA-2048-OAEP in `secure_gateway_client.py` and `tools/ai_gateway_server.py`:

1. **Transport Layer (TLS 1.3 Post-Quantum):**
   - Both `apm-services` (`reqwest` / `rustls`) and `apm-gateway` (`tokio-rustls`) enable `rustls_post_quantum::default_provider()`, negotiating **`X25519MLKEM768`** hybrid key exchange at the TLS handshake layer, **plus** leaf certificate SHA-256 pinning for non-loopback gateways.
2. **Application Layer Packet (`version: "3.0"`):**
   - Gateway holds a long-term **ML-KEM-1024 + X25519** keypair (`data/gateway_pq_private.enc`) and **ML-DSA-65 + Ed25519** signing keypair.
   - **Client → Gateway Request:**
     1. Client generates ephemeral `X25519` keypair and encapsulates against Gateway's `ML-KEM-1024` public key → `(eph_x25519_pk, mlkem_ct, SS_hybrid)`.
     2. Derives `K_req` (client→server) and `K_resp` (server→client) using `HKDF-SHA3-256(SS_hybrid, info="apm-gw-v3" || request_id || timestamp)`.
     3. Encrypts JSON payload with `XChaCha20-Poly1305(K_req, nonce_24B, plaintext, aad=header_bytes)`.
     4. Authenticates packet with `HMAC-SHA3-256(hmac_secret, ...)` (and optional client `Ed25519+ML-DSA-65` signature).
   - **Gateway → Client Response:**
     1. Gateway decapsulates `SS_hybrid`, verifies timestamp (`<=300s`), replay nonce cache, and HMAC, decrypts request, calls NVIDIA NIM API (after PII anonymization), and encrypts response with `K_resp` + signs response with **ML-DSA-65 + Ed25519** so the client cryptographically verifies the response came from the genuine gateway.
   - **Transition Compatibility:** `apm-gateway` temporarily accepts both `version: "2.0"` (RSA-2048, behind a feature flag `--allow-legacy-v2`) and `version: "3.0"` (Hybrid PQC) so clients can upgrade seamlessly.

### 4.6 PQC Upgrade for Cloud Sync Backups (`vault_backup.pqbak`)

Currently `app_backup.py` uploads raw `vault_backup.db` to Google Drive. While sensitive fields inside SQLite are encrypted, table names, row counts, timestamps, and settings keys are visible to anyone with access to the file.

In Rust:
1. Create a transactionally consistent SQLite snapshot using `rusqlite::backup::Backup`.
2. Validate integrity (`PRAGMA integrity_check == "ok"`, expected tables, `master_auth` row present).
3. Compress with `zstd` (deterministic framing), then encrypt & sign the entire archive into **`vault_backup.pqbak`** (`0x04` PQ-Sealed Envelope) using the Vault's **ML-KEM-1024 + X25519** public key + **ML-DSA-65 + Ed25519** signature + `XChaCha20-Poly1305`.
4. Upload `vault_backup.pqbak` to Google Drive (`Secure Password Manager/` folder).
5. On restore, download → verify **ML-DSA-65 + Ed25519** signature → decapsulate **ML-KEM-1024 + X25519** → decrypt → decompress → run SQLite validation → take pre-restore local snapshot → restore atomically.
   *(Fallback: If a user restores an older Python `vault_backup.db` from Drive, the Rust app detects the SQLite magic header `"SQLite format 3\0"`, validates it, and runs the lossless migration pipeline automatically.)*

### 4.7 PQC Upgrade for Secure Sharing Service

- **Local/Tunnel Architecture:** Preserved (`axum` on `127.0.0.1:8000` + `ssh -R 80:127.0.0.1:8000 nokey@localhost.run`), 30-min link expiry, 2-min 6-digit OTP, 5-attempt lockout for 10 min, max 100 active shares, single-use atomic deletion.
- **Two Sharing Modes:**
  1. **Universal Browser Mode (Default — Zero Setup for Recipient):**
     - URL fragment `#<256-bit-key>` stays client-side.
     - Instead of PBKDF2-SHA256 in raw JS, compile a tiny **Rust → WebAssembly (`wasm32-unknown-unknown`)** decryptor embedded directly in the served HTML page using **Argon2id + XChaCha20-Poly1305** (or WebCrypto `AES-256-GCM` with 256-bit random key in `#fragment`, which is already 128-bit PQ-secure against Grover because the 256-bit key in `#fragment` has full entropy and never hits the server!).
  2. **Post-Quantum Sealed Recipient Mode (Optional):**
     - If the recipient shares their `ML-KEM-1024 + X25519` public key (or fingerprint), the sender seals the payload in a `0x04` envelope before upload; the server only ever holds PQ-encrypted ciphertext, and the recipient unlocks it either in the Rust desktop app or via the WASM module.

### 4.8 PQC Upgrade for File Exports (Encrypted TXT / PDF / `.pqvault`)

- **Encrypted TXT (`password_export_encrypted_*.txt` / `notes_export_encrypted_*.txt`):**
  - Upgrade `encrypt_file_content` to `0x04` PQ/Argon2id format: `Magic("APMPQ1") || Argon2id_params || salt(32B) || nonce(24B) || XChaCha20-Poly1305(key, content)`.
  - Decrypt UI/CLI supports **both** legacy `0x01`/Fernet files from Python and new `APMPQ1` files.
- **Encrypted PDF (`password_export_*.pdf` / `notes_export_*.pdf`):**
  - Generate clean A4 table PDF in pure Rust (`printpdf` or `genpdf`), encrypt with PDF 2.0 AES-256 (`lopdf`), and optionally emit `.pdf.pqenc` when "Post-Quantum Envelope" checkbox is selected.
- **Encrypted Vault Archive (`.pqvault`):**
  - Full portable PQ-encrypted export/import of passwords + notes + backup codes.

### 4.9 Memory Hardening & Secret Lifecycle in Rust

- All keys (`MasterKek`, `VaultDek`, `MlKemSecretKey`, `MlDsaSecretKey`, `TotpSecret`, `PlaintextPassword`) wrapped in `secrecy::SecretBox<T>` / `zeroize::Zeroizing<T>` implementing `ZeroizeOnDrop`.
- Critical key pages locked against OS paging/swap files on Windows via `VirtualLock` (`windows-sys`) and on Unix via `mlock` (`libc`).
- On `lock_app()`, logout, auto-lock timeout, or Windows `PBT_APMSUSPEND`:
  - All `Zeroizing` vault buffers are explicitly dropped and overwritten with zeros (`memset_s` / volatile write).
  - Active clipboard secret is cleared if it still matches.
  - Active sharing secrets are wiped on app close.

---

## 5. Part D — Target Rust Workspace Architecture

### 5.1 Cargo Workspace Layout

```text
advanced-password-manager-rs/
├── Cargo.toml                        # Workspace manifest + shared dependencies + release LTO profile
├── deny.toml                         # cargo-deny license, advisory & ban policy
├── .github/workflows/ci.yml          # cargo fmt, clippy -D warnings, test, audit, deny, build
│
├── crates/
│   ├── apm-crypto/                   # Pure Rust classical + PQC + legacy-decrypt primitives
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── kdf.rs                # Argon2id, HKDF-SHA3-256, HKDF-SHA256, pepper HMAC, legacy PBKDF2
│   │   │   ├── aead.rs               # XChaCha20-Poly1305, AES-256-GCM, AES-256-GCM-SIV
│   │   │   ├── pqc.rs                # Hybrid ML-KEM-1024 + X25519, Hybrid ML-DSA-65 + Ed25519
│   │   │   ├── blind_index.rs        # BLAKE3 keyed deterministic blind index
│   │   │   ├── envelope.rs           # v3 field format (0x03) & v4 PQ-sealed archive (0x04)
│   │   │   ├── legacy.rs             # Read-only v1 (0x01), v2 (0x02), Fernet (gAAAA) decryptors
│   │   │   └── memlock.rs            # VirtualLock / mlock + Zeroize helpers
│   │   └── tests/golden_vectors.rs   # Cross-verified against Python test vectors
│   │
│   ├── apm-core/                     # Domain logic, SQLite vault, migration, health, password utils
│   │   ├── src/
│   │   │   ├── config.rs             # .env + typed config matching config.py
│   │   │   ├── error.rs              # thiserror enum mirroring exceptions.py
│   │   │   ├── logging.rs            # tracing + rolling logs + SENSITIVE_KEYS redactor
│   │   │   ├── db.rs                 # rusqlite WAL + SAVEPOINTs + online Backup + schema v1->v2
│   │   │   ├── vault.rs              # Vault session state, lock/unlock, key hierarchy, repair
│   │   │   ├── passwords.rs          # Password CRUD, search, duplicate checks
│   │   │   ├── notes.rs              # Secure notes CRUD
│   │   │   ├── backup_codes.rs       # 2FA backup codes CRUD & usage tracking
│   │   │   ├── password_utils.rs     # CSPRNG generator + exact 0-100 strength scorer
│   │   │   ├── health.rs             # Pure offline analyze_vault_health()
│   │   │   └── migration.rs          # Lossless Python DB/JSON/hash/salt -> Rust PQ v2 migrator
│   │   └── tests/
│   │
│   ├── apm-services/                 # Network, OAuth, TOTP, Sharing, Export, AI client
│   │   ├── src/
│   │   │   ├── twofa.rs              # totp-rs + qrcode PNG + encrypted storage
│   │   │   ├── breach_check.rs       # HIBP k-anonymity + 30m TTL cache
│   │   │   ├── gdrive.rs             # Google OAuth2 + Drive v3 + .pqbak sync
│   │   │   ├── sharing.rs            # axum localhost:8000 + SSH tunnel + OTP + WASM HTML page
│   │   │   ├── export.rs             # Encrypted TXT, A4 PDF (AES-256), .pqvault export/decrypt
│   │   │   ├── sanitize.rs           # Prompt safety filter & AI response sanitizer
│   │   │   ├── gateway_client.rs     # Hybrid ML-KEM-1024 + X25519 + Hybrid TLS + cert pinning
│   │   │   └── ai_assistant.rs       # Gateway + local Ollama fallback + audit/suggest/analyze/chat
│   │   └── wasm-share/               # Tiny no_std/wasm32 decryptor embedded in share HTML
│   │
│   ├── apm-gateway/                  # Standalone binary replacing tools/ai_gateway_server.py
│   │   └── src/
│   │       ├── main.rs               # CLI args (--host, --port, --dev, --allow-legacy-v2)
│   │       ├── crypto.rs             # Hybrid ML-KEM-1024/X25519 + ML-DSA-65 + legacy RSA-2048
│   │       ├── anonymizer.rs         # 19 PII/secret regexes + Luhn credit card check
│   │       ├── nvidia.rs             # reqwest SSE streaming + retry + anti-think heuristic
│   │       └── rate_limit.rs         # Per-IP rate limiter + bounded replay nonce LRU
│   │
│   ├── apm-cli/                      # Standalone CLI replacing all tools/*.py & migrate.py
│   │   └── src/main.rs               # subcommands: status, verify, migrate, backup, restore, export, pq-keygen
│   │
│   └── apm-ui/                       # Desktop GUI Application (Tauri v2 recommended)
│       ├── src-tauri/                # Rust backend commands, state lock, Windows power hook, clipboard timer
│       └── frontend/                 # 10-tab desktop UI (React + TypeScript + Tailwind/CSS)
```

### 5.2 Crate Stack Selection & Justification

| Domain | Recommended Crates | Why |
|---|---|---|
| **Post-Quantum KEM & Sig** | `ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek` (RustCrypto) | Pure-Rust, FIPS 203/204 compliant, `no_std` compatible, zero C/OpenSSL FFI UB |
| **Symmetric & KDF** | `argon2`, `chacha20poly1305`, `aes-gcm`, `aes-gcm-siv`, `hkdf`, `sha2`, `sha3`, `blake3`, `hmac`, `pbkdf2`, `sha1` (HIBP only) | Audited RustCrypto crates; hardware AES-NI / AVX2 acceleration |
| **Legacy Compatibility** | `rsa` (only in `legacy` feature for gateway v2.0), `fernet` (or minimal 40-line AES-128-CBC+HMAC-SHA256 reader) | Enables lossless migration of Python vaults without dragging legacy crypto into new paths |
| **Memory Safety** | `zeroize`, `secrecy`, `rand_core` (`OsRng`), `subtle` (`ConstantTimeEq`) | Deterministic key wiping + constant-time comparisons |
| **Database** | `rusqlite` (`features = ["bundled", "backup"]`, optional `bundled-sqlcipher-vendored-openssl`) | Identical SQLite engine + online `Backup` API for atomic snapshots |
| **Networking & TLS** | `tokio`, `axum`, `reqwest`, `rustls`, `rustls-post-quantum`, `tokio-rustls` | Async HTTP client/server + native Hybrid `X25519MLKEM768` TLS 1.3 |
| **2FA / QR / Clipboard** | `totp-rs`, `qrcode`, `image`, `arboard` | Native TOTP, PNG QR rendering, cross-platform clipboard |
| **PDF & Compression** | `printpdf` / `genpdf`, `lopdf`, `zstd` | Pure-Rust PDF table export + PDF encryption + fast snapshot compression |
| **Logging & Errors** | `tracing`, `tracing-subscriber`, `tracing-appender`, `thiserror`, `anyhow` | Structured rolling logs with custom redaction layer |
| **Windows Native** | `windows` (`Win32_UI_WindowsAndMessaging`, `Win32_System_Power`, `Win32_System_Memory`) | `WM_POWERBROADCAST` auto-lock + `VirtualLock` key memory pinning |

> **Crate Audit Note:** Before locking `Cargo.lock`, verify exact stable/RC versions of `ml-kem` and `ml-dsa` (or `fips203`/`fips204`/`libcrux-ml-kem` if preferred; `pqcrypto-mlkem`/`oqs` are C-backed alternatives, though pure-Rust RustCrypto `ml-kem`/`ml-dsa` or Cryspen `libcrux-ml-kem` avoids C FFI memory risks). Abstract both behind a thin `apm-crypto::pqc` trait so the backend can swap cleanly.

### 5.3 Desktop GUI Framework Decision (`Tauri v2` vs Pure-Rust `egui`/`Slint`)

| Criterion | **Option 1: Tauri v2 (Recommended)** | **Option 2: `egui` / `eframe` or `Slint`** |
|---|---|---|
| **UI Quality for 10 Complex Tabs** | Native OS WebView (WebView2 on Windows) renders crisp HTML/CSS tables, scrollbars, QR previews, modals, charts, and responsive forms effortlessly. | Immediate-mode (`egui`) needs manual layout tuning for complex multi-pane tables & rich text; `Slint` is clean but smaller widget ecosystem. |
| **Security Boundary** | All secrets, keys, SQLite, and crypto live strictly in the **Rust core (`src-tauri`)**. Frontend never holds `master_key` or `VaultDek`; it only receives masked views or explicit one-shot decrypted strings on user "View/Copy" click, cleared on lock event! | Same single-process Rust memory space; slightly smaller IPC surface (no WebView2 process). |
| **Binary Size & Packaging** | ~8–15 MB installer on Windows (uses built-in Edge WebView2). | ~10–20 MB single static `.exe`, zero WebView runtime. |
| **Code Reuse with Sharing UI** | Share page HTML/CSS/WASM shares design system with desktop UI. | Separate UI code for web share page vs desktop. |

**Recommendation:** Use **Tauri v2** for production UI parity + clean IPC command boundary (never send `VaultDek` across IPC; auto-clear frontend React state on `"vault://locked"` event). Keep all business logic inside `apm-core` and `apm-services` so an `egui`/`Slint` or TUI frontend can also be swapped in later with zero core changes.

### 5.4 Evolved SQLite Schema (`PRAGMA user_version = 2`)

Preserves all 5 existing tables (`passwords`, `secure_notes`, `master_auth`, `settings`, `backup_codes`) and adds PQ-readiness seamlessly:

```sql
-- Existing tables kept compatible; upgraded in-place during migration:
ALTER TABLE passwords    ADD COLUMN website_blind_idx TEXT;
ALTER TABLE passwords    ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 2;
ALTER TABLE passwords    ADD COLUMN password_updated_at TIMESTAMP NULL; -- Bonus: enables stale-password health warnings (Phase 2 spec!)
CREATE UNIQUE INDEX IF NOT EXISTS idx_passwords_blind_idx ON passwords(website_blind_idx);

ALTER TABLE secure_notes ADD COLUMN title_blind_idx TEXT;
ALTER TABLE secure_notes ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 2;
CREATE UNIQUE INDEX IF NOT EXISTS idx_notes_blind_idx ON secure_notes(title_blind_idx);

ALTER TABLE backup_codes ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 1;

-- New table for Two-Tier Key Hierarchy + Post-Quantum Identity Keys
CREATE TABLE IF NOT EXISTS vault_keys (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    kdf_algorithm       TEXT NOT NULL,          -- 'argon2id-v1'
    kdf_params_json     TEXT NOT NULL,          -- {"m_cost":65536,"t_cost":4,"p_cost":4,"salt_b64":...}
    wrapped_dek_kek     BLOB NOT NULL,          -- XChaCha20-Poly1305(MasterKEK, VaultDEK)
    mlkem1024_pk        BLOB NOT NULL,          -- 1568 bytes public encapsulation key
    x25519_pk           BLOB NOT NULL,          -- 32 bytes public key
    wrapped_pq_sk       BLOB NOT NULL,          -- XChaCha20-Poly1305(MasterKEK, mlkem_sk || x25519_sk)
    mldsa65_vk          BLOB NOT NULL,          -- 1952 bytes public verification key
    ed25519_vk          BLOB NOT NULL,          -- 32 bytes public verification key
    wrapped_sig_sk      BLOB NOT NULL,          -- XChaCha20-Poly1305(MasterKEK, mldsa_sk || ed25519_sk)
    wrapped_dek_pq      BLOB NOT NULL,          -- 0x04 Hybrid PQ envelope of VaultDEK (for recovery/cloud)
    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    rotated_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

PRAGMA user_version = 2;
```

### 5.5 Windows Native Integration (Power Suspend Hook, Clipboard, Permissions)

1. **Power Suspend Auto-Lock:** In `apm-ui`, obtain the Win32 `HWND` of the main window, subclass `GWL_WNDPROC` via `windows::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW`, intercept `WM_POWERBROADCAST (0x0218)` with `wParam == PBT_APMSUSPEND (0x0004)`, and synchronously trigger `vault.lock()` + wipe `Zeroizing` keys + emit UI lock event before returning `CallWindowProcW`.
2. **Clipboard 30s Auto-Clear:** Store SHA-256 hash of copied secret (`copied_digest`) in Rust; spawn a `tokio::time::sleep(30s)` task (canceling any prior pending timer). When fired, read current clipboard via `arboard`, compare `SHA-256(current) == copied_digest` in constant time, and clear only if it still matches (leaving newer user copies untouched).
3. **Restrictive File Permissions:** On Windows, apply explicit DACL restricting `passwords.db`, `pepper.key`, `drive_token.json`, `server_private.pem` to current user SID only (`icacls` / `windows::Win32::Security`); on Unix, `0o600`.

---

## 6. Part E — Zero-Data-Loss Migration Plan (Python Vault → Rust PQC Vault)

### 6.1 Backward Compatibility Guarantees

The Rust `apm-crypto::legacy` + `apm-core::migration` modules implement 100% compatible readers for every historical Python artifact:
- `data/passwords.db` (SQLite `user_version = 0` or `1`)
- Legacy JSON files (`passwords.json`, `secure_notes.json`, `master_password.hash`, `twofa_settings.json`, `sync_settings.json`)
- Legacy `salt.bin` & `pepper.key`
- Master password hashes: Argon2id PHC (`$argon2id$...`), PBKDF2-SHA256 32B/48B/64B
- Ciphertexts: Fernet (`gAAAA...`, `Z0FBQUFB`), `v1` (`0x01`), `v2` (`0x02` randomized & deterministic), and unencrypted legacy plaintext rows

### 6.2 Step-by-Step Automated Migration Pipeline

When the Rust app (or `apm-cli migrate`) opens an existing Python vault (`user_version < 2`):

1. **Pre-Flight Snapshot (Safety First):**
   - Copy `data/passwords.db` (plus `-wal`/`-shm` checkpointed via `PRAGMA wal_checkpoint(TRUNCATE)`) to `data/backups/passwords.db.pre_pqc_migration.<timestamp>.bak`.
   - Verify snapshot integrity (`PRAGMA integrity_check == "ok"`).
2. **Authenticate with Existing Credentials:**
   - Verify user's Master Password against existing `master_auth` (Argon2id or legacy PBKDF2-SHA256) and load `pepper.key` + `salt`.
   - Derive legacy `master_key` (`PBKDF2-HMAC-SHA256`, `600,000` iterations).
3. **Decrypt & Validate All Records In-Memory:**
   - Decrypt every row in `passwords` (website, username, password, notes), `secure_notes` (title, content), `backup_codes` (encrypted_code), and `settings['twofa_secret_key']`.
   - **Fail-Closed Check:** If any encrypted row fails authentication (e.g., corrupted entry from an old master password), flag it cleanly as `"repair_required"` and preserve the original blob in a `quarantine_blobs` column/log rather than crashing or losing data—so the Repair dialog still works!
4. **Generate PQC Identity & Two-Tier Keys:**
   - Derive new `MasterKEK` using `Argon2id (m=64MiB, t=4, p=4)` + `pepper.key`.
   - Generate random `VaultDEK` (32B), `ML-KEM-1024 + X25519` keypair, and `ML-DSA-65 + Ed25519` signing keypair.
5. **Re-Encrypt All Records Atomically (`BEGIN IMMEDIATE ... COMMIT`):**
   - Compute `website_blind_idx` and `title_blind_idx` using keyed `BLAKE3`.
   - Re-encrypt every field with `0x03` (`XChaCha20-Poly1305` + 24B random nonce + domain-separated HKDF-SHA3-256 keys + AAD).
   - Store new Argon2id hash in `master_auth`, populate `vault_keys` table, bump `PRAGMA user_version = 2`.
6. **Post-Migration Verification:**
   - Re-read every single row from SQLite using the new `VaultDEK`, compare plaintext count & SHA-256 checksums against step 3 in-memory snapshot.
   - If *any* mismatch occurs, `ROLLBACK` immediately and restore from `.pre_pqc_migration.bak`.

### 6.3 Cross-Language Golden Test Vectors

Before retiring Python, generate a frozen JSON fixture (`tests/golden/python_vectors.json`) produced by the Python codebase containing:
- Known `master_password` + `salt` → expected PBKDF2 `master_key`, Argon2id PHC hash, and HKDF field keys (`website`, `username`, `notes`, `note-title`, `note-content`, `2fa`).
- Sample `0x01`, `0x02` (randomized + deterministic), Fernet (`gAAAA`), and `encrypt_file_content` ciphertexts.
- Sample Gateway `v2.0` RSA-2048-OAEP + AES-256-GCM + HMAC-SHA256 packet.
- Sample SQLite `passwords.db` fixture with passwords, notes, backup codes, and 2FA settings.

Rust `cargo test` in `apm-crypto` and `apm-core` MUST pass 100% decryption/verification against these Python-generated golden fixtures.

### 6.4 Rollback & Disaster Recovery

- `.pre_pqc_migration.<timestamp>.bak` is never auto-deleted until the user confirms or 30 days pass.
- `apm-cli restore --from <backup>` performs validation, takes a safety snapshot, and restores cleanly.

---

## 7. Part F — Phased Execution Roadmap & Verification Gates

### 7.1 Phase-by-Phase Build Plan (Phases 0–7)

| Phase | Scope | Deliverables | Exit Gate (Verification) |
|---|---|---|---|
| **Phase 0: Baseline & Golden Vectors** | Extract golden crypto & DB test vectors from current Python repo; initialize Cargo workspace. | `Cargo.toml`, `deny.toml`, `tests/golden/*` | Python `pytest` passes; golden fixtures exported and checksummed |
| **Phase 1: `apm-crypto` (PQ + Legacy)** | Implement Argon2id, HKDF-SHA3-256, XChaCha20-Poly1305, AES-GCM/SIV, ML-KEM-1024+X25519, ML-DSA-65+Ed25519, `0x03`/`0x04` envelopes, `legacy.rs` (`0x01`/`0x02`/Fernet), `Zeroize` + `VirtualLock`. | `crates/apm-crypto` | 100% golden-vector pass + roundtrip/tamper/wrong-key/AAD tests + `cargo-fuzz` on envelope parser |
| **Phase 2: `apm-core` & `apm-cli`** | Config, error types, redacted `tracing`, SQLite WAL + SAVEPOINTs + Backup, CRUD (passwords/notes/backup codes), `password_utils`, `health`, `migration` (`user_version 1→2`), CLI tools. | `crates/apm-core`, `crates/apm-cli` | End-to-end migration test on real Python `passwords.db` copy; exact 0–100 score parity with Python |
| **Phase 3: `apm-services` (Offline & Local)** | `twofa` (TOTP + QR), `export` (encrypted TXT, AES-256 PDF, `.pqvault`), `breach_check` (HIBP + cache), `sharing` (`axum` + SSH tunnel + WASM decryptor). | `crates/apm-services` | TOTP parity with `pyotp`, PDF opens with password, HIBP mock tests, sharing OTP lockout & E2EE browser test |
| **Phase 4: `apm-gateway` & Cloud Services** | Rewrite `ai_gateway_server.py` + `secure_gateway_client.py` with Hybrid ML-KEM-1024 + X25519 + ML-DSA-65 + Hybrid TLS (`rustls-post-quantum`), PII anonymizer, Ollama fallback, Google Drive `.pqbak` sync. | `crates/apm-gateway`, `gdrive.rs`, `gateway_client.rs`, `ai_assistant.rs` | Client ↔ Gateway v3.0 E2E encrypted roundtrip + replay/tamper rejection + Drive upload/restore integration test |
| **Phase 5: `apm-ui` (Tauri v2 Desktop App)** | Build all 10 tabs, auth/signup/2FA/repair dialogs, auto-lock timer, Windows `WM_POWERBROADCAST` suspend hook, 30s clipboard auto-clear, memory wipe on lock/logout. | `crates/apm-ui` | Full UI parity checklist across all 10 tabs; lock/unlock memory wipe & no-leak verification |
| **Phase 6: Security Audit & Hardening** | Run `cargo audit`, `cargo deny`, `cargo clippy -- -D warnings`, fuzzing on decryptors/packet parsers, memory-dump test while locked, static analysis. | Security report & CI pipeline | Zero critical/high advisories; zero plaintext keys in process memory after lock |
| **Phase 7: Packaging & Cutover** | Release build (`lto = true`, `strip = true`), Windows installer/portable `.exe` (`AdvancedPasswordManager.exe` + `apm-gateway.exe` + `apm-cli.exe`), side-by-side beta test on backup vault, final cutover. | Release binaries & user migration guide | Verified upgrade from Python v2.0 vault on clean Windows machine with zero data loss |

### 7.2 Verification, Fuzzing & Security Audit Strategy

1. **Unit & Property Tests (`proptest`):**
   - Arbitrary UTF-8/emoji/unicode/10KB strings survive `0x03` and `0x04` encrypt → decrypt roundtrips.
   - Tampering with any single byte of version, KEM ciphertext, nonce, ciphertext, tag, or signature **always** fails closed (`CryptographyError`).
   - Context domain separation: decrypting `website` ciphertext under `username` context always fails.
2. **Differential Testing (Python vs Rust):**
   - Run identical inputs through Python `calculate_password_strength` & `analyze_vault_health` and Rust `apm-core` — assert exact integer score parity.
3. **Fuzz Testing (`cargo-fuzz` / `libFuzzer`):**
   - Fuzz `decode_legacy_blob`, `parse_v3_field`, `parse_v4_envelope`, and `GatewayPacket::from_json` against untrusted/malformed byte streams to guarantee zero panics or OOMs.
4. **Supply Chain & Static Analysis (CI Gate):**
   - `cargo fmt --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo audit` (RustSec vulnerability DB)
   - `cargo deny check` (bans unapproved licenses, duplicate crypto versions, and banned crates)
5. **Memory & Side-Channel Checks:**
   - Use `subtle::ConstantTimeEq` for all OTP, HMAC, blind-index, and hash comparisons.
   - Verify `lock_app()` drops `VaultSession` and zeroes backing buffers before returning.

### 7.3 Known Pitfalls & Mitigations

| Pitfall | Impact | Mitigation |
|---|---|---|
| **PQC Ciphertext/Key Size Overhead** | `ML-KEM-1024` ciphertext is 1,568 bytes and `ML-DSA-65` signature is 3,309 bytes (much larger than RSA-2048's 256 bytes). | **Never** store a full `ML-KEM` envelope per password row! Use Two-Tier Hierarchy: per-row fields use compact `0x03` (`XChaCha20-Poly1305`, only +41 bytes overhead), while `0x04` (`ML-KEM-1024 + ML-DSA-65`) wraps the Vault DEK, backups, exports, and Gateway session keys. |
| **Corrupted Legacy Entries from Earlier Master Passwords** | Migration could abort if one legacy row fails to decrypt. | Isolate undecryptable legacy blobs as `"quarantined"` (`crypto_version = 0`) instead of aborting, so the existing **Repair Corrupted Password** UI workflow lets the user fix them later. |
| **SQLite WAL Sidecar Files During Backup/Restore** | Copying raw `passwords.db` misses uncommitted `-wal` pages. | Always use `rusqlite::backup::Backup` (SQLite Online Backup API) and `PRAGMA wal_checkpoint(TRUNCATE)` before archiving. |
| **SSH Tunnel Hanging UI Thread** | `ssh` subprocess waiting for `localhost.run` could freeze UI. | Run tunnel spawn + stdout/stderr drain asynchronously on `tokio` with `tokio::time::timeout(15s)` and parse URL strictly from `"tunneled with tls"` lines. |
| **Tauri IPC Leaking Secrets to WebView JS** | WebView memory is garbage-collected JS; storing decrypted passwords in global React state increases exposure. | Keep decrypted vault inside Rust `Arc<RwLock<Option<UnlockedVault>>>`; fetch only masked list `(id, website, username)` to UI, decrypt single password on View/Copy, auto-clear JS state on `vault://locked` & `blur` timeouts. |
| **Algorithm Agility for Future Standards** | Cryptographic standards evolve over decades. | Every ciphertext, envelope, KDF header, and Gateway packet carries explicit version tags (`0x03`, `0x04`, `version: "3.0"`, `kdf_algorithm`) so future upgrades (`v5`, `SLH-DSA`, etc.) remain cleanly extensible without breaking old vaults. |
