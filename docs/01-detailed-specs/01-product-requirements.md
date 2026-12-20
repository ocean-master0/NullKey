# 01 — Product Requirements

## Expanded Problem & Context

Advanced Password Manager V1 (Python/Tkinter) proved the functional model—combining local AES-256-GCM vault storage, offline health scoring, TOTP 2FA, backup codes, HIBP k-anonymity breach checks, encrypted exports, Google Drive sync, one-time OTP sharing, and a secure NVIDIA/Ollama AI assistant. However, V1 carries structural limits:
- **Memory & Runtime Security:** Python's garbage collector retains immutable string copies of passwords and master keys in heap memory even after `None` assignment.
- **Quantum Threat ("Harvest Now, Decrypt Later"):** V1's AI Gateway relies on RSA-2048-OAEP, and its cloud snapshots upload raw SQLite schemas without post-quantum envelope encryption.
- **UI/UX & Maintainability Debt:** V1's 6,742-line `app_backup.py` monolith couples business logic directly to Tkinter widgets, lacks keyboard-first workflows (`Ctrl+K`), and feels visually dated compared to modern native desktop tools (1Password 8, Linear, Raycast).

**Advanced Password Manager V2** is a clean-room **Rust + Tauri v2** rewrite in a new workspace (`Advanced Password Manager V2/`) with **Hybrid Post-Quantum Cryptography**, **feature-isolated modularity**, and **flagship desktop UI/UX**, while migrating V1 vaults with zero data loss.

---

## Detailed User Personas

### Persona 1: Aarav — Privacy-Focused Software Engineer (Primary)
- **Context:** Manages 250+ logins, SSH/API tokens in Secure Notes, and 2FA recovery codes on Windows 11.
- **Needs:** Sub-second search via `Ctrl+K`, copy-to-clipboard with 30s auto-clear, zero cloud dependency by default, and cryptographic confidence against future quantum decryption.

### Persona 2: Priya — Security-Conscious Power User (Secondary)
- **Context:** Shares temporary credentials with teammates, backs up her vault to Google Drive, and uses the AI Security Assistant for vault audits.
- **Needs:** One-time OTP share links over HTTPS tunnels, zero-knowledge PQ-encrypted Drive backups, and strict PII redaction before any AI prompt leaves her host.

### Persona 3: Existing V1 User — Vault Migrator
- **Context:** Has an active V1 `data/passwords.db` (possibly containing legacy Fernet, `0x01`, `0x02`, or corrupted entries from an older master password).
- **Needs:** Automatic detection and safe upgrade of V1 data with rollback protection and preservation of the **Repair Corrupted Password** workflow.

---

## Functional Requirements

| ID | Category | Requirement |
|---|---|---|
| **FR-01** | Auth & Lock | Support first-time Master Password creation with live strength check, login with `min(2^(n-1), 30)`s exponential backoff, 5-attempt lockout, 2FA TOTP challenge, configurable `AUTO_LOCK_MINUTES` (default 10), and instant lock on Windows sleep/hibernate (`WM_POWERBROADCAST`). |
| **FR-02** | PQC Vault Crypto | Derive `Master KEK` via `Argon2id` + `pepper.key`; unwrap `Vault DEK` and `ML-KEM-1024 + X25519` / `ML-DSA-65 + Ed25519` keys; encrypt all fields with `0x03` (`XChaCha20-Poly1305` + domain-separated `HKDF-SHA3-256`) and keyed `BLAKE3` blind indexes. |
| **FR-03** | V1 Lossless Migration | Read and upgrade V1 `passwords.db`, `salt.bin`, `pepper.key`, `twofa_settings.json`, `sync_settings.json`, `passwords.json`, `secure_notes.json`, `master_password.hash` (supporting Argon2id, PBKDF2-SHA256, Fernet `gAAAA`, `0x01`, `0x02`); quarantine un-decryptable rows for Repair rather than failing. |
| **FR-04** | Passwords CRUD | List, fuzzy-search, add, edit (with duplicate prompt), reveal/hide, copy (30s auto-clear), delete, manual backup, HIBP k-anonymity breach check, and Repair Corrupted Password dialog. |
| **FR-05** | Secure Notes | Encrypted CRUD for multi-line notes (cards, WiFi, recovery phrases), instant search, copy content, timestamps. |
| **FR-06** | Generator & Strength | Generate 8–64+ char CSPRNG passwords with class toggles, guaranteed diversity, exact 0–100 strength score, entropy/crack-time display, "Use in Password Form", and AI analysis. |
| **FR-07** | Offline Health | Compute 0–100 vault health score offline (`weak`, `moderate`, `strong`, `reused`, `missing`, plus `stale` via `password_updated_at`) with clickable remediation navigation. |
| **FR-08** | 2FA TOTP | Enroll TOTP with PNG QR code + manual Base32 secret, verify 6-digit code (`±1` window), disable gated by master password, wipe decrypted secret from RAM on lock. |
| **FR-09** | 2FA Backup Codes | Platform CRUD, deduplicated multi-line/comma input, optional link to password entry, individual per-code encryption, copy & mark Used/Unused toggle, remaining/used/total counters. |
| **FR-10** | Secure Sharing | Multi-select passwords/notes/backup codes or "Share Everything", localhost `127.0.0.1` `axum` server, optional `cloudflared` quick tunnel (`trycloudflare.com`), 30-min link expiry, 2-min 6-digit OTP, 5-attempt 10-min lockout, max 100 active shares, zero-knowledge browser decryption (`#fragment` key + optional PQ sealed mode). |
| **FR-11** | Export & Decrypt | Selective or full export to PQ-encrypted TXT (`APMPQ1`), AES-256 password-protected A4 PDF, and `.pqvault` archive (gated by master password check); Decrypt & Preview UI supporting both V2 and V1 (`0x01`/Fernet) files. |
| **FR-12** | Google Drive Sync | OAuth 2.0 desktop auth, auto-sync timer (5–120 min), upload `vault_backup.pqbak` (zstd + `0x04` ML-KEM-1024 + ML-DSA-65 envelope), download & verify signature + SQLite integrity, pre-restore local snapshot, view cloud files, activity log. |
| **FR-13** | AI Assistant & Gateway | 4 AI modes (Chat, Analyze Password, Smart Suggestions, Security Audit); prompt filter & response sanitizer; Hybrid PQC Gateway client (`ML-KEM-1024 + X25519` + `X25519MLKEM768` TLS + cert pinning) + local Ollama fallback; standalone `apm-gateway` server with PII anonymizer & NVIDIA NIM proxy. |
| **FR-14** | Command Palette & UX | Global `Ctrl+K` fuzzy command palette, 3-pane Master-Detail layout, full keyboard navigation, Dark Neutral & Light themes, zero-emoji crisp Phosphor icons. |
| **FR-15** | CLI Tooling | `apm-cli` supporting `status`, `verify`, `migrate`, `backup`, `restore`, `export`, `decrypt-export`, `pq-keygen`. |

---

## Non-Functional Requirements

- **Security:** `ZeroizeOnDrop` + `VirtualLock` for keys; `ConstantTimeEq` for OTP/HMAC/hashes; fail-closed decryption (`CryptographyError` on tamper); redacted logging (`SENSITIVE_KEYS` never written to `logs/`).
- **Performance:** Unlock `< 450 ms`; vault search `< 10 ms` for 1,000+ entries; UI frame time `< 16 ms` (60 FPS); idle RAM `< 80 MB`.
- **Reliability:** SQLite `WAL` + explicit `BEGIN`/`SAVEPOINT` transactions; pre-restore and pre-migration rollback snapshots.
- **Maintainability:** Strictly decoupled workspace crates + feature-sliced frontend; `clippy -D warnings`, `cargo fmt`, `cargo audit`, `cargo deny`.
- **Accessibility:** WCAG AA contrast (≥4.5:1 body, ≥3:1 large text), full keyboard tab/arrow navigation, `prefers-reduced-motion` support.

---

## Explicit Out-of-Scope List

- Mobile native builds (iOS/Android) in V2.0 MVP.
- Browser extension auto-fill bridge in V2.0 MVP (reserved for Phase 2+).
- Multi-user shared team vaults / server-hosted SaaS backend.
- Direct third-party password manager import parsers (`.1pux`, Bitwarden JSON) in V2.0 MVP.
