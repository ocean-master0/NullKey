# PRD_DOC — NullKey (Advanced Password Manager V2 — Rust + Post-Quantum Edition)

> **Status:** Implemented v2.0 (Audit Verified)
> **Product Philosophy:** *"Don't just build it right; build the right thing."*
> **Target Folder:** `D:\All Project\Advanced Password Manager V2\` (Clean-slate Rust + Tauri v2 workspace; legacy Python V1 remains untouched).

---

## Problem Statement

Modern desktop password vaults face three converging failures:
1. **Runtime & Memory Exposure:** Interpreted runtimes (such as Python/Tkinter in V1) cannot guarantee immediate physical RAM zeroization of decrypted master keys, TOTP secrets, or plaintext passwords when locked, suspended, or garbage-collected.
2. **Quantum-Era Vulnerability ("Harvest Now, Decrypt Later"):** Classical asymmetric primitives like RSA-2048-OAEP (used in V1's AI Gateway) and classical TLS ECDHE can be broken retrospectively by future quantum computers once encrypted traffic or cloud vault backups are captured today.
3. **Dated Utility UX & Monolith Friction:** Traditional desktop utilities (such as V1's 6,700-line single-file UI) feel cluttered, rely on modal-heavy workflows, lack keyboard-first navigation (`Ctrl+K`), and make adding future capabilities (Passkeys, Windows Hello, hardware security keys) slow and error-prone.

**Advanced Password Manager V2** solves all three by rebuilding the entire product from scratch in **Rust** with **NIST-standardized Hybrid Post-Quantum Cryptography (ML-KEM-1024 + X25519, ML-DSA-65 + Ed25519)**, **feature-isolated modular architecture**, and a **flagship 3-pane dark-neutral desktop UI/UX** (inspired by 1Password 8, Linear, and Raycast) while maintaining **100% feature parity and lossless data migration** from Python V1 vaults.

---

## Target Users / Personas

1. **Privacy-First Individual / Developer (Primary):**
   - Stores 100–1,000+ credentials, secure notes, 2FA TOTP codes, and recovery backup codes locally.
   - Wants instant keyboard-driven search (`Ctrl+K`), zero cloud lock-in, offline vault health scoring, and post-quantum future-proofing.
2. **Security-Conscious Power User / Technical Pro (Secondary):**
   - Uses Google Drive encrypted backups (`vault_backup.pqbak`), one-time OTP-protected secret sharing over temporary HTTPS tunnels (`cloudflared`), HIBP k-anonymity breach checks, in-process Gemma 3 local AI, and the self-hosted NVIDIA/Ollama AI Security Assistant.
3. **Existing V1 Python User (Migrator):**
   - Already has a populated V1 `data/passwords.db` (plus `salt.bin`, `pepper.key`, `twofa_settings.json`, `sync_settings.json`, or legacy JSON exports).
   - Expects one-click, zero-data-loss migration into V2 without re-typing a single credential.

---

## Goals (What Success Looks Like)

1. **100% Feature Parity with V1:** Every capability from V1 (Passwords, Secure Notes, Generator, Secure Sharing, Encrypted TXT/PDF Export & Decrypt, 2FA TOTP, Google Drive Sync, AI Assistant + Gateway, 2FA Backup Codes, Offline Health Dashboard, CLI tools) ships cleanly in V2.
2. **Post-Quantum Defense-in-Depth:** Every asymmetric key exchange, digital signature, cloud backup envelope, and gateway transport layer uses Hybrid PQC (`ML-KEM-1024 + X25519` and `ML-DSA-65 + Ed25519`) alongside 256-bit AEAD (`XChaCha20-Poly1305` / `AES-256-GCM`) and `Argon2id`.
3. **Zero-Leak Memory Lifecycle:** Master keys, Vault DEKs, and decrypted secrets live strictly in Rust `Zeroizing`/`SecretBox` memory (`VirtualLock`-pinned where supported), wiped deterministically on lock, logout, auto-lock timeout, and Windows sleep/hibernate (`WM_POWERBROADCAST`).
4. **Flagship Desktop UX (Non-AI-Slop):** 3-pane Master-Detail layout, global `Ctrl+K` Command Palette, dark-neutral obsidian/slate tonal layering with restrained single emerald accent, `JetBrains Mono` for secrets, inline password generator, and 30s clipboard countdown ring.
5. **Upgradeable Feature-Isolated Codebase:** Every domain feature lives in its own dedicated crate/module and UI feature folder, allowing independent upgrades (e.g., adding Passkeys or Windows Hello later) without refactoring unrelated code.

---

## Non-Goals (Explicitly Out of Scope for V1/MVP Release)

- Browser extension auto-fill native messaging bridge (planned for Phase 2+; IPC hook reserved cleanly).
- Mobile apps (iOS / Android) or multi-user enterprise RBAC/team vaults.
- Direct third-party password manager importers (1Password `.1pux` / Bitwarden `.json` / CSV — planned for Post-MVP).
- Hardware YubiKey / FIDO2 / Passkey vault unlock (architecture reserves trait hooks for Post-MVP).
- Multi-cloud sync providers beyond Google Drive (Dropbox, S3, WebDAV deferred to Post-MVP).

---

## MVP Scope (Must-Have)

All 10 core feature domains + migration + gateway + CLI must ship in V2 MVP:
1. **Authentication & Vault Lifecycle:** First-time Master Password setup, Login with exponential backoff + 5-attempt lockout, 2FA TOTP verification prompt, auto-lock timer, Windows suspend/hibernate auto-lock, instant key memory wipe.
2. **PQC Core Crypto & Lossless V1 Migrator:** Two-tier key hierarchy (`Argon2id` + `pepper.key` → `Master KEK` → `Vault DEK` + `ML-KEM-1024`/`X25519` + `ML-DSA-65`/`Ed25519`), `0x03` field AEAD + `BLAKE3` blind indexing, `0x04` PQ-sealed envelopes, full read-only compatibility & atomic upgrade for V1 `\x01`/`\x02`/Fernet/`passwords.db`/`*.json`.
3. **Passwords Workspace:** 3-pane Master-Detail CRUD, instant fuzzy search, duplicate detection, inline password generator, show/hide toggle, 30s auto-clear clipboard with countdown indicator, HIBP k-anonymity breach check, Repair Corrupted Password flow.
4. **Secure Notes Workspace:** Encrypted notes CRUD, search, copy, timestamps.
5. **Password Generator & Strength Analyzer:** 8–64+ chars, class toggles, exact 0–100 strength score + crack-time estimate + AI analysis trigger.
6. **Offline Password Health Dashboard:** 0–100 vault score, strong/moderate/weak/missing/reused breakdown, clickable issue rows, stale password detection (`password_updated_at`).
7. **2FA TOTP & 2FA Backup Codes:** TOTP enrollment QR + verification + disable (master-password gated); Backup Codes platform manager with individual encrypted codes, deduplication, copy, and used/unused tracking.
8. **Secure Sharing Service:** Localhost `axum` server (`127.0.0.1`) + optional `cloudflared` quick tunnel (`trycloudflare.com`), 30-min link expiry, 2-min 6-digit OTP, 5-attempt lockout, max 100 active shares, zero-knowledge WASM/WebCrypto receiver page.
9. **Export & Decrypt Center:** Encrypted TXT (`APMPQ1` PQ format), Password-Protected A4 PDF (AES-256), Portable `.pqvault` archive, plus backward-compatible Decrypt & Preview for V1 (`0x01`/Fernet) and V2 files.
10. **Google Drive Cloud Sync:** OAuth 2.0 desktop flow, auto-sync scheduler (5–120 min), PQ-sealed `vault_backup.pqbak` upload/restore with pre-restore local rollback snapshot, Cloud Files viewer, activity log.
11. **AI Security Assistant & Rust PQ Gateway (`apm-gateway`):** Local in-process Gemma 3 (`candle`) + Ollama fallback + Hybrid PQC Gateway (`v3.0` ML-KEM-1024 + X25519 + Hybrid TLS), 4 modes (Chat, Analyze, Suggest, Audit), prompt injection filter, PII anonymizer.
12. **CLI Utility (`apm-cli`):** `status`, `verify`, `migrate`, `backup`, `restore`, `export`, `decrypt-export`, `pq-keygen`.

---

## Post-MVP / Nice-to-Have

- Windows Hello / Biometric unlock (`UserConsentVerifier` + DPAPI KEK sealing).
- Browser Extension Native Messaging host & auto-fill IPC (`chrome` / `edge` / `firefox`).
- FIDO2 / WebAuthn Passkey storage & YubiKey challenge-response unlock.
- 1Password / Bitwarden / Chrome CSV importer.
- Additional cloud providers (S3-compatible, WebDAV, local NAS sync).

---

## Success Metrics

| Metric | Target |
|---|---|
| **Feature Parity** | 100% of V1 user workflows verified passing in V2 |
| **V1 Migration Fidelity** | 100% row-count & SHA-256 plaintext parity on V1 test vaults (0 lost records) |
| **Unlock Latency (Argon2id 64 MiB)** | < 450 ms on modern x64 Windows desktop |
| **Vault List Search Latency (1,000 items)** | < 10 ms instant filtering |
| **Memory Hygiene** | 0 occurrences of plaintext master password or `VaultDek` in process memory dump after `lock()` |
| **Security & Supply Chain** | 0 high/critical CVEs (`cargo audit` + `cargo deny` clean) |
| **UI Responsiveness** | 60 FPS scrolling & `Ctrl+K` palette open < 16 ms |
