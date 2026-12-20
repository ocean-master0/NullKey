# ARCHITECTURE_DOC — NullKey (Advanced Password Manager V2)

> **Status:** Implemented v2.0 (Audit Verified)
> **Purpose:** Concrete technical architecture: crate versions, module boundaries, infra shape, and integration/migration boundary with Python V1.

---

## Tech Stack (With Versions)

### Rust Toolchain & Workspace
- **Rust:** `1.89+` (2024 Edition, `cargo` workspace)
- **Async Runtime:** `tokio = "1"` (`rt-multi-thread`, `macros`, `net`, `time`, `process`, `sync`)

### Cryptography (`crates/apm-crypto`)
- **Post-Quantum:** `ml-kem = "0.3.7"` (FIPS 203 ML-KEM-1024), `ml-dsa = "0.1.3"` (FIPS 204 ML-DSA-65), `x25519-dalek = "3.0.0"`, `ed25519-dalek = "3.0.0"`
- **KDF & Hash:** `argon2 = "0.6.0"`, `hkdf = "0.13.0"`, `sha2 = "0.11.3"`, `sha3 = "0.12.0"`, `blake3 = "1.8.9"`, `hmac = "0.13.0"`, `pbkdf2 = "0.13.0"` (legacy V1), `sha1 = "0.11.0"` (HIBP k-anonymity in `apm-services`)
- **AEAD & Legacy:** `chacha20poly1305 = "0.11.0"`, `aes-gcm = "0.11.1"`, `aes-gcm-siv = "0.12.1"`, `aes = "0.9.4"` + `cbc = "0.2.1"` (legacy Fernet reader), `rsa = "0.10.0"` (optional `--allow-legacy-v2` gateway compat)
- **Memory & Timing Hygiene:** `zeroize = "1.9.2"`, `secrecy = "0.10.3"`, `subtle = "2.6.1"`, `getrandom = "0.4.4"` (OS CSPRNG)

### Storage, Services & Networking (`crates/apm-core`, `crates/apm-services`, `crates/apm-gateway`)
- **Database:** `rusqlite = { version = "0.44.0", features = ["bundled", "backup"] }`
- **HTTP / TLS:** `axum = "0.8.9"`, `reqwest = "0.13.5"`, `rustls = "0.23.49"`, `tokio-rustls = "0.26.6"` (`X25519MLKEM768` via `rustls::crypto::ring` / PQC provider)
- **2FA / QR / Clipboard / PDF / AI / Compression:** `totp-rs = "6.0.0"`, `qrcode = "0.15.0"`, `png = "0.18.1"`, `arboard = "3"`, `lopdf = "0.48.0"`, `zstd = "0.14.5"`, `quick-xml = "0.42.0"`, `csv = "1.4.0"`, `idna = "1.1.0"`, `candle-core = "0.11.1"`, `candle-transformers = "0.11.1"`, `tokenizers = "0.23.2"`
- **Logging, Config, Errors & CLI:** `tracing = "0.1.44"`, `tracing-subscriber = "0.3.23"`, `tracing-appender = "0.2.5"`, `dotenvy = "0.15.7"`, `serde = "1.0"`, `serde_json = "1.0"`, `thiserror = "2.0.21"`, `clap = { version = "4.6.10", features = ["derive"] }`
- **Windows Platform:** `windows = "0.62.2"` & `windows-sys = "0.61.2"` (`UserConsentVerifier`, Win32 capture shield, `WM_POWERBROADCAST`, DPAPI/CNG, VirtualLock, DACL ACLs)

### Desktop Frontend (`crates/apm-ui`)
- **Shell:** `tauri = "2"` (`tauri-build = "2"`, `@tauri-apps/api = "^2.13.0"`)
- **Frontend:** React `^19.3.1`, TypeScript `^5.9.3`, Vite `^8.4.2`, Tailwind CSS `^4.3.5`, `@tanstack/react-virtual = "^3.14.34"` (virtualized list), `@phosphor-icons/react = "^2.1.10"`.
- **Typography:** Native `"Segoe UI Variable Text", "Segoe UI", "Inter", system-ui, sans-serif` (UI) + `"JetBrains Mono", "Cascadia Mono", Consolas, monospace` (passwords, TOTP, PQ fingerprints).

---

## Service/Module Boundaries

Dependency direction is strictly **acyclic and one-way**:

```text
apm-ui / apm-cli / apm-gateway
        │
        ▼
  apm-services      (network, OAuth, HIBP, axum sharing, PDF export, AI client)
        │
        ▼
    apm-core        (SQLite vault, auth, domain CRUD, health, password utils, V1 migrator)
        │
        ▼
   apm-crypto       (zero I/O, zero network, pure Rust PQC + AEAD + KDF + legacy readers)
```

### Feature Isolation Rule (Upgradeability Guarantee)
- Every feature has **one dedicated module** in `apm-core`/`apm-services` and **one dedicated folder** in `crates/apm-ui/frontend/src/features/<feature>/`:
  - `passwords`, `notes`, `generator`, `health`, `backup_codes`, `twofa`, `share`, `export`, `sync`, `ai`, `settings`.
- Features communicate via **explicit typed service traits and domain events** (`VaultEvent::EntryUpdated`, `VaultEvent::Locked`)—never cross-feature direct state mutation. Adding a future feature (e.g., `passkeys`) requires zero edits to existing feature internals.

---

## Infrastructure Shape

- **Local Storage:** Single-user local directory (`DATA_DIR`, default `./data`) containing `passwords.db` (SQLite WAL), `pepper.key`, `drive_token.json`, `credentials.json`, and `backups/*.bak`.
- **Exports & Logs:** `EXPORT_DIR` (default `./exports`) and `LOG_DIR` (default `./logs`, rotating 5 MB × 3 files, redacted).
- **Ephemeral Sharing Listener:** Loopback-only HTTP (`127.0.0.1:8000` or ephemeral port) inside the desktop app process, optionally exposed via user-triggered `cloudflared` quick tunnel (`trycloudflare.com` HTTPS, SHA-256 verified binary). Zero inbound LAN exposure.
- **Optional Remote AI Gateway:** Self-hosted `apm-gateway` HTTPS service (`127.0.0.1:8443` or remote TLS host with mandatory SHA-256 cert pinning), holding `NVIDIA_API_KEY` server-side.
- **Cloud Backup Target:** User's personal Google Drive (`Secure Password Manager/vault_backup.pqbak`), zero-knowledge encrypted before leaving the machine.

---

## Integration with Existing System

- **Codebase Separation:** The Python V1 codebase at `D:\All Project\Advanced Password Manager\` remains **100% untouched** as a reference and safe fallback. All V2 development happens inside `D:\All Project\Advanced Password Manager V2\`.
- **Data Compatibility Bridge:** V2 reads V1's `data/passwords.db`, `data/salt.bin`, `data/pepper.key`, `data/twofa_settings.json`, `data/sync_settings.json`, `passwords.json`, `secure_notes.json`, and `master_password.hash` directly via `apm-core::migration` and `apm-crypto::legacy`, snapshots them before modification, and upgrades them atomically to `PRAGMA user_version = 2` (PQC format).
- **Gateway Transition Bridge:** `apm-gateway` supports `--allow-legacy-v2` if an older Python V1 desktop client still needs to connect during transition, while defaulting to `v3.0` Hybrid PQC.
