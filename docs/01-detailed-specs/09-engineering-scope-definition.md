# 09 — Engineering Scope Definition

## In Scope (Engineering Effort)

1. **Pure-Rust Cryptographic Library (`apm-crypto`):** Hybrid `ML-KEM-1024 + X25519`, Hybrid `ML-DSA-65 + Ed25519`, `Argon2id` + `pepper.key`, `HKDF-SHA3-256`, `BLAKE3` blind indexing, `XChaCha20-Poly1305` / `AES-256-GCM` (`0x03`, `0x04`), V1 legacy decoders (`0x01`, `0x02`, Fernet, PBKDF2-600k), `Zeroize` + `VirtualLock`.
2. **Core Engine & Migrator (`apm-core`):** SQLite `user_version = 2` repository, atomic transactions/savepoints, lossless V1→V2 migration with pre-migration `.bak` verification, all domain services (passwords, notes, backup codes, generator, offline health), redacted `tracing`.
3. **Integrations & Background Daemons (`apm-services` + `wasm-share`):** TOTP 2FA + QR PNG, HIBP k-anonymity + cache, localhost `axum` sharing + SSH tunnel + WASM E2EE page, TXT (`APMPQ1`) / PDF (AES-256) / `.pqvault` export & decrypt, Google Drive OAuth2 + `.pqbak` sync, AI Assistant + Hybrid PQ Gateway client + Ollama fallback.
4. **Standalone Binaries (`apm-gateway`, `apm-cli`):** Complete Rust replacements for `tools/ai_gateway_server.py`, `start_gateway.py`, `migrate.py`, and all `tools/*.py` utilities.
5. **Desktop Application (`apm-ui`):** Tauri v2 + React 19 + TypeScript + Tailwind v4 UI implementing the 3-pane Master-Detail layout, `Ctrl+K` Command Palette, all 10 feature workspaces, Windows sleep hook, and 30s clipboard auto-clear.
6. **Test Suites & CI:** Golden cross-language test vectors, property tests, fuzz targets, integration tests, `cargo audit`, `cargo deny`.

---

## Out of Scope

- Touching or breaking the existing Python V1 codebase in `D:\All Project\Advanced Password Manager\`.
- Mobile apps (iOS/Android), browser extensions, or multi-tenant cloud SaaS server.
- Third-party vault format importers (1Password/Bitwarden/CSV) in V2.0 MVP.
- Hardware security key (FIDO2/YubiKey) or Windows Hello unlock in V2.0 MVP (trait hooks included for Phase 2+).

---

## Assumptions

- Target primary OS is **Windows 10/11 (x86_64)** with WebView2 (bundled bootstrapper in installer). Cross-platform Linux/macOS builds remain structurally clean via `#[cfg]`.
- Rust toolchain (`1.85+`), Node.js (`20+` / `22+` for Tauri frontend build), and `wasm32-unknown-unknown` target are available on the build machine.
- External `ssh` binary (OpenSSH Client, built into Windows 10/11) is present if the user enables public sharing tunnels; otherwise local sharing (`127.0.0.1:8000`) works standalone.

---

## Dependencies (Systems & Third Parties)

- **Rust Ecosystem Crates:** `ml-kem`, `ml-dsa` (or `fips204`), `x25519-dalek`, `ed25519-dalek`, `argon2`, `chacha20poly1305`, `aes-gcm`, `blake3`, `hkdf`, `sha3`, `rusqlite`, `tokio`, `axum`, `reqwest`, `rustls-post-quantum`, `totp-rs`, `qrcode`, `arboard`, `lopdf`, `genpdf`/`printpdf`, `zstd`, `tauri`, `windows`, `zeroize`, `secrecy`.
- **External APIs:** Google Drive v3 & OAuth2, HIBP v3 Range API, NVIDIA NIM API (via `apm-gateway`), local Ollama HTTP API.
