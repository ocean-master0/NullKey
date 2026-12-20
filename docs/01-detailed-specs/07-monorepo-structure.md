# 07 — Monorepo Structure

## Folder Tree

```text
Advanced Password Manager V2/
├── Cargo.toml                             # Workspace root + release LTO/strip profile
├── deny.toml                              # cargo-deny license & advisory enforcement
├── PROJECT_TRACKER.md                     # Live milestone & feature progress tracker
├── .env.example                           # Environment variables template
├── .github/workflows/ci.yml               # fmt, clippy, test, audit, deny, tauri build
│
├── docs/
│   ├── 00-foundation/                     # PRD_DOC, MVP_TECH_DOC, SYSTEM_DESIGN_DOC, ARCHITECTURE_DOC
│   └── 01-detailed-specs/                 # 01 through 13 engineering & UI/UX specs
│
├── tests/
│   └── golden/                            # Python V1 <-> Rust cross-language crypto & DB fixtures
│
└── crates/
    ├── apm-crypto/                        # Pure Rust PQC + AEAD + KDF + Legacy V1 readers
    │   └── src/
    │       ├── lib.rs
    │       ├── kdf.rs                     # Argon2id, HKDF-SHA3-256, pepper HMAC, legacy PBKDF2
    │       ├── aead.rs                    # XChaCha20-Poly1305, AES-256-GCM, AES-256-GCM-SIV
    │       ├── pqc.rs                     # Hybrid ML-KEM-1024+X25519 & ML-DSA-65+Ed25519
    │       ├── blind_index.rs             # BLAKE3 keyed deterministic index
    │       ├── envelope.rs                # 0x03 field format & 0x04 PQ archive envelope
    │       ├── legacy.rs                  # Read-only 0x01, 0x02, Fernet (gAAAA)
    │       └── memlock.rs                 # VirtualLock / mlock + ZeroizeOnDrop wrappers
    │
    ├── apm-core/                          # Domain logic, SQLite, migration, health, password utils
    │   └── src/
    │       ├── lib.rs
    │       ├── config.rs                  # AppConfig + env loading
    │       ├── error.rs                   # VaultError (thiserror)
    │       ├── logging.rs                 # Redacted tracing + rotating file logger
    │       ├── db.rs                      # SQLite WAL, SAVEPOINTs, online Backup, v1->v2 schema
    │       ├── auth.rs                    # Master password verify, backoff, lock wipe
    │       ├── vault.rs                   # UnlockedVault state & Two-Tier KEK/DEK lifecycle
    │       ├── passwords.rs               # Password CRUD + Repair flow
    │       ├── notes.rs                   # Secure Notes CRUD
    │       ├── backup_codes.rs            # 2FA Backup Codes CRUD
    │       ├── password_utils.rs          # CSPRNG generator + 0-100 scorer + metadata scorer
    │       ├── health.rs                  # Pure offline analyze_vault_health()
    │       └── migration.rs               # Lossless V1 DB/JSON -> V2 PQ migrator
    │
    ├── apm-services/                      # Network, OAuth, TOTP, Sharing, Export, AI client
    │   └── src/
    │       ├── lib.rs
    │       ├── twofa.rs                   # TOTP + QR PNG + encrypted storage
    │       ├── breach_check.rs            # HIBP k-anonymity + 30m TTL cache
    │       ├── sharing.rs                 # axum localhost:8000 + SSH tunnel + OTP + WASM HTML
    │       ├── export.rs                  # Encrypted TXT (APMPQ1), AES-256 PDF, .pqvault, Decrypt
    │       ├── gdrive.rs                  # OAuth2 + Drive v3 + .pqbak PQ envelope sync
    │       ├── sanitize.rs                # Prompt safety + response sanitizer
    │       ├── gateway_client.rs          # Hybrid ML-KEM-1024 + X25519 + Hybrid TLS client
    │       └── ai_assistant.rs            # Gateway + local Ollama fallback
    │
    ├── wasm-share/                        # Embedded wasm32 browser decryptor for share links
    │   └── src/lib.rs
    │
    ├── apm-gateway/                       # Standalone PQC AI Gateway binary
    │   └── src/
    │       ├── main.rs
    │       ├── server.rs                  # axum + tokio-rustls (X25519MLKEM768)
    │       ├── packet.rs                  # v3.0 Hybrid PQC + optional legacy v2.0 handler
    │       ├── anonymizer.rs              # 19 PII/secret regexes + Luhn check
    │       ├── nvidia.rs                  # NVIDIA NIM SSE streaming + retry + anti-think
    │       └── rate_limit.rs              # Per-IP window + replay nonce LRU
    │
    ├── apm-cli/                           # Admin/maintenance CLI binary
    │   └── src/main.rs                    # status, verify, migrate, backup, restore, export, pq-keygen
    │
    └── apm-ui/                            # Tauri v2 Desktop App
        ├── src-tauri/
        │   ├── tauri.conf.json
        │   └── src/
        │       ├── main.rs
        │       ├── state.rs               # Arc<RwLock<AppState>> + auto-lock + clipboard timer
        │       ├── platform/windows.rs    # WM_POWERBROADCAST suspend hook + ACL permissions
        │       └── commands/              # One command file per feature!
        │           ├── auth.rs
        │           ├── passwords.rs
        │           ├── notes.rs
        │           ├── generator.rs
        │           ├── health.rs
        │           ├── backup_codes.rs
        │           ├── twofa.rs
        │           ├── share.rs
        │           ├── export.rs
        │           ├── sync.rs
        │           ├── ai.rs
        │           └── settings.rs
        └── frontend/                      # Feature-sliced React 19 + TS + Tailwind v4 UI
            └── src/
                ├── app/                   # Shell, 3-pane layout, Command Palette (Ctrl+K), Theme
                ├── components/            # Shared UI primitives (Button, Input, Badge, Modal)
                ├── lib/                   # Typed Tauri invoke wrappers & event listeners
                └── features/              # One isolated folder per feature (easy upgrades!)
                    ├── auth/
                    ├── passwords/
                    ├── notes/
                    ├── generator/
                    ├── health/
                    ├── backup-codes/
                    ├── twofa/
                    ├── share/
                    ├── export/
                    ├── sync/
                    ├── ai/
                    └── settings/
```

---

## Naming Conventions

- **Rust crates:** `apm-<domain>` (`snake_case` modules, `PascalCase` structs/enums, `SCREAMING_SNAKE_CASE` constants).
- **Tauri IPC commands:** `<feature>_<action>` (e.g., `passwords_list`, `backup_codes_toggle_used`).
- **Frontend features:** `kebab-case` directories (`backup-codes/`), `PascalCase.tsx` components (`PasswordInspector.tsx`), `use<Feature>.ts` hooks.
- **Crypto tags:** Explicit version bytes (`0x01`, `0x02`, `0x03`, `0x04`) and file magic (`APMPQ1`).

---

## "New Code Goes Here" Pointer Table

| Feature / Change | Backend Path | IPC Command Path | Frontend Path |
|---|---|---|---|
| Passwords CRUD / Repair | `crates/apm-core/src/passwords.rs` | `src-tauri/src/commands/passwords.rs` | `frontend/src/features/passwords/` |
| Secure Notes | `crates/apm-core/src/notes.rs` | `src-tauri/src/commands/notes.rs` | `frontend/src/features/notes/` |
| Password Generator & Scorer | `crates/apm-core/src/password_utils.rs` | `src-tauri/src/commands/generator.rs` | `frontend/src/features/generator/` |
| Offline Health Dashboard | `crates/apm-core/src/health.rs` | `src-tauri/src/commands/health.rs` | `frontend/src/features/health/` |
| 2FA Backup Codes | `crates/apm-core/src/backup_codes.rs` | `src-tauri/src/commands/backup_codes.rs` | `frontend/src/features/backup-codes/` |
| 2FA TOTP | `crates/apm-services/src/twofa.rs` | `src-tauri/src/commands/twofa.rs` | `frontend/src/features/twofa/` |
| HIBP Breach Check | `crates/apm-services/src/breach_check.rs` | `src-tauri/src/commands/passwords.rs` | `frontend/src/features/passwords/` |
| Secure Share + Tunnel | `crates/apm-services/src/sharing.rs` | `src-tauri/src/commands/share.rs` | `frontend/src/features/share/` |
| Export & Decrypt (TXT/PDF/PQ) | `crates/apm-services/src/export.rs` | `src-tauri/src/commands/export.rs` | `frontend/src/features/export/` |
| Google Drive PQ Sync | `crates/apm-services/src/gdrive.rs` | `src-tauri/src/commands/sync.rs` | `frontend/src/features/sync/` |
| AI Assistant & Gateway Client | `crates/apm-services/src/ai_assistant.rs` | `src-tauri/src/commands/ai.rs` | `frontend/src/features/ai/` |
| Gateway Server | `crates/apm-gateway/src/` | N/A (HTTPS daemon) | N/A |
| PQC Algorithms & Envelopes | `crates/apm-crypto/src/pqc.rs` & `envelope.rs` | N/A | N/A |
