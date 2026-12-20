# 11 — Environment and DevOps

## Environments

| Environment | Purpose | Characteristics |
|---|---|---|
| **Local Dev** | Active Rust + Tauri development | `cargo tauri dev`, hot-reload Vite frontend, `DATA_DIR=./data_dev`, `AI_GATEWAY_DEV=1` self-signed TLS for local gateway testing, `RUST_LOG=debug`. |
| **CI / Verification** | Automated PR & `main` checks | GitHub Actions `windows-latest`, temp isolated DBs, mocked HTTP (`wiremock`) for HIBP/Drive/NVIDIA, `cargo audit` & `cargo deny`. |
| **Production (End-User)** | Packaged Windows Desktop & Gateway | `lto = "fat"`, `codegen-units = 1`, `strip = true`, `RUST_LOG=info` (redacted), strict verified TLS + `AI_GATEWAY_CERT_SHA256` pinning for non-loopback gateways, Windows user-only ACLs. |

---

## Config & Secrets (Names, Not Values)

All secrets live strictly in `.env` / OS environment (never committed):
- **Core App:** `DATA_DIR`, `EXPORT_DIR`, `LOG_DIR`, `AUTO_LOCK_MINUTES` (default `10`), `PBKDF2_ITERATIONS` (legacy compat `600000`), `SHARING_PBKDF2_ITERATIONS`.
- **Google Drive Sync:** `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` (or `data/credentials.json`), token cached in `data/drive_token.json`.
- **AI Client:** `AI_GATEWAY_URL`, `AI_GATEWAY_HMAC_SECRET`, `AI_GATEWAY_PUBLIC_KEY_PATH`, `AI_GATEWAY_CERT_SHA256`, `AI_GATEWAY_VERIFY_TLS`, `AI_GATEWAY_ENDPOINT`, `AI_GATEWAY_TIMEOUT`, `AI_MODEL`, `OLLAMA_HOST`, `OLLAMA_MODEL`, `AI_CHAT_LOGGING` (`0` default).
- **Gateway Server:** `AI_GATEWAY_HOST`, `AI_GATEWAY_PORT`, `AI_GATEWAY_CERT_PATH`, `AI_GATEWAY_KEY_PATH`, `AI_GATEWAY_KEY_PASSWORD`, `AI_GATEWAY_PQ_KEY_PATH`, `AI_GATEWAY_RATE_LIMIT`, `NVIDIA_API_KEY`, `NVIDIA_API_URL`, `NVIDIA_MODEL`, `NVIDIA_MAX_TOKENS`, `NVIDIA_STREAM`, `NVIDIA_THINKING`.

---

## CI/CD Pipeline Steps (`.github/workflows/ci.yml`)

1. **Checkout & Toolchain Setup:** Rust stable (`1.85+`, `clippy`, `rustfmt`, `wasm32-unknown-unknown` target) + Node.js 22 + Tauri system deps.
2. **Formatting & Linting:**
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - Frontend: `npm ci && npm run lint && npm run typecheck`
3. **Supply Chain & License Gate:**
   - `cargo audit`
   - `cargo deny check`
4. **Tests:**
   - `cargo test --workspace` (includes golden vector, migration, and mocked service tests)
   - Frontend unit/component tests (`vitest`)
5. **Release Build Smoke:**
   - `cargo build --release -p apm-cli -p apm-gateway`
   - `cargo tauri build` (on tag/release branch)

---

## Deployment & Rollback Strategy

- **Desktop App:** Distributed as signed/checksummed Windows NSIS/MSI installer + portable zip (`AdvancedPasswordManager.exe` + `apm-cli.exe`).
- **Vault Upgrade Rollback:** Automatic `.pre_pqc_migration.<ts>.bak` created before any V1→V2 schema change; `apm-cli restore --from <bak>` reverts cleanly if needed.
- **Python V1 Preservation:** Original `D:\All Project\Advanced Password Manager\` folder stays intact until user verifies V2 in daily use.
- **Gateway Server:** Deployed as single static `apm-gateway.exe` behind systemd/Windows Service with `.env_gateway` and real TLS certificates (`--dev` disabled in production).
