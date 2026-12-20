<div align="center">

<img src="crates/apm-ui/src-tauri/icons/128x128@2x.png" alt="NullKey Logo" width="112" height="112" />

# NullKey

### **Post-Quantum Local-First Desktop Password Manager & Security Vault**

*Built with Rust, Tauri v2, React 19, NIST Post-Quantum Cryptography, On-Device Gemma 3 AI, Continuous Behavioral Biometrics v2 & Signed Auto-Updates.*

<p>
  <img src="https://img.shields.io/badge/Version-v2.0.0-10B981?style=for-the-badge&logo=semanticrelease&logoColor=white" alt="Version v2.0.0" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows 10/11 x64" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="MIT License" /></a>
</p>

<p>
  <img src="https://img.shields.io/badge/Rust-2024%20(1.89+)-CE412B?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/Tauri-v2-24C8D8?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React 19" />
  <img src="https://img.shields.io/badge/TypeScript-5.9-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-v4-38BDF8?style=flat-square&logo=tailwindcss&logoColor=white" alt="Tailwind CSS v4" />
  <img src="https://img.shields.io/badge/Crypto-ML--KEM--1024%20%2B%20ML--DSA--65-7C3AED?style=flat-square&logo=letsencrypt&logoColor=white" alt="Post-Quantum Crypto" />
  <img src="https://img.shields.io/badge/Local_AI-Gemma%203%201B%20(Candle)-EC4899?style=flat-square&logo=huggingface&logoColor=white" alt="Gemma 3 Local AI" />
  <img src="https://img.shields.io/badge/Updates-Ed25519%20Signed-059669?style=flat-square&logo=githubactions&logoColor=white" alt="Ed25519 Signed Updates" />
</p>

<p>
  <a href="#what-nullkey-offers">What It Offers</a> &nbsp;|&nbsp;
  <a href="#features-overview">Features</a> &nbsp;|&nbsp;
  <a href="#how-to-use-nullkey">How to Use</a> &nbsp;|&nbsp;
  <a href="#technology-stack">Tech Stack</a> &nbsp;|&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;|&nbsp;
  <a href="#building--signed-releases">Build &amp; Release</a>
</p>

</div>

---

## <img src="https://api.iconify.design/lucide/target.svg?color=%2310b981" width="22" height="22" align="absmiddle" />&nbsp; What NullKey Offers

**NullKey** is a zero-telemetry, local-first desktop security vault engineered to protect your credentials, financial cards, identities, documents, and developer secrets—today **and** against future quantum attacks.

| Pillar | What You Get |
| --- | --- |
| <img src="https://api.iconify.design/lucide/shield-check.svg?color=%237c3aed" width="16" height="16" align="absmiddle" /> **Quantum-Ready Security** | Hybrid **ML-KEM-1024 + X25519** key encapsulation, **ML-DSA-65 + Ed25519** signatures, **XChaCha20-Poly1305** & **AES-256-GCM**, sealed with **Argon2id**. |
| <img src="https://api.iconify.design/lucide/lock.svg?color=%2310b981" width="16" height="16" align="absmiddle" /> **Local-First & Zero Telemetry** | All vault data stays encrypted inside local SQLite on your PC. No cloud accounts, no tracking, no analytics. |
| <img src="https://api.iconify.design/lucide/activity.svg?color=%23f59e0b" width="16" height="16" align="absmiddle" /> **Behavioral Biometrics v2** | On-device neuromotor guard (17 privacy-preserving mouse & typing rhythm features + **EWMA + CUSUM** + bot detector) auto-locks stolen unlocked sessions. |
| <img src="https://api.iconify.design/lucide/globe.svg?color=%230ea5e9" width="16" height="16" align="absmiddle" /> **Zero-Knowledge Secure Share** | Share time-limited encrypted links (`1m–24h`) with an animated browser reveal page decrypted locally in **WebAssembly** + a live **Admin Management Panel**. |
| <img src="https://api.iconify.design/lucide/terminal.svg?color=%236366f1" width="16" height="16" align="absmiddle" /> **Developer-Native Secrets** | Built-in **Encrypted SSH Agent** (Windows Named Pipe) and **`apm-cli run`** to inject `nk://` secrets straight into child-process RAM without `.env` files. |
| <img src="https://api.iconify.design/lucide/sparkles.svg?color=%23ec4899" width="16" height="16" align="absmiddle" /> **On-Device AI (Optional)** | Pure-Rust **Google Gemma 3 1B Instruct (`Q4_K_M`)** downloaded only if you want it, to your chosen **`C:` or `D:` drive**—zero Ollama or external servers. |
| <img src="https://api.iconify.design/lucide/refresh-cw.svg?color=%23059669" width="16" height="16" align="absmiddle" /> **Signed Auto-Updates** | Built-in **`tauri-plugin-updater`** checks GitHub Releases over HTTPS, verifies **Ed25519 signatures**, locks & wipes RAM, and updates in place. |

> [!IMPORTANT]
> **Windows First:** Primary target is **Windows 10/11 (x64)** with native Win32 security integrations (`VirtualLock` memory pinning, Clipboard History & Cloud Sync exclusion, Windows Hello & FIDO2 `hmac-secret`, screen-capture shield, workstation lock hooks, global hotkeys, and Named Pipe SSH agent). Core crypto and CLI crates are cross-platform Rust.

---

## <img src="https://api.iconify.design/lucide/layers.svg?color=%2310b981" width="22" height="22" align="absmiddle" />&nbsp; Features Overview

### <img src="https://api.iconify.design/lucide/database.svg?color=%230ea5e9" width="18" height="18" align="absmiddle" />&nbsp; Vault & Structured Storage
- <img src="https://api.iconify.design/lucide/key-round.svg?color=%2310b981" width="15" height="15" align="absmiddle" /> **Passwords:** Encrypted logins with usernames, URLs, notes, password version history, breach checks, and **reveal-on-demand** IPC (plaintext stays out of the React JS heap until you click *Reveal* or *Edit*).
- <img src="https://api.iconify.design/lucide/credit-card.svg?color=%230ea5e9" width="15" height="15" align="absmiddle" /> **Payment Cards:** Masked card numbers with automatic Luhn validation, expiry dates, CVV quick-copy, card notes, and custom fields.
- <img src="https://api.iconify.design/lucide/id-card.svg?color=%23f59e0b" width="15" height="15" align="absmiddle" /> **Identities & Wi-Fi:** Government IDs, passports, driver's licenses, personal records, and Wi-Fi credentials with QR generation.
- <img src="https://api.iconify.design/lucide/file-lock-2.svg?color=%238b5cf6" width="15" height="15" align="absmiddle" /> **Secure Notes:** Encrypted long-form notes with blind-indexed search.
- <img src="https://api.iconify.design/lucide/hash.svg?color=%2314b8a6" width="15" height="15" align="absmiddle" /> **Backup Codes:** Manage platform 2FA recovery codes with available/used tracking.
- <img src="https://api.iconify.design/lucide/timer.svg?color=%23ec4899" width="15" height="15" align="absmiddle" /> **Site Authenticator (TOTP):** Built-in RFC 6238 one-time code generator supporting `otpauth://` URIs, Base32 secrets, and QR codes.
- <img src="https://api.iconify.design/lucide/tag.svg?color=%236366f1" width="15" height="15" align="absmiddle" /> **Custom Key-Value Fields:** Attach typed custom fields (*text*, *hidden secret*, *TOTP*, *date*) to records.
- <img src="https://api.iconify.design/lucide/folder-lock.svg?color=%23f97316" width="15" height="15" align="absmiddle" /> **Encrypted File Locker:** Chunk-encrypted AEAD storage for sensitive PDFs, certificates, recovery kits, and SSH private keys.
- <img src="https://api.iconify.design/lucide/gauge.svg?color=%2310b981" width="15" height="15" align="absmiddle" /> **Generator & Vault Health:** Strong password/passphrase generation, reuse/weakness scoring, **HIBP k-anonymity** breach check (5-char SHA-1 prefix only), and **Mozilla Public Suffix List (`psl`)** homograph/phishing URL detection.

### <img src="https://api.iconify.design/lucide/shield.svg?color=%237c3aed" width="18" height="18" align="absmiddle" />&nbsp; Defense-in-Depth & Identity Protection
- <img src="https://api.iconify.design/lucide/scan-eye.svg?color=%23f59e0b" width="15" height="15" align="absmiddle" /> **Continuous Behavioral Biometrics v2 (`Spec 33`):**
  - Strictly privacy-preserving (**never** reads `event.key`, `event.code`, characters, URLs, or absolute coordinates).
  - **17 neuromotor features:** velocity, acceleration, **jerk**, **curvature**, **corrective sub-movements**, straightness, turn rate, jitter, click hold/pause, scroll cadence, keystroke dwell/flight mean **& flight variance**.
  - **Screen/DPR normalization** (no false alerts on window resize) + **30s sticky touchpad hysteresis** (fixes Windows WebView2 precision touchpad classification).
  - **Rollover-safe keystroke tracker** with outlier-resistant trimmed means (`>= 4` samples).
  - **Dual detector (`EWMA Trust` + `Page's CUSUM`)** + **anti-bot linearity/uniformity guard** + **capped-N (`N_eff <= 80`) adaptive baseline** with strict anti-poisoning.
  - **Windows Hello quick step-up** inside the 15-second verification modal, plus explicit opt-in *"Trust this new mouse / touchpad"* checkbox.
  - Display/monitor change grace windows (`env_signature`) and **exact 1-second** background step-up timeout enforcement.
- <img src="https://api.iconify.design/lucide/venetian-mask.svg?color=%23ef4444" width="15" height="15" align="absmiddle" /> **Duress Password & Decoy Vault:** Secondary password opens an isolated decoy vault under coercion.
- <img src="https://api.iconify.design/lucide/scroll-text.svg?color=%230ea5e9" width="15" height="15" align="absmiddle" /> **Tamper-Evident Audit Log + External Anchor:** Hash-chained, HMAC-sealed audit trail protected against full-DB rollback by an external anchor file (`.<db_stem>.audit_anchor.json`).
- <img src="https://api.iconify.design/lucide/fingerprint.svg?color=%2310b981" width="15" height="15" align="absmiddle" /> **Hardware Quick-Unlock & Recovery:** Native **Windows Hello** and **FIDO2 `hmac-secret`** security key slots + **Shamir Secret Sharing (M-of-N)** recovery kit.
- <img src="https://api.iconify.design/lucide/clipboard-check.svg?color=%2314b8a6" width="15" height="15" align="absmiddle" /> **Win32 Clipboard History Shield:** Automatically excludes copied secrets from Windows `Win+V` Clipboard History and Microsoft Cloud Sync, clearing after 30 seconds if unchanged.
- <img src="https://api.iconify.design/lucide/users.svg?color=%238b5cf6" width="15" height="15" align="absmiddle" /> **Multi-Profile Vaults:** Completely isolated encrypted databases, lockout counters, keys, and audit logs per profile.
- <img src="https://api.iconify.design/lucide/bug.svg?color=%23f97316" width="15" height="15" align="absmiddle" /> **Local Crash Reports:** Sanitized Rust panics & React `ErrorBoundary` crashes saved strictly locally under **Settings → Crash Reports**.

### <img src="https://api.iconify.design/lucide/share-2.svg?color=%23059669" width="18" height="18" align="absmiddle" />&nbsp; Sharing, Export, Import & Updates
- <img src="https://api.iconify.design/lucide/hourglass.svg?color=%2310b981" width="15" height="15" align="absmiddle" /> **Secure Share (`Spec 32`):**
  - Browser-side **WebAssembly (`wasm-share`)** zero-knowledge decryption (`#key` fragment never sent to server).
  - Optional global HTTPS link via **Cloudflare Quick Tunnel (`cloudflared`)** with SHA-256 verified download.
  - Custom expiry (`1 min` to `24 hrs`), `Match Link Expiry` or strict `2 min` OTP modes, `1–10` max views, and optional admin labels.
  - **Animated Obsidian + Emerald recipient page** (100% inline CSS/SVG/JS, zero external CDN/font requests) with live server-synced SVG countdown ring, 6-digit OTP lockouts, self-drawing checkmark reveal, Mask/Show, Copy All, and instant DOM/URL wipe on expiry.
  - **Admin Share Management Panel:** Active Links & metadata-only History tabs with *Copy Link*, *OTP*, *+15m / +1h*, *New OTP*, *Revoke*, *Revoke All*, *Clear History*, and *Stop Tunnel & Purge*.
- <img src="https://api.iconify.design/lucide/package.svg?color=%230ea5e9" width="15" height="15" align="absmiddle" /> **Encrypted Export & Decrypt Preview:** Export everything or cherry-pick specific passwords, notes, backup platforms, cards, or identities to **APMPQ1 TXT**, **AES-256 PDF**, or **signed `.pqvault`**. Built-in V1/V2 decrypt preview with Copy & Clear buttons.
- <img src="https://api.iconify.design/lucide/file-input.svg?color=%23f59e0b" width="15" height="15" align="absmiddle" /> **Cross-Manager Importer & Shredder:** Import CSV/JSON/XML exports and securely overwrite/delete source files.
- <img src="https://api.iconify.design/lucide/download.svg?color=%23059669" width="15" height="15" align="absmiddle" /> **Signed In-App Updates (`tauri-plugin-updater`):** Checks `github.com/ocean-master0/NullKey/releases/latest/download/latest.json`, verifies Ed25519 signature, locks vault & wipes RAM, and performs passive in-place NSIS upgrades without touching vault data.

---

## <img src="https://api.iconify.design/lucide/book-open.svg?color=%2310b981" width="22" height="22" align="absmiddle" />&nbsp; How to Use NullKey

### 1. Installation & Updates
- **Fresh Install:** Download and run `NullKey_2.0.0_x64-setup.exe` from [**GitHub Releases**](https://github.com/ocean-master0/NullKey/releases). Choose any install folder.
- **Portable Option:** `apm-ui.exe` runs directly without installing (both launch the exact same NullKey desktop app).
- **Updating Without Uninstalling:**
  - **In-App (Automatic):** Open **Settings → Software Updates → Check for Updates**. If a newer signed release exists, click **Lock & Update to vX.Y.Z**. NullKey downloads, verifies the **Ed25519 signature**, locks & wipes RAM, updates in place, and restarts automatically.
  - **Manual In-Place:** Exit NullKey completely (including System Tray), run the newer setup `.exe`, and install to the same folder. Your AppData vault, profiles, audit logs, and Gemma 3 model remain completely untouched.
- **Legacy Migration:** Existing `%APPDATA%\AdvancedPasswordManagerV2` vaults migrate automatically on first launch if no NullKey vault exists yet.

### 2. First-Time Setup
1. Create a strong **Master Password** (derives your vault keys via `Argon2id`).
2. *(Recommended)* Open **Settings & 2FA** to enable:
   - **TOTP 2FA** for unlock verification.
   - **Windows Hello / FIDO2 Key** for fast local quick-unlock & behavioral step-up verification.
   - **Shamir Recovery Shares** (M-of-N) stored offline in separate safe places.
   - **Duress Password** for a decoy vault if desired.
3. NullKey locks automatically on idle timeout, Windows sleep/lock (`Win+L`), `Ctrl+L`, or System Tray → **Lock All Profiles**.

### 3. Storing & Using Secrets Safely
- **Passwords:** Click **+ New**, fill details + optional **Custom Fields**, and save.
  - Prefer **Copy Secret** (copies via Win32 shielded clipboard without sending plaintext to the React UI).
  - Click **Reveal** only when you need to view the secret on screen.
  - Use **Check Breach** for offline-safe HIBP k-anonymity checking and **Version History** to view/restore older passwords.
- **Cards / Identities / Notes / Backup Codes / TOTP:** Manage each from its dedicated sidebar workspace. Cards validate Luhn digits automatically; Wi-Fi entries can generate scannable QR codes.
- **Multi-Profile Vaults:** Create/switch isolated profiles (*Personal*, *Work*, *Client*) in Settings or System Tray; switching wipes the previous profile's RAM keys immediately.

### 4. Quick Launcher (`Ctrl+Shift+Space`) & Opt-In Auto-Type
- Press **`Ctrl+Shift+Space`** from any Windows app or browser.
- Entries matching the active window title automatically jump to the top.
- Press `Enter` to run **Opt-In Auto-Type** (`SendInput`, never touches the clipboard!) or copy username (`Ctrl+Shift+C`), password (`Ctrl+C`), or live TOTP (`Ctrl+T`).
- Quick Launcher also tracks unlock typing cadence and runs Behavioral Biometrics v2 while open & unlocked.

### 5. Secure Share (Temporary Encrypted Links)
1. Go to **Secure Share** and select items (or paste a custom payload).
2. Set an optional **Admin Label**, **Link Expiry** (`5m / 15m / 30m / 1h / 6h / 24h` or custom minutes/hours), **Max Views** (`1–10`), and **OTP Window** (`Match link timer` or `Strict 2 min OTP`).
3. Start **Global HTTPS Tunnel** (`cloudflared`) or **Local Mode** (`127.0.0.1`).
4. Send the **Link** and **6-digit OTP** over **two separate channels** (e.g., email + SMS).
5. Monitor and control live links in the **Admin Panel** (**Active Links** / **History**): copy link/OTP, extend `+15m` / `+1h`, rotate OTP, revoke individually, revoke all, or stop tunnel & purge.

### 6. Encrypted Export & Decrypt Preview
1. Open **Export & Decrypt**, pick a format (**APMPQ1 TXT**, **AES-256 PDF**, or **`.pqvault`**).
2. Export the whole vault or selectively pick specific passwords, notes, backup platforms, cards, or identities.
3. Confirm with your **Master Password** (plus a separate File Encryption Password for TXT/PDF).
4. Use **Decrypt & Preview** to inspect V1 or V2 exports anytime, with **Copy** and **Clear** controls.

### 7. On-Device AI Security Assistant (Optional)
1. Open **AI Assistant → Local Model (C: / D:)**.
2. Pick **`C:`** or **`D:`** drive to download **Google Gemma 3 1B Instruct (`Q4_K_M`)** (SHA-256 verified inside the app).
3. Use **Security Chat**, **Analyze Password**, **Smart Suggestions**, and **Vault Security Audit** completely offline.
4. Click **Unload RAM**—or lock the vault (`Ctrl+L`)—to drop the model from memory immediately.

### 8. Encrypted SSH Agent & Developer CLI (`apm-cli`)
- **SSH Agent:** Import your SSH private key into **File Locker** and enable the **SSH Agent** in Settings. NullKey serves signing requests via a Windows Named Pipe directly from RAM—no plaintext `id_ed25519` left in `~/.ssh/`.
- **CLI Secret Injector & Diagnostics (`apm-cli`):**

<details>
<summary><b>Click to expand <code>apm-cli</code> commands</b></summary>

```powershell
# Vault diagnostics & integrity checks
apm-cli status --db "path\to\passwords.db"
apm-cli verify --db "path\to\passwords.db"

# Online backup & verified restore
apm-cli backup --db "path\to\passwords.db" --out "backup.db"
apm-cli restore --db "path\to\passwords.db" --from "backup.db"

# Migrate a legacy Python V1 vault to V2 Post-Quantum format
apm-cli migrate --db "path\to\passwords.db"

# Generate standalone Hybrid ML-KEM-1024 + ML-DSA-65 identity keypair
apm-cli pq-keygen --out-dir ".\keys"

# Export & decrypt from CLI
apm-cli export --db "path\to\passwords.db" --format pqvault --out "vault.pqvault"
apm-cli decrypt-export --input "vault.pqvault" --db "path\to\passwords.db" --out "restored.json"

# Inject nk:// vault references into child-process RAM env vars (no plaintext .env!)
apm-cli run --env-file ".env.template" -- npm run dev
apm-cli run --profile "Work" -e ".env.nk" -- python deploy.py
```

> [!TIP]
> Omit `--master-password` / `--password` flags to use hidden interactive prompts. `apm-cli run` automatically masks injected secrets in stdout/stderr as `[NK_REDACTED]`.

</details>

### 9. Keyboard Shortcuts

| Shortcut | Action |
| :---: | --- |
| `Ctrl + Shift + Space` | Toggle global floating **Quick Launcher** (from any Windows app) |
| `Ctrl + K` | Open in-app **Command Palette** |
| `Ctrl + L` | Immediately **Lock Vault** and wipe keys, SSH agent & AI model RAM |
| `/` | Focus search bar in list views |
| `Ctrl + Shift + C` / `Ctrl + C` / `Ctrl + T` | Quick Launcher: copy username / secret / live TOTP |

---

## <img src="https://api.iconify.design/lucide/cpu.svg?color=%2310b981" width="22" height="22" align="absmiddle" />&nbsp; Technology Stack

### <img src="https://api.iconify.design/lucide/server.svg?color=%23ce412b" width="18" height="18" align="absmiddle" />&nbsp; Core Backend, Desktop Shell & Services
| Layer | Technology | Version / Role |
| --- | --- | --- |
| **Language** | **Rust** (Edition `2024`, MSRV `1.89`) | Release profile: `lto = "fat"`, `codegen-units = 1`, `strip = true`, `opt-level = 3` |
| **Desktop Framework** | **Tauri v2** + **WebView2** | `tauri = "2"` (`tray-icon`), `tauri-plugin-dialog = "2"` |
| **Signed Updater** | **`tauri-plugin-updater`** | `2` (`v2.14.1` resolved, `minisign-verify v0.3.2` Ed25519 verification) |
| **Async Runtime** | **Tokio** | `1` (`rt-multi-thread`, `net`, `process`, `sync`, `time`, `macros`) |
| **Database** | **SQLite** (`rusqlite`) | `0.44.0` (`bundled`, online `backup` API) |
| **HTTP & TLS** | **Axum** / **Reqwest** / **Rustls** | `axum 0.8.9`, `reqwest 0.13.5`, `rustls 0.23.49`, `tokio-rustls 0.26.6` |
| **Browser Crypto** | **Rust → WebAssembly (`wasm-share`)** | Zero-knowledge Secure Share decryption inside recipient browser |
| **CLI & Telemetry-Free Logs** | **Clap** / **Tracing** | `clap 4.6.10`, `tracing 0.1.44`, `tracing-subscriber 0.3.23`, `tracing-appender 0.2.5` |

### <img src="https://api.iconify.design/lucide/key-square.svg?color=%237c3aed" width="18" height="18" align="absmiddle" />&nbsp; Cryptography & Native Windows Security
| Category | Crates |
| --- | --- |
| **Post-Quantum (NIST FIPS 203 & 204)** | `ml-kem 0.3.7`, `ml-dsa 0.1.3` |
| **Classical Hybrid ECC** | `x25519-dalek 3.0.0`, `ed25519-dalek 3.0.0` |
| **AEAD Ciphers** | `chacha20poly1305 0.11.0`, `aes-gcm 0.11.1`, `aes-gcm-siv 0.12.1` |
| **KDF, MAC & Hashing** | `argon2 0.6.0`, `hkdf 0.13.0`, `hmac 0.13.0`, `pbkdf2 0.13.0`, `blake3 1.8.9`, `sha2 0.11.3`, `sha3 0.12.0`, `sha1 0.11.0` |
| **Memory Safety & CSPRNG** | `zeroize 1.9.2`, `secrecy 0.10.3`, `subtle 2.6.1`, `getrandom 0.4.4` (`sys_rng`) |
| **Legacy V1 Support** | `aes 0.9.4`, `cbc 0.2.1` (Fernet decrypt/import) |
| **TOTP, Domain & Formats** | `totp-rs 6.0.0`, `psl 2.1`, `idna 1.1.0`, `rsa 0.10.0`, `lopdf 0.48.0`, `qrcode 0.15.0`, `png 0.18.1`, `csv 1.4.0`, `quick-xml 0.42.0`, `zstd 0.14.5` |
| **Windows APIs** | `windows 0.62.2`, `windows-sys 0.61.2`, `arboard 3` (WebAuthn FIDO2, Windows Hello, Clipboard Shield, Named Pipes, `SendInput`, `VirtualLock`) |

### <img src="https://api.iconify.design/lucide/palette.svg?color=%23ec4899" width="18" height="18" align="absmiddle" />&nbsp; On-Device AI & Frontend
| Layer | Technology | Version |
| --- | --- | --- |
| **Pure-Rust AI Inference** | `candle-core`, `candle-transformers` | `0.11.1` (Gemma 3 1B Instruct `Q4_K_M`, zero CMake/Ollama) |
| **Tokenization** | `tokenizers` | `0.23.2` (`fancy-regex`) |
| **UI Framework** | **React** + **TypeScript** | `react ^19.3.1`, `typescript ^5.9.3` |
| **Styling & Icons** | **Tailwind CSS v4** + **Phosphor Icons** | `tailwindcss ^4.3.5`, `@phosphor-icons/react ^2.1.10` |
| **Virtualization & Tauri JS** | **TanStack Virtual** + `@tauri-apps/api` | `^3.14.34`, `^2.13.0` (`plugin-dialog ^2.9.0`) |
| **Build & Tests** | **Vite** + **Vitest** + **jsdom** + **Proptest** | `vite ^8.4.2`, `vitest ^4.1.12`, `jsdom ^29.1.1`, `proptest 1.6` |

---

## <img src="https://api.iconify.design/lucide/workflow.svg?color=%2310b981" width="22" height="22" align="absmiddle" />&nbsp; Architecture

```mermaid
flowchart TB
    UI["React 19 + TypeScript UI<br/>(WebView2 · Zero External CDN)"] -->|Tauri IPC| TAURI["apm-ui (src-tauri)<br/>Tray • Hotkey • Updater • Clipboard Shield • Hello/FIDO2"]
    TAURI --> SVC["apm-services<br/>Sharing • Export • Local AI • SSH Agent • Biometrics v2<br/>TOTP • Phishing Guard • Importer • Sync"]
    CLI["apm-cli<br/>Diagnostics • Backup • Migrate • nk:// Env Injector"] --> SVC
    CLI --> CORE
    SVC --> CORE["apm-core<br/>SQLite Vault • Profiles • External Audit Anchor<br/>Duress • Health • Cards • Identities • Notes"]
    CORE --> CRYPTO["apm-crypto<br/>ML-KEM-1024 • ML-DSA-65 • X25519 • Ed25519<br/>XChaCha20-Poly1305 • Argon2id • Shamir • Wire Framing"]
    SVC --> WASM["wasm-share (WebAssembly)<br/>Zero-Knowledge Browser Decryption"]
    TAURI -.->|HTTPS + Ed25519 Verify| GH["GitHub Releases<br/>latest.json + Signed NSIS Installer"]
    SVC -.->|HTTPS + Shared Wire| GW["apm-gateway<br/>Optional Self-Hosted PQC Relay"]
```

<details>
<summary><b>Click to view Repository Structure</b></summary>

```text
NullKey/
├── .github/workflows/release.yml       # Automated signed Windows NSIS release pipeline
├── Cargo.toml                          # Rust workspace root (edition 2024, MSRV 1.89)
├── LICENSE                             # MIT License
├── deny.toml                           # Dependency & license policy
├── nullkey.key.pub                     # Public updater verification key (safe to commit)
├── crates/
│   ├── apm-crypto/                     # PQ + classical crypto, KDF, Shamir, gateway_wire
│   ├── apm-core/                       # Encrypted SQLite vault, audit anchor, duress, crash hook
│   ├── apm-services/                   # Sharing, export, local_llm, biometrics v2, SSH agent, TOTP
│   ├── wasm-share/                     # Rust -> WASM zero-knowledge browser decryptor
│   ├── apm-gateway/                    # Optional self-hosted PQC TLS relay server
│   ├── apm-cli/                        # Diagnostics, migration, backup & `nk://` env injector
│   └── apm-ui/
│       ├── src-tauri/                  # Tauri v2 host, Win32 security, updater & IPC commands
│       └── frontend/                   # React 19 + TS + Tailwind v4 UI & Vitest tests
└── docs/
    ├── MIGRATION_GUIDE.md
    ├── 00-foundation/                  # PRD, MVP Tech Doc, System Design, Architecture
    └── 01-detailed-specs/              # Detailed feature specs (01 through 33)
```

</details>

---

## <img src="https://api.iconify.design/lucide/hammer.svg?color=%2310b981" width="22" height="22" align="absmiddle" />&nbsp; Building & Signed Releases

### Prerequisites
- **Rust** `1.89+` (`clippy`, `rustfmt`) • **Node.js** `22+` & **npm** • **WebView2 Runtime** (built into Windows 11) • **Tauri CLI v2** (`npx --yes @tauri-apps/cli@2`)

### Clone the Repository
```powershell
git clone https://github.com/ocean-master0/NullKey.git
cd NullKey
```

### Run Checks & Tests
```powershell
# Frontend unit tests & production bundle
Set-Location "crates\apm-ui\frontend"
npm ci
npm test
npm run build

# Rust lint & unit/integration tests
Set-Location "..\..\.."
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p apm-services --lib behavioral_guard
cargo test -p apm-services --test services_phase3
cargo test -p apm-ui --bin apm-ui
```

### Build Signed Release Installer Locally
```powershell
# 1. Load your private signing key into the current PowerShell session
$env:TAURI_SIGNING_PRIVATE_KEY = Get-Content "$HOME\.tauri\nullkey.key" -Raw
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = Read-Host "Signing Key Password"

# 2. Build frontend first
Set-Location "crates\apm-ui\frontend"
npm run build

# 3. Build signed NSIS installer + .sig using an empty beforeBuildCommand override
# (avoids tauri-cli 2.13.1 running `npm --prefix frontend run build` inside frontend/)
Set-Location "..\src-tauri"
[IO.File]::WriteAllText("$env:TEMP\tauri-override.json", '{"build":{"beforeBuildCommand":""}}')
npx --yes @tauri-apps/cli@2 build --bundles nsis -c "$env:TEMP\tauri-override.json"
```

### Automated GitHub Release Pipeline (Recommended)
[`.github/workflows/release.yml`](.github/workflows/release.yml) automatically builds, signs, and publishes `NullKey_<version>_x64-setup.exe`, `.sig`, and `latest.json` whenever you push a `v*` tag:

1. Keep the repository **Public**: [`https://github.com/ocean-master0/NullKey`](https://github.com/ocean-master0/NullKey)
2. Add GitHub Actions Secrets (**Settings → Secrets and variables → Actions**):
   - `TAURI_SIGNING_PRIVATE_KEY` — contents of `nullkey.key` *(never commit this file!)*
   - `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` — password encrypting `nullkey.key`
3. Enable **Read and write permissions** under **Settings → Actions → General → Workflow permissions**.
4. Bump `version` in `Cargo.toml`, `crates/apm-ui/src-tauri/tauri.conf.json`, and `crates/apm-ui/frontend/package.json`, then push a tag:
   ```powershell
   git tag v2.0.1
   git push origin v2.0.1
   ```

> [!WARNING]
> **Never commit `nullkey.key` or its password.** Back them up offline (e.g., inside NullKey File Locker + an encrypted USB drive). Losing the private key prevents existing installations from accepting future signed auto-updates.

---

## <img src="https://api.iconify.design/lucide/shield-alert.svg?color=%23f59e0b" width="22" height="22" align="absmiddle" />&nbsp; Security Notes & Data Locations

- **App Identifier:** `com.nullkey.vault` • **Product Name:** `NullKey`
- **Vault Storage:** Stored per profile in `%APPDATA%\NullKey` alongside external anti-rollback audit anchors (`.<db_stem>.audit_anchor.json`).
- **Local AI Model:** Stored only on your chosen `C:` or `D:` drive when downloaded.
- **Explicit Trade-Offs to Know:**
  - JavaScript GC inside WebView2 cannot deterministically zeroize strings once explicitly revealed on screen—prefer **Copy Secret** or **Auto-Type** over clicking **Reveal**.
  - Always back up your **Master Password** and/or **Shamir Recovery Shares**; encrypted vaults cannot be recovered by anyone if lost.
  - Ed25519 updater signatures secure updates *inside NullKey*. Removing Windows SmartScreen's *"Unknown publisher"* warning on fresh manual installs requires a separate Windows Code Signing certificate.

---

## <img src="https://api.iconify.design/lucide/library.svg?color=%2310b981" width="22" height="22" align="absmiddle" />&nbsp; Documentation Index

<details>
<summary><b>Click to explore Foundation Docs &amp; Feature Specs (01–33)</b></summary>

- **Foundation (`docs/00-foundation/`):** `PRD_DOC.md`, `MVP_TECH_DOC.md`, `SYSTEM_DESIGN_DOC.md`, `ARCHITECTURE_DOC.md`
- **Migration Guide:** [`docs/MIGRATION_GUIDE.md`](docs/MIGRATION_GUIDE.md)
- **Key Feature Specs (`docs/01-detailed-specs/`):**
  - `14-behavioral-biometrics-architecture.md` & `33-behavioral-biometrics-v2-upgrade-spec.md`
  - `16-site-authenticator-totp-spec.md`
  - `18-duress-password-and-decoy-vault-spec.md`
  - `19-tamper-evident-audit-log-spec.md`
  - `22-encrypted-file-document-locker-spec.md`
  - `23-fido2-and-windows-hello-unlock-spec.md`
  - `24-shamir-secret-sharing-recovery-spec.md`
  - `26-multi-profile-vaults-spec.md`
  - `28-win32-clipboard-history-shield-spec.md`
  - `29-cli-secret-injector-and-ssh-agent-spec.md`
  - `30-structured-cards-identities-and-custom-fields-spec.md`
  - `31-system-tray-quick-launcher-and-auto-type-spec.md`
  - `32-secure-share-expiry-timer-and-admin-panel-spec.md`

</details>

---

<div align="center">

**Licensed under the [MIT License](LICENSE)** • Made for privacy, speed & post-quantum resilience.

</div>
