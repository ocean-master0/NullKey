# 29 — CLI `.env` Secret Injector (`apm-cli run`) & Built-In Encrypted SSH Agent (`NullKey`)

> **Document Status:** Implemented (Pending Final Release Build)  
> **Target Crates:** `apm-cli`, `apm-core`, `apm-services`, `apm-ui` (`src-tauri` + Frontend `FilesWorkspace` / `SettingsWorkspace`)  
> **Recommended Build Sequence:** Build **Part A (`apm-cli run`)** first (self-contained CLI + core resolver), then **Part B (Encrypted SSH Agent)** (Windows Named Pipe + File Locker key signing + Desktop lock lifecycle).

---

## PART A — CLI `.env` Secret Injector (`apm-cli run`) (Phase B)

### A.1 Objective & Problem Solved
Developers commonly store API tokens, DB URLs, and signing keys inside plaintext `.env` files (`STRIPE_KEY=sk_live_...`) where accidental `git add .`, cloud drive sync, or endpoint malware leaks every project secret.

`apm-cli run` replaces plaintext `.env` files with **safe URI reference templates** commit-safe for Git, injecting real decrypted secrets **exclusively into the spawned child process's RAM environment block**.

### A.2 Reference URI Grammar (`nk://...`)
```text
nk://<kind>/<target>[/<field>][?totp=live]
```
Supported kinds (matching NullKey tables cleanly):

| URI Form | Resolved Source | Supported `<field>` |
| :--- | :--- | :--- |
| `nk://passwords/<website_or_id>/<field>` | `passwords` table (case-insensitive blind index or numeric `#id`) | `password` (default if omitted), `username`, `notes`, `website`, `totp` (live 6/8-digit code) |
| `nk://notes/<title_or_id>/<field>` | `secure_notes` table | `content` (default if omitted), `title` |
| `nk://cards/<title_or_id>/<field>` | `vault_cards` (Spec `30`) | `number`, `cvv`, `pin`, `exp`, `cardholder` |
| `nk://identities/<title_or_id>/<field>` | `vault_identities` (Spec `30`) | JSON field key (e.g. `ssid_password`, `document_number`) |
| `nk://custom/<parent_kind>/<target>/<label>` | `entry_custom_fields` (Spec `30`) | Value matching custom field `<label>` |

#### Example `.env` Template (Safe to Commit to Git)
```env
NODE_ENV=production
PORT=8080
DATABASE_URL=postgres://app:nk://passwords/ProdPostgres/password@db.internal:5432/app
STRIPE_SECRET_KEY=nk://passwords/StripeProd/password
JWT_SIGNING_PEM=nk://notes/JwtPrivateKey
```
*(Notice: inline interpolation like `postgres://user:nk://.../password@host` replaces only the `nk://...` substring cleanly while preserving surrounding URL components!)*

### A.3 CLI Interface (`crates/apm-cli/src/main.rs`)
```rust
/// Resolve nk:// vault secret references from env templates into child-process RAM only.
Run {
    #[arg(long, default_value = "data/passwords.db")]
    db: PathBuf,
    #[arg(long = "env-file", short = 'e')]
    env_files: Vec<PathBuf>, // defaults to [".env"] if present
    #[arg(long)]
    master_password: Option<String>, // prefer interactive rpassword or stdin pipe; NEVER logged
    #[arg(long, default_value_t = false)]
    no_mask_output: bool, // opt-out of stdout/stderr secret masking (masking ON by default)
    #[arg(long)]
    profile: Option<String>, // resolve DB path via profiles.json if passed
    #[arg(last = true, required = true)]
    command: Vec<String>, // e.g., `-- npm run dev`
}
```
Usage examples:
```powershell
apm-cli run --db "%APPDATA%\NullKey\data\passwords.db" --env-file .env -- npm start
apm-cli run --profile work -- python manage.py runserver
```

### A.4 Execution Pipeline & Security Guarantees
1. **Validate Before Unlock:**
   - Ensure `command` is non-empty and all specified `--env-file` paths exist (`ensure_existing_file`).
   - If NO variable across the template contains `nk://`, optionally run directly without prompting for Master Password!
   - Validate `--db` exists cleanly (`BUG-048` rule — never create empty DBs on missing path).
2. **Scoped Unlock & Zeroized Resolution:**
   - Prompt Master Password cleanly into `Zeroizing<String>` (`read_secret`), unlock `VaultSession::unlock(&AppConfig::for_db_file(&db), &master_pwd)`.
   - Reject unresolved `nk://` references fail-closed **before** spawning the child process (`ExitCode::FAILURE`, printing only the missing URI label, never partial values).
   - Store resolved `Vec<(Zeroizing<String>, Zeroizing<String>)>` (`(ENV_KEY, ENV_VAL)`).
   - **Drop `VaultSession` immediately** before spawning the child process (`drop(session)` runs `VaultSession::drop` zeroizing `VaultDEK` & `pepper` BEFORE the long-running child runs!).
3. **In-Memory Process Injection (Zero Temp Files):**
   - Build `std::process::Command::new(&command[0]).args(&command[1..])`.
   - Set `.envs(...)` using the resolved values ONLY on the child `Command` (never `std::env::set_var` on parent).
   - Resolve `master_pwd` & raw secrets out of memory (`Zeroizing` drop) as soon as child spawns!
4. **Live Output Redaction Shield (`no_mask_output == false`):**
   - Pipe child `stdout` & `stderr`, scan lines chunk-by-chunk against injected secrets (`len >= 6` chars), replace accidental matches with `"[NK_REDACTED]"`, and forward immediately line-buffered.
   - Wait for child exit and mirror exact child exit code cleanly (handling `Ctrl+C` cleanly so child gets interrupted).

---

## PART B — Built-In Encrypted SSH Agent (Windows Named Pipe) (Phase C)

### B.1 Objective & Problem Solved
Replace plaintext SSH private keys (`~/.ssh/id_ed25519`, `~/.ssh/id_rsa`) on disk with keys stored inside NullKey's encrypted File Locker (`NKFILE1`, `crates/apm-services/src/file_locker.rs`). When the vault is unlocked and SSH Agent is enabled, `git.exe`, `ssh.exe`, `scp`, and `sftp` authenticate using NullKey's **Windows Named Pipe** — private key bytes **never touch disk plaintext** and **never leave NullKey's process memory**.

### B.2 How Windows OpenSSH Talks to an Agent
Windows OpenSSH (`C:\Windows\System32\OpenSSH\ssh.exe`) natively supports Named Pipe transport:
- **Standard Default Pipe:** `\\.\pipe\openssh-ssh-agent`
  *(If Windows' built-in `ssh-agent` Windows Service is disabled, NullKey can bind `\\.\pipe\openssh-ssh-agent` directly — zero `SSH_AUTH_SOCK` config needed in PowerShell/CMD/Git!)*
- **Dedicated Pipe Alternative (Conflict-Free Fallback):** `\\.\pipe\nullkey-ssh-agent` (used if `openssh-ssh-agent` is already bound by system service, configured via `setx SSH_AUTH_SOCK \\.\pipe\nullkey-ssh-agent` or `git config core.sshCommand`).
- **WSL2 Interop Note (Future Optional):** `npiperelay.exe` / `socat` can forward `SSH_AUTH_SOCK` from WSL2 to `\\.\pipe\nullkey-ssh-agent` transparently.

### B.3 Database & File Locker Extension (`crates/apm-core/src/db.rs` & `file_locker.rs`)
Extend `vault_files` cleanly inside `ensure_v4_columns_on_conn`:
- `ssh_enabled INTEGER NOT NULL DEFAULT 0`
- `ssh_require_confirm INTEGER NOT NULL DEFAULT 1` (`1` = popup/toast approval before signing; `0` = auto-sign while unlocked)
- `ssh_pub_fingerprint TEXT NULL` (encrypted or non-secret SHA-256 OpenSSH fingerprint `"SHA256:..."` for UI display & fast `SIGN_REQUEST` matching)

Add `VaultFileSummary` fields (`ssh_enabled: bool`, `ssh_require_confirm: bool`, `ssh_pub_fingerprint: Option<String>`).

### B.4 Pure-Rust OpenSSH Agent Service (`crates/apm-services/src/ssh_agent.rs`)

#### Crate Addition (`crates/apm-services/Cargo.toml`)
- `ssh-key = { version = "0.6", features = ["ed25519", "rsa", "ecdsa", "encryption", "alloc"] }`

#### Wire Protocol (`draft-miller-ssh-agent`) Over Framed Packets
Every packet on the pipe has a `4-byte big-endian u32 length` (capped at `MAX_AGENT_MSG_BYTES = 1024 * 1024` to prevent OOM DoS) followed by `[msg_type: u8][payload...]`:

| Message Code | Name | Direction | NullKey Behavior |
| :--- | :--- | :--- | :--- |
| `11` | `SSH_AGENTC_REQUEST_IDENTITIES` | `ssh -> NullKey` | Return `SSH_AGENT_IDENTITIES_ANSWER (12)` listing ONLY **public key blobs** + comments (`original_filename`) of enabled SSH keys. Private key bytes never sent. |
| `13` | `SSH_AGENTC_SIGN_REQUEST` | `ssh -> NullKey` | Parse `[key_blob][data_to_sign][flags]`. Look up matching loaded key (`constant_time_eq` on pubkey blob). If `require_confirm == true`, prompt desktop user confirmation (with timeout 30s). Sign `data_to_sign` with `PrivateKey::sign` inside Rust memory, return `SSH_AGENT_SIGN_RESPONSE (14)`. On deny/timeout/mismatch, return `SSH_AGENT_FAILURE (5)`. |
| `17`, `18`, `19`, `20`, `22`, `27` | Key mutation (`ADD_IDENTITY`, `REMOVE_ALL`, `LOCK`) | `ssh -> NullKey` | Return `SSH_AGENT_FAILURE (5)` — keys are strictly managed inside NullKey File Locker, never injected transiently via `ssh-add` from outside! |

#### Security Hardening Invariants
1. **Strict Windows Named Pipe DACL (`OWNER_ONLY` Security Descriptor):**
   - Create pipe via Win32 `CreateNamedPipeW` with explicit `SECURITY_ATTRIBUTES` (`Sddl`: current user SID `D:(A;;GA;;;<USER_SID>)`) — **deny all other Windows users & network sessions** (`PIPE_REJECT_REMOTE_CLIENTS`).
2. **Client Process Identity Inspection (For Confirmation UI):**
   - Call `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW` so the confirmation prompt shows exact caller details: e.g., *"Allow `git.exe` (`ssh.exe`, PID 18420) to sign authentication challenge with `Work GitHub Ed25519`?"*.
3. **Passphrase-Protected Key Import UX:**
   - When importing an OpenSSH key encrypted with an old PEM passphrase into File Locker, prompt once to decrypt into `Zeroizing<ssh_key::PrivateKey>`, validate key type (`Ed25519` / `ECDSA` / `RSA`), store cleanly inside `NKFILE1` encrypted blob, and compute SHA-256 fingerprint.
4. **Duress Mode & Instant Lock Teardown:**
   - **Duress Mode Guard:** When `session.is_duress == true`, **never** start the SSH Agent pipe and return `IpcError::duress_blocked` on agent toggle commands.
   - **Lock Wipe:** `AppState::take_secrets_for_lock_with_reason` extracts the active `SshAgentHandle`, signals shutdown (`watch::Sender<bool>`), closes the pipe listener cleanly outside the write lock, and drops `Arc<Mutex<Vec<LoadedSshKey>>>` where every key implements `Zeroize` / `ZeroizeOnDrop`.

### B.5 Frontend UI Integration (`FilesWorkspace.tsx` & `SettingsWorkspace.tsx`)
1. **`FilesWorkspace.tsx`:**
   - Detect imported `.pem` / `.key` / `id_ed25519` / `id_rsa` / `.ppk` files or keys marked `SSH / Private Key`.
   - Show an **"SSH Agent"** card panel inside the file inspector:
     - Displays OpenSSH Public Key (`ssh-ed25519 AAAAC3...`) + `SHA256:...` fingerprint with one-click copy.
     - Toggle: **"Serve via NullKey SSH Agent when Vault Unlocked"**.
     - Toggle: **"Prompt Confirmation Before Every SSH Sign Request"** (recommended default `ON`).
     - Live badge when active (`Pipe Active: \\.\pipe\nullkey-ssh-agent` + recent signature timestamp).
2. **`SettingsWorkspace.tsx`:**
   - Global **Encrypted SSH Agent** section: Enable/Disable master toggle, pipe mode selector (`Auto / openssh-ssh-agent` vs `Dedicated nullkey-ssh-agent`), one-click *"Copy PowerShell `SSH_AUTH_SOCK` setup snippet"*, and *"Kill & Re-bind Agent Pipe"* recovery action.
3. **Desktop Sign-Approval Modal (`App.tsx` global listener):**
   - Listens to `ssh-agent://sign-request` (`{ request_id, key_label, fingerprint, process_name, pid, expires_in_secs }`), shows clear **Approve Once** / **Deny** buttons with a 30s countdown.

---

## 6. Verification Checklist (Specs 29A & 29B)

1. **`apm-cli run` Tests (`crates/apm-cli/tests/cli_smoke.rs`):**
   - Missing `--db` fails without creating DB file and never runs child command.
   - `.env` with `API_KEY=nk://passwords/OpenAI/password` & `INLINE=pre:nk://passwords/OpenAI/password:post` resolves into child env while parent env does **NOT** contain the secret and zero `.env.tmp` files exist on disk.
   - Child printing the injected secret to `stdout` is masked cleanly as `[NK_REDACTED]` unless `--no-mask-output` is set.
   - Unresolved `nk://passwords/DoesNotExist` aborts cleanly before spawning child.
2. **SSH Agent Tests (`crates/apm-services/src/ssh_agent.rs` + `services_phase4.rs`):**
   - Roundtrip OpenSSH wire protocol test: generate temporary `Ed25519` keypair -> import into `file_locker` -> start agent on unique test named pipe (`\\.\pipe\nullkey-test-<uuid>`) -> connect pipe client -> send `REQUEST_IDENTITIES (11)` -> receive public key blob -> send `SIGN_REQUEST (13)` -> verify signature cryptographically with `ssh_key::PublicKey::verify`!
   - Verify `ADD_IDENTITY (17)` returns `SSH_AGENT_FAILURE (5)`.
   - Verify stopping/locking closes the pipe immediately and clears `LoadedSshKey` zeroizing buffers.
   - Verify `require_confirm == true` denies signing on timeout/rejection (`SSH_AGENT_FAILURE`).
