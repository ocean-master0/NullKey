# 02 — User Stories and Acceptance Criteria

### US-01: First-Time Vault Initialization with PQC Keys
As a new user, I want to create a master password and initialize my Post-Quantum vault, so that all my secrets are protected locally from day one.

Acceptance Criteria:
- Given no `passwords.db` exists, when the app launches, then it shows the Create Master Password onboarding view with a real-time 0–100 strength meter.
- Given a weak password (<8 chars or score <40), when I submit, then creation is blocked with clear inline guidance.
- Given a valid matching master password, when I click Create Vault, then Rust derives `Master KEK` via Argon2id, generates `Vault DEK` + `ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519` keys in `vault_keys`, writes `master_auth`, and unlocks the main workspace.

### US-02: Vault Unlock, Backoff, 2FA & Memory Wipe on Lock
As a returning user, I want strong unlock protection and automatic locking when idle or sleeping, so that nobody can access my decrypted vault.

Acceptance Criteria:
- Given an incorrect master password, when I attempt login `n` times (`n < 5`), then login fails with exponential backoff `min(2^(n-1), 30)` seconds; on the 5th failure, the app locks out and exits.
- Given 2FA is enabled, when the master password succeeds, then the vault remains locked until a valid 6-digit TOTP code (`±1` window) is entered (max 5 attempts before 30s throttle).
- Given the vault is unlocked, when I click Lock/Logout, hit `Ctrl+L`, exceed `AUTO_LOCK_MINUTES`, or Windows enters sleep (`PBT_APMSUSPEND`), then `VaultSession` is dropped, `Zeroizing` buffers are wiped, clipboard timer state is preserved/cleared, and the lock screen appears.

### US-03: Lossless V1 Vault Migration
As an existing Python V1 user, I want my V1 `passwords.db` (or JSON files) to migrate automatically into V2 PQC storage, so that I lose zero passwords, notes, or backup codes.

Acceptance Criteria:
- Given a V1 `data/passwords.db` (`user_version <= 1`) with `0x01`, `0x02`, or Fernet blobs, when I unlock in V2, then Rust creates `passwords.db.pre_pqc_migration.<ts>.bak` first, decrypts all records, re-encrypts them as `0x03` + `BLAKE3` blind indexes, verifies row counts and plaintext SHA-256 checksums, and bumps `user_version = 2`.
- Given one corrupted row encrypted under a different old password, when migration runs, then that row is preserved as `crypto_version = 0` (`quarantined`) instead of aborting, and appears with a "Needs Repair" badge in the Passwords workspace.

### US-04: Password Management & 30-Second Clipboard Clear
As a user, I want to add, search, view, copy, edit, delete, and repair passwords quickly, so that daily logins are effortless.

Acceptance Criteria:
- Given 500 saved logins, when I type in the search bar or `Ctrl+K` palette, then matching entries filter in `< 10 ms`.
- Given I click Copy Password on an entry, when Rust writes the password to the OS clipboard, then plaintext never enters JS memory, a 30s countdown ring appears, and after 30s the clipboard is cleared *only* if its SHA-256 digest still matches the copied password.
- Given a quarantined/corrupted entry, when I click Repair and enter the correct password, then it re-encrypts with `0x03` under `Vault DEK` and clears the warning badge.

### US-05: HIBP Breach Check (k-Anonymity)
As a user, I want to check if a password appeared in known data breaches without sending my password online, so that I stay safe privately.

Acceptance Criteria:
- Given I click Check Breach in the password inspector, when the check runs, then only the first 5 uppercase hex chars of `SHA-1(password)` are sent to HIBP (`Add-Padding: true`), and results are cached in memory for 30 minutes.
- Given HIBP is unreachable, when checking, then the UI shows a non-blocking offline/retry status without crashing.

### US-06: Secure Notes Management
As a user, I want to store and search encrypted multi-line notes, so that WiFi passwords, recovery phrases, and cards stay safe.

Acceptance Criteria:
- Given I create or edit a note with title and content, when I save, then title and content are encrypted with `0x03` (`note-title` and `note-content` contexts) and committed atomically.
- Given a duplicate note title, when saving a new note, then the app prompts before overwriting or asks for a unique title.

### US-07: Password Generator & Live Strength Analyzer
As a user, I want to generate customizable high-entropy passwords and see their strength score, so that every account uses a unique strong password.

Acceptance Criteria:
- Given length (8–64) and character-class toggles, when I click Generate, then Rust generates a CSPRNG password with guaranteed character diversity (`>= 12` enforced for strong mode) and computes the exact 0–100 strength score + crack-time estimate.
- Given a generated password, when I click "Use in Password Form", then it pre-fills the Password editor without touching the clipboard.

### US-08: Offline Password Health Dashboard
As a user, I want an offline security health score and breakdown of weak, reused, stale, and missing passwords, so that I can fix risky accounts with zero network exposure.

Acceptance Criteria:
- Given an unlocked vault, when I open the Health tab, then `analyze_vault_health` runs 100% offline in Rust and displays score `/100`, breakdown counts, and categorized rows (Weak, Reused, Missing, Stale).
- Given I click any flagged site in the Health table, when triggered, then the app navigates directly to that entry in the Passwords workspace.

### US-09: Two-Factor Authentication (TOTP) & Backup Codes
As a user, I want to protect my vault with TOTP 2FA and store encrypted 2FA recovery codes per platform, so that my vault and online accounts are resilient.

Acceptance Criteria:
- Given I enter a username in the 2FA view and click Generate QR, when rendered, then a scannable QR PNG and Base32 secret appear, and 2FA activates only after verifying a valid 6-digit TOTP code.
- Given I add recovery codes in the Backup Codes view, when I save a platform, then duplicates are stripped, each code is individually encrypted (`0x03`), and I can copy or toggle each code Used/Unused with live remaining/used counts.

### US-10: One-Time Secure Sharing (Local + SSH Tunnel)
As a user, I want to share selected passwords or notes via an expiring OTP-protected link, so that recipients can view secrets once without plaintext ever hitting the server.

Acceptance Criteria:
- Given I select passwords/notes and click Create Share Link, when `sharing` starts, then `axum` binds strictly to `127.0.0.1:8000`, optionally opens an `ssh` tunnel (`15s` timeout), stores only the encrypted payload + 6-digit OTP (`2 min` expiry), and puts the decryption key solely in the URL `#fragment`.
- Given a recipient enters 5 wrong OTPs, when the 5th attempt fails, then the share is locked for 10 minutes; on valid OTP, the encrypted payload is returned and the share is atomically deleted.

### US-11: Encrypted Export & File Decryption
As a user, I want to export selected or all passwords/notes into encrypted TXT, password-protected PDF, or `.pqvault` archives and decrypt previously exported files, so that I can keep portable offline backups.

Acceptance Criteria:
- Given I initiate an export, when prompted, then I must re-verify my Master Password before any export file is written.
- Given I choose Encrypted TXT (`APMPQ1`) or PDF (AES-256), when export completes, then no unencrypted temp files remain on disk.
- Given an exported V1 (`0x01`/Fernet) or V2 (`APMPQ1`) file and its password, when I click Preview or Decrypt & Save, then Rust decrypts and displays or saves it cleanly.

### US-12: Post-Quantum Google Drive Cloud Sync & Restore
As a user, I want automatic and manual Google Drive backups encrypted with my PQ envelope, so that my cloud backup is safe even against quantum adversaries.

Acceptance Criteria:
- Given Google Drive is connected via OAuth 2.0, when Backup Now or Auto-Sync runs, then Rust takes a consistent `rusqlite::backup::Backup` snapshot, compresses with `zstd`, seals it in a `0x04` (`ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519`) `vault_backup.pqbak` file, and uploads it.
- Given I click Restore from Cloud, when `vault_backup.pqbak` downloads, then Rust verifies the `ML-DSA-65 + Ed25519` signature, decrypts, runs `PRAGMA integrity_check`, creates a local pre-restore snapshot, restores atomically, and reloads all workspaces.

### US-13: AI Security Assistant & Post-Quantum Gateway
As a user, I want AI password analysis, smart suggestions, vault audits, and security chat routed through an encrypted PQ gateway (or local Ollama), so that my prompts are private and my API keys never touch the desktop client.

Acceptance Criteria:
- Given a configured `apm-gateway`, when the desktop client sends an AI request, then it negotiates `X25519MLKEM768` TLS + `v3.0` Hybrid `ML-KEM-1024 + X25519` packet encryption and verifies the gateway's `ML-DSA-65 + Ed25519` response signature.
- Given `apm-gateway` receives a chat message containing an email, JWT, API key, or credit card, when processed, then the PII anonymizer redacts those tokens before calling NVIDIA NIM.
- Given no gateway is configured, when local Ollama is running, then requests seamlessly fall back to Ollama.

### US-14: Global Command Palette (`Ctrl+K`) & Keyboard Navigation
As a desktop power user, I want a `Ctrl+K` Command Palette and Up/Down/Enter navigation across every list, so that I can operate the entire vault without touching the mouse.

Acceptance Criteria:
- Given the vault is unlocked, when I press `Ctrl+K`, then a centered fuzzy-search command overlay opens in `< 16 ms` allowing instant jump to any entry, workspace, generator, lock, or backup action.
