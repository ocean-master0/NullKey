# Migration & Cutover Guide — Python V1 → Rust + Post-Quantum V2

This guide covers upgrading cleanly from **Advanced Password Manager (Python V1)** to **Advanced Password Manager V2 (Rust + Tauri v2 + NIST Post-Quantum Cryptography)** without data loss.

---

## 1. Before You Begin (Safety Guarantees)

- **Python V1 Remains Untouched:** Keep your original `Advanced Password Manager/` folder completely intact until you confirm V2 works cleanly for daily use.
- **Automatic Pre-Migration Snapshot:** Before touching any row in a V1 SQLite vault (`user_version <= 1`), V2 creates an atomic online backup snapshot inside `data/backups/passwords.pre_pqc_migration.<timestamp>.bak`.
- **Two-Tier Key Hierarchy:** V2 upgrades credentials in one atomic SQLite transaction (`user_version = 2`):
  - Per-field encryption (`website`, `username`, `password`, `notes`, `title`, `content`, `backup_codes`, `twofa_secret_key`): **`0x03` XChaCha20-Poly1305** with explicit domain-separated AAD.
  - Deterministic lookups (`website_blind_idx`, `title_blind_idx`): **`BLAKE3`** keyed blind indexes.
  - Asymmetric Identity (`vault_keys` table): **`ML-KEM-1024 + X25519`** (NIST FIPS 203 Hybrid KEM) and **`ML-DSA-65 + Ed25519`** (NIST FIPS 204 Hybrid Signatures), sealed under `Argon2id (64 MiB)` + `pepper.key`.
- **Quarantine Instead of Data Loss:** Any legacy row whose ciphertext was already corrupted or undecryptable under your V1 Master Password is flagged as `crypto_version = 0` so you can fix it later in the UI (**Needs Repair** filter -> **Repair Password** modal) rather than aborting migration.

---

## 2. Step-by-Step Cutover

### Option A — Automatic GUI Cutover (Recommended)

1. Copy your Python V1 `data/` folder (containing `passwords.db` and `salt.bin` / `pepper.key` if present) into your V2 runtime folder (`%APPDATA%\AdvancedPasswordManagerV2\data\` or alongside `apm-ui.exe` in `data\`).
2. Launch `apm-ui.exe` (`Advanced Password Manager V2`).
3. The lock screen will detect the V1 vault (`needs_v1_migration: true`) and show an upgrade notice.
4. Enter your existing **V1 Master Password** (and your existing 6-digit **TOTP 2FA code** if 2FA was enabled).
5. V2 automatically takes a `.bak` snapshot, migrates all passwords, notes, backup codes, and 2FA secrets to `0x03` + `user_version = 2`, restricts file ACLs on Windows (`pepper.key`, `passwords.db`), and unlocks the 3-pane desktop shell.

### Option B — Unattended / CLI Cutover (`apm-cli.exe`)

```powershell
# 1. Inspect the V1 database before migrating
.\apm-cli.exe status --db .\data\passwords.db

# 2. Verify SQLite integrity & required tables
.\apm-cli.exe verify --db .\data\passwords.db

# 3. Run atomic V1 -> V2 Post-Quantum migration (prompts securely if --master-password omitted)
.\apm-cli.exe migrate --db .\data\passwords.db --pepper .\data\pepper.key

# 4. Confirm upgraded v2 counts & settings
.\apm-cli.exe status --db .\data\passwords.db
```

---

## 3. Decrypting Legacy V1 Exports & Post-Migration Exports

V2 transparently decrypts both **V2 (`APMPQ1`)** and **V1 (`0x01` / Fernet)** exported files:

- **In Desktop UI:** Open **Export & Decrypt**, pick your encrypted file under **Decrypt & Preview Export**, and enter its export password.
- **In CLI:**
  ```powershell
  .\apm-cli.exe export --db .\data\passwords.db --format pqvault --out .\exports\vault.pqvault
  .\apm-cli.exe decrypt-export --input .\exports\old_v1_passwords.enc.txt
  ```

---

## 4. Google Drive & AI Gateway Cutover Notes

- **Google Drive Sync:** Python's pickle token (`drive_token.pickle`) is intentionally ignored for security (arbitrary deserialization risk). Open **Cloud Sync** in V2 and click **Connect Google Drive** once to store a hardened PKCE OAuth JSON token (`drive_token.json`) and upload a `.pqbak` backup.
- **Post-Quantum AI Gateway (`apm-gateway.exe`):**
  ```powershell
  # Set AI_GATEWAY_HMAC_SECRET (and optionally NVIDIA_API_KEY)
  .\apm-gateway.exe --host 127.0.0.1 --port 8443 --hmac-secret "<64-hex-or-strong-secret>" --dev
  ```
  - Enforces `X25519MLKEM768` TLS 1.3 and Hybrid `ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519` packets (`v3.0`) by default (`--allow-legacy-v2` is **off** unless explicitly passed).

---

## 5. Rollback Procedure

If you ever need to revert to your pre-migration V1 database:

```powershell
# Locate your automatic pre-migration snapshot in data\backups\
.\apm-cli.exe restore --db .\data\passwords.db --from .\data\backups\passwords.pre_pqc_migration.<timestamp>.bak
```

Your untouched original Python V1 folder also remains safe as a cold backup.
