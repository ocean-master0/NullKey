# NullKey Mobile — System Design Document (`v2.1`)

**Document Version:** `2.1` (Round-2 Verified) | **Status:** Implementation-Ready  
**Companion Docs:** [`NULLKEY_MOBILE_MASTER_PLAN.md`](./NULLKEY_MOBILE_MASTER_PLAN.md) · [`prd doc.md`](./prd%20doc.md) · [`MVP_TECH_D0C.md`](./MVP_TECH_D0C.md) · [`architecture doc.md`](./architecture%20doc.md)

---

## High-Level Overview

NullKey Mobile is a single-process Android password manager (`targetSdk = 36`, M3 Expressive `1.5.0`) delegating all crypto, storage, QR decoding (`rxing`/`rqrr` with `row_stride` + `rotation_degrees` + inverted retry), autofill matching, and sync to NullKey's shared **Rust Core** via **UniFFI `v0.33.0`** (`Vec<u8>` secrets, split `RwLock`, `session_epoch`, `cancel` handles). All TLS uses `rustls` (`ring::default_provider().install_default()` → `rustls-platform-verifier 0.7.1` + AAR `0.2.0` via `jni 0.22.4`). Vault data migrates via a **12-step SQLite table-rebuild** to **Sync-Safe AAD v4**, canonical immutable `sync_uuid`, **split `pwd_wrap_epoch` vs `dek_epoch`**, and **non-synced `local_auth_throttle`**.

---

## Major Components & Prohibitions

| Component | Key Responsibility (`v2.1`) | Strict Prohibition |
| --- | --- | --- |
| **`NullKeyApp` / `AppContainer`** | `loadLibrary` → **`ring::install_default()`** → **`init_with_refs`**, `ProcessLifecycleOwner` + `SuppressAutoLockGuard` (2m), `ACTION_SCREEN_OFF`, `session_epoch`, `ClipboardShield.clearNow()` after Rust `lock_vault()`. | Never lock on bare Activity `onStop`; never run `:autofill` subprocess. |
| **`BiometricKeystore`** | **32B CSPRNG `raw_hw_secret`**, `AUTH_BIOMETRIC_STRONG` Class 3, AAD=`profile_id`, catch `KeyPermanentlyInvalidatedException` before `Cipher.init()` + `deleteEntry()`. | Never receive raw `VaultDEK`/PQ SKs; never mix `DEVICE_CREDENTIAL`. |
| **`NullKeyAutofillService` + `CredProv`** | Chrome 135+ guide, `BrowserCertAllowlist`, `PasswordCredential` only (`v1.0`), `FLAG_MUTABLE` `PendingIntent`, `autofill_reveal_login`. | Never trust spoofable WebView `webDomain`; never run Argon2id on binder. |
| **`FlagSecure`, TalkBack & Shields`** | `FLAG_SECURE` on **every Activity + Dialog/BottomSheet/PopupWindow** (`master_password` + audit to disable), `setRecentsScreenshotEnabled(false)` (33+), `ACCESSIBILITY_LIVE_REGION_NONE` on TOTP rings, `password()` semantics, Print spooler warning, `AdvancedProtectionManager` check. | Never `announceForAccessibility` secret digits; never fake `noHistory` clipboard clearing. |
| **`LockVaultTile`, `GeneratorTile` & `Shortcuts`** | API 34+ `startActivityAndCollapse(PendingIntent)` (`FLAG_IMMUTABLE`); locked-safe stateless `generate_password`; *Lock Now* zero-UI `excludeFromRecents="true"` `taskAffinity=""` trampoline! | Never use removed `startActivityAndCollapse(Intent)`. |
| **`SyncP2pTransport`** | `mode: "pair" | "sync"`, **`mac_init`** DoS shield on `ClientHello`, ephemeral `ML-KEM-1024 + X25519` (`was_contributory()`), **AEAD-hidden `signing_vks` / `device_id` / `phone_sig`**, directional **`k_confirm_p2d` / `k_confirm_d2p`**, consume `SHA3-256(psk)` only after confirm! | Never transmit `psk` or `phone_sig` in cleartext; never reuse static `HybridKemKeypair`. |
| **`OutboundNetGuard` & `breach_check`** | `strict_offline_mode` (`master_password` to disable!), **`err.without_url()`** on HIBP errors (zero 5-hex prefix in logs!), `Add-Padding: true`, `User-Agent: NullKey-Mobile/1.0`, bucketed `bytes_rx`. | Never log URLs, prefixes, OTPs, tokens, or `#fragment` keys. |
| **`Phase 5A–5C` Modules** | `SafeStorage` + `openProxyFileDescriptor`/PDFium + Media3 ring cache (`<= 24 MiB`) + Coil 3 `allowHardware(false)`; `apm-share-relay` (rate-limit/PoW/`503`, `GET /status/:id`, HKDF+Web Worker, `history.replaceState`); write-once `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` + bounded `zstd`. | Never pass `createPipe()` to `PdfRenderer`; never overwrite SAF files via `renameTo()`. |

---

## Core Data Flows

### Flow 1 — Unlock, Biometrics (`raw_hw_secret`), Duress Timing Flatten & Emergency 2FA Codes
1. **Biometric:** Catch `KeyPermanentlyInvalidatedException` → `deleteEntry()` → `BiometricPrompt` (Class 3 `AUTH_BIOMETRIC_STRONG`) → unseal 32B `raw_hw_secret` (AAD=`profile_id`) → `unlock_with_biometric_secret(raw_hw_secret, profile_id)`.
2. **Master Password / Duress:** Validate `m_cost <= constants().max_argon2_kib` (default mobile vault `32–48 MiB` for iOS Jetsam parity!). Run Argon2id (**always** dummy 2nd verify if `decoy.db` absent to flatten timing!). In duress: `list_profiles()` hides siblings, `duress_status()` returns `false`.
3. **Shamir (`M-of-N`):** `unlock_with_shamir(shares, optional_new_pw)` — **does NOT force password reset** on TOTP-bypass unlock!
4. **Step-2 (`TotpRequired { session_epoch, cooldown_secs }`):** Verified against **`local_auth_throttle`** (NON-synced table — old snapshots cannot reset brute-force cooldown!). Emergency code path scans **ALL rows in constant time** (`HMAC-SHA3-256(HKDF(VaultDEK, batch_id, ...))`, Crockford normalized), atomically sets `used_at_unix = min_non_null`, rejects `batch_epoch < recovery_batch_epoch`!

### Flow 2 — Browser Autofill (`Chrome 135+` + Trusted Browser Cert Allowlist)
- Verify caller `packageName` + `SHA-256 cert` vs `BrowserCertAllowlist` → trusted browser uses `webDomain`, all other apps use `packageName` **only**!
- Mozilla `psl` + IDN homograph check (zero live `assetlinks.json` in Offline Mode).
- Signup uses translucent trampoline (`1 MB` Binder safe) + `FLAG_DELAY_SAVE`; login fill calls minimal-decrypt `autofill_reveal_login` + grace window before post-fill lock.

### Flow 3 — `v1.0` LAN P2P Handshake (`mac_init` DoS Shield + AEAD-Hidden Identity!)

```mermaid
sequenceDiagram
    actor User
    participant Desk as Desktop NullKey
    participant Phone as Android NullKey (Rust FFI)

    User->>Desk: Click "Sync with Phone" (profile_id, mode="pair"|"sync")
    Desk->>Desk: Bind ephemeral TCP 0.0.0.0:0 (TTL 120s)<br/>Generate 32B PSK + store pending slot (rate-limit <=1/s/IP, max 4!)
    Desk-->>User: QR { v:2, mode, suite, profile_id, hosts<=8 (CIDR!), port, psk, fp(SHA3-256), exp }

    User->>Phone: Scan QR (CameraX Y-plane w/ row_stride+rot -> rxing/rqrr)
    Phone->>Phone: Validate IP literals (no DNS; reject 127/8, 169.254/16, public IPs)<br/>Hint clock-skew clearly if qr.exp expired!
    Phone->>Desk: ClientHello { v:2, mode, suite, client_nonce, phone_ephemeral_x25519_pk, mac_init }<br/>where mac_init = HMAC-SHA3-256(psk, "nk-init-v2" || LP_fields)!
    Desk->>Desk: Verify mac_init in constant time BEFORE ML-KEM/ML-DSA alloc!<br/>(Rejects LAN floods with zero PQ CPU DoS & zero server_sig oracle!)
    Desk->>Phone: ServerHello { server_nonce, eph_mlkem1024_ek, eph_x25519_pk }<br/>(NO signing_vks / profile_id in cleartext!)
    Phone->>Desk: ClientKem { mlkem1024_ct } (assert was_contributory() both sides!)
    Note over Desk,Phone: Derive k_p2d, k_d2p, k_confirm_p2d, k_confirm_d2p via HKDF-SHA3-256<br/>(ss_pq || ss_x25519 || psk, salt=LP_transcript_hash, directional info labels!)
    Desk->>Phone: AEAD(k_d2p): { profile_id, signing_vks, sig(LP_transcript), k_confirm_d2p }
    Phone->>Phone: Verify SHA3-256(LP(mldsa65_vk)||LP(ed25519_vk)) == qr.fp & dual PQ sig & k_confirm_d2p!
    Phone->>Desk: AEAD(k_p2d): { device_id, phone_signing_vks, phone_sig, k_confirm_p2d }
    Desk->>Desk: Verify paired_devices.revoked == 0 (if mode="sync") & k_confirm_p2d!<br/>Mark SHA3-256(psk) consumed atomically ONLY NOW!
    Desk<-->Phone: AEAD Delta (AAD v4, pwd_wrap_epoch + dek_epoch, KeyRotationCert, latches)<br/>Bootstrap ONLY: transfer/re-wrap pepper.key (also re-wrap decoy/hw slots or warn!)
    Desk<-->Phone: Authenticated SYNC_COMMIT_END frame (detects TCP RST truncation!)
    Note over Desk,Phone: Single SQLite COMMIT + close socket + Zeroize all keys!
```

*(Note: QR-less repeat sync `sync_lan_p2p_paired` uses `IK` encrypted under Desktop's pinned semi-static KEM key + rate limit `<= 1/s/IP`.)*

### Flow 4 — Split-Epoch Master Password Rotation (`QuickRewrap` vs `FullKeyRotation`)
- **`QuickRewrap` (`pwd_wrap_epoch++`):** Re-wraps `VaultDEK` + PQ keys under new `Argon2id` + `pepper.key`. Offline Phone edits made under the **same `VaultDEK` merge cleanly!** Warns stolen old DB/`.pqbak` is NOT revoked.
- **`FullKeyRotation` (`dek_epoch++`):**
  1. Emits **`KeyRotationCert`** signed by **OLD `signing_keypair`** (`old_vk -> new_vk, dek_epoch, issued_at`).
  2. Generates new `VaultDEK` + `ML-KEM-1024`/`X25519` + `ML-DSA-65`/`Ed25519`.
  3. Atomically re-encrypts DB rows (**AAD v4** — **`sync_uuid` stays immutable!**), **re-seals `security_audit_log` + `.audit_anchor.json` + `login_2fa_state.totp_secret_enc`**, **revokes `hardware_unlock_slots` + `StrongBox` + Shamir `recovery_slot_v1` + `login_2fa_recovery_codes`** (forces user re-gen prompt!).
  4. **Offline Phone UX:** Before accepting `new_dek_epoch`, prompts user to export/merge local unsynced edits using old `dek_epoch` (zero silent stranding!).

### Flow 5 (`v1.1` Summary) — Syncthing, Share Relay & Quantum Safe
- **Phase 5C Syncthing:** `.tmp` in `.stignore` → single rename to unique **`nk_<profile_id>_<device_id>_<hlc_hex>.pqbak`** (bucket-padded, bounded `zstd` `Decoder::take(MAX_DECOMPRESSED_BYTES)`, `<= 64 MiB`). Google Drive `PQBAK_AAD` accepted only on explicit cold import (`allow_gdrive_archive = true`).
- **Phase 5B Share Relay:** Rate-limit/PoW/`503` cap, per-`(IP, share_id)` lockout, `GET /status/:id`, `created_at + 24h` cap, **HKDF + Web Worker**, `history.replaceState` hash strip, `EXTRA_IS_SENSITIVE` on copied links, VaultDEK-encrypted `admin_token`.
- **Phase 5A Quantum Safe:** `SafeStorage` trait, `openProxyFileDescriptor` + LRU / PDFium (no pipes!), Media3 1–2 chunk `Zeroizing` ring cache (`<= 24 MiB`, `surfaceView.setSecure(true)`), Coil 3 `allowHardware(false)`, fail-closed synced 32B `BLOB` `qsafe_anchors`, `header_pwd_aad_v3`, Rust-enforced `no_copy`.

---

## Real 12-Step SQLite Table-Rebuild Migration (`crates/apm-core`)

> **Why table rebuild (NOT `DROP INDEX`)?** Actual `db.rs` defines inline `UNIQUE` + `NOT NULL` constraints (`passwords.website`, `website_blind_idx`, `secure_notes.title`, `title_blind_idx`, `vault_cards.title_blind_idx`, `vault_identities.title_blind_idx`, `UNIQUE(password_id, seq)`, `UNIQUE(parent_kind, parent_id, seq)`), and real index names are **`idx_passwords_blind_idx`** and **`idx_notes_blind_idx`**!

1. Copy live DB atomically to **`passwords.pre_aad_v4.db`** before touching schema.
2. Disable FKs temporarily (`PRAGMA foreign_keys = OFF; BEGIN EXCLUSIVE;`).
3. Create `<table>_v4` for each table (`passwords`, `secure_notes`, `backup_codes`, `vault_cards`, `vault_identities`, `entry_custom_fields`, `password_history`) with:
   - Inline conflicting `UNIQUE` constraints removed; blind-idx columns **nullable** (for tombstone scrub).
   - `sync_uuid TEXT NOT NULL UNIQUE` (**`:= id`** for UUID-PK tables; **generated once** on canonical DB for integer-PK tables!).
   - `updated_hlc TEXT NOT NULL DEFAULT '0000000000000000:00000000:00000000'` (prevents SQLite `NULL` comparison bug!).
   - `deleted_at_hlc TEXT NULL`, `base_hlc TEXT NULL`, `sync_rev INTEGER NOT NULL DEFAULT 0`.
   - `password_history.is_conflict_archive INTEGER NOT NULL DEFAULT 0`; `backup_codes.password_sync_uuid TEXT NULL`.
4. Copy & migrate rows (**re-encrypt AAD v3 → v4** for `password_history`, `entry_custom_fields`, and **`backup_codes.encrypted_code`**, **skipping `crypto_version == 0` quarantined rows!**).
5. Drop old tables, rename `<table>_v4` → `<table>`, recreate **partial unique blind indexes**:
   ```sql
   CREATE UNIQUE INDEX idx_passwords_blind_idx ON passwords(website_blind_idx) WHERE deleted_at_hlc IS NULL;
   CREATE UNIQUE INDEX idx_notes_blind_idx     ON secure_notes(title_blind_idx) WHERE deleted_at_hlc IS NULL;
   CREATE UNIQUE INDEX idx_cards_blind_idx     ON vault_cards(title_blind_idx) WHERE deleted_at_hlc IS NULL;
   CREATE UNIQUE INDEX idx_ids_blind_idx       ON vault_identities(title_blind_idx) WHERE deleted_at_hlc IS NULL;
   ```
6. Add `vault_keys.pwd_wrap_epoch` & `vault_keys.dek_epoch` (default `1`) and new tables:
   ```sql
   -- Synced Login 2FA state (migrated from settings["twofa_*"]; user-confirm on 1->0 sync!)
   CREATE TABLE IF NOT EXISTS login_2fa_state (
       id INTEGER PRIMARY KEY CHECK (id = 1),
       totp_enabled INTEGER NOT NULL DEFAULT 0,
       totp_username TEXT NULL,
       totp_secret_enc BLOB NULL,
       totp_epoch INTEGER NOT NULL DEFAULT 0,
       recovery_batch_epoch INTEGER NOT NULL DEFAULT 0,
       updated_hlc TEXT NOT NULL
   );

   -- NON-SYNCED local brute-force throttle (old snapshots CANNOT reset cooldown!)
   CREATE TABLE IF NOT EXISTS local_auth_throttle (
       id INTEGER PRIMARY KEY CHECK (id = 1),
       failed_step1_attempts INTEGER NOT NULL DEFAULT 0,
       failed_step2_attempts INTEGER NOT NULL DEFAULT 0,
       step2_cooldown_until_unix INTEGER NOT NULL DEFAULT 0
   );

   -- Single-use Emergency 2FA Recovery Codes (monotonic used latch + batch_epoch!)
   CREATE TABLE IF NOT EXISTS login_2fa_recovery_codes (
       sync_uuid TEXT PRIMARY KEY,
       batch_id TEXT NOT NULL,
       batch_epoch INTEGER NOT NULL,
       code_hmac_sha3 BLOB NOT NULL,
       used_at_unix INTEGER NULL,
       updated_hlc TEXT NOT NULL,
       deleted_at_hlc TEXT NULL
   );

   -- Synced Quantum Safe anti-rollback anchors (raw 32B BLOB matches quantum_safe.rs!)
   CREATE TABLE IF NOT EXISTS qsafe_anchors (
       safe_id TEXT PRIMARY KEY,
       manifest_seq INTEGER NOT NULL,
       manifest_sha256 BLOB NOT NULL,
       updated_hlc TEXT NOT NULL
   );

   -- Paired devices & metadata-only network log (bucketed bytes_rx!)
   CREATE TABLE IF NOT EXISTS paired_devices (
       device_id TEXT PRIMARY KEY,
       label TEXT NOT NULL,
       pq_vk_fp_sha3 TEXT NOT NULL,
       mldsa65_vk BLOB NOT NULL,
       ed25519_vk BLOB NOT NULL,
       last_sync_hlc TEXT NULL,
       last_sync_at_unix INTEGER NULL,
       revoked INTEGER NOT NULL DEFAULT 0
   );
   CREATE TABLE IF NOT EXISTS network_activity_log (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       timestamp_unix INTEGER NOT NULL,
       feature TEXT NOT NULL,
       host TEXT NOT NULL,
       bytes_tx INTEGER NOT NULL,
       bytes_rx_bucket INTEGER NOT NULL,
       blocked_offline INTEGER NOT NULL DEFAULT 0
   );
   ```
7. Run `PRAGMA foreign_key_check;`, recreate ALL original non-unique indexes (`idx_passwords_website`, `idx_passwords_created_at`, `idx_passwords_updated_at`, `idx_notes_title`, `idx_notes_created_at`, `idx_backup_codes_platform`, `idx_backup_codes_password_id`, `idx_pwd_history_pid`, `idx_custom_fields_parent`), bump `PRAGMA user_version = 3` (blocks Desktop `v2.3.3` from mis-decrypting!), `COMMIT;`.
8. **Update `SealedVaultKeyring`, `get_vault_keys()`, `save_vault_keys_on_conn()`, & `v2_schema_ddl()`** in `crates/apm-core/src/db.rs` so **fresh Desktop AND fresh Mobile DBs initialize the exact same `user_version = 3` schema!**
9. **Sync FK Resolution Rule:** During merge, insert parent tables (`passwords`, `secure_notes`, `vault_cards`, `vault_identities`) **first**, then resolve `password_sync_uuid` → local `passwords.id` (and `parent_uuid` → local `parent_id`) **before** inserting child rows (`password_history`, `backup_codes`, `entry_custom_fields`) so SQLite FKs stay 100% valid across Desktop & Mobile!

### Single-Source-of-Truth Parity Table (Exact `crates/apm-core/src/db.rs` Columns + Sync Additions)

> **Zero Separate Mobile DB!** Mobile does **NOT** use Room or a custom Kotlin schema — both Desktop and Mobile compile and run **`crates/apm-core/src/db.rs` (`user_version = 3`)** directly.

| Table (`db.rs`) | Existing Columns (Verified Verbatim — Kept Unchanged!) | Sync Additions / Mode (`v3` Shared!) |
| --- | --- | --- |
| `passwords` | `id`, `website`, `website_blind_idx` *(nullable in v3)*, `username`, `password`, `notes`, `totp_secret`, `totp_meta`, `crypto_version`, `password_updated_at`, `created_at`, `updated_at` | **Synced** (`+ sync_uuid, updated_hlc, deleted_at_hlc, base_hlc, sync_rev`; partial unique `idx_passwords_blind_idx`) |
| `secure_notes` | `id`, `title`, `title_blind_idx` *(nullable in v3)*, `content`, `crypto_version`, `created_at`, `updated_at` | **Synced** (`+ sync cols`; partial unique `idx_notes_blind_idx`) |
| `vault_cards` | `id` *(UUID)*, `enc_title`, `title_blind_idx` *(nullable in v3)*, `enc_brand`, `enc_last4`, `enc_cardholder`, `enc_number`, `enc_exp_month`, `enc_exp_year`, `enc_cvv`, `enc_pin`, `enc_notes`, `crypto_version`, `created_at`, `updated_at` | **Synced** (`sync_uuid := id`, `+ sync cols`; partial unique `idx_cards_blind_idx`) |
| `vault_identities` | `id` *(UUID)*, `kind`, `enc_title`, `title_blind_idx` *(nullable in v3)*, `enc_subtitle`, `enc_payload_json`, `crypto_version`, `created_at`, `updated_at` | **Synced** (`sync_uuid := id`, `+ sync cols`; partial unique `idx_ids_blind_idx`) |
| `entry_custom_fields` | `id` *(UUID)*, `parent_kind`, `parent_id`, `seq`, `field_type`, `enc_label`, `enc_value`, `crypto_version`, `created_at` | **Synced** (`sync_uuid := id`, **AAD v4**, stable upsert, `+ parent_sync_uuid`, inline `UNIQUE(parent_kind,parent_id,seq)` dropped!) |
| `password_history` | `id`, `password_id`, `seq`, `encrypted_password`, `crypto_version`, `replaced_at` | **Synced** (**AAD v4**, `+ password_sync_uuid, is_conflict_archive`, inline `UNIQUE(password_id,seq)` dropped!) |
| `backup_codes` | `id`, `platform_id`, `platform_name`, `password_id`, `encrypted_code`, `crypto_version`, `is_used`, `used_at`, `created_at`, `updated_at` | **Synced** (**AAD v4** row-bound, `+ password_sync_uuid`, no `backup_platforms` table!) |
| `vault_keys` | `id=1`, `kdf_algorithm`, `kdf_params_json`, `wrapped_dek_kek`, `mlkem1024_pk`, `x25519_pk`, `wrapped_pq_sk`, `mldsa65_vk`, `ed25519_vk`, `wrapped_sig_sk`, `wrapped_dek_pq`, `created_at`, `rotated_at` | **Epoch-Synced** (`+ pwd_wrap_epoch, dek_epoch` — never rolled back!) |
| `master_auth` | `id=1`, `password_hash`, `salt`, `updated_at` | **Re-wrapped / Epoch-Synced** (follows `pwd_wrap_epoch`!) |
| `settings` | `key`, `value`, `updated_at` | **Selective Local** (`twofa_*` migrated to `login_2fa_state`; `recovery_slot_v1` synced only inside explicit Shamir/full bootstrap!) |
| `security_audit_log` | `seq`, `timestamp_utc`, `event_type`, `severity`, `detail_enc`, `prev_hash_hex`, `entry_hash_hex`, `mac_hex` | **Local-Only** (per-device tamper chain; re-sealed on `FullKeyRotation`!) |
| `vault_files` | `id`, `enc_filename`, `enc_mime_hint`, `enc_notes`, `plain_size_bytes`, `chunk_count`, `sha256_enc`, `blob_rel_path`, `created_at`, `ssh_enabled`, `ssh_require_confirm`, `ssh_pub_fingerprint`, `ssh_public_key` | **Local-Only** (Desktop SSH/external blobs excluded from mobile sync!) |
| `hardware_unlock_slots` | `id`, `slot_kind`, `label`, `credential_id_b64`, `salt_b64`, `wrapped_dek`, `wrapped_pq_sk`, `wrapped_sig_sk`, `bypass_totp`, `enabled`, `created_at`, `last_used_at` | **Local-Only** (Windows Hello vs Android StrongBox slots stay per-device!) |
| *New `v3` tables* | `login_2fa_state`, `login_2fa_recovery_codes`, `qsafe_anchors` | **Synced** (monotonic latches / `totp_epoch`!) |
| *New `v3` local tables* | `local_auth_throttle`, `paired_devices`, `network_activity_log` | **Local-Only** (never synced — protects cooldowns & device trust!) |

---

## Key Failure Modes (`v2.1` Additions)

| Scenario | Behavior |
| --- | --- |
| **LAN flood sends bogus `ClientHello`** | `mac_init` constant-time fail **before** `ML-KEM-1024` / `ML-DSA-65` CPU allocation; `psk` unconsumed! |
| **Passive LAN sniffer watches `ClientKem`** | `signing_vks`, `device_id`, and `phone_sig` are **encrypted inside AEAD** — zero identity leak! |
| **Offline Phone edits + Desktop `QuickRewrap`** | `pwd_wrap_epoch` bumps, `dek_epoch` unchanged → Phone edits merge cleanly! |
| **Offline Phone edits + Desktop `FullKeyRotation`** | `dek_epoch` bumps + `KeyRotationCert` verifies transition; Phone prompted to merge/export local edits before switch; old Shamir/Recovery codes explicitly revoked! |
| **Sync tries to flip `totp_enabled: 1 -> 0`** | Requires local user confirmation + logs sealed `TWOFA_DISABLED_BY_SYNC`! |
| **Old `.pqbak` replays Step-2 cooldown** | Impossible — `local_auth_throttle` is **never synced**! |
| **HIBP HTTP failure logs error** | `err.without_url()` strips the 5-hex SHA-1 prefix before `tracing::warn!`! |
| **User switches GitHub APK → F-Droid APK** | Different signing keys block in-place update → onboarding warns to export `.pqbak` + `pepper.key` first! |
| **Android 16 Advanced Protection Mode ON** | Detects blocked sideloading / USB lock restrictions and shows honest guidance! |
| **Pixel/Samsung CameraX padded/rotated/dark QR** | `decode_qr_luma` handles `row_stride`, `rotation_degrees`, and `255 - y` retry! |
