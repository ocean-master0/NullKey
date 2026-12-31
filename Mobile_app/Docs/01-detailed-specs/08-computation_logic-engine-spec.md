# 08 — Computation & Logic Engine Spec (`NullKey Mobile v2.2`)

Defines every core algorithm, cryptographic construction, state machine, and edge-case rule with zero ambiguity.

---

## 1. Fixed-Width Hex HLC, Frozen `base_hlc`, Trash & Resurrection (`sync_delta.rs`)

- **Format:** `format!("{wall_ms:016x}:{counter:08x}:{device_id}")` (`local_device_id` stored strictly in `local_state.db`!).
- **Receive Clock-Skew Guard:** If `remote.wall_ms > unix_now_ms() + 86_400_000` (`+24h`), reject with `SyncFailed("Peer clock skewed >24h ahead")`.
- **Frozen `base_hlc` Rule (Fixes Repeated Offline Edits & 3+ Device Merges!):**
  - `base_hlc` stores the **last-synced HLC** and is **frozen** while a row has unsynced local edits (updated to `updated_hlc` ONLY when sync commits!).
  - **Divergence Predicate (evaluated in Rust `Option`, never SQL `NULL == NULL`!):**
    - Equal (`local.updated_hlc == remote.updated_hlc`) → `NoOp`.
    - `remote.base_hlc == Some(local.updated_hlc)` → **Fast-Forward Remote** (single-side edit on remote).
    - `local.base_hlc == Some(remote.updated_hlc)` → **Keep Local** (single-side edit locally).
    - Both disagree (`remote.base_hlc != Some(local.updated_hlc) && local.base_hlc != Some(remote.updated_hlc)`) → **Conflict Archive!** Higher `(updated_hlc, device_id)` wins; loser goes to `password_history` (`is_conflict_archive = 1`, exempt from `MAX_PASSWORD_HISTORY = 5` soft-tombstone eviction!) or sibling row ` (Conflict <short_id>)`.
- **Unified Liveness & 30-Day Trash:**
  - `is_active(row) := deleted_at_hlc IS NULL && trashed_at_hlc IS NULL`
  - `is_trashed(row) := deleted_at_hlc IS NULL && trashed_at_hlc IS NOT NULL` *(hidden from Search/Autofill/TOTP; restorable for 30 days → auto-converts to `deleted_at_hlc` tombstone!)*
  - **Resurrection:** If a newer remote edit resurrects a tombstone, **explicitly set `deleted_at_hlc = NULL`**, recompute `*_blind_idx`, and append `(Conflict <id>)` if another live row already holds that blind index!
  - **180-Day Tombstone GC:** When physically deleting a `passwords` tombstone, also clear **`backup_codes.password_sync_uuid = NULL`**!
- **`backup_codes.is_used`:** Explicit LWW by `updated_hlc`; group platforms by `platform_id` (not `password_id`!).
- **`passwords.password_updated_at`:** Exact UTC **`"%Y-%m-%d %H:%M:%S"`** (`commands/health.rs:14`!).

---

## 2. Canonical `sync_uuid`, AAD v4 & FK Resolution

- UUID-PK tables (`vault_cards`, `vault_identities`, `entry_custom_fields`): **`sync_uuid := id`**.
- Integer-PK tables (`passwords`, `secure_notes`, `backup_codes`, `password_history`): backfilled **once** on canonical DB; Phone inherits exact IDs.
- **AAD v4 Formats:**
  - `password_history`: `b"pwd_history:{password_sync_uuid}:{sync_uuid}:4"`
  - `entry_custom_fields`: `b"custom_fields:{parent_kind}:{parent_sync_uuid}:{sync_uuid}:{col}:4"`
  - `backup_codes`: `b"backup_codes:{sync_uuid}:4"`
  - `login_2fa_state.totp_secret_enc`: `b"login_2fa_state:totp_secret:{totp_epoch}:4"` *(b64 `TEXT` matching `twofa.rs:189`!)*
- **Merge Order:** `vault_keys` / `login_2fa_state` / `qsafe_anchors` → parent tables (`sync_uuid -> local_id` map) → child tables.

---

## 3. LAN P2P Handshake (`nk-lan-p2p v2` — Zero Deadlocks, Zero `[0u8; 32]` PSK!)

```text
LP(x) := u32_be(x.len()) || x
signing_fingerprint_v2(mldsa65_vk, ed25519_vk) := SHA3-256(LP(mldsa65_vk) || LP(ed25519_vk))
```
- **Pre-PQ `ClientHello` DoS Shield (`5s` pre-AEAD read timeout, `<=1/s/IP`, max `4` concurrent!):**
  - `mode = "pair" | "sync"`: `psk = qr.psk` (32B from `QrSyncPayload`).
  - `mode = "paired"` (Desktop *"Accept Paired Sync"* listener): `psk = paired_devices.resync_psk` (per-device 32B secret issued during `mode="pair"`, **NEVER `[0u8; 32]`!**). Match `device_id_hint` or try non-revoked rows (`<= 16`).
  - `mac_init = HMAC-SHA3-256(psk, "nk-init-v2" || LP(v) || LP(mode) || LP(suite) || LP(client_nonce) || LP(phone_eph_x25519_pk))` — rejected in constant time **before** `ML-KEM-1024` / `ML-DSA-65` allocation!
- **Transcript (Known Before AEAD — Zero Chicken-and-Egg!):**
  ```text
  profile_id = qr.profile_id   (mode "pair"/"sync")  OR  paired_devices.profile_id (mode "paired")
  T = SHA3-256(LP(v) || LP(mode) || LP(suite) || LP(profile_id)
               || LP(client_nonce) || LP(server_nonce)
               || LP(phone_eph_x25519_pk) || LP(server_eph_x25519_pk)
               || LP(server_eph_mlkem1024_ek) || LP(mlkem1024_ct))
  // Assert x25519.was_contributory() on BOTH sides!
  ikm = ss_mlkem1024 || ss_x25519 || psk
  k_d2p / k_p2d / k_confirm_d2p / k_confirm_p2d = HKDF-SHA3-256(ikm, salt=T, info=role_label)
  ```
- **Role-Separated Signatures & HMAC Confirmation:**
  - Server signs **`"nk-srv-sig-v2" || T`**, sends `HMAC-SHA3-256(k_confirm_d2p, T)`.
  - Client signs **`"nk-cli-sig-v2" || T`**, sends `HMAC-SHA3-256(k_confirm_p2d, T)`.
  - Record `SHA3-256(psk)` in **RAM-only per-120s-listener `HashSet`** only after `k_confirm_p2d` passes!
- **QR `hosts[]` CIDR Filter:** IP literals only (`no DNS`), `<= 8`, allow `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`. **Reject `127/8`, `0/8`, `169.254/16`, `fe80::/10` (no scope ID!), multicast, public IPs!**

---

## 4. Split-Epoch Rotation, `KeyRotationCert`, & `paired_devices` Pin Rollover

```text
KeyRotationCert = { profile_id, old_dek_epoch, new_dek_epoch,
                    old_mldsa65_vk, old_ed25519_vk,
                    new_mldsa65_vk, new_ed25519_vk,
                    new_mlkem1024_pk, new_x25519_pk,
                    issued_at_unix, sig_by_old_keys }
```
- **`FullKeyRotation` Atomic Order:** (1) sign `KeyRotationCert` w/ old keys; (2) generate new `VaultDEK` + PQ keys; (3) re-encrypt all live + tombstoned rows (**`sync_uuid` immutable**, skip `crypto_version == 0`) + **recompute ALL `*_blind_idx`** + re-seal `login_2fa_state.totp_secret_enc` + `security_audit_log` + **`.{stem}.audit_anchor.json`** + **`settings["audit_chain_anchor"]`** + **`settings["audit_last_acknowledged_mac"]`** + **`paired_devices.resync_psk_enc`** (+ Desktop `vault_files`!); (4) revoke `hardware_unlock_slots` + `recovery_slot_v1` + `login_2fa_recovery_codes` (**bumping `recovery_batch_epoch`!**); (5) `COMMIT`.
- **Phone `paired_devices` Pin Rollover:** Verify `KeyRotationCert.sig_by_old_keys` against stored `(old_mldsa65_vk, old_ed25519_vk)`, assert `new_dek_epoch > peer_dek_epoch`, verify AEAD `dual_sig` against `cert.new_*_vk`, and update `paired_devices` + `vault_keys` atomically once `RotationConflict` is cleared!

---

## 5. `login_2fa_state`, Recovery Codes, Duress & Clock Rollback

- **Per-Column `login_2fa_state` Merge:** `recovery_batch_epoch = max(local, remote)` **independently** of `totp_epoch`! Tie-break `totp_epoch` on `(totp_epoch, updated_hlc, device_id)`; flipping `totp_enabled: 1 -> 0` sets `SyncSummary.pending_twofa_downgrade = true` until `confirm_twofa_downgrade` runs!
- **Recovery Codes:** 10 Crockford Base32 (`XXXX-XXXX-XXXX`, 60b entropy), Turkish-locale-safe ASCII uppercase (`I`/`L`→`1`, `O`→`0`), constant-time **ALL-row scan** (zero early exit!), `used_at_unix = min_non_null`, `< active recovery_batch_epoch` permanently dead!
- **Throttle Rollback Guard:** Compare `unix_now_ms()` against `local_state.db::device_meta.last_seen_wall_unix` (plus Android `SystemClock.elapsedRealtime()`) so turning system clock `-1y` back **cannot** skip the `60s/300s/900s` cooldown!
- **Duress Timing Flatten:** Dummy 2nd Argon2id verify (`m=32_768 KiB, t=5, p=2` mobile default or vault params) when `decoy.db` absent.

---

## 6. Pure-Rust QR Decoding & Autofill Origin / LAN Matching

- **`decode_qr_luma(width, height, row_stride, rotation_degrees, y_plane)`:** Assert `height > 0`, `width > 0`, `row_stride >= width`, `width * height <= 2_000_000`, `y_plane.len() >= (height - 1) * row_stride + width`. Copy tight luma → rotate (`0/90/180/270`) → try `rqrr`/`rxing` → retry inverted (`255 - b`) for dark-mode OLED QRs!
- **`BrowserCertAllowlist` + LAN IP Fallback:**
  - Rust checks `(caller_package, caller_cert_sha256)` against bundled versioned `browser_allowlist.json` (+ `custom_trusted_browsers`).
  - If trusted browser & `web_domain`: check `psl::domain()`. If `psl::domain()` is `None` (`192.168.1.1`, `127.0.0.1:8080`, `nas.local`), match exact host/IP(+optional port) with non-blocking LAN HTTP badge! Else match strictly `caller_package`.

---

## 7. `Phase 5` Algorithms (`Share Relay` & `Quantum Safe .nksafe`)

- **Share Crypto (`wasm-share` v2):** Client generates CSPRNG **`salt_b64` (16–32B)**! For 256-bit `#fragment` key → `HKDF-SHA256(frag_key, salt=salt_bytes, info="nullkey/share-v2")` (instant). For user passphrase → `PBKDF2-HMAC-SHA256` (`<= 600_000`) in **Web Worker**. Strip `#fragment` with `history.replaceState`.
- **`header_pwd_aad_v3` (Quantum Safe):** `LP("nk-qsafe-hdr-v3") || LP(format_version) || LP(mode) || LP(pad_small_files) || LP(created_at_unix) || LP(kdf_params_json) || LP(wrapped_smk_pq_b64) || LP(mldsa65_vk_b64) || LP(ed25519_vk_b64)`. Same-`seq` divergent `manifest_sha256` (64-char hex `TEXT`) triggers `manifest_fork` fail-closed alert!

---

## Edge Cases & Caps
- **`zstd` Split Caps:** **`64 MiB` compressed / `256 MiB` decompressed** (`Decoder::take(256 * 1024 * 1024 + 1)`) — prevents bomb OOM *without* rejecting legitimate 10–20 MiB compressed Drive backups!
- **Quarantined Rows (`crypto_version == 0`):** Skip during AAD v4 & `FullKeyRotation`; flag for `repair_password`.
- **Standalone TOTP Health:** Pass `has_totp: bool` into `HealthVaultItem` so empty-password TOTP entries incur **0 `missing` penalty**.
- **`password_history` Ordering:** `ORDER BY seq DESC, updated_hlc DESC` (tie-break since inline `UNIQUE` removed).
- **`network_activity_log`:** Pruned at **`MAX_NET_LOG_ROWS = 1_000` / 30d**; `security_audit_log` at **`MAX_AUDIT_ROWS = 2_000`** (Desktop parity!).
