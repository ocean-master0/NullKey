# 06 — API & Protocol Contracts (`NullKey Mobile v2.2`)

Single canonical source of truth: **(A) UniFFI `v0.33.0`**, **(B) Core `types.rs` Records**, **(C) Desktop Tauri IPC (`[EXISTING-MODIFIED]`)**, **(D) LAN P2P Wire Protocol `v2`**, **(E) `Phase 5B` Share Relay REST API**, and **(F) `Phase 5` Deferred Methods**.

---

## A. UniFFI `v0.33.0` Surface (`crates/apm-mobile-ffi`) `[NEW]`

> **Global Rules:** Secrets use **`Vec<u8>` (`ByteArray`)** wiped in `finally {}`. Every unlocked call checks **`expected_epoch: u64`**. Destructive/weakening calls require **`master_password`**. Rust **never** trusts Kotlin-supplied browser-trust booleans!

### Auth, Biometrics, Rotation, 2FA & Recovery
| Method | Auth / Epoch | Parameters → Return | Key Errors |
| --- | --- | --- | --- |
| `open` *(ctor)* / `constants` / `auth_status` | None | `(app_files_dir)` → `Arc<Self>` / `MobileEngineConstants` / `AuthStatusView` | `Internal` |
| `create_vault` / `unlock_vault` | None | `(master_password: Vec<u8>)` → `MobileUnlockOutcome` | `AuthFailed`, `KdfMemoryTooHigh` |
| `verify_login_totp` / `twofa_recovery_verify_login` | `pending_epoch` | `(pending_epoch, code_or_recovery: Vec<u8>)` → `MobileUnlockOutcome` | `AuthFailed`, `StaleSession` |
| `unlock_with_shamir` | None | `(shares: Vec<Vec<u8>>, optional_new_pw: Option<Vec<u8>>)` → `MobileUnlockOutcome` | `AuthFailed`, `InvalidInput` |
| `list_biometric_slots` | `expected_epoch` | `(expected_epoch)` → `Vec<BiometricSlotView>` | `VaultLocked`, `StaleSession` |
| `enroll_biometric_slot` | `expected_epoch` + `pw` | `(..., raw_hw_secret, profile_id, bypass_totp)` → `slot_id: String` | `AuthFailed`, `StaleSession` |
| `unlock_with_biometric_secret` | None | `(raw_hw_secret: Vec<u8>, profile_id: String)` → `MobileUnlockOutcome` | `AuthFailed`, `ProfileMismatch` |
| `revoke_biometric_slot` | `expected_epoch` + `pw` | `(expected_epoch, master_password, slot_id)` → `()` | `AuthFailed`, `NotFound` |
| `rotate_master_password` | `expected_epoch` + `current_pw` | `(expected_epoch, current_pw, new_pw, mode)` → `RotationResultView` | `AuthFailed`, `InvalidInput` |
| `touch_activity` / `current_session_epoch` / `is_unlocked` / `lock_vault` | None | `()` *(Kotlin calls `ClipboardShield.clearNow()` after `lock_vault()`!)* | — |
| `twofa_status` / `twofa_begin_enroll` / `twofa_verify_enable` / `twofa_cancel_enroll` / `twofa_disable` | `expected_epoch` (+ `pw` begin/disable) | `(account_label)` / `(code)` | `AuthFailed`, `StaleSession` |
| **`confirm_twofa_downgrade`** | `expected_epoch` + `pw` | `(expected_epoch, master_password, accept: bool)` → `()` | `AuthFailed`, `StaleSession` |
| `twofa_recovery_status` / `generate` (`1..=20`) / `revoke` | `expected_epoch` (+ `pw` gen/rev) | — | `AuthFailed`, `InvalidInput` |
| `recovery_has_slot` / `status` / `generate_kit` / `revoke_kit` | `expected_epoch` (+ `pw` gen/rev) | `(threshold, total_shares)` *(blocked in duress/pending!)* | `AuthFailed`, `InvalidInput` |

### Profiles, Settings, Duress, Diagnostics & `pepper.key`
| Method | Auth / Epoch | Parameters → Return |
| --- | --- | --- |
| `list_profiles` / `create_profile` / `switch_profile` | None *(hides siblings in duress!)* | `Vec<ProfileSummaryView>` / `(name, color)` / `(profile_id)` |
| `rename_profile` / `delete_profile` | `expected_epoch` (+ `pw` on delete!) | `(profile_id, name)` / `(pw, profile_id, confirm_name)` |
| `get_settings_overview` / `set_theme` / `set_lock_on_screen_off` / `set_totp_manual_offset` | `expected_epoch` | `(secs: -300..=300)` |
| `set_auto_lock_secs` / `set_strict_offline_mode` | `expected_epoch` (+ `pw` to **weaken**!) | `(secs, pw?)` / `(enabled, pw?)` |
| `set_capture_protection` | `expected_epoch` + `pw` | `(enabled)` *(logs sealed audit!)* |
| `duress_status` *(always `false` in duress!)* / `configure_duress` / `disable_duress` | `expected_epoch` (+ `pw` cfg/dis) | — |
| **`export_pepper_key`** | `expected_epoch` + `pw` | `(expected_epoch, master_password, dest_path)` → `()` *(sealed `PEPPER_EXPORTED`!)* |
| **`list_conflict_entries` / `resolve_conflict_entry`** | `expected_epoch` | `Vec<ConflictEntryView>` / `(conflict_uuid, action: Promote\|Dismiss)` |
| **`list_trashed_entries` / `restore_trashed_entry` / `purge_trashed_entry`** | `expected_epoch` | `(category, sync_uuid)` |

### Vault CRUD, Autofill, Generator, QR, Health & Audit
| Method | Auth / Epoch | Notes |
| --- | --- | --- |
| `list_summaries` / `get_password_info` / `reveal_item` | `expected_epoch` | `(category, query)` / `(sync_uuid)` / `(category, sync_uuid)` |
| `save_password` / `save_card` / `save_note` / `save_identity` | `expected_epoch` | Accept `overwrite: bool`; return `DuplicateEntry` if colliding! |
| `set_password_totp` / `repair_password` / `get_identity_wifi_qr` / `delete_item` *(moves to Trash!)* | `expected_epoch` | Soft Trash (`trashed_at_hlc`) |
| `list_password_history` / `reveal_password_history` / `restore_password_history` | `expected_epoch` | `ORDER BY seq DESC, updated_hlc DESC` |
| `list_backup_platforms` / `list_backup_codes` / `create_backup_platform` (`initial_codes`!) / `add_backup_codes` / `toggle_backup_code_used` / `delete_backup_platform` | `expected_epoch` | Rejects empty `initial_codes` |
| `list_custom_fields` / `save_custom_field` / `delete_custom_field` / `get_custom_field_live_otp` | `expected_epoch` | `field_type`: `text\|hidden\|totp\|date\|url` |
| `match_autofill_target` / `autofill_reveal_login` | `expected_epoch` | **NO Kotlin `is_trusted_browser_verified` bool** — Rust verifies `(caller_package, caller_cert_sha256)`! |
| `list_autofill_exclusions` / `set_autofill_exclusion` / `add_custom_trusted_browser` (`pw`!) | `expected_epoch` | Local-only in `local_state.db` |
| `generate_password` *(works locked!)* / `score_password` / `check_url_phishing` | None | Pure Rust |
| `decode_qr_luma` | None | `(width, height, row_stride, rotation_degrees, y_plane)` — validates `height > 0 && row_stride >= width && pixel cap` |
| `list_totp_entries` / `add_totp_from_uri` (`DuplicateEntry`!) / `get_live_totp` | `expected_epoch` | Supports standalone TOTP, `SHA-1/256/512`, `6/8` digits, `30/60s` |
| `run_health_audit` / `check_breach_for_entry` / `check_breach_for_candidate` | `expected_epoch` | Excludes standalone TOTP from `missing`; warns expiring cards & low backup codes |
| `list_network_activity(expected_epoch, limit)` / `clear_network_activity(expected_epoch)` | `expected_epoch` | Ring-capped `MAX_NET_LOG_ROWS = 1_000` / 30d |
| `list_audit_events(expected_epoch, limit)` / **`acknowledge_audit_alerts(expected_epoch, master_password, last_seq: i64)`** | `expected_epoch` (+ `pw` ack) | Separate rows; `MAX_AUDIT_ROWS = 2_000` parity! |

### `v1.0` Zero-Cloud Sync (`StaleSession` / `Cancelled` / `RotationConflict` / Duress Refused!)
| Method | Auth / Epoch | Parameters → Return | Key Errors |
| --- | --- | --- | --- |
| **`get_sync_overview`** | `expected_epoch` | `(expected_epoch)` → `SyncOverviewView` | `VaultLocked`, `StaleSession` |
| `bootstrap_profile_from_lan_qr` | **None** *(locked fresh Phone!)* | `(qr_payload_json, device_label, profile_name)` → `BootstrapResultView` *(staged in `.bootstrap_staging/`!)* | `InvalidInput`, `ProfileMismatch`, `SyncFailed`, `Cancelled`, `Internal` |
| **`commit_bootstrap` / `discard_bootstrap`** | None | `(staging_id, master_password?)` → `MobileUnlockOutcome` / `()` | `AuthFailed`, `InvalidInput` |
| `sync_lan_p2p` | `expected_epoch` | `(expected_epoch, qr_payload_json, device_label)` → `SyncSummary` | `ProfileMismatch`, `RotationConflict`, `SyncFailed`, `Cancelled`, `StaleSession` |
| `sync_lan_p2p_paired` | `expected_epoch` | `(expected_epoch, host, port, expected_device_id)` → `SyncSummary` | `SyncFailed`, `RotationConflict`, `Cancelled`, `StaleSession` |
| `cancel_active_sync` | None | `()` | — |
| `export_pqbak_file` | `expected_epoch` + `pw` | `(expected_epoch, master_password, dest_path)` → `String` | `AuthFailed`, `Internal` |
| `import_pqbak_file` | `expected_epoch` | `(expected_epoch, expected_profile_id, src_path)` → `PqbakMergeResult` | `ProfileMismatch`, `RotationConflict`, `StaleSession` |
| `restore_profile_from_pqbak` | **None** *(cold restore!)* | `(src_path, master_password, pepper_key_bytes, profile_name, allow_gdrive_archive)` → `BootstrapResultView` | `AuthFailed`, `InvalidInput` |
| `list_paired_devices` / `revoke_paired_device` | `expected_epoch` (+ `pw` revoke) | `(expected_epoch, master_password, device_id)` → `()` *(sealed `PAIRED_DEVICE_REVOKED`!)* | `AuthFailed`, `NotFound`, `InvalidInput` |

---

## B. Canonical `types.rs` Key Record Definitions

```rust
QrSyncPayload { v: u8, mode: "pair"|"sync", suite: String, profile_id: String, hosts: Vec<String>, port: u16, psk_b64: String, fp_sha3: String, exp_unix: i64 }
AutofillTargetRequest { caller_package: String, caller_cert_sha256: String, web_domain: Option<String>, is_https: bool }
RotationResultView { pwd_wrap_epoch: u64, dek_epoch: u64, cert_bytes: Option<Vec<u8>> }
BootstrapResultView { staging_id: String, profile_id: String, pq_fingerprint_sha3: String, items_count: u32 }
SyncSummary { pulled: u32, pushed: u32, conflicts_archived: u32, clock_delta_secs: i64, pending_twofa_downgrade: bool, rotation_cert_applied: bool }
SyncOverviewView { last_sync_at_unix: Option<i64>, unsynced_local_edits: u32, paired_count: u32, has_backup_export: bool, pending_conflicts: u32, trashed_count: u32 }
```

---

## C. Desktop Tauri IPC Additions (`crates/apm-ui/src-tauri/src/commands/sync.rs` **`[EXISTING-MODIFIED]`**)

> Existing 8 Google Drive OAuth commands (`sync_status`, `sync_connect_oauth`, `sync_disconnect`, `sync_upload_pqbak`, `sync_restore_pqbak`, `sync_list_files`, `sync_delete_file`, `sync_set_auto_sync`) stay **100% untouched!** (Alternatively placed in sibling `commands/sync_p2p.rs`.)

| Command | Request | Response |
| --- | --- | --- |
| `sync_p2p_start_session` | `{ mode: "pair"\|"sync"\|"paired", bind_port?: u16 }` | `{ qr_json?, qr_svg_data_url?, bound_port, hosts[], expires_in_secs, fp_sha3, firewall_hint }` |
| `sync_p2p_cancel_session` | `{}` | `()` |
| `sync_syncthing_set_dir` *(5C)* / `sync_syncthing_sync_now` *(5C)* | `{ dir_path }` / `{}` | `{ active_profile_id, filename_pattern }` / `SyncSummary` |

---

## D. LAN P2P Wire Protocol (`nk-lan-p2p v2`, TCP, `5s` Pre-AEAD Read Timeout, `u32_be <= 16 MiB`)

1. **`ClientHello`:** `{ v: 2, mode: "pair"|"sync"|"paired", suite, device_id_hint?, client_nonce[32], phone_ephemeral_x25519_pk[32], mac_init[32] }` *(where `psk = qr.psk` for `"pair"/"sync"`, or per-device `resync_psk` from `paired_devices` for `"paired"` — **NEVER `[0u8; 32]`!**)*
2. **`ServerHello`:** `{ server_nonce[32], eph_mlkem1024_ek[1568], eph_x25519_pk[32], min_desktop_proto_ver: 3 }`
3. **`ClientKem`:** `{ mlkem1024_ct[1568] }`
4. **AEAD Traffic (`k_d2p` / `k_p2d`):**
   - Server → Phone: `{ profile_id, mldsa65_vk, ed25519_vk, dual_sig("nk-srv-sig-v2" || T), confirm_mac: HMAC(k_confirm_d2p, T) }` *(Phone verifies `profile_id == qr.profile_id` or `paired_devices.profile_id`!)*
   - Phone → Server: `{ device_id, phone_mldsa65_vk, phone_ed25519_vk, phone_dual_sig("nk-cli-sig-v2" || T), confirm_mac: HMAC(k_confirm_p2d, T) }`
   - Bootstrap-only frame: `{ pepper_key[32], resync_psk[32] }` *(zero `decoy.db` transferred!)*
   - Delta frames + optional `KeyRotationCert` + mutual **`SYNC_COMMIT_END`**.

---

## E. `Phase 5B` Share Relay REST API (`crates/apm-share-relay`) `[NEW]`

- **`POST /v1/shares`:** `{ ciphertext_b64, salt_b64 (16-32B client CSPRNG!), kdf_mode: "hkdf"|"pbkdf2", iterations?: u32 (<=600_000), otp_hmac_b64 (URL_SAFE_NO_PAD), admin_token_hash_b64 (SHA-256 URL_SAFE_NO_PAD), ttl_secs: 60..86400, max_views: 1..10 }` → `200 { share_id, expires_at_unix }`. Errors: `400`, `413`, `429`, `503`.
- **`GET /s/{share_id}`:** Inline HTML + Web Worker decrypt (`history.replaceState`, `X-Robots-Tag: noindex, nofollow, noarchive`, `no-store`, `no-referrer`).
- **`GET /status/{share_id}`:** Uniform `{ status: "active"|"unavailable", views_remaining?, expires_at_unix? }` (anti-enumeration!).
- **`POST /v1/shares/{share_id}/verify`:** Per-`(IP, share_id)` throttle → `{ ciphertext_b64, salt_b64, kdf_mode, iterations? }`. Unknown/expired `share_id` returns uniform **`410`**.
- **`PATCH /v1/shares/{share_id}/extend` & `DELETE /v1/shares/{share_id}`:** `Authorization: Bearer <admin_token>`, hard-capped at `created_at + 24h`.

---

## F. `Phase 5` Deferred Methods
- **5A Quantum Safe:** `qsafe_*` (27 methods; `manifest_sha256` = 64-char hex `TEXT`, `manifest_fork` fail-closed!).
- **5B Share Admin:** `share_status`, `share_create`, `share_list`, `share_extend`, `share_regenerate_otp`, `share_revoke`, `share_revoke_all`, `share_clear_history`.
- **5C Write-Once Syncthing:** `sync_merge_peer_pqbak_path(expected_epoch, expected_profile_id, peer_file_path)`.
- **5D Utilities:** `import_existing_profile`, `create_local_backup`, `rewrite_note_offline`, `analyze_password_offline`, `suggest_passwords_offline`, `security_audit_offline`, `list_crash_reports`, `record_frontend_crash_report`, `clear_crash_reports`, `verify_release_update` *(uses embedded Ed25519 pubkey pin + `min_version_code`; omitted in `-Pfdroid`!)*, `update_browser_allowlist(signed_json, sig_b64)`.
