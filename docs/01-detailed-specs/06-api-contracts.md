# 06 — API Contracts

Covers: **(A)** Tauri Desktop IPC Commands, **(B)** Secure Sharing HTTP Endpoints, and **(C)** Post-Quantum AI Gateway HTTPS Endpoints.

---

## A. Tauri IPC Commands (Desktop Frontend ↔ Rust Core)

### `POST ipc://auth_status`  [NEW]
Auth required: No
Request: `{}`
Response 200: `{ "initialized": bool, "locked": bool, "twofa_enabled": bool, "needs_v1_migration": bool, "theme": "dark" | "light" }`
Errors: `STORAGE_ERROR` -> SQLite unreachable.

### `POST ipc://auth_create_vault`  [NEW]
Auth required: No (only when `initialized == false`)
Request: `{ "master_password": string }` *(consumed directly into `Zeroizing<String>`)*
Response 200: `{ "unlocked": true, "pq_fingerprint": string }`
Errors: `WEAK_PASSWORD` -> below length/strength rules; `ALREADY_INITIALIZED` -> vault exists.

### `POST ipc://auth_unlock`  [NEW]
Auth required: No
Request: `{ "master_password": string }`
Response 200: `{ "status": "unlocked" | "totp_required", "migrated_from_v1": bool, "quarantined_count": number }`
Errors: `INVALID_CREDENTIALS` -> `{ "attempts_remaining": number, "backoff_seconds": number }`; `LOCKED_OUT` -> 5 attempts reached (app exits).

### `POST ipc://auth_verify_totp`  [NEW]
Auth required: Pending 2FA session
Request: `{ "code": string }`
Response 200: `{ "unlocked": true }`
Errors: `INVALID_TOTP` -> `{ "attempts_remaining": number }`; `TOTP_THROTTLED` -> 30s cooldown.

### `POST ipc://auth_lock`  [NEW]
Auth required: Yes (unlocked)
Request: `{}`
Response 200: `{ "locked": true }`
Errors: None (idempotent).

### `POST ipc://passwords_list`  [NEW]
Auth required: Yes (unlocked)
Request: `{ "query": string?, "filter": "all" | "weak" | "quarantined" }`
Response 200: `{ "items": [{ "id": number, "website": string, "username": string, "quarantined": bool, "updated_at": string }] }`
Errors: `VAULT_LOCKED`.

### `POST ipc://passwords_reveal` / `passwords_copy`  [NEW]
Auth required: Yes (unlocked)
Request: `{ "id": number }`
Response 200:
- `reveal`: `{ "website": string, "username": string, "password": string, "notes": string }`
- `copy`: `{ "copied": true, "auto_clear_seconds": 30 }` *(plaintext never sent to JS)*
Errors: `VAULT_LOCKED`, `NOT_FOUND`, `DECRYPT_FAILED` (triggers Repair flow).

### `POST ipc://passwords_save` / `passwords_delete` / `passwords_repair`  [NEW]
Auth required: Yes (unlocked)
Request (`save`): `{ "id": number?, "website": string, "username": string, "password": string, "notes": string, "overwrite": bool }`
Response 200: `{ "id": number, "auto_sync_queued": bool }`
Errors: `DUPLICATE_WEBSITE` -> prompt confirm; `VALIDATION_ERROR` -> invalid chars `< > " ' &`.

*(Corresponding typed IPC commands follow the exact same pattern for `notes_*`, `generator_*`, `health_compute`, `breach_check_password`, `backup_codes_*`, `twofa_*`, `share_*`, `export_*`, `sync_*`, `ai_*`, and `settings_*`.)*

---

## B. Secure Sharing Local HTTP Endpoints (`127.0.0.1:8000`)

### `GET /view/{share_id}`  [CHANGED — Upgraded with WASM E2EE]
Auth required: No (public share UUID v4; decryption key lives in `#fragment`)
Request: Path param `share_id` (UUID v4 validated).
Response 200: `text/html; charset=utf-8` (CSP-hardened OTP entry page + embedded `wasm-share` decryptor).
Errors: `400` -> invalid UUID; `404` -> missing, expired (>30 min), or already viewed.

### `POST /verify/{share_id}`  [CHANGED]
Auth required: No (6-digit OTP + brute-force lock)
Request: `{ "otp": "123456" }`
Response 200: `{ "success": true, "encrypted_data": string, "mode": "browser-aead" | "pq-sealed", "message": "Access granted" }` *(atomically deletes share + OTP under lock)*
Errors:
- `400` -> malformed JSON / empty OTP
- `403` -> incorrect OTP (`attempts_remaining`) or OTP expired (>2 min)
- `404` -> invalid/missing link
- `429` -> locked for 10 min after 5 failed attempts

---

## C. Post-Quantum AI Gateway HTTPS Endpoints (`apm-gateway`)

### `GET /health`  [UNCHANGED]
Auth required: No
Response 200: `{ "status": "healthy", "timestamp": number, "version": "3.0", "pqc": "ML-KEM-1024+X25519" }`

### `GET /api/v1/public-key`  [CHANGED]
Auth required: No (must be fetched over verified/pinned TLS)
Response 200: `{ "version": "3.0", "mlkem1024_pk_b64": string, "x25519_pk_b64": string, "mldsa65_vk_b64": string, "ed25519_vk_b64": string, "legacy_rsa_pem": string? }`

### `POST /api/v1/ai`  [CHANGED — Hybrid PQC v3.0]
Auth required: Yes (HMAC-SHA3-256 + Hybrid PQ KEM + 300s timestamp + replay nonce)
Request (`v3.0`):
```json
{
  "version": "3.0",
  "device_id": "uuid",
  "request_id": "uuid",
  "timestamp": 1765500000,
  "nonce": "base64(24B)",
  "eph_x25519_pk": "base64(32B)",
  "mlkem1024_ct": "base64(1568B)",
  "encrypted_payload": "base64(XChaCha20Poly1305_ct)",
  "payload_hash": "base64(SHA3-256(pt))",
  "signature": "base64(HMAC-SHA3-256)"
}
```
Response 200:
```json
{
  "status": "success",
  "encrypted": {
    "nonce": "base64(24B)",
    "encrypted_data": "base64(XChaCha20Poly1305_ct)",
    "mldsa65_sig": "base64",
    "ed25519_sig": "base64"
  }
}
```
Errors: `400` -> incomplete packet; `401` -> timestamp/replay/HMAC/decryption failure; `429` -> IP rate limit exceeded (`60/min`); `502` -> upstream NVIDIA failure (encrypted local fallback returned when possible).
