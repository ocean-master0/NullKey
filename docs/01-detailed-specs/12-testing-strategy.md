# 12 — Testing Strategy

## Unit Test Strategy

- **`apm-crypto`:**
  - Roundtrip tests for `Argon2id + pepper`, `0x03` randomized AEAD, `BLAKE3` blind indexing, `0x04` Hybrid `ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519`.
  - Negative security tests: single-bit tamper in ciphertext/tag/KEM-ct/signature **must** return `CryptographyError`; wrong context AAD **must** fail; wrong key **must** fail.
  - Cross-language golden vector tests decrypting frozen Python V1 outputs (`0x01`, `0x02`, Fernet `gAAAA`, `encrypt_file_content`, PBKDF2-600k).
  - Property-based tests (`proptest`) over arbitrary UTF-8, emojis, empty strings, and 10 KB notes.
- **`apm-core`:**
  - Exact differential parity tests comparing `password_utils` (0–100 strength) & `health` (`analyze_vault_health`) against Python outputs.
  - SQLite `SAVEPOINT` rollback tests on mid-transaction failure.
- **`apm-gateway`:**
  - PII anonymizer tests for all 19 regexes + Luhn credit card check; replay nonce rejection; 300s timestamp expiration; rate limiting.

## Integration Test Strategy

- **Lossless Migration Suite:** Clone real V1 SQLite test fixtures (including legacy plaintext, `0x01`, `0x02`, Fernet, 2FA settings, backup codes, and one intentionally corrupted row) → run `MigrationService::migrate` → verify `.bak` created, `user_version == 2`, all valid rows match SHA-256 checksums, and corrupted row is quarantined (`crypto_version = 0`) for Repair.
- **Service Mocks (`wiremock`):**
  - HIBP k-anonymity (verifies only 5-char prefix sent + `Add-Padding: true` + 30m cache hit).
  - Google Drive `.pqbak` upload/download/signature verification/pre-restore snapshot.
  - Client ↔ `apm-gateway` `v3.0` end-to-end encrypted exchange over `rustls-post-quantum`.
  - Sharing HTTP server (`127.0.0.1:8000`): valid OTP atomic deletion, 5-attempt 10-min lockout (`429`), 2-min OTP expiry (`403`), XSS HTML escaping.

## E2E Test Strategy

- **Tauri WebDriver / Playwright + Backend State Harness:**
  - Full flow from Create Vault → Add Password → Search (`Ctrl+K`) → Copy (verify 30s clear) → Health Dashboard → Notes → Generator → Backup Codes → Export/Decrypt → 2FA Enable → Lock (`Ctrl+L`) → Unlock with 2FA.
  - Memory hygiene verification: inspect vault memory wrapper after `lock()` to confirm zeroed state.

---

## Critical Test Cases (Mapped to Doc 02 Acceptance Criteria)

| Test Case ID | Covers AC | Assertion |
|---|---|---|
| `TC-01` | `US-01` | Fresh vault rejects weak master password; strong password initializes `vault_keys` with ML-KEM-1024 + ML-DSA-65. |
| `TC-02` | `US-02` | Wrong password triggers `1, 2, 4, 8s` backoff, exits at 5th; `lock()` zeroes `VaultDek` & wipes `TwoFactorAuth` secret. |
| `TC-03` | `US-03` | V1 DB migration creates `.bak`, converts `0x01`/`0x02`/Fernet to `0x03`, quarantines bad row as `crypto_version = 0`. |
| `TC-04` | `US-04` | `passwords_copy` writes to clipboard without sending plaintext to JS; clears after 30s only if hash matches; Repair fixes quarantined row. |
| `TC-05` | `US-05` | HIBP check transmits exactly 5 hex chars of SHA-1, handles offline error gracefully. |
| `TC-06` | `US-06`, `US-07`, `US-08` | Notes CRUD atomic; Generator min-12 diversity & 0–100 score parity; Health score works with zero network. |
| `TC-07` | `US-09` | TOTP `totp-rs` matches RFC 6238 vectors; backup codes deduplicated, individually encrypted, toggle Used/Unused. |
| `TC-08` | `US-10` | Sharing OTP returns ciphertext once & deletes share; 5 wrong OTPs lock for 10 min (`429`). |
| `TC-09` | `US-11` | Export requires master password re-verify; TXT (`APMPQ1`) & V1 (`0x01`/Fernet) decrypt cleanly; PDF opens only with password. |
| `TC-10` | `US-12` | `.pqbak` upload/restore verifies ML-DSA-65 signature and creates pre-restore snapshot before touching live DB. |
| `TC-11` | `US-13` | `v3.0` Gateway rejects tampered signature, replayed nonce, and expired timestamp; anonymizes PII before upstream call. |
| `TC-12` | `US-14` | `Ctrl+K` opens Command Palette `<16ms`; arrow keys navigate list without mouse. |

---

## Coverage Targets

- `apm-crypto`: **≥ 90%** line/branch coverage + continuous fuzzing on decoders.
- `apm-core`: **≥ 85%** coverage (100% on auth, lock-wipe, migration, and transaction rollback paths).
- `apm-services` & `apm-gateway`: **≥ 80%** coverage via mocked HTTP & localhost integration suites.
- `apm-ui` frontend: Critical user journeys covered via Vitest + Tauri E2E smoke suite.
