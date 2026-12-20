# 23 — Hardware Security Key (FIDO2 / YubiKey) & Windows Hello Quick-Unlock

> **Status:** Architecture Specification (**Implemented (Audit Verified)** — `windows_hw.rs` enforces interactive WinRT `UserConsentVerifier` + `NCRYPT_UI_POLICY` user-consent before CNG/DPAPI unseal)  
> **Target Crates:** `apm-crypto`, `apm-core`, `apm-ui`

---

## 1. Purpose & Problem Solved
Long, high-entropy Master Passwords are strong against offline cracking, but typing them repeatedly during daily workstation unlocks risks shoulder-surfing and fatigue (causing users to weaken passwords or extend auto-lock timeouts). Supporting **Hardware Key (`FIDO2 hmac-secret`)** and **Windows Hello** quick-unlock gives fast, phishing-resistant convenience **without ever weakening the underlying Master Password + PQC Vault Keyring**.

---

## 2. Core Cryptographic Architecture (Zero Weakening of Vault Keyring)

### 2.1 Master Password Remains Primary Authority
Neither Windows Hello nor FIDO2 replaces the Master Password or alters `vault_dek`:
- **How Vault Key Wrapping Works Currently (`apm-crypto`):**
  `Master Password + Argon2id -> Master KEK -> wraps vault_dek (and PQ SK)`.
- **How Hardware Quick-Unlock Adds an Independent Key Slot:**
  Create an additional encrypted wrapper table `hardware_unlock_slots`:
  ```sql
  CREATE TABLE IF NOT EXISTS hardware_unlock_slots (
      id TEXT PRIMARY KEY,
      slot_kind TEXT NOT NULL,         -- 'windows_hello' | 'fido2_hmac_secret'
      label TEXT NOT NULL,             -- e.g. "YubiKey 5C NFC" or "Windows Hello (This PC)"
      credential_id_b64 TEXT NOT NULL, -- WebAuthn credentialId or KeyCredential name
      salt_b64 TEXT NOT NULL,          -- 32B random salt sent to FIDO2 hmac-secret / KDF
      wrapped_dek BLOB NOT NULL,       -- 0x03 || XChaCha20-Poly1305(hw_kek, vault_dek, aad)
      wrapped_pq_sk BLOB NOT NULL,     -- Needed so full UnlockedVaultKeys opens!
      wrapped_sig_sk BLOB NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      last_used_at TIMESTAMP NULL
  );
  ```
- **Why Wrap `vault_dek` + `pq_sk` + `sig_sk`?**
  Notice in `apm-crypto/src/lib.rs`, `UnlockedVaultKeys` holds `vault_dek`, `kem_keypair`, AND `signing_keypair`! In `vault_keys` today, `kek` wraps both `wrapped_dek_kek` and `wrapped_pq_sk` / `wrapped_sig_sk`. Wrapping a JSON/binary `UnlockedSecretsBundle { vault_dek, kem_sk, sig_sk }` with `hw_kek` guarantees a Hardware Unlock restores the **complete** `VaultSession` (Exports, Cloud `.pqbak` signing, Vault CRUD all work identically!).

---

## 3. Two Hardware Paths on Windows

### 3.1 Path A: Windows Hello (`UserConsentVerifier` + Win32 DPAPI/CNG)
- **Wait — Important Cryptographic Distinction:** Windows Hello's `UserConsentVerifier` checks user presence (PIN/Face/Fingerprint), while Windows CNG (`NCryptCreatePersistedKey` under `MS_PLATFORM_CRYPTO_PROVIDER` TPM or Windows DPAPI `CryptProtectData` bound to current user) protects the 32-byte `hw_secret` at rest.
- **Recommended Clean Design on Windows 10/11:**
  1. Generate random 32-byte `hello_key_material` (`Zeroizing`) during enrollment while vault is unlocked.
  2. Protect `hello_key_material` using **Windows Key Credential Manager / TPM-backed CNG key (`NCRYPT_UI_POLICY` requiring Windows Hello verification before signing/decrypting)** — NOT plain silent DPAPI (plain DPAPI without CNG consent UI would let any process running as the same Windows user call `CryptUnprotectData` without prompting Windows Hello!).
  3. **Security Rule:** Must enforce interactive Windows Hello consent (`Windows::Security::Credentials::KeyCredentialManager` OR `NCrypt` + `CryptProtectData` ONLY gated after verified Windows `UserConsentVerifier`? Better: use `KeyCredentialManager::RequestCreateAsync` / `RequestSignAsync` with deterministic challenge -> signature HKDF-SHA3-256 derives `hw_kek` inside **TPM hardware** so raw key never leaves TPM!).

### 3.2 Path B: FIDO2 Security Key (`YubiKey` / `CTAP2 hmac-secret`)
- Uses Windows native **`webauthn.dll` (`WebAuthNAuthenticatorMakeCredential` & `WebAuthNAuthenticatorGetAssertion`)** built into Windows 10 1903+ / Windows 11 (Zero UAC admin prompt needed — unlike raw USB HID on Windows which blocks non-admin HID access!).
  - Look how huge that Windows insight is: raw `hidapi` / `ctap2` fails without Administrator rights on Windows! Native Win32 `webauthn.dll` works cleanly for standard desktop users AND talks directly to USB/NFC/Bluetooth FIDO2 tokens!
- Enable the `hmac-secret` extension with a random 32-byte `salt`:
  - Authenticator computes `HMAC(cred_secret, salt)` inside the hardware token -> returns deterministic 32-byte `output1` ONLY after user touches the physical YubiKey!
  - Derive `hw_kek = hkdf_sha3_256(output1, pepper, b"nullkey/hw/fido2/v1")` -> unwrap `UnlockedSecretsBundle`!

---

## 4. Safeguards & Fallback Rules
1. **Master Password Verification Required to Enroll/Remove:** Adding or deleting a hardware slot requires typing the real Master Password (`verify_master_password`).
2. **Master Password Rotation Immunity:** Rotating Master Password updates `vault_keys` (KEK), while `vault_dek`, `kem_keypair`, and `signing_keypair` stay unchanged — so existing Hardware Slots remain valid! (Wait: check `rotate_master_password` in `auth.rs`! Does `rotate_master_password` keep `vault_dek` or re-generate `vault_dek`? Verify before implementing: in Two-Tier KEK it re-wraps the SAME `vault_dek`, so hardware slots survive seamlessly — still add an automated test asserting Hardware Unlock works after Master Password rotation!).
3. **2FA / Lockout Consistency:** If TOTP 2FA is enabled, Hardware Unlock counts cleanly as Factor 1 (Knowledge/Possession) OR satisfies both only if configured ("Allow Hardware Key to bypass TOTP step"). Rate-limit failed/cancelled hardware unlock attempts via `AuthAttemptTracker`.
4. **Duress Mode Guard (Doc 18):** Hardware Unlock always opens the real vault; never show/leak hardware slot status when in Duress Mode.

---

## 5. Verification Checklist
- Verify `windows-rs` / `windows-sys` Win32 WebAuthn & KeyCredential bindings compile cleanly without CMake.
- Mock `HardwareKeyProvider` trait in unit tests to verify wrap/unwrap roundtrip, wrong-secret rejection, slot revocation, and survival across `rotate_master_password`.
- Hardware-in-the-loop manual test on Windows 11 with a physical FIDO2 key + Windows Hello PIN.
