# 24 — Shamir's Secret Sharing (`M-of-N` Emergency Paper/QR Recovery Kit)

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-crypto`, `apm-services`, `apm-ui`

---

## 1. Purpose & Problem Solved
In a strict zero-knowledge password vault like NullKey, **if the user forgets their Master Password (and has no backup), vault recovery is mathematically impossible**. Keeping a single plaintext recovery key printed on one sheet of paper creates a single point of theft. **Shamir's Secret Sharing (`M-of-N`)** splits a 32-byte recovery key into `N` printed/QR shares (e.g., `5` shares distributed to family/safe/bank/office) such that:
- Any `M` shares (e.g., `3 of 5`) reconstruct the exact recovery key and unlock the vault.
- Any `M - 1` shares (e.g., `2 of 5`) leak **information-theoretically zero bits** about the key!

---

## 2. Cryptographic & Mathematical Design (Pure Rust, Constant-Time GF(256))

### 2.1 Zero-External-Crate GF(256) Implementation (`crates/apm-crypto/src/shamir.rs`)
Shamir Secret Sharing over $\text{GF}(2^8)$ (`AES` irreducible polynomial $x^8 + x^4 + x^3 + x + 1 \equiv \text{0x11B}$) takes ~200 lines of pure audited Rust with **zero extra crates**:
- **Timing Side-Channel Prevention:** Do **NOT** use `exp[]`/`log[]` lookup tables for multiplication over secret bytes! Instead, use pure branchless **Russian Peasant Multiplication (`gf256_mul(a, b)`)** — 8 fixed loop iterations with bitwise masks (`u8`), completely constant-time!
- **Bounds:** `2 <= threshold (M) <= total_shares (N) <= 16` (`x` coordinates `1..=N`, never `0`).
- **Entropy:** Polynomial coefficients $a_1, \dots, a_{M-1}$ for each of the 32 bytes generated fresh via OS CSPRNG (`random_bytes`).

### 2.2 Revocable Recovery Slot (Do NOT Split Raw `vault_dek` Directly!)
**Critical Architectural Rule:** Never split raw `vault_dek` directly! Why? Because if a user loses Share #4 and suspects theft, splitting raw `vault_dek` means you could never revoke the leaked share without re-encrypting the entire SQLite database!
Instead, use a **Revocable Recovery Wrapper**:
1. Generate a fresh 32-byte random **`recovery_secret`** (`Zeroizing<[u8; 32]>`).
2. Store an encrypted recovery slot inside `vault_keys` / `settings` (`recovery_slot_v1`):
   - `recovery_kek = hkdf_sha3_256(recovery_secret, pepper, b"nullkey/recovery_slot/v1")` (or independent of pepper if recovery kit is meant to survive complete PC loss without `pepper.key`! **YES — critical insight!** Keep `recovery_slot_v1` inside `passwords.db` using `salt` stored alongside the slot, **WITHOUT requiring `pepper.key`**, OR embed an encrypted copy of `UnlockedSecretsBundle` wrapped directly by `recovery_kek` inside `passwords.db`!).
   - Wrap `{ vault_dek, kem_sk, sig_sk }` with `recovery_kek` under `XChaCha20-Poly1305` (`aad = format!("recovery:set:{set_id}:v1")`).
   - Also store `set_id` (8-byte random ID) + `expected_commitment = SHA3-256("nk-rec-commit" || recovery_secret)`.
3. Split the 32-byte `recovery_secret` into `N` shares using Shamir (`M-of-N`).
4. **Revocation:** Generating a new Recovery Kit generates a new `set_id` and overwrites `recovery_slot_v1` — instantly rendering all previous printed shares mathematically useless!

---

## 3. Share Serialization & Integrity Verification

### 3.1 Human-Readable & QR Format (`NKSH1`)
Each share `i` (`x = 1..=N`) is encoded cleanly as:
```text
NKSH1:<set_id_hex>:<m>:<n>:<x>:<share_32b_base64>:<crc32_hex>
```
- Notice `crc32_hex` catches manual typing typos (wrong character when typing paper share into the recovery screen) **before** Lagrange interpolation!
- **Printable PDF Recovery Kit (`export.rs` + `lopdf` + `qrcode`):**
  - Renders `N` cleanly separated cut-out sections (1 page per share, or clearly marked cards) containing:
    - Share Index (`Share 2 of 5 — Threshold: Any 3 Required`)
    - Creation timestamp & Vault PQ Fingerprint
    - Scannable QR code (`qrcode` crate already in `apm-services`!) encoding the `NKSH1:...` string
    - Monospace checksum-protected text string for manual fallback
    - Clear warning: *"Keep each share in a separate physical location. Set ID: A49F..."*

---

## 4. Recovery Flow (Locked Vault Screen)
1. On `AuthScreens.tsx`, add link **"Forgot Master Password? Recover with Shamir Shares"**.
2. User enters or pastes `M` distinct shares matching the same `set_id` (live indicator shows `2 of 3 shares valid`, rejecting wrong CRC typos or duplicate share `x` indices cleanly!).
3. Backend calls `shamir::combine(&shares)` -> derives `recovery_kek` -> verifies AEAD unwrap of `recovery_slot_v1` (`UnlockedSecretsBundle`) -> opens vault into mandatory **"Set New Master Password"** step -> runs `rotate_master_password` cleanly!
4. Clear warning after recovery: *"Prompt user to generate a fresh Recovery Kit if any old share was exposed."*

---

## 5. Edge Cases & Verification Checklist
- **Verify Zero-Leakage Property:** Any `M - 1` shares cannot unlock (`combine` intentionally fails arity check; mathematical test checks random byte recovery with `M - 1` fails).
- **Order-Independence:** Any subset of `M` shares (e.g., Shares `{2, 4, 5}` of `3-of-5`) reconstructs the exact identical 32-byte `recovery_secret`.
- **Duplicate Share Rejection:** Providing Share `#2` twice (`x = 2, x = 2`) must return explicit validation error instead of dividing by zero (`x_i - x_j == 0`) in Lagrange interpolation!
- **Revocation Test:** After generating Kit B, attempting recovery using Kit A shares fails cleanly against `recovery_slot_v1`.
