# 08 — Computation & Logic Engine Spec

## Core Algorithms & Formulas

### 1. Post-Quantum Hybrid KDF & Two-Tier Key Hierarchy (`apm-crypto`)
```text
derive_master_kek(password, salt_32b, pepper_32b):
  argon2_raw = Argon2id(m=65536 KiB, t=4, p=4, out=32B).hash(password, salt_32b)
  kek = HMAC-SHA3-256(key=pepper_32b, msg=argon2_raw)
  return Zeroizing(kek)

hybrid_kem_encapsulate(mlkem1024_pk, x25519_pk):
  (mlkem_ct, ss_pq) = MLKEM1024::encaps(mlkem1024_pk, OsRng)
  (eph_sk, eph_pk)  = X25519::ephemeral(OsRng)
  ss_cl             = eph_sk.diffie_hellman(x25519_pk)
  ikm               = ss_pq || ss_cl || mlkem_ct || eph_pk
  shared_secret     = HKDF-SHA3-256(ikm, info="apm-hybrid-kem-v3", len=32)
  return (eph_pk, mlkem_ct, Zeroizing(shared_secret))
```

### 2. Field Encryption (`0x03`) & Blind Index
```text
field_key = HKDF-SHA3-256(VaultDEK, info="apm/v3/field/" || context, len=32)
nonce     = OsRng.fill(24B)
aad       = context || table_name || crypto_version_le32
blob      = 0x03 || nonce || XChaCha20Poly1305(field_key, nonce, plaintext, aad)

blind_key = HKDF-SHA3-256(VaultDEK, info="apm/v3/blind-index/" || context, len=32)
blind_idx = hex(BLAKE3_keyed(blind_key, normalize_lowercase_trim(value)))
```

### 3. Password Strength Scorer (`0–100`, V1-Exact Parity)
- **Length (0–40):** `>=16: 40`, `>=12: 35`, `>=10: 20`, `>=8: 10`, `<8: max(0, len-4)*2`.
- **Variety (0–40):** For each of `[lower, upper, digit, special]`, if `count > 0` add `5 + min(count, 5)`.
- **Diversity (0–15):** `floor((unique_chars / len) * 15)`.
- **Penalties:**
  - Sequential ASCII 3-char runs (`abc`, `123`): `-5` each (capped `-15`).
  - Keyboard walks (`qwertyuiop`, `asdfghjkl`, `zxcvbnm`, forward & reverse): `-5` per 3-char match (capped `-20`).
  - Adjacent repeats (`aa`): `-3` each (capped `-10`).
  - 20 common dictionary terms (`len >= 5` substring match): `-25`.
- **Hard Caps:** `len < 8 -> min(score, 20)`; `len < 10 -> min(score, 25)`; `len < 12 -> min(score, 55)`. Clamp `0..=100`.

### 4. Offline Vault Health Scorer (`analyze_vault_health`)
- Per entry: empty password → `missing`; `<40` → `weak`; `40..69` → `fair`; `>=70` → `strong`.
- `reused`: group sites sharing identical plaintext password where `sites.len() >= 2`.
- `stale` (V2 enhancement): entries where `password_updated_at` is older than `180` days (informational flag; preserves V1 score formula compatibility).
- `score = clamp(round(mean(non_missing_scores) - (10 if reused else 0) - min(missing.len() * 5, 30)), 0, 100)`.

---

## State Machines

### Vault Session State Machine
```text
[Uninitialized] ──(auth_create_vault)──► [Unlocked]
[Locked] ──(auth_unlock ok, no 2FA)────► [Unlocked]
[Locked] ──(auth_unlock ok, 2FA on)────► [PendingTotp] ──(auth_verify_totp ok)──► [Unlocked]
[PendingTotp] ──(5 fails / cancel)─────► [Locked] (30s throttle)
[Unlocked] ──(Ctrl+L / auto_lock_timer / WM_POWERBROADCAST / logout)──► [Locked] (Zeroize + wipe UI)
```

### Secure Share Lifecycle State Machine
```text
[Created] (30m link TTL, 2m OTP TTL, attempts=0)
   ├──(POST /verify valid OTP)───► [Consumed & Deleted Atomically]
   ├──(5 failed OTP attempts)────► [BruteForceLocked (10m)]
   ├──(OTP TTL > 120s)───────────► [OtpExpired (403)]
   └──(Link TTL > 1800s / stop)──► [Purged]
```

---

## Edge Cases & Handling

1. **Corrupted V1 Password Entry:** If `decrypt_field` / `legacy::decrypt` fails on one row during migration or unlock, mark `crypto_version = 0` (`quarantined`), keep raw ciphertext untouched, and surface **Repair** button in UI instead of crashing vault load.
2. **Clipboard Race Condition:** Store `SHA-256(copied_text)` + monotonic generation ID on copy; 30s timer clears clipboard only if generation ID is latest AND current clipboard hash still equals stored digest.
3. **Concurrent Auto-Sync + User Save:** Use `rusqlite::backup::Backup` inside a non-blocking worker so SQLite WAL readers/writers never deadlock; serialize backup artifact creation via an async `Mutex<()>`.
4. **Garbled / `<think>` AI Responses:** Strip `<think>...</think>` / `<thinking>...</thinking>`, check readability heuristics (fragment ratio, symbol ratio, short-word loop), retry non-streaming once with anti-think system prompt, and return encrypted fallback on provider outage.
