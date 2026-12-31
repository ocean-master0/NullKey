use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::{Hkdf, SimpleHkdf};
use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::memlock::random_bytes;

/// Default V2 Argon2id memory cost in KiB (64 MiB — Desktop default).
pub const ARGON2_M_COST_KIB: u32 = 65_536;
/// Default V2 Argon2id time cost (iterations).
pub const ARGON2_T_COST: u32 = 4;
/// Default V2 Argon2id parallelism lanes.
pub const ARGON2_P_COST: u32 = 4;

/// Pinned mobile-created vault Argon2id defaults (32 MiB — iOS AutoFill extension Jetsam safe!).
pub const ARGON2_MOBILE_M_COST_KIB: u32 = 32_768;
pub const ARGON2_MOBILE_T_COST: u32 = 5;
pub const ARGON2_MOBILE_P_COST: u32 = 2;
pub const ARGON2_MOBILE_WARN_M_COST_KIB: u32 = 65_536;
pub const ARGON2_MOBILE_MAX_M_COST_KIB: u32 = 262_144;

/// Hard security & DoS bounds for untrusted deserialized Argon2id parameters (`BUG-007`).
pub const ARGON2_MIN_M_COST_KIB: u32 = 8 * 1024;
pub const ARGON2_MAX_M_COST_KIB: u32 = 512 * 1024;
pub const ARGON2_MIN_T_COST: u32 = 1;
pub const ARGON2_MAX_T_COST: u32 = 32;
pub const ARGON2_MIN_P_COST: u32 = 1;
pub const ARGON2_MAX_P_COST: u32 = 16;

/// Reject out-of-range Argon2id parameters before allocating KDF memory (`BUG-007`).
pub fn validate_argon2_bounds(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<()> {
    if !(ARGON2_MIN_M_COST_KIB..=ARGON2_MAX_M_COST_KIB).contains(&m_cost_kib) {
        return Err(CryptoError::Kdf(format!(
            "argon2 m_cost_kib out of safe bounds ({ARGON2_MIN_M_COST_KIB}..={ARGON2_MAX_M_COST_KIB}): {m_cost_kib}"
        )));
    }
    if !(ARGON2_MIN_T_COST..=ARGON2_MAX_T_COST).contains(&t_cost) {
        return Err(CryptoError::Kdf(format!(
            "argon2 t_cost out of safe bounds ({ARGON2_MIN_T_COST}..={ARGON2_MAX_T_COST}): {t_cost}"
        )));
    }
    if !(ARGON2_MIN_P_COST..=ARGON2_MAX_P_COST).contains(&p_cost) {
        return Err(CryptoError::Kdf(format!(
            "argon2 p_cost out of safe bounds ({ARGON2_MIN_P_COST}..={ARGON2_MAX_P_COST}): {p_cost}"
        )));
    }
    Ok(())
}

type HmacSha3_256 = SimpleHmac<Sha3_256>;
type HmacSha256 = Hmac<Sha256>;

/// Argon2id parameters persisted in `vault_keys.kdf_params_json`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Argon2ParamsConfig {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

impl Argon2ParamsConfig {
    /// Create a fresh config with a random 32-byte salt and hardened Desktop defaults.
    pub fn new_random() -> Result<Self> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let salt = random_bytes::<32>()?;
        Ok(Self {
            m_cost_kib: ARGON2_M_COST_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
            salt_b64: STANDARD.encode(salt),
        })
    }

    /// Create a fresh config with mobile-tuned defaults (`32 MiB, t=5, p=2`) for iOS/Android safety.
    pub fn new_mobile_random() -> Result<Self> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let salt = random_bytes::<32>()?;
        Ok(Self {
            m_cost_kib: ARGON2_MOBILE_M_COST_KIB,
            t_cost: ARGON2_MOBILE_T_COST,
            p_cost: ARGON2_MOBILE_P_COST,
            salt_b64: STANDARD.encode(salt),
        })
    }

    pub fn decoded_salt(&self) -> Result<Vec<u8>> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        STANDARD
            .decode(&self.salt_b64)
            .map_err(|e| CryptoError::InvalidFormat(format!("invalid kdf salt base64: {e}")))
    }
}

/// Derive a 32-byte Master KEK from password + salt + pepper using Argon2id + HMAC-SHA3-256.
pub fn derive_master_kek(
    password: &str,
    salt: &[u8],
    pepper: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    if password.is_empty() {
        return Err(CryptoError::Kdf("master password cannot be empty".into()));
    }
    if pepper.is_empty() {
        return Err(CryptoError::Kdf("pepper key cannot be empty".into()));
    }
    if salt.len() < 8 {
        return Err(CryptoError::Kdf("salt must be at least 8 bytes".into()));
    }
    validate_argon2_bounds(m_cost_kib, t_cost, p_cost)?;

    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| CryptoError::Kdf(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, raw_key.as_mut())
        .map_err(|e| CryptoError::Kdf(format!("argon2id derivation failed: {e}")))?;

    // Bind local pepper key via HMAC-SHA3-256 so DB theft alone cannot offline-crack KEK.
    let mut mac = <HmacSha3_256 as KeyInit>::new_from_slice(pepper)
        .map_err(|e| CryptoError::Kdf(format!("invalid pepper key: {e}")))?;
    mac.update(raw_key.as_ref());
    let tag = mac.finalize().into_bytes();

    let mut kek = Zeroizing::new([0u8; 32]);
    kek.copy_from_slice(&tag);
    Ok(kek)
}

/// Hash a master password into an Argon2id PHC string (`$argon2id$v=19$...`).
pub fn hash_master_password_argon2id(password: &str) -> Result<String> {
    if password.is_empty() {
        return Err(CryptoError::Kdf("master password cannot be empty".into()));
    }
    let salt = random_bytes::<16>()?;
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
        .map_err(|e| CryptoError::Kdf(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    argon2
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| CryptoError::Kdf(format!("argon2id hash failed: {e}")))
}

/// Verify a password against an Argon2 PHC string (`$argon2id$...`, `$argon2i$...`, `$argon2d$...`)
/// after enforcing safe memory/time/parallelism bounds (`BUG-014`).
pub fn verify_argon2_phc(password: &str, phc_str: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_str) else {
        return false;
    };
    let alg = parsed.algorithm.as_str();
    if !matches!(alg, "argon2id" | "argon2i" | "argon2d") {
        return false;
    }
    let Some(m) = parsed.params.get_decimal("m") else {
        return false;
    };
    let Some(t) = parsed.params.get_decimal("t") else {
        return false;
    };
    let Some(p) = parsed.params.get_decimal("p") else {
        return false;
    };
    if validate_argon2_bounds(m, t, p).is_err() {
        return false;
    }
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Derive a 32-byte subkey using HKDF-SHA3-256.
pub fn hkdf_sha3_256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = SimpleHkdf::<Sha3_256>::new(salt, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|e| CryptoError::Kdf(format!("hkdf-sha3-256 expand failed: {e}")))?;
    Ok(out)
}

/// Derive V1-compatible 32-byte key via PBKDF2-HMAC-SHA256 and optional HKDF-SHA256-Expand.
pub fn derive_v1_pbkdf2_key(
    password: &str,
    salt: &[u8],
    iterations: u32,
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if iterations == 0 {
        return Err(CryptoError::Kdf("pbkdf2 iterations must be >= 1".into()));
    }
    let mut master_key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, master_key.as_mut());
    if context == b"vault" {
        return Ok(master_key);
    }
    expand_v1_hkdf_sha256(master_key.as_ref(), context)
}

/// Python `HKDFExpand(SHA256, length=32, info=...)` exact equivalent (no extract step).
pub fn expand_v1_hkdf_sha256(prk: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::from_prk(prk)
        .map_err(|e| CryptoError::Kdf(format!("hkdf-sha256 from_prk failed: {e}")))?;
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|e| CryptoError::Kdf(format!("hkdf-sha256 expand failed: {e}")))?;
    Ok(out)
}

/// Python `apply_pepper(password_hash, pepper_key)` exact equivalent (`HMAC-SHA256`).
pub fn apply_pepper_v1(password_hash: &[u8], pepper_key: &[u8]) -> Result<[u8; 32]> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(pepper_key)
        .map_err(|e| CryptoError::Kdf(format!("invalid pepper key: {e}")))?;
    mac.update(password_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// Compute a 32-byte `SHA3-256` digest.
pub fn sha3_256_digest(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha3_256::digest(data));
    out
}

/// Compute a 32-byte `HMAC-SHA3-256` authentication tag.
pub fn hmac_sha3_256(key: &[u8], msg: &[u8]) -> Result<[u8; 32]> {
    let mut mac = <HmacSha3_256 as KeyInit>::new_from_slice(key)
        .map_err(|e| CryptoError::Kdf(format!("invalid hmac key: {e}")))?;
    mac.update(msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// Compute a 32-byte `HMAC-SHA256` tag (for legacy Gateway v2.0 packet support).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32]> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key)
        .map_err(|e| CryptoError::Kdf(format!("invalid hmac key: {e}")))?;
    mac.update(msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// Constant-time equality comparison for digests, MACs, and tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
