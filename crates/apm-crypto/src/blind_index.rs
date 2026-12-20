use zeroize::Zeroizing;

use crate::error::Result;
use crate::kdf::hkdf_sha3_256;

/// Derive a 32-byte BLAKE3 keyed-hash key for deterministic uniqueness lookups.
pub fn derive_blind_index_key(vault_dek: &[u8; 32], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(19 + context.len());
    info.extend_from_slice(b"apm/v3/blind-index/");
    info.extend_from_slice(context);
    hkdf_sha3_256(vault_dek, None, &info)
}

/// Compute a 64-char hex keyed BLAKE3 blind index over normalized (`trim().to_lowercase()`) input.
pub fn compute_blind_index(vault_dek: &[u8; 32], context: &[u8], value: &str) -> Result<String> {
    let key = derive_blind_index_key(vault_dek, context)?;
    let normalized = value.trim().to_lowercase();
    let hash = blake3::keyed_hash(&key, normalized.as_bytes());
    Ok(hash.to_hex().to_string())
}
