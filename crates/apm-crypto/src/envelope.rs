use zeroize::Zeroizing;

use crate::aead::{xchacha_decrypt, xchacha_encrypt};
use crate::error::{CryptoError, Result};
use crate::kdf::{ARGON2_M_COST_KIB, ARGON2_P_COST, ARGON2_T_COST, derive_master_kek};
use crate::memlock::random_bytes;
use crate::pqc::{
    ED25519_SIG_LEN, HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HybridSignature,
    HybridSigningKeypair, HybridVerifyingKey, MLDSA65_SIG_LEN, MLKEM1024_CT_LEN, X25519_KEY_LEN,
};

/// Version byte for V2 Post-Quantum Sealed Envelope (`0x04`).
pub const PQ_ENVELOPE_VERSION_BYTE: u8 = 0x04;
/// Magic header for PQ-encrypted standalone file exports (`APMPQ1`).
pub const PQ_FILE_MAGIC: &[u8; 6] = b"APMPQ1";

/// Seal an arbitrary payload (e.g. `.pqbak` backup, `.pqvault` archive, `VaultDEK` recovery kit)
/// under recipient `HybridKemPublicKey` (`ML-KEM-1024 + X25519`) and sign with `HybridSigningKeypair`
/// (`ML-DSA-65 + Ed25519`).
pub fn seal_pq_envelope(
    plaintext: &[u8],
    aad: &[u8],
    recipient_pk: &HybridKemPublicKey,
    signer: &HybridSigningKeypair,
) -> Result<Vec<u8>> {
    let (kem_ct, shared_key) = recipient_pk.encapsulate()?;
    let aead_blob = xchacha_encrypt(&shared_key, plaintext, aad)?;

    let body_len = 1 + X25519_KEY_LEN + MLKEM1024_CT_LEN + 8 + aead_blob.len();
    let mut out = Vec::with_capacity(body_len + MLDSA65_SIG_LEN + ED25519_SIG_LEN);
    out.push(PQ_ENVELOPE_VERSION_BYTE);
    out.extend_from_slice(&kem_ct.eph_x25519_pk);
    out.extend_from_slice(&kem_ct.mlkem1024_ct);
    out.extend_from_slice(&(aead_blob.len() as u64).to_le_bytes());
    out.extend_from_slice(&aead_blob);

    // Sign header + AAD + ciphertext so neither metadata nor payload can be tampered with.
    let mut signed_msg = Vec::with_capacity(out.len() + aad.len());
    signed_msg.extend_from_slice(&out);
    signed_msg.extend_from_slice(aad);
    let sig = signer.sign(&signed_msg)?;

    out.extend_from_slice(&sig.mldsa65_sig);
    out.extend_from_slice(&sig.ed25519_sig);
    Ok(out)
}

/// Verify dual signature (`ML-DSA-65 + Ed25519`), decapsulate hybrid KEM, and decrypt payload.
pub fn open_pq_envelope(
    envelope: &[u8],
    aad: &[u8],
    recipient_sk: &HybridKemKeypair,
    expected_signer: &HybridVerifyingKey,
) -> Result<Zeroizing<Vec<u8>>> {
    let sig_total = MLDSA65_SIG_LEN + ED25519_SIG_LEN;
    let header_len = 1 + X25519_KEY_LEN + MLKEM1024_CT_LEN + 8;
    if envelope.len() < header_len + 24 + 16 + sig_total {
        return Err(CryptoError::InvalidFormat("pq envelope truncated".into()));
    }
    if envelope[0] != PQ_ENVELOPE_VERSION_BYTE {
        return Err(CryptoError::InvalidFormat(
            "expected pq envelope version 0x04".into(),
        ));
    }

    let body_end = envelope.len() - sig_total;
    let body = &envelope[..body_end];
    let sig_bytes = &envelope[body_end..];

    let mut signed_msg = Vec::with_capacity(body.len() + aad.len());
    signed_msg.extend_from_slice(body);
    signed_msg.extend_from_slice(aad);

    let sig = HybridSignature {
        mldsa65_sig: sig_bytes[..MLDSA65_SIG_LEN].to_vec(),
        ed25519_sig: sig_bytes[MLDSA65_SIG_LEN..].to_vec(),
    };
    expected_signer.verify(&signed_msg, &sig)?;

    let mut eph_pk = [0u8; X25519_KEY_LEN];
    eph_pk.copy_from_slice(&body[1..1 + X25519_KEY_LEN]);
    let ct_start = 1 + X25519_KEY_LEN;
    let ct_end = ct_start + MLKEM1024_CT_LEN;
    let mlkem1024_ct = body[ct_start..ct_end].to_vec();

    let len_bytes: [u8; 8] = body[ct_end..ct_end + 8]
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("missing payload length".into()))?;
    let aead_len = usize::try_from(u64::from_le_bytes(len_bytes))
        .map_err(|_| CryptoError::InvalidFormat("payload length overflow".into()))?;
    let aead_blob = &body[ct_end + 8..];
    if aead_blob.len() != aead_len {
        return Err(CryptoError::InvalidFormat(
            "pq envelope payload length mismatch".into(),
        ));
    }

    let shared_key = recipient_sk.decapsulate(&HybridKemCiphertext {
        eph_x25519_pk: eph_pk,
        mlkem1024_ct,
    })?;
    xchacha_decrypt(&shared_key, aead_blob, aad)
}

/// Encrypt standalone file export with password using `Argon2id` + `XChaCha20-Poly1305`.
pub fn encrypt_pq_file(content: &[u8], password: &str) -> Result<Vec<u8>> {
    let salt = random_bytes::<32>()?;
    let mut header = Vec::with_capacity(6 + 12 + 32);
    header.extend_from_slice(PQ_FILE_MAGIC);
    header.extend_from_slice(&ARGON2_M_COST_KIB.to_le_bytes());
    header.extend_from_slice(&ARGON2_T_COST.to_le_bytes());
    header.extend_from_slice(&ARGON2_P_COST.to_le_bytes());
    header.extend_from_slice(&salt);

    let key = derive_master_kek(
        password,
        &salt,
        b"apm-pq-file-export-v1",
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    // Bind entire 50-byte header as AAD so cost parameters and salt are authenticated.
    let aead_blob = xchacha_encrypt(&key, content, &header)?;

    let mut out = Vec::with_capacity(header.len() + aead_blob.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&aead_blob);
    Ok(out)
}

/// Decrypt a standalone `APMPQ1` encrypted export file.
pub fn decrypt_pq_file(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < 6 + 12 + 32 + 24 + 16 || &data[..6] != PQ_FILE_MAGIC {
        return Err(CryptoError::InvalidFormat(
            "not an APMPQ1 encrypted file".into(),
        ));
    }
    let m_cost = u32::from_le_bytes(data[6..10].try_into().unwrap());
    let t_cost = u32::from_le_bytes(data[10..14].try_into().unwrap());
    let p_cost = u32::from_le_bytes(data[14..18].try_into().unwrap());
    crate::kdf::validate_argon2_bounds(m_cost, t_cost, p_cost)?;

    let header = &data[..50];
    let salt = &data[18..50];
    let aead_blob = &data[50..];

    let key = derive_master_kek(
        password,
        salt,
        b"apm-pq-file-export-v1",
        m_cost,
        t_cost,
        p_cost,
    )?;
    // Strictly authenticate the full 50-byte header (magic + Argon2 params + salt); `BUG-016`.
    xchacha_decrypt(&key, aead_blob, header)
}
