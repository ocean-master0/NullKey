use proptest::prelude::*;

use apm_crypto::UnlockedVaultKeys;
use apm_crypto::aead::{decrypt_v3_field, encrypt_v3_field};
use apm_crypto::blind_index::compute_blind_index;
use apm_crypto::envelope::{decrypt_pq_file, encrypt_pq_file, open_pq_envelope, seal_pq_envelope};
use apm_crypto::kdf::{
    Argon2ParamsConfig, derive_master_kek, hash_master_password_argon2id, validate_argon2_bounds,
    verify_argon2_phc,
};
use apm_crypto::legacy::{V1FieldValue, decrypt_v1_note_content_from_storage};
use apm_crypto::memlock::{lock_slice, unlock_slice};
use apm_crypto::pqc::{HybridKemKeypair, HybridSigningKeypair};

#[test]
fn two_tier_vault_keyring_roundtrip_and_password_rotation() {
    let pepper = [0x5Au8; 32];
    let (keys, sealed) =
        UnlockedVaultKeys::generate_new("Strong!Master#Pass2026", &pepper).unwrap();
    let orig_fp = keys.pq_fingerprint();
    let orig_dek = *keys.vault_dek;

    // Unseal with right credentials
    let reopened =
        UnlockedVaultKeys::unseal_with_password("Strong!Master#Pass2026", &pepper, &sealed)
            .unwrap();
    assert_eq!(*reopened.vault_dek, orig_dek);
    assert_eq!(reopened.pq_fingerprint(), orig_fp);

    // Wrong password or wrong pepper must fail closed
    assert!(UnlockedVaultKeys::unseal_with_password("WrongPass", &pepper, &sealed).is_err());
    let wrong_pepper = [0x11u8; 32];
    assert!(
        UnlockedVaultKeys::unseal_with_password("Strong!Master#Pass2026", &wrong_pepper, &sealed)
            .is_err()
    );

    // Master password rotation re-wraps DEK + PQ keys without changing DEK or PQ fingerprint
    let new_params = Argon2ParamsConfig::new_random().unwrap();
    let new_salt = new_params.decoded_salt().unwrap();
    let new_kek = derive_master_kek(
        "Rotated!Master#Pass99",
        &new_salt,
        &pepper,
        new_params.m_cost_kib,
        new_params.t_cost,
        new_params.p_cost,
    )
    .unwrap();
    let rotated_sealed = reopened.seal_with_kek(&new_kek, &new_params).unwrap();

    let after_rotation =
        UnlockedVaultKeys::unseal_with_password("Rotated!Master#Pass99", &pepper, &rotated_sealed)
            .unwrap();
    assert_eq!(*after_rotation.vault_dek, orig_dek);
    assert_eq!(after_rotation.pq_fingerprint(), orig_fp);
}

#[test]
fn hybrid_pqc_envelope_roundtrip_and_tamper_resistance() {
    let kem = HybridKemKeypair::generate();
    let signer = HybridSigningKeypair::generate();
    let other_signer = HybridSigningKeypair::generate();

    let payload = b"SQLite-Snapshot-Bytes-And-Secrets";
    let aad = b"vault_backup.pqbak";

    let mut env = seal_pq_envelope(payload, aad, kem.public_key(), &signer).unwrap();
    let opened = open_pq_envelope(&env, aad, &kem, signer.verifying_key()).unwrap();
    assert_eq!(&*opened, payload);

    // Wrong AAD fails
    assert!(open_pq_envelope(&env, b"wrong-aad", &kem, signer.verifying_key()).is_err());

    // Wrong signer fails
    assert!(open_pq_envelope(&env, aad, &kem, other_signer.verifying_key()).is_err());

    // Flipping 1 byte in signature fails
    let last = env.len() - 1;
    env[last] ^= 0xFF;
    assert!(open_pq_envelope(&env, aad, &kem, signer.verifying_key()).is_err());
    env[last] ^= 0xFF;

    // Flipping 1 byte inside ML-KEM ciphertext fails signature/decryption
    env[40] ^= 0x01;
    assert!(open_pq_envelope(&env, aad, &kem, signer.verifying_key()).is_err());
}

#[test]
fn v3_field_aead_and_blind_index_domain_separation() {
    let dek = [0x42u8; 32];
    let aad = b"passwords:website:3";
    let mut ct = encrypt_v3_field("github.com", &dek, b"website", aad).unwrap();
    let pt = decrypt_v3_field(&ct, &dek, b"website", aad).unwrap();
    assert_eq!(&*pt, "github.com");

    // Context & AAD isolation
    assert!(decrypt_v3_field(&ct, &dek, b"username", aad).is_err());
    assert!(decrypt_v3_field(&ct, &dek, b"website", b"other-aad").is_err());

    // Single-bit tamper fails closed
    ct[10] ^= 0x80;
    assert!(decrypt_v3_field(&ct, &dek, b"website", aad).is_err());

    // Blind index normalization + domain separation
    let idx1 = compute_blind_index(&dek, b"website", "  GitHub.COM ").unwrap();
    let idx2 = compute_blind_index(&dek, b"website", "github.com").unwrap();
    let idx_other_ctx = compute_blind_index(&dek, b"note-title", "github.com").unwrap();
    assert_eq!(idx1, idx2);
    assert_eq!(idx1.len(), 64);
    assert_ne!(idx1, idx_other_ctx);
}

#[test]
fn pq_file_export_and_argon2_phc_roundtrip() {
    let content = b"Website: GitHub\nPassword: Xk9!mP4$vR7&wQ2*\n";
    let mut enc = encrypt_pq_file(content, "ExportSecret!99").unwrap();
    let dec = decrypt_pq_file(&enc, "ExportSecret!99").unwrap();
    assert_eq!(&*dec, content);
    assert!(decrypt_pq_file(&enc, "WrongExportPass").is_err());

    enc[60] ^= 0x55;
    assert!(decrypt_pq_file(&enc, "ExportSecret!99").is_err());

    let phc = hash_master_password_argon2id("MasterPass#2026").unwrap();
    assert!(phc.starts_with("$argon2id$"));
    assert!(verify_argon2_phc("MasterPass#2026", &phc));
    assert!(!verify_argon2_phc("WrongPass", &phc));
}

#[test]
fn memlock_smoke_and_hybrid_key_serialization() {
    let buf = [0x99u8; 64];
    let locked = lock_slice(&buf);
    if locked {
        assert!(unlock_slice(&buf));
    }

    let kem = HybridKemKeypair::generate();
    let kem_bytes = kem.to_secret_bytes().unwrap();
    let kem2 = HybridKemKeypair::from_secret_bytes(&kem_bytes).unwrap();
    assert_eq!(kem.public_key(), kem2.public_key());

    let sig = HybridSigningKeypair::generate();
    let sig_bytes = sig.to_secret_bytes();
    let sig2 = HybridSigningKeypair::from_secret_bytes(&sig_bytes).unwrap();
    assert_eq!(sig.verifying_key(), sig2.verifying_key());
}

proptest! {
    #[test]
    fn v3_field_roundtrip_arbitrary_utf8(s in "\\PC{0,512}") {
        let dek = [0x77u8; 32];
        let ct = encrypt_v3_field(&s, &dek, b"notes", b"passwords:notes:3").unwrap();
        let pt = decrypt_v3_field(&ct, &dek, b"notes", b"passwords:notes:3").unwrap();
        prop_assert_eq!(&*pt, &s);
    }
}

#[test]
fn argon2_bounds_and_pq_file_header_aad_reject_tampering_and_dos() {
    assert!(validate_argon2_bounds(u32::MAX, 3, 1).is_err());
    assert!(validate_argon2_bounds(65_536, u32::MAX, 1).is_err());
    assert!(validate_argon2_bounds(65_536, 3, u32::MAX).is_err());
    assert!(validate_argon2_bounds(65_536, 3, 1).is_ok());

    let pepper = [0x33u8; 32];
    let (_keys, mut sealed) =
        UnlockedVaultKeys::generate_new("Strong!Pass#2026", &pepper).unwrap();
    let mut kdf: Argon2ParamsConfig = serde_json::from_str(&sealed.kdf_params_json).unwrap();
    kdf.m_cost_kib = u32::MAX;
    sealed.kdf_params_json = serde_json::to_string(&kdf).unwrap();
    assert!(UnlockedVaultKeys::unseal_with_password("Strong!Pass#2026", &pepper, &sealed).is_err());

    let mut pq = encrypt_pq_file(b"secret-payload", "Strong!Pass#2026").unwrap();
    // Corrupt m_cost_kib in header bytes 6..10 to u32::MAX (`BUG-027`).
    pq[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
    let err = decrypt_pq_file(&pq, "Strong!Pass#2026").unwrap_err();
    assert!(matches!(err, apm_crypto::CryptoError::Kdf(_)));
}

#[test]
fn v1_legacy_decoder_handles_short_and_malformed_fernet_without_oob_panic() {
    let key = [0x22u8; 32];
    // "Zw==" decodes to b"g" (1 byte): must return WasPlaintext("Zw==") without confusing it with Fernet
    let short_val = decrypt_v1_note_content_from_storage("Zw==", &key).unwrap();
    assert!(matches!(short_val, V1FieldValue::WasPlaintext(s) if s == "Zw=="));

    // Unpadded "Z0FBQUFB..." outer base64 whose inner bytes start with "gAAAA" must decode outer base64 and fail Fernet auth
    assert!(
        decrypt_v1_note_content_from_storage(
            "Z0FBQUFBaW52YWxpZGZlcm5ldHRva2VuMDEyMzQ1Njc4OQo",
            &key
        )
        .is_err()
    );
}

#[test]
fn nkfile_chunk_roundtrip_header_bounds_and_aad_tamper_resistance() {
    use apm_crypto::file_cipher::{
        DEFAULT_FILE_CHUNK_SIZE, decode_nkfile_header, derive_vault_file_key,
        encode_nkfile_header, open_file_chunk, seal_file_chunk,
    };

    let dek = [0x44u8; 32];
    let file_id = "file-id-01";
    let subkey = derive_vault_file_key(&dek, file_id).unwrap();

    let hdr = encode_nkfile_header(DEFAULT_FILE_CHUNK_SIZE as u32);
    let parsed_chunk_size = decode_nkfile_header(&hdr).unwrap();
    assert_eq!(parsed_chunk_size, DEFAULT_FILE_CHUNK_SIZE);

    let pt = b"confidential binary attachment";
    let framed = seal_file_chunk(&subkey, file_id, 0, true, pt).unwrap();
    let nonce: [u8; 24] = framed[..24].try_into().unwrap();
    let ct_len = u32::from_le_bytes(framed[24..28].try_into().unwrap()) as usize;
    let ct = &framed[28..28 + ct_len];
    let dec = open_file_chunk(&subkey, file_id, 0, true, &nonce, ct).unwrap();
    assert_eq!(dec.as_slice(), pt);

    // Wrong chunk index or final flag must fail AEAD authentication.
    assert!(open_file_chunk(&subkey, file_id, 1, true, &nonce, ct).is_err());
    assert!(open_file_chunk(&subkey, file_id, 0, false, &nonce, ct).is_err());

    // Zero chunk size in encoded header must be rejected by decoder.
    let mut bad_hdr = hdr;
    bad_hdr[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert!(decode_nkfile_header(&bad_hdr).is_err());
}
