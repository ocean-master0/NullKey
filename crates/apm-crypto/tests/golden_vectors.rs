use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;

use apm_crypto::kdf::{apply_pepper_v1, derive_v1_pbkdf2_key};
use apm_crypto::legacy::{
    V1FieldValue, decrypt_v1_field_from_storage, decrypt_v1_file,
    decrypt_v1_note_content_from_storage, decrypt_v1_password_bytes,
    decrypt_v1_password_from_storage, derive_v1_field_key, verify_v1_master_password,
};

#[derive(Deserialize)]
struct GoldenVectors {
    master_password: String,
    salt_hex: String,
    pepper_hex: String,
    pbkdf2_iterations: u32,
    derived_keys: DerivedKeys,
    argon2id_phc_b64: String,
    ciphertexts: Ciphertexts,
}

#[derive(Deserialize)]
struct DerivedKeys {
    master_key_hex: String,
    key_2fa_hex: String,
    pepper_hmac_hex: String,
    field_website_hex: String,
    field_username_hex: String,
    field_notes_hex: String,
    field_note_title_hex: String,
    field_note_content_hex: String,
}

#[derive(Deserialize)]
struct Ciphertexts {
    v1_password_plaintext: String,
    v1_password_b64: String,
    fernet_password_plaintext: String,
    fernet_password_token: String,
    v2_website_plaintext: String,
    v2_website_det_b64: String,
    v2_username_plaintext: String,
    v2_username_rand_b64: String,
    v2_notes_plaintext: String,
    v2_notes_rand_b64: String,
    v2_note_title_plaintext: String,
    v2_note_title_det_b64: String,
    v2_note_content_plaintext: String,
    v2_note_content_rand_b64: String,
    file_password: String,
    file_plaintext: String,
    file_encrypted_b64: String,
    twofa_plaintext: String,
    twofa_encrypted_b64: String,
}

fn load_vectors() -> GoldenVectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("golden")
        .join("python_vectors.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid golden json")
}

#[test]
fn python_v1_kdf_and_field_keys_match_exactly() {
    let v = load_vectors();
    let salt = hex::decode(&v.salt_hex).unwrap();
    let pepper = hex::decode(&v.pepper_hex).unwrap();

    let master_key =
        derive_v1_pbkdf2_key(&v.master_password, &salt, v.pbkdf2_iterations, b"vault").unwrap();
    assert_eq!(hex::encode(*master_key), v.derived_keys.master_key_hex);

    let key_2fa =
        derive_v1_pbkdf2_key(&v.master_password, &salt, v.pbkdf2_iterations, b"2fa").unwrap();
    assert_eq!(hex::encode(*key_2fa), v.derived_keys.key_2fa_hex);

    let pepper_mac = apply_pepper_v1(&*master_key, &pepper).unwrap();
    assert_eq!(hex::encode(pepper_mac), v.derived_keys.pepper_hmac_hex);

    assert_eq!(
        hex::encode(*derive_v1_field_key(&master_key, b"website").unwrap()),
        v.derived_keys.field_website_hex
    );
    assert_eq!(
        hex::encode(*derive_v1_field_key(&master_key, b"username").unwrap()),
        v.derived_keys.field_username_hex
    );
    assert_eq!(
        hex::encode(*derive_v1_field_key(&master_key, b"notes").unwrap()),
        v.derived_keys.field_notes_hex
    );
    assert_eq!(
        hex::encode(*derive_v1_field_key(&master_key, b"note-title").unwrap()),
        v.derived_keys.field_note_title_hex
    );
    assert_eq!(
        hex::encode(*derive_v1_field_key(&master_key, b"note-content").unwrap()),
        v.derived_keys.field_note_content_hex
    );
}

#[test]
fn python_v1_argon2id_and_all_ciphertexts_decrypt_identically() {
    let v = load_vectors();
    let salt = hex::decode(&v.salt_hex).unwrap();
    let master_key =
        derive_v1_pbkdf2_key(&v.master_password, &salt, v.pbkdf2_iterations, b"vault").unwrap();
    let key_2fa =
        derive_v1_pbkdf2_key(&v.master_password, &salt, v.pbkdf2_iterations, b"2fa").unwrap();

    // Argon2id master hash verification
    let hash_bytes = STANDARD.decode(&v.argon2id_phc_b64).unwrap();
    assert!(
        verify_v1_master_password(&v.master_password, &hash_bytes, &salt, v.pbkdf2_iterations)
            .unwrap()
    );
    assert!(
        !verify_v1_master_password("wrong-password", &hash_bytes, &salt, v.pbkdf2_iterations)
            .unwrap()
    );

    // 0x01 AES-256-GCM password
    let p1 = decrypt_v1_password_from_storage(&v.ciphertexts.v1_password_b64, &master_key).unwrap();
    assert_eq!(p1.as_str(), v.ciphertexts.v1_password_plaintext);

    // Legacy Fernet token
    let p2 = decrypt_v1_password_from_storage(&v.ciphertexts.fernet_password_token, &master_key)
        .unwrap();
    assert_eq!(p2.as_str(), v.ciphertexts.fernet_password_plaintext);

    // 0x02 deterministic + randomized fields
    assert_eq!(
        decrypt_v1_field_from_storage(&v.ciphertexts.v2_website_det_b64, &master_key, b"website")
            .unwrap(),
        V1FieldValue::Plaintext(v.ciphertexts.v2_website_plaintext.clone())
    );
    assert_eq!(
        decrypt_v1_field_from_storage(
            &v.ciphertexts.v2_username_rand_b64,
            &master_key,
            b"username"
        )
        .unwrap(),
        V1FieldValue::Plaintext(v.ciphertexts.v2_username_plaintext.clone())
    );
    assert_eq!(
        decrypt_v1_field_from_storage(&v.ciphertexts.v2_notes_rand_b64, &master_key, b"notes")
            .unwrap(),
        V1FieldValue::Plaintext(v.ciphertexts.v2_notes_plaintext.clone())
    );
    assert_eq!(
        decrypt_v1_field_from_storage(
            &v.ciphertexts.v2_note_title_det_b64,
            &master_key,
            b"note-title"
        )
        .unwrap(),
        V1FieldValue::Plaintext(v.ciphertexts.v2_note_title_plaintext.clone())
    );
    assert_eq!(
        decrypt_v1_note_content_from_storage(&v.ciphertexts.v2_note_content_rand_b64, &master_key)
            .unwrap(),
        V1FieldValue::Plaintext(v.ciphertexts.v2_note_content_plaintext.clone())
    );

    // 0x01 encrypted export file
    let file_raw = STANDARD.decode(&v.ciphertexts.file_encrypted_b64).unwrap();
    let file_pt =
        decrypt_v1_file(&file_raw, &v.ciphertexts.file_password, v.pbkdf2_iterations).unwrap();
    assert_eq!(file_pt.as_str(), v.ciphertexts.file_plaintext);

    // 0x01 encrypted 2FA secret
    let twofa_raw = STANDARD.decode(&v.ciphertexts.twofa_encrypted_b64).unwrap();
    let twofa_pt = decrypt_v1_password_bytes(&twofa_raw, &key_2fa).unwrap();
    assert_eq!(twofa_pt.as_str(), v.ciphertexts.twofa_plaintext);

    // Fail-closed on wrong key for 0x02 field
    let wrong_key = [0xAAu8; 32];
    assert!(
        decrypt_v1_field_from_storage(&v.ciphertexts.v2_website_det_b64, &wrong_key, b"website")
            .is_err()
    );
}
