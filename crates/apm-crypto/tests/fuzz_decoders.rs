use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::envelope::{decrypt_pq_file, encrypt_pq_file, open_pq_envelope, seal_pq_envelope};
use apm_crypto::kdf::verify_argon2_phc;
use apm_crypto::legacy::{
    decrypt_v1_field_from_storage, decrypt_v1_file, decrypt_v1_note_content_from_storage,
    decrypt_v1_password_from_storage, verify_v1_master_password,
};
use apm_crypto::pqc::{HybridKemKeypair, HybridSigningKeypair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() & 0xFF) as u8).collect()
    }
}

#[test]
fn fuzz_decoders_never_panic_on_malformed_or_mutated_inputs() {
    let mut rng = XorShift64(0xDEAD_BEEF_CAFE_2026);
    let dek = [0x33u8; 32];
    let v1_key = [0x44u8; 32];
    let kem = HybridKemKeypair::generate();
    let sig = HybridSigningKeypair::generate();

    // Seed with real valid ciphertexts so mutations hit inside headers, nonces, tags, & signatures!
    let valid_v3 = encrypt_v3_field_b64("hello", &dek, b"ctx", b"aad").unwrap();
    let valid_pq_env = seal_pq_envelope(b"backup payload", b"aad", kem.public_key(), &sig).unwrap();
    let valid_pq_file = encrypt_pq_file(b"export text", "ExportPass!99").unwrap();

    for i in 0..4_000 {
        let len = (rng.next() % 180) as usize;
        let raw = rng.bytes(len);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let b64 = STANDARD.encode(&raw);

        // Structured mutations on valid blobs
        let mut mut_env = valid_pq_env.clone();
        if !mut_env.is_empty() {
            let idx = (rng.next() as usize) % mut_env.len();
            mut_env[idx] ^= (rng.next() as u8) | 1;
        }
        let mut mut_file = valid_pq_file.clone();
        if !mut_file.is_empty() {
            let idx = (rng.next() as usize) % mut_file.len();
            mut_file[idx] ^= (rng.next() as u8) | 1;
        }
        let mut mut_v3 = valid_v3.as_bytes().to_vec();
        if !mut_v3.is_empty() {
            let idx = (rng.next() as usize) % mut_v3.len();
            mut_v3[idx] = b'A' + ((rng.next() % 26) as u8);
        }
        let mut_v3_str = String::from_utf8_lossy(&mut_v3);

        // Adversarial prefixes covering V1 + V2 parsers
        let tagged_b64_v1 = format!("v1:{}", b64);
        let tagged_v2 = format!("gAAAA{}", b64);

        let _ = decrypt_v3_field_b64(&text, &dek, b"ctx", b"aad");
        let _ = decrypt_v3_field_b64(&b64, &dek, b"ctx", b"aad");
        let _ = decrypt_v3_field_b64(&mut_v3_str, &dek, b"ctx", b"aad");

        assert!(open_pq_envelope(&raw, b"aad", &kem, sig.verifying_key()).is_err());
        assert!(open_pq_envelope(&mut_env, b"aad", &kem, sig.verifying_key()).is_err());

        // Random bytes exercise fast APMPQ1 framing validation; throttle 64 MiB Argon2id full KDF mutations in debug builds
        assert!(decrypt_pq_file(&raw, "ExportPass!99").is_err());
        if i % 400 == 0 {
            assert!(decrypt_pq_file(&mut_file, "ExportPass!99").is_err());
        }

        let _ = decrypt_v1_field_from_storage(&text, &v1_key, b"website");
        let _ = decrypt_v1_field_from_storage(&tagged_b64_v1, &v1_key, b"username");
        let _ = decrypt_v1_field_from_storage(&tagged_v2, &v1_key, b"notes");
        let _ = decrypt_v1_password_from_storage(&text, &v1_key);
        let _ = decrypt_v1_note_content_from_storage(&text, &v1_key);
        let _ = decrypt_v1_file(&raw, "pw", 1000);

        let _ = HybridKemKeypair::from_secret_bytes(&raw);
        let _ = HybridSigningKeypair::from_secret_bytes(&raw);
        let _ = verify_argon2_phc(&text, &text);
        if i % 100 == 0 {
            let _ = verify_v1_master_password("pw", &raw, &raw, 10);
        }
    }
}
