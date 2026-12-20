#![no_main]
use apm_crypto::legacy::{
    decrypt_v1_field_from_storage, decrypt_v1_file, decrypt_v1_note_content_from_storage,
    decrypt_v1_password_from_storage,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = [0x11u8; 32];
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = decrypt_v1_field_from_storage(s, &key, b"website");
        let _ = decrypt_v1_password_from_storage(s, &key);
        let _ = decrypt_v1_note_content_from_storage(s, &key);
    }
    let _ = decrypt_v1_file(data, "fuzz-pass", 10);
});
