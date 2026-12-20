#![no_main]
use apm_crypto::envelope::{decrypt_pq_file, open_pq_envelope};
use apm_crypto::pqc::{HybridKemKeypair, HybridSigningKeypair};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static KEYS: LazyLock<(HybridKemKeypair, HybridSigningKeypair)> =
    LazyLock::new(|| (HybridKemKeypair::generate(), HybridSigningKeypair::generate()));

fuzz_target!(|data: &[u8]| {
    let _ = open_pq_envelope(data, b"fuzz-aad", &KEYS.0, KEYS.1.verifying_key());
    let _ = decrypt_pq_file(data, "fuzz-password");
});
