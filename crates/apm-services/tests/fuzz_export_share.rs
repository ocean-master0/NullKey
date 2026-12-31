#![cfg(feature = "desktop-full")]

use apm_services::export::decrypt_exported_bytes;
use wasm_share::decrypt_share_blob;

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() & 0xFF) as u8).collect()
    }
}

#[test]
fn fuzz_export_and_wasm_share_decoders_reject_corrupt_inputs_safely() {
    let mut rng = SplitMix(0xA1B2_C3D4_E5F6_0718);

    for _ in 0..2_500 {
        let len = (rng.next() % 160) as usize;
        let raw = rng.bytes(len);
        let str_blob = String::from_utf8_lossy(&raw);

        assert!(decrypt_exported_bytes(&raw, "ExportPass!99", 100).is_err());
        assert!(decrypt_share_blob(&str_blob, "invalid-key", 1).is_err());

        // Exercise invalid base64 / truncated AES-GCM share blobs
        assert!(decrypt_share_blob("AAAA", "short", 1).is_err());
    }
}
