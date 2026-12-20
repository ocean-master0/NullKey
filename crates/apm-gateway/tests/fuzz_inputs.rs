use apm_gateway::anonymizer::anonymize_message;
use apm_gateway::packet::{GatewayKeyRing, process_incoming_packet};
use apm_gateway::rate_limit::ReplayCache;
use serde_json::{Value, json};

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn text(&mut self, len: usize) -> String {
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = 0x20 + ((self.next() % 95) as u8);
            s.push(b as char);
        }
        s
    }
}

#[test]
fn fuzz_gateway_packet_and_anonymizer_never_panic_on_malformed_inputs() {
    let keyring = GatewayKeyRing::generate(false).unwrap();
    let hmac_secret = b"gateway-fuzz-hmac-secret";
    let mut replay = ReplayCache::new(300, 10_000);
    let mut rng = Lcg(0x1234_5678_9ABC_DEF0);

    // Ensure malformed JSON values & random strings across v2.0 / v3.0 never panic
    for i in 0..2_000 {
        let len = (rng.next() % 220) as usize;
        let noise = rng.text(len);
        let pii_mix = format!(
            "User test@example.com token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 card 4111111111111111 {noise}"
        );
        let anonymized = anonymize_message(&pii_mix);
        assert!(!anonymized.contains("test@example.com"));
        assert!(!anonymized.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"));

        let version = match i % 4 {
            0 => "3.0",
            1 => "2.0",
            2 => "9.9",
            _ => &noise,
        };
        let pkt: Value = json!({
            "version": version,
            "device_id": noise,
            "request_id": noise,
            "timestamp": rng.next() as i64,
            "nonce": noise,
            "eph_x25519_pk": noise,
            "mlkem1024_ct": noise,
            "encrypted_payload": noise,
            "payload_hash": noise,
            "signature": noise,
            "encrypted_key": noise,
        });
        assert!(process_incoming_packet(&pkt, &keyring, hmac_secret, &mut replay, false).is_err());
        assert!(process_incoming_packet(&pkt, &keyring, hmac_secret, &mut replay, true).is_err());
    }
}
