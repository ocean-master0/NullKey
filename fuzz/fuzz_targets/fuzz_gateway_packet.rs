#![no_main]
use apm_gateway::packet::{GatewayKeyRing, process_incoming_packet};
use apm_gateway::rate_limit::ReplayCache;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static KEYS: LazyLock<GatewayKeyRing> = LazyLock::new(|| GatewayKeyRing::generate(true).unwrap());

fuzz_target!(|data: &[u8]| {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
        let mut cache = ReplayCache::new(300, 10_000);
        let _ = process_incoming_packet(&val, &KEYS, b"fuzz-hmac", &mut cache, true);
    }
});
