#![no_main]
use apm_gateway::anonymizer::anonymize_message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = anonymize_message(s);
    }
});
