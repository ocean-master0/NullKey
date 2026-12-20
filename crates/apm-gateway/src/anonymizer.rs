use std::sync::LazyLock;

use regex::Regex;

struct CompiledRule {
    regex: Regex,
    replacement: &'static str,
}

static PRE_CARD_RULES: LazyLock<Vec<CompiledRule>> = LazyLock::new(|| {
    let raw: &[(&str, &str)] = &[
        (
            r"(?s)-----BEGIN[ A-Z]*PRIVATE KEY-----.*?-----END[ A-Z]*PRIVATE KEY-----",
            "[REDACTED_PRIVATE_KEY]",
        ),
        (
            r"(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            "[REDACTED_CERTIFICATE]",
        ),
        (
            r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",
            "[REDACTED_JWT]",
        ),
        (
            r"https://discord(?:app)?\.com/api/webhooks/\d+/[a-zA-Z0-9_-]+",
            "[REDACTED_WEBHOOK]",
        ),
        (
            r"(?i)xox[baprs]-[a-zA-Z0-9-]{10,}",
            "[REDACTED_SLACK_TOKEN]",
        ),
        (r"(?i)AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]"),
        (
            r"(?i)\b(?:sk|pk|nvapi|ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9_-]{16,}",
            "[REDACTED_API_KEY]",
        ),
        (
            r"(?i)\b(?:api[_-]?key|access[_-]?key|secret[_-]?key)\s*[=:]\s*[^\s,;)]+",
            "[REDACTED_CREDENTIAL]",
        ),
        (
            r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
            "[REDACTED_CRYPTO_ADDRESS]",
        ),
        (r"\b0x[a-fA-F0-9]{40}\b", "[REDACTED_CRYPTO_ADDRESS]"),
        // Scrub embedded URL credentials BEFORE email matching so user:pass@host isn't half-masked (`BUG-078`).
        (r"https?://[^:/\s]+:[^@/\s]+@", "[REDACTED_CREDENTIALS]@"),
        (
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "[REDACTED_EMAIL]",
        ),
        (r#"https?://[^\s,;)"']+"#, "[REDACTED_URL]"),
        (
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
            "[REDACTED_IP]",
        ),
        (
            r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
            "[REDACTED_IP]",
        ),
    ];

    raw.iter()
        .map(|(pat, rep)| CompiledRule {
            regex: Regex::new(pat).expect("valid anonymizer regex"),
            replacement: rep,
        })
        .collect()
});

static CREDIT_CARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:\d[-\s]?){12,18}\d\b").expect("valid credit card regex")
});

static POST_CARD_RULES: LazyLock<Vec<CompiledRule>> = LazyLock::new(|| {
    let raw: &[(&str, &str)] = &[
        (r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),
        (r"\b\d{4}\s?\d{4}\s?\d{4}\b", "[REDACTED_AADHAAR]"),
        (
            r"(?:\+\d{1,3}[-.\s]?|\b\d{1,3}[-.\s]?)\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b",
            "[REDACTED_PHONE]",
        ),
    ];

    raw.iter()
        .map(|(pat, rep)| CompiledRule {
            regex: Regex::new(pat).expect("valid anonymizer regex"),
            replacement: rep,
        })
        .collect()
});

/// Luhn checksum validation to distinguish real payment cards from arbitrary digit groups.
pub fn luhn_valid(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, d) in digits.iter().rev().enumerate() {
        let mut v = *d;
        if idx % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

/// Redact all 19 PII / credential / secret classes before forwarding prompts upstream.
pub fn anonymize_message(message: &str) -> String {
    if message.is_empty() {
        return String::new();
    }

    let mut result = message.to_string();
    for rule in PRE_CARD_RULES.iter() {
        result = rule
            .regex
            .replace_all(&result, rule.replacement)
            .into_owned();
    }

    let mut final_out = String::with_capacity(result.len());
    let mut cursor = 0usize;
    for m in CREDIT_CARD_RE.find_iter(&result) {
        if m.start() > cursor {
            final_out.push_str(&apply_post_card_rules(&result[cursor..m.start()]));
        }
        let candidate = m.as_str();
        if luhn_valid(candidate) {
            final_out.push_str("[REDACTED_CREDIT_CARD]");
        } else {
            final_out.push_str(candidate);
        }
        cursor = m.end();
    }
    if cursor < result.len() {
        final_out.push_str(&apply_post_card_rules(&result[cursor..]));
    }
    final_out
}

fn apply_post_card_rules(slice: &str) -> String {
    let mut s = slice.to_string();
    for rule in POST_CARD_RULES.iter() {
        s = rule.regex.replace_all(&s, rule.replacement).into_owned();
    }
    s
}
