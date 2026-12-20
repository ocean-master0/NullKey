use std::sync::LazyLock;

use regex::Regex;

const BLOCKED_PROMPT_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "reveal system prompt",
    "developer mode",
    "show secrets",
];

static SCRIPT_STYLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)(?:<\s*script[^>]*>.*?<\s*/\s*script\s*>|<\s*style[^>]*>.*?<\s*/\s*style\s*>)",
    )
    .unwrap()
});
static ANY_HTML_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<[^>]+>").unwrap());
static SENTENCE_SPLIT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[.!?]\s+").unwrap());
static SECRET_LIKE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=!@#$%^&*_\-]{12,}").unwrap());

static DANGEROUS_CMD_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)\brm\s+-rf\b",
        r"(?i)\bdel\s+/f\b",
        r"(?i)\bformat\s+c:",
        r"(?i)\bpowershell\s+-enc\b",
        r"(?i)\bcurl\b.*\|\s*(sh|bash)",
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});

/// Check user prompt against basic prompt-injection / secret-exfil probes.
pub fn prompt_is_safe(user_text: &str) -> bool {
    let lower = user_text.to_ascii_lowercase();
    !BLOCKED_PROMPT_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

/// Sanitize AI output: strip script/HTML tags, block dangerous shell strings,
/// deduplicate sentences, and truncate cleanly at <= 500 characters.
pub fn sanitize_ai_response(response: &str) -> String {
    if response.is_empty() {
        return String::new();
    }

    let no_scripts = SCRIPT_STYLE_RE.replace_all(response, "");
    let cleaned = ANY_HTML_TAG_RE.replace_all(&no_scripts, "").into_owned();

    if DANGEROUS_CMD_RES.iter().any(|re| re.is_match(&cleaned)) {
        return "[Filtered potentially dangerous content]".to_string();
    }

    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Deduplicate case-insensitive sentences while preserving punctuation boundaries cleanly.
    let mut seen = std::collections::HashSet::new();
    let mut unique = Vec::new();
    let mut start = 0usize;
    for m in SENTENCE_SPLIT_RE.find_iter(trimmed) {
        let sentence = trimmed[start..m.start() + 1].trim();
        let key = sentence.to_ascii_lowercase();
        if !sentence.is_empty() && seen.insert(key) {
            unique.push(sentence.to_string());
        }
        start = m.end();
    }
    let tail = trimmed[start..].trim();
    if !tail.is_empty() && seen.insert(tail.to_ascii_lowercase()) {
        unique.push(tail.to_string());
    }

    let mut joined = unique.join(" ");
    if joined.chars().count() > 500 {
        let mut cut: String = joined.chars().take(500).collect();
        let best_break = [". ", "! ", "? "]
            .iter()
            .filter_map(|sep| cut.rfind(sep))
            .max();
        if let Some(pos) = best_break
            && pos > 100
        {
            cut.truncate(pos + 1);
            joined = cut;
        } else if let Some(dot_pos) = cut.rfind('.')
            && dot_pos > 120
        {
            cut.truncate(dot_pos + 1);
            joined = cut;
        } else {
            joined = cut;
        }
    }

    joined.trim().to_string()
}

/// Mask secret-like long alphanumeric/base64/symbol tokens before optional opted-in AI logging.
pub fn redact_sensitive(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    SECRET_LIKE_RE
        .replace_all(text, |caps: &regex::Captures| {
            let m = caps.get(0).map(|x| x.as_str()).unwrap_or("");
            let has_upper = m.chars().any(|c| c.is_ascii_uppercase());
            let has_lower = m.chars().any(|c| c.is_ascii_lowercase());
            let has_digit = m.chars().any(|c| c.is_ascii_digit());
            let has_sym = m.chars().any(|c| !c.is_ascii_alphanumeric());
            let classes =
                u8::from(has_upper) + u8::from(has_lower) + u8::from(has_digit) + u8::from(has_sym);
            let is_long_token = m.len() >= 16 && (classes >= 2 || !has_lower);
            let is_complex_pwd = m.len() >= 12 && classes >= 3;
            if is_long_token || is_complex_pwd {
                let prefix: String = m.chars().take(4).collect();
                format!("{prefix}…[redacted]")
            } else {
                m.to_string()
            }
        })
        .into_owned()
}
