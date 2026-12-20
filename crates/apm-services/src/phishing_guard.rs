//! Pure-Rust Zero-Network IDN Homograph & Lookalike Phishing URL Detector (`Doc 25`).
//!
//! Runs deterministically offline in < 1 ms using UTS-46 Punycode (`idna`), Unicode script-mixing
//! detection, confusable skeleton canonicalization, Damerau-Levenshtein similarity against saved
//! vault websites and high-target brands, and `@`-authority / raw-IP / HTTP hygiene checks.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::Url;

const HIGH_TARGET_BRANDS: &[&str] = &[
    "google.com",
    "gmail.com",
    "accounts.google.com",
    "paypal.com",
    "github.com",
    "microsoft.com",
    "login.microsoftonline.com",
    "outlook.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "amazon.in",
    "aws.amazon.com",
    "facebook.com",
    "instagram.com",
    "x.com",
    "twitter.com",
    "netflix.com",
    "coinbase.com",
    "binance.com",
    "kraken.com",
    "cloudflare.com",
    "proton.me",
    "protonmail.com",
    "dropbox.com",
    "linkedin.com",
    "reddit.com",
    "discord.com",
    "slack.com",
    "stripe.com",
    "chase.com",
    "bankofamerica.com",
    "hdfcbank.com",
    "icicibank.com",
    "sbi.co.in",
    "zerodha.com",
    "flipkart.com",
    "steampowered.com",
    "epicgames.com",
    "adobe.com",
    "figma.com",
    "notion.so",
    "openai.com",
    "anthropic.com",
    "bitwarden.com",
    "1password.com",
    "yahoo.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskSeverity {
    None,
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishingFinding {
    pub code: String,
    pub severity: RiskSeverity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRiskReport {
    pub normalized_host: String,
    pub punycode_host: String,
    pub is_idn: bool,
    pub overall_severity: RiskSeverity,
    pub findings: Vec<PhishingFinding>,
    pub similar_to: Option<String>,
    pub ai_explanation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ScriptFamily {
    Latin,
    Cyrillic,
    Greek,
    OtherNonAscii,
}

fn classify_char_script(ch: char) -> Option<ScriptFamily> {
    if ch.is_ascii_digit() || ch == '-' || ch == '_' || ch == '.' {
        return None;
    }
    if ch.is_ascii_alphabetic() || matches!(ch as u32, 0x00C0..=0x024F | 0x1E00..=0x1EFF) {
        return Some(ScriptFamily::Latin);
    }
    if matches!(ch as u32, 0x0400..=0x052F) {
        return Some(ScriptFamily::Cyrillic);
    }
    if matches!(ch as u32, 0x0370..=0x03FF | 0x1F00..=0x1FFF) {
        return Some(ScriptFamily::Greek);
    }
    Some(ScriptFamily::OtherNonAscii)
}

fn map_confusable_char(ch: char) -> char {
    match ch {
        // Cyrillic -> Latin visual lookalikes
        'а' | 'А' => 'a',
        'в' | 'В' => 'b',
        'с' | 'С' => 'c',
        'ԁ' | 'Ԁ' => 'd',
        'е' | 'Е' | 'ё' | 'Ё' => 'e',
        'ғ' | 'Ғ' => 'f',
        'ɡ' => 'g',
        'һ' | 'Н' | 'н' => 'h',
        'і' | 'І' | 'ї' | 'Ї' | 'ӏ' => 'i',
        'ј' | 'Ј' => 'j',
        'к' | 'К' | 'қ' => 'k',
        'м' | 'М' => 'm',
        'о' | 'О' | 'ө' => 'o',
        'р' | 'Р' => 'p',
        'ԛ' => 'q',
        'г' => 'r',
        'ѕ' | 'Ѕ' => 's',
        'т' | 'Т' => 't',
        'у' | 'У' => 'y',
        'х' | 'Х' => 'x',
        'ԝ' => 'w',
        // Greek -> Latin visual lookalikes
        'α' | 'Α' => 'a',
        'β' | 'Β' => 'b',
        'ε' | 'Ε' => 'e',
        'ζ' | 'Ζ' => 'z',
        'η' | 'Η' => 'h',
        'ι' | 'Ι' => 'i',
        'κ' | 'Κ' => 'k',
        'μ' | 'Μ' => 'm',
        'ν' => 'v',
        'Ν' => 'n',
        'ο' | 'Ο' | 'σ' => 'o',
        'ρ' | 'Ρ' => 'p',
        'τ' | 'Τ' => 't',
        'υ' | 'Υ' => 'u',
        'χ' | 'Χ' => 'x',
        'ω' => 'w',
        // Common Latin diacritics
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' => 'a',
        'ç' | 'ć' | 'č' => 'c',
        'è' | 'é' | 'ê' | 'ë' | 'ē' => 'e',
        'ì' | 'í' | 'î' | 'ï' | 'ī' | 'ı' => 'i',
        'ñ' | 'ń' => 'n',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' => 'o',
        'ß' | 'ś' | 'š' => 's',
        'ù' | 'ú' | 'û' | 'ü' | 'ū' => 'u',
        'ý' | 'ÿ' => 'y',
        'ž' | 'ź' => 'z',
        other => other.to_ascii_lowercase(),
    }
}

fn confusable_to_ascii(unicode_host: &str) -> String {
    unicode_host.chars().map(map_confusable_char).collect()
}

/// Normalizes common ASCII visual spoofs (`0->o`, `1->l`, `rn->m`, `vv->w`) on a hostname.
fn visual_spoof_skeleton(ascii_host: &str) -> String {
    let basic: String = ascii_host
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            _ => c.to_ascii_lowercase(),
        })
        .collect();
    let replaced = basic.replace("rn", "m").replace("vv", "w");
    let parts: Vec<&str> = replaced.split('.').collect();
    if parts.len() >= 2 {
        let mut rebuilt = Vec::with_capacity(parts.len());
        for (i, p) in parts.iter().enumerate() {
            if i + 2 == parts.len() {
                rebuilt.push(p.replace('-', ""));
            } else {
                rebuilt.push((*p).to_string());
            }
        }
        rebuilt.join(".")
    } else {
        replaced
    }
}

fn core_domain(host: &str) -> String {
    let trimmed = host.trim_matches('.');
    if trimmed.is_empty() {
        return String::new();
    }
    // Use the compiled-in Mozilla Public Suffix List (ICANN + private shared hosting suffixes)
    // so multi-label ccTLDs (e.g. `.co.uk`, `.com.br`) and PaaS hosts (`*.pages.dev`, `*.github.io`)
    // resolve accurately without heuristics drifting.
    if let Some(domain) = psl::domain(trimmed.as_bytes())
        && let Ok(s) = std::str::from_utf8(domain.as_bytes())
        && !s.is_empty()
    {
        return s.to_string();
    }
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return parts.join(".");
    }
    parts[parts.len() - 2..].join(".")
}

fn update_best_match(
    best: &mut Option<(RiskSeverity, String, String)>,
    sev: RiskSeverity,
    target: &str,
    msg: String,
) {
    match best {
        Some((cur_sev, _, _)) if *cur_sev >= sev => {}
        _ => *best = Some((sev, target.to_string(), msg)),
    }
}

fn primary_label(domain: &str) -> &str {
    domain.split('.').next().unwrap_or(domain)
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let n = ac.len();
    let m = bc.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let mut val = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                val = val.min(d[i - 2][j - 2] + cost);
            }
            d[i][j] = val;
        }
    }
    d[n][m]
}

pub fn extract_host_clean(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    if let Ok(u) = Url::parse(&candidate)
        && let Some(h) = u.host_str()
    {
        return Some(h.trim_end_matches('.').to_ascii_lowercase());
    }
    let strip_scheme = trimmed
        .rsplit("://")
        .next()
        .unwrap_or(trimmed)
        .rsplit('@')
        .next()
        .unwrap_or(trimmed);
    let host_only = strip_scheme
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host_only.is_empty()).then_some(host_only)
}

/// Analyzes a website label or login URL offline for homograph, lookalike, and URI spoof tricks.
pub fn analyze_domain_or_url(raw_input: &str, saved_websites: &[String]) -> DomainRiskReport {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return DomainRiskReport {
            normalized_host: String::new(),
            punycode_host: String::new(),
            is_idn: false,
            overall_severity: RiskSeverity::None,
            findings: Vec::new(),
            similar_to: None,
            ai_explanation: None,
        };
    }

    let mut findings = Vec::new();
    let lower_raw = trimmed.to_ascii_lowercase();

    // 1. Check insecure HTTP or userinfo '@' authority confusion before normalizing host
    if lower_raw.starts_with("http://") {
        findings.push(PhishingFinding {
            code: "INSECURE_HTTP".into(),
            severity: RiskSeverity::Warning,
            message: "Uses unencrypted http:// URL; prefer https:// for credential portals.".into(),
        });
    }

    let candidate_url = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let has_at_userinfo = match Url::parse(&candidate_url) {
        Ok(parsed_url) => {
            !parsed_url.username().is_empty()
                || parsed_url.password().is_some()
                || candidate_url.split_once("://").is_some_and(|(_, rest)| {
                    rest.split('/')
                        .next()
                        .is_some_and(|auth| auth.contains('@'))
                })
        }
        Err(_) => trimmed
            .split_once("://")
            .map_or(trimmed, |(_, rest)| rest)
            .split('/')
            .next()
            .is_some_and(|auth| auth.contains('@')),
    };
    if has_at_userinfo {
        let host_label = Url::parse(&candidate_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| "unknown".to_string());
        findings.push(PhishingFinding {
            code: "AT_AUTHORITY_SPOOF".into(),
            severity: RiskSeverity::Critical,
            message: format!(
                "URL embeds '@' userinfo before actual host '{host_label}' — common phishing redirect spoof."
            ),
        });
    }

    let Some(punycode_host) = extract_host_clean(trimmed) else {
        return DomainRiskReport {
            normalized_host: trimmed.to_string(),
            punycode_host: String::new(),
            is_idn: false,
            overall_severity: findings
                .iter()
                .map(|f| f.severity)
                .max()
                .unwrap_or(RiskSeverity::None),
            findings,
            similar_to: None,
            ai_explanation: None,
        };
    };

    let (unicode_host, _res) = idna::domain_to_unicode(&punycode_host);
    let is_idn = punycode_host.contains("xn--") || !unicode_host.is_ascii();

    // 2. Raw IP address login warning
    let stripped_ip = punycode_host.trim_matches(['[', ']']);
    if let Ok(ip) = stripped_ip.parse::<IpAddr>() {
        let is_local = match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        findings.push(PhishingFinding {
            code: "RAW_IP_HOST".into(),
            severity: if is_local {
                RiskSeverity::Info
            } else {
                RiskSeverity::Warning
            },
            message: if is_local {
                "Uses local LAN/loopback IP address instead of a domain name.".into()
            } else {
                "Login target uses a raw public IP address instead of a verified TLS domain.".into()
            },
        });
    }

    // 3. IDN Mixed-Script / Punycode check
    let mut mixed_script_detected = false;
    for label in unicode_host.split('.') {
        let mut scripts = HashSet::new();
        for ch in label.chars() {
            if let Some(sc) = classify_char_script(ch) {
                scripts.insert(sc);
            }
        }
        if scripts.len() >= 2 {
            mixed_script_detected = true;
        }
    }

    if mixed_script_detected {
        findings.push(PhishingFinding {
            code: "MIXED_SCRIPT_HOMOGRAPH".into(),
            severity: RiskSeverity::Critical,
            message: format!(
                "Mixed-script Unicode homograph suspected in '{unicode_host}' ({punycode_host}) — deceptive lookalike characters detected."
            ),
        });
    } else if is_idn {
        findings.push(PhishingFinding {
            code: "IDN_PUNYCODE".into(),
            severity: RiskSeverity::Info,
            message: format!(
                "Internationalized IDN domain ({punycode_host}) — verify target spelling."
            ),
        });
    }

    // 4. Confusable Skeleton + Edit-Distance check against Saved Vault Domains & High-Target Brands
    let ascii_from_confusable = confusable_to_ascii(&unicode_host);
    let spoof_skel = visual_spoof_skeleton(&ascii_from_confusable);
    let core_incoming = core_domain(&ascii_from_confusable);
    let core_skel = core_domain(&spoof_skel);
    let incoming_label = primary_label(&core_incoming);
    let skel_label = primary_label(&core_skel);

    let mut reference_hosts: BTreeSet<String> = HIGH_TARGET_BRANDS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for saved in saved_websites {
        if let Some(h) = extract_host_clean(saved)
            && h.contains('.')
        {
            reference_hosts.insert(h);
        }
    }

    let mut best_match: Option<(RiskSeverity, String, String)> = None;

    for ref_domain in &reference_hosts {
        let ref_core = core_domain(ref_domain);

        // Legitimate exact match or proper subdomain (`accounts.google.com` -> `.google.com`)
        if ascii_from_confusable == *ref_domain
            || ascii_from_confusable.ends_with(&format!(".{ref_domain}"))
            || core_incoming == ref_core
        {
            if unicode_host != ascii_from_confusable || punycode_host != ascii_from_confusable {
                // Unicode homograph impersonates exact domain (e.g. Cyrillic 'а' in pаypal.com!)
                update_best_match(
                    &mut best_match,
                    RiskSeverity::Critical,
                    ref_domain,
                    format!(
                        "Homograph domain '{unicode_host}' ({punycode_host}) impersonates '{ref_domain}'!"
                    ),
                );
                break;
            }
            // Genuine domain or clean subdomain -> safe!
            continue;
        }

        // Deceptive subdomain embedding (`google.com.evil.xyz`): require dot/start boundary before
        // `ref_core.` so `fedex.com.br` never matches `x.com.`, and skip regional ccTLD of the same brand (`BUG-050`).
        let ref_brand_label = ref_core.split('.').next().unwrap_or("");
        let incoming_brand_label = core_incoming.split('.').next().unwrap_or("");
        let is_same_brand_regional =
            !ref_brand_label.is_empty() && incoming_brand_label == ref_brand_label;
        let embeds_as_subdomain = !is_same_brand_regional
            && (ascii_from_confusable.starts_with(&format!("{ref_core}."))
                || ascii_from_confusable.contains(&format!(".{ref_core}.")));
        if embeds_as_subdomain {
            let msg = format!(
                "Deceptive subdomain embeds '{ref_core}' inside unrelated root domain '{core_incoming}'."
            );
            update_best_match(&mut best_match, RiskSeverity::Critical, ref_domain, msg);
            break;
        }

        // Compare full skeleton + base brand label (never break on Warning so stronger matches win, BUG-038).
        if core_skel == ref_core {
            let sev = if mixed_script_detected || is_idn {
                RiskSeverity::Critical
            } else {
                RiskSeverity::Warning
            };
            let msg = format!("Visual lookalike '{punycode_host}' visually spoofs '{ref_domain}'.");
            update_best_match(&mut best_match, sev, ref_domain, msg);
            if sev == RiskSeverity::Critical {
                break;
            }
            continue;
        }

        let ref_label = primary_label(&ref_core);
        let max_dist = if ref_label.len() >= 8 {
            2
        } else if ref_label.len() >= 5 {
            1
        } else {
            0
        };
        if max_dist > 0 {
            let d_raw = damerau_levenshtein(incoming_label, ref_label);
            let d_skel = damerau_levenshtein(skel_label, ref_label);
            let min_d = d_raw.min(d_skel);
            if min_d > 0 && min_d <= max_dist {
                let sev = if min_d == 1 && (spoof_skel != ascii_from_confusable || is_idn) {
                    RiskSeverity::Critical
                } else {
                    RiskSeverity::Warning
                };
                let msg = format!(
                    "Lookalike domain '{punycode_host}' closely resembles '{ref_domain}' (typosquatting distance {min_d})."
                );
                match &best_match {
                    Some((cur_sev, _, _)) if *cur_sev >= sev => {}
                    _ => best_match = Some((sev, ref_domain.clone(), msg)),
                }
            }
        }
    }

    let similar_to = best_match.as_ref().map(|(_, target, _)| target.clone());
    if let Some((sev, _target, msg)) = best_match {
        findings.push(PhishingFinding {
            code: "LOOKALIKE_DOMAIN".into(),
            severity: sev,
            message: msg,
        });
    }

    let overall_severity = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(RiskSeverity::None);

    DomainRiskReport {
        normalized_host: unicode_host,
        punycode_host,
        is_idn,
        overall_severity,
        findings,
        similar_to,
        ai_explanation: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cyrillic_homograph_at_authority_and_visual_spoofs() {
        // Cyrillic small 'а' (U+0430) in pаypal.com
        let cyrillic = analyze_domain_or_url("https://p\u{0430}ypal.com/signin", &[]);
        assert_eq!(cyrillic.overall_severity, RiskSeverity::Critical);
        assert!(
            cyrillic
                .findings
                .iter()
                .any(|f| f.code == "MIXED_SCRIPT_HOMOGRAPH")
        );
        assert_eq!(cyrillic.similar_to.as_deref(), Some("paypal.com"));

        // '@' authority confusion
        let at_spoof = analyze_domain_or_url("https://github.com@attacker.example/login", &[]);
        assert_eq!(at_spoof.overall_severity, RiskSeverity::Critical);
        assert!(
            at_spoof
                .findings
                .iter()
                .any(|f| f.code == "AT_AUTHORITY_SPOOF")
        );

        // Visual ASCII spoofs (`rnicrosoft.com`, `paypa1.com`)
        let ms = analyze_domain_or_url("rnicrosoft.com", &[]);
        assert!(ms.overall_severity >= RiskSeverity::Warning);
        assert_eq!(ms.similar_to.as_deref(), Some("microsoft.com"));

        let pp = analyze_domain_or_url("paypa1.com", &[]);
        assert!(pp.overall_severity >= RiskSeverity::Warning);
        assert_eq!(pp.similar_to.as_deref(), Some("paypal.com"));

        // Deceptive subdomain embedding
        let sub_spoof = analyze_domain_or_url("https://google.com.evil-auth.xyz/login", &[]);
        assert_eq!(sub_spoof.overall_severity, RiskSeverity::Critical);
    }

    #[test]
    fn allows_legitimate_subdomains_and_saved_domains_with_zero_false_positives() {
        let saved = vec!["mybank-portal.org".to_string()];

        let ok1 = analyze_domain_or_url("https://accounts.google.com/o/oauth2", &saved);
        assert_eq!(ok1.overall_severity, RiskSeverity::None);

        let ok2 = analyze_domain_or_url("https://mail.google.com", &saved);
        assert_eq!(ok2.overall_severity, RiskSeverity::None);

        let ok3 = analyze_domain_or_url("https://mybank-portal.org", &saved);
        assert_eq!(ok3.overall_severity, RiskSeverity::None);

        // Lookalike against user's custom saved entry flags cleanly
        let typo_saved = analyze_domain_or_url("https://mybank-p0rtal.org", &saved);
        assert!(typo_saved.overall_severity >= RiskSeverity::Warning);
        assert_eq!(typo_saved.similar_to.as_deref(), Some("mybank-portal.org"));
    }

    #[test]
    fn shared_hosting_suffix_and_critical_not_preempted_by_warning() {
        let saved = vec![
            "legit-app.github.io".to_string(),
            "my-blog.github.io".to_string(),
            "alpha-bank.com".to_string(),
            "paypa1-help.example".to_string(),
        ];

        // Different project under shared github.io hosting must not false-positive against each other.
        let clean_gh = analyze_domain_or_url("https://docs-portal.github.io", &saved);
        assert_eq!(clean_gh.overall_severity, RiskSeverity::None);

        // Lookalike on shared hosting IS flagged against saved `legit-app.github.io`.
        let spoof_gh = analyze_domain_or_url("https://leg1t-app.github.io", &saved);
        assert!(spoof_gh.overall_severity >= RiskSeverity::Warning);
        assert_eq!(spoof_gh.similar_to.as_deref(), Some("legit-app.github.io"));

        // Critical mixed-script match must still report Critical even with insecure http:// (Warning)
        // and even when saved hosts contain multiple entries.
        let crit = analyze_domain_or_url("http://p\u{0430}ypal.com", &saved);
        assert_eq!(crit.overall_severity, RiskSeverity::Critical);
    }
}
