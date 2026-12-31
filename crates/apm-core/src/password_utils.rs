use apm_crypto::memlock::random_bytes;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};

const SPECIAL_CHARS: &str = "-_!@#$%^&*()+=[]{}|:;<>,.?/~";
const UPPER_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGIT_CHARS: &[u8] = b"0123456789";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StrengthLabel {
    pub label: String,
    pub color: String,
}

/// Generate a cryptographically random password with guaranteed character diversity.
/// Matches Python `password_utils.generate_password` (`min_length >= 12`).
pub fn generate_password(
    length: usize,
    include_upper: bool,
    include_lower: bool,
    include_digits: bool,
    include_special: bool,
) -> Result<Zeroizing<String>> {
    let target_len = length.max(12);

    let mut sets: Vec<&[u8]> = Vec::new();
    let mut alphabet: Vec<u8> = Vec::new();

    if include_upper {
        sets.push(UPPER_CHARS);
        alphabet.extend_from_slice(UPPER_CHARS);
    }
    if include_lower {
        sets.push(LOWER_CHARS);
        alphabet.extend_from_slice(LOWER_CHARS);
    }
    if include_digits {
        sets.push(DIGIT_CHARS);
        alphabet.extend_from_slice(DIGIT_CHARS);
    }
    if include_special {
        let sb = SPECIAL_CHARS.as_bytes();
        sets.push(sb);
        alphabet.extend_from_slice(sb);
    }

    if alphabet.is_empty() {
        alphabet.extend_from_slice(UPPER_CHARS);
        alphabet.extend_from_slice(LOWER_CHARS);
        alphabet.extend_from_slice(DIGIT_CHARS);
    }

    let min_per_type = if target_len >= 16 { 3 } else { 2 };
    let mut chars: Vec<u8> = Vec::with_capacity(target_len);

    for set in &sets {
        for _ in 0..min_per_type {
            chars.push(pick_random(set)?);
        }
    }

    while chars.len() < target_len {
        chars.push(pick_random(&alphabet)?);
    }
    chars.truncate(target_len);

    // Fisher-Yates shuffle using OS CSPRNG
    for i in (1..chars.len()).rev() {
        let j = random_index(i + 1)?;
        chars.swap(i, j);
    }

    let s = String::from_utf8(chars)
        .map_err(|e| VaultError::Storage(format!("generated non-utf8 password: {e}")))?;
    Ok(Zeroizing::new(s))
}

fn pick_random(slice: &[u8]) -> Result<u8> {
    let idx = random_index(slice.len())?;
    Ok(slice[idx])
}

fn random_index(bound: usize) -> Result<usize> {
    // Rejection sampling avoids modulo bias.
    let bound_u64 = bound as u64;
    let limit = u64::MAX - (u64::MAX % bound_u64);
    loop {
        let bytes = random_bytes::<8>()?;
        let val = u64::from_le_bytes(bytes);
        if val < limit {
            return Ok((val % bound_u64) as usize);
        }
    }
}

/// Exact port of Python `calculate_password_strength(password)` (`0..=100`).
pub fn calculate_password_strength(password: &str) -> u8 {
    if password.is_empty() {
        return 0;
    }

    let chars: Vec<char> = password.chars().collect();
    let length = chars.len() as i32;
    let mut score: i32 = 0;

    // Length scoring (up to 40 points)
    if length >= 16 {
        score += 40;
    } else if length >= 12 {
        score += 35;
    } else if length >= 10 {
        score += 20;
    } else if length >= 8 {
        score += 10;
    } else {
        score += (length - 4).max(0) * 2;
    }

    // Character variety (up to 40 points)
    let lower_count = chars.iter().filter(|c| c.is_lowercase()).count() as i32;
    let upper_count = chars.iter().filter(|c| c.is_uppercase()).count() as i32;
    let digit_count = chars.iter().filter(|c| c.is_numeric()).count() as i32;
    let special_count = chars.iter().filter(|c| SPECIAL_CHARS.contains(**c)).count() as i32;

    if lower_count > 0 {
        score += 5 + lower_count.min(5);
    }
    if upper_count > 0 {
        score += 5 + upper_count.min(5);
    }
    if digit_count > 0 {
        score += 5 + digit_count.min(5);
    }
    if special_count > 0 {
        score += 5 + special_count.min(5);
    }

    // Diversity bonus (up to 15 points)
    let mut unique = chars.clone();
    unique.sort_unstable();
    unique.dedup();
    let diversity_ratio = (unique.len() as f64) / (length as f64);
    score += (diversity_ratio * 15.0) as i32;

    // Sequential ASCII characters penalty
    let mut sequential_penalty = 0;
    if chars.len() >= 3 {
        for w in chars.windows(3) {
            let a = w[0] as u32;
            let b = w[1] as u32;
            let c = w[2] as u32;
            if a + 1 == b && b + 1 == c {
                sequential_penalty += 5;
            }
        }
    }

    // Keyboard walk penalty
    let keyboard_rows = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
    let lower_str = password.to_lowercase();
    let lower_chars: Vec<char> = lower_str.chars().collect();
    let mut keyboard_penalty = 0;
    if lower_chars.len() >= 3 {
        for w in lower_chars.windows(3) {
            let tri: String = w.iter().collect();
            let rev: String = w.iter().rev().collect();
            if keyboard_rows
                .iter()
                .any(|row| row.contains(&tri) || row.contains(&rev))
            {
                keyboard_penalty += 5;
            }
        }
    }

    // Repeated characters penalty
    let mut repeat_penalty = 0;
    if chars.len() >= 2 {
        for w in chars.windows(2) {
            if w[0] == w[1] {
                repeat_penalty += 3;
            }
        }
    }

    score -= sequential_penalty.min(15);
    score -= keyboard_penalty.min(20);
    score -= repeat_penalty.min(10);

    const COMMON_TERMS: &[&str] = &[
        "password",
        "passw0rd",
        "password123",
        "admin123",
        "letmein",
        "welcome",
        "monkey",
        "dragon",
        "trustno1",
        "sunshine",
        "princess",
        "football",
        "baseball",
        "abcdef",
        "abc123",
        "iloveyou",
        "changeme",
        "default",
        "test123",
        "temp123",
    ];
    if COMMON_TERMS
        .iter()
        .any(|t| t.len() >= 5 && lower_str.contains(t))
    {
        score -= 25;
    }

    // Hard caps for short lengths
    if length < 8 {
        score = score.min(20);
    } else if length < 10 {
        score = score.min(25);
    } else if length < 12 {
        score = score.min(55);
    }

    score.clamp(0, 100) as u8
}

/// Strength label & color matching V1 `get_strength_label`.
pub fn get_strength_label(score: u8) -> StrengthLabel {
    if score < 40 {
        StrengthLabel {
            label: "Weak".into(),
            color: "red".into(),
        }
    } else if score < 70 {
        StrengthLabel {
            label: "Moderate".into(),
            color: "orange".into(),
        }
    } else {
        StrengthLabel {
            label: "Strong".into(),
            color: "green".into(),
        }
    }
}

/// Metadata-only strength score (zero plaintext).
pub fn calculate_strength_from_metadata(
    length: usize,
    has_upper: bool,
    has_lower: bool,
    has_digit: bool,
    has_special: bool,
) -> u8 {
    if length == 0 {
        return 0;
    }
    let mut score: i32 = if length >= 16 {
        40
    } else if length >= 12 {
        35
    } else if length >= 10 {
        20
    } else if length >= 8 {
        10
    } else {
        0
    };

    let classes = [has_upper, has_lower, has_digit, has_special]
        .into_iter()
        .filter(|b| *b)
        .count() as i32;
    score += classes * 12;

    if length < 8 {
        score = score.min(20);
    } else if length < 10 {
        score = score.min(35);
    } else if length < 12 {
        score = score.min(55);
    }
    score.clamp(0, 100) as u8
}

/// Estimate password entropy in bits.
pub fn estimate_entropy_bits(password: &str) -> f64 {
    let mut alphabet = 0usize;
    if password.chars().any(|c| c.is_lowercase()) {
        alphabet += 26;
    }
    if password.chars().any(|c| c.is_uppercase()) {
        alphabet += 26;
    }
    if password.chars().any(|c| c.is_numeric()) {
        alphabet += 10;
    }
    if password.chars().any(|c| !c.is_alphanumeric()) {
        alphabet += 32;
    }
    let char_count = password.chars().count() as f64;
    char_count * (alphabet.max(2) as f64).log2()
}

/// Human-readable crack time estimate matching V1 AI analyzer.
pub fn estimate_crack_time(score: u8) -> &'static str {
    if score < 40 {
        "Short / weak against offline attacks"
    } else if score < 70 {
        "Moderate; improve length and uniqueness"
    } else {
        "Strong if unique and randomly generated"
    }
}

/// Generate a cryptographically random password with customizable length (`4..=128`),
/// character classes, and optional ambiguous-character exclusion (`O/0/I/l/1/|`).
/// Returns `Validation` error if no character class is enabled.
pub fn generate_password_custom(
    length: usize,
    include_upper: bool,
    include_lower: bool,
    include_digits: bool,
    include_special: bool,
    exclude_ambiguous: bool,
) -> Result<Zeroizing<String>> {
    if !(4..=128).contains(&length) {
        return Err(VaultError::Validation(format!(
            "password length {length} must be between 4 and 128"
        )));
    }
    let filter = |src: &[u8]| -> Vec<u8> {
        if !exclude_ambiguous {
            return src.to_vec();
        }
        src.iter()
            .copied()
            .filter(|b| !matches!(b, b'O' | b'0' | b'I' | b'l' | b'1' | b'|'))
            .collect()
    };

    let mut sets: Vec<Vec<u8>> = Vec::new();
    let mut alphabet: Vec<u8> = Vec::new();

    if include_upper {
        let s = filter(UPPER_CHARS);
        alphabet.extend_from_slice(&s);
        sets.push(s);
    }
    if include_lower {
        let s = filter(LOWER_CHARS);
        alphabet.extend_from_slice(&s);
        sets.push(s);
    }
    if include_digits {
        let s = filter(DIGIT_CHARS);
        alphabet.extend_from_slice(&s);
        sets.push(s);
    }
    if include_special {
        let s = filter(SPECIAL_CHARS.as_bytes());
        alphabet.extend_from_slice(&s);
        sets.push(s);
    }

    if alphabet.is_empty() {
        return Err(VaultError::Validation(
            "select at least one character type".into(),
        ));
    }

    let min_per_type = if length >= sets.len() * 2 {
        (length / sets.len()).clamp(1, 2)
    } else if length >= sets.len() {
        1
    } else {
        0
    };
    let mut chars: Vec<u8> = Vec::with_capacity(length);
    for set in &sets {
        for _ in 0..min_per_type {
            chars.push(pick_random(set)?);
        }
    }
    while chars.len() < length {
        chars.push(pick_random(&alphabet)?);
    }
    chars.truncate(length);

    for i in (1..chars.len()).rev() {
        let j = random_index(i + 1)?;
        chars.swap(i, j);
    }

    let s = String::from_utf8(chars)
        .map_err(|e| VaultError::Storage(format!("generated non-utf8 password: {e}")))?;
    Ok(Zeroizing::new(s))
}

#[cfg(test)]
mod custom_gen_tests {
    use super::*;

    #[test]
    fn custom_generator_respects_classes_bounds_and_ambiguous_filter() {
        assert!(generate_password_custom(3, true, true, true, true, false).is_err());
        assert!(generate_password_custom(129, true, true, true, true, false).is_err());
        assert!(generate_password_custom(12, false, false, false, false, false).is_err());

        let pin = generate_password_custom(6, false, false, true, false, false).unwrap();
        assert_eq!(pin.len(), 6);
        assert!(pin.bytes().all(|b| b.is_ascii_digit()));

        let alpha = generate_password_custom(20, true, true, false, false, true).unwrap();
        assert_eq!(alpha.len(), 20);
        assert!(alpha.bytes().all(|b| b.is_ascii_alphabetic()));
        assert!(!alpha.bytes().any(|b| matches!(b, b'O' | b'I' | b'l')));

        let syms = generate_password_custom(12, false, false, false, true, false).unwrap();
        assert_eq!(syms.len(), 12);
        assert!(syms.bytes().all(|b| SPECIAL_CHARS.as_bytes().contains(&b)));
    }
}
