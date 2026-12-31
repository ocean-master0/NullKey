use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};

const DEFAULT_HIBP_RANGE_BASE: &str = "https://api.pwnedpasswords.com/range";
const CACHE_TTL: Duration = Duration::from_secs(1800); // 30 minutes
const MAX_CACHE_ENTRIES: usize = 1000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachCheckResult {
    pub breached: bool,
    pub count: u64,
    pub reachable: bool,
    pub from_cache: bool,
}

#[derive(Clone)]
struct CacheEntry {
    suffixes: HashMap<String, u64>,
    inserted_at: Instant,
}

/// HIBP Pwned Passwords k-anonymity client (`Add-Padding: true`, 30m in-memory prefix cache).
#[derive(Clone)]
pub struct BreachChecker {
    base_url: String,
    client: reqwest::Client,
    cache: Arc<Mutex<HashMap<String, CacheEntry>>>,
}

impl Default for BreachChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl BreachChecker {
    pub fn new() -> Self {
        Self::with_base_url(DEFAULT_HIBP_RANGE_BASE)
    }

    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent("NullKey-Mobile/1.0")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            client,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Compute uppercase SHA-1 `(prefix_5, suffix_35)` without any password logging.
    pub fn sha1_prefix_suffix(password: &str) -> (String, String) {
        let digest = Sha1::digest(password.as_bytes());
        let full = hex::encode_upper(digest);
        let (prefix, suffix) = full.split_at(5);
        (prefix.to_string(), suffix.to_string())
    }

    /// Clear all cached HIBP range responses.
    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
    }

    /// Check if `password` appears in public HIBP breaches using k-anonymity.
    /// Never fails hard or throws on offline/network errors; returns `reachable: false`.
    pub async fn check_password(&self, password: &str) -> BreachCheckResult {
        if password.is_empty() {
            return BreachCheckResult {
                breached: false,
                count: 0,
                reachable: true,
                from_cache: false,
            };
        }

        let (prefix, suffix) = Self::sha1_prefix_suffix(password);

        if let Some(cached) = self.get_cached(&prefix) {
            let count = cached.get(&suffix).copied().unwrap_or(0);
            return BreachCheckResult {
                breached: count > 0,
                count,
                reachable: true,
                from_cache: true,
            };
        }

        let url = format!("{}/{}", self.base_url, prefix);
        let resp = match self
            .client
            .get(&url)
            .header("Add-Padding", "true")
            .send()
            .await
        {
            Ok(r) => match r.error_for_status() {
                Ok(ok) => ok,
                Err(err) => {
                    tracing::warn!(error = %err.without_url(), "HIBP API returned error status");
                    return BreachCheckResult {
                        breached: false,
                        count: 0,
                        reachable: false,
                        from_cache: false,
                    };
                }
            },
            Err(err) => {
                tracing::warn!(error = %err.without_url(), "HIBP API request failed");
                return BreachCheckResult {
                    breached: false,
                    count: 0,
                    reachable: false,
                    from_cache: false,
                };
            }
        };

        const MAX_HIBP_BODY_BYTES: usize = 2 * 1024 * 1024;
        let mut resp = resp;
        let mut raw = Vec::new();
        while let Some(chunk) = match resp.chunk().await {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(error = %err.without_url(), "HIBP response body read failed");
                return BreachCheckResult {
                    breached: false,
                    count: 0,
                    reachable: false,
                    from_cache: false,
                };
            }
        } {
            if raw.len().saturating_add(chunk.len()) > MAX_HIBP_BODY_BYTES {
                tracing::warn!("HIBP response exceeded 2 MiB safety limit");
                return BreachCheckResult {
                    breached: false,
                    count: 0,
                    reachable: false,
                    from_cache: false,
                };
            }
            raw.extend_from_slice(&chunk);
        }
        let body = String::from_utf8_lossy(&raw).into_owned();

        let suffixes = parse_hibp_range_body(&body);
        let count = suffixes.get(&suffix).copied().unwrap_or(0);
        self.set_cached(prefix, suffixes);

        BreachCheckResult {
            breached: count > 0,
            count,
            reachable: true,
            from_cache: false,
        }
    }

    fn get_cached(&self, prefix: &str) -> Option<HashMap<String, u64>> {
        let mut guard = self.cache.lock().ok()?;
        let now = Instant::now();
        if let Some(entry) = guard.get(prefix) {
            if now.duration_since(entry.inserted_at) < CACHE_TTL {
                return Some(entry.suffixes.clone());
            }
            guard.remove(prefix);
        }
        None
    }

    fn set_cached(&self, prefix: String, suffixes: HashMap<String, u64>) {
        if let Ok(mut guard) = self.cache.lock() {
            let now = Instant::now();
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.retain(|_, v| now.duration_since(v.inserted_at) < CACHE_TTL);
            }
            guard.insert(
                prefix,
                CacheEntry {
                    suffixes,
                    inserted_at: now,
                },
            );
            // Enforce strict MAX_CACHE_ENTRIES cap by evicting oldest entries within TTL (`BUG-036`).
            if guard.len() > MAX_CACHE_ENTRIES {
                let excess = guard.len() - MAX_CACHE_ENTRIES;
                let mut by_age: Vec<(String, Instant)> = guard
                    .iter()
                    .map(|(k, v)| (k.clone(), v.inserted_at))
                    .collect();
                by_age.sort_by_key(|(_, ts)| *ts);
                for (k, _) in by_age.into_iter().take(excess) {
                    guard.remove(&k);
                }
            }
        }
    }
}

pub fn parse_hibp_range_body(body: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some((sfx, cnt)) = trimmed.split_once(':')
            && let Ok(parsed) = cnt.trim().parse::<u64>()
        {
            map.insert(sfx.trim().to_ascii_uppercase(), parsed);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_cache_entry_cap_within_ttl() {
        let checker = BreachChecker::new();
        for i in 0..(MAX_CACHE_ENTRIES + 120) {
            checker.set_cached(format!("{i:05X}"), HashMap::from([("AAAAA".into(), 1)]));
        }
        let guard = checker.cache.lock().unwrap();
        assert!(guard.len() <= MAX_CACHE_ENTRIES);
        assert_eq!(guard.len(), MAX_CACHE_ENTRIES);
    }
}
