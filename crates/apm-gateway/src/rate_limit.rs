use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_NONCE_AGE_SECS: u64 = 300;
pub const DEFAULT_MAX_NONCE_CACHE_SIZE: usize = 10_000;
pub const DEFAULT_RATE_LIMIT_MAX: usize = 60;
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Bounded timestamp + FIFO replay-nonce cache preventing replay attacks within 300s window.
pub struct ReplayCache {
    seen: HashMap<String, u64>,
    order: VecDeque<(String, u64)>,
    max_age_secs: u64,
    max_entries: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_NONCE_AGE_SECS, DEFAULT_MAX_NONCE_CACHE_SIZE)
    }
}

impl ReplayCache {
    pub fn is_fresh_unused(&self, nonce: &str, timestamp: i64) -> bool {
        let now = Self::unix_now() as i64;
        if nonce.is_empty()
            || timestamp > now + 30
            || now.saturating_sub(timestamp) > self.max_age_secs as i64
        {
            return false;
        }
        !self.seen.contains_key(nonce)
    }

    pub fn new(max_age_secs: u64, max_entries: usize) -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
            max_age_secs,
            max_entries: max_entries.max(1),
        }
    }

    pub fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Validate non-negative timestamp (`0 <= now - ts <= max_age` allowing 30s forward clock skew)
    /// and reject duplicate nonces atomically (`BUG-045`).
    pub fn verify_and_record(&mut self, nonce: &str, timestamp: i64) -> bool {
        let now = Self::unix_now() as i64;
        if timestamp < 0
            || timestamp > now + 30
            || now.saturating_sub(timestamp) > self.max_age_secs as i64
        {
            return false;
        }
        let now_u = now as u64;
        self.evict_expired(now_u);

        if self.seen.contains_key(nonce) {
            return false;
        }

        // Fail closed when unexpired replay cache is full rather than evicting valid nonces (`P2-26`).
        if self.order.len() >= self.max_entries {
            return false;
        }

        self.seen.insert(nonce.to_string(), now_u);
        self.order.push_back((nonce.to_string(), now_u));
        true
    }

    fn evict_expired(&mut self, now: u64) {
        while let Some((_, ts)) = self.order.front() {
            if now.saturating_sub(*ts) > self.max_age_secs {
                if let Some((old_nonce, _)) = self.order.pop_front() {
                    self.seen.remove(&old_nonce);
                }
            } else {
                break;
            }
        }
    }
}

const MAX_TRACKED_IP_BUCKETS: usize = 10_000;

/// Sliding-window per-client-IP rate limiter (`60` requests / `60s` default).
pub struct RateLimiter {
    buckets: HashMap<String, VecDeque<u64>>,
    max_requests: usize,
    window_secs: u64,
    last_prune_unix: u64,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_RATE_LIMIT_MAX, DEFAULT_RATE_LIMIT_WINDOW_SECS)
    }
}

impl RateLimiter {
    pub fn new(max_requests: usize, window_secs: u64) -> Self {
        Self {
            buckets: HashMap::new(),
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            last_prune_unix: 0,
        }
    }

    pub fn allow(&mut self, client_ip: &str) -> bool {
        let now = ReplayCache::unix_now();
        let cutoff = now.saturating_sub(self.window_secs);

        // Amortized pruning (at most once every min(window, 5s) or at capacity) prevents O(N^2) scans (`BUG-056`).
        let prune_cooldown = self.window_secs.min(5);
        if self.buckets.len() >= MAX_TRACKED_IP_BUCKETS
            || (self.buckets.len() >= 128
                && now.saturating_sub(self.last_prune_unix) >= prune_cooldown)
        {
            self.last_prune_unix = now;
            self.buckets.retain(|ip, q| {
                while let Some(&ts) = q.front() {
                    if ts <= cutoff {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty() || ip == client_ip
            });
        }
        if !self.buckets.contains_key(client_ip) && self.buckets.len() >= MAX_TRACKED_IP_BUCKETS {
            return false;
        }

        let q = self.buckets.entry(client_ip.to_string()).or_default();
        while let Some(&ts) = q.front() {
            if ts <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_requests {
            return false;
        }
        q.push_back(now);
        true
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}
