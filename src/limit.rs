//! In-memory token buckets. Keys (client addresses, mailboxes) live only here, only while
//! they have recent attempts, and are never logged.

use std::{
    collections::HashMap,
    hash::Hash,
    sync::Mutex,
    time::{Duration, Instant},
};

pub struct Limiter<K> {
    per_minute: f64,
    burst: f64,
    buckets: Mutex<HashMap<K, (f64, Instant)>>,
}

impl<K: Hash + Eq + Clone> Limiter<K> {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        Limiter {
            per_minute: per_minute as f64,
            burst: burst.max(1) as f64,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token for `key`. `false`: over the limit.
    pub fn allow(&self, key: &K) -> bool {
        self.allow_at(key, Instant::now())
    }

    fn allow_at(&self, key: &K, now: Instant) -> bool {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (tokens, last) = map.entry(key.clone()).or_insert((self.burst, now));
        let refill = now.saturating_duration_since(*last).as_secs_f64() * self.per_minute / 60.0;
        *tokens = (*tokens + refill).min(self.burst);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Forgets keys whose bucket is full again (nothing to remember about them).
    pub fn sweep(&self) {
        let now = Instant::now();
        let full_after = Duration::from_secs_f64(self.burst * 60.0 / self.per_minute.max(0.001));
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, last)| now.saturating_duration_since(*last) < full_after);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_refill() {
        let l = Limiter::new(60, 3);
        let t = Instant::now();
        assert!(l.allow_at(&1, t));
        assert!(l.allow_at(&1, t));
        assert!(l.allow_at(&1, t));
        assert!(!l.allow_at(&1, t));
        assert!(l.allow_at(&2, t));
        assert!(l.allow_at(&1, t + Duration::from_secs(1)));
        assert!(!l.allow_at(&1, t + Duration::from_secs(1)));
        assert_eq!(l.buckets.lock().unwrap().len(), 2);
    }
}
