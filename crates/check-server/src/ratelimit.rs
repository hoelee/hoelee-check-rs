//! `lib/ratelimit.mjs`, line for line: per-IP counters, 10 a minute and 100 a day, in memory.
//!
//! The windows are **relative to the first hit** (`minuteStart = now`, not rounded to the minute),
//! exactly like the oracle. `sweep()` runs at most once every ten minutes and drops buckets whose
//! day and minute windows have both lapsed.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::clock::iso_from_ms;

pub const PER_MINUTE: i64 = 10;
pub const PER_DAY: i64 = 100;
const MINUTE: i64 = 60_000;
const DAY: i64 = 86_400_000;
const SWEEP_EVERY: i64 = 10 * MINUTE;

#[derive(Debug, Clone, Default)]
struct Bucket {
    minute_start: i64,
    minute_count: i64,
    day_start: i64,
    day_count: i64,
}

/// What `hit()` answers. Field names mirror the Node object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: Option<&'static str>,
    pub retry_after_seconds: Option<i64>,
    pub remaining_minute: Option<i64>,
    pub remaining_day: i64,
    pub reset_at: String,
}

/// The in-memory per-IP limiter.
#[derive(Debug)]
pub struct RateLimiter {
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    buckets: HashMap<String, Bucket>,
    last_sweep: i64,
}

impl RateLimiter {
    /// `lastSweep = Date.now()` at module load — pass the clock's `now` at startup.
    pub fn new(now_ms: i64) -> Self {
        Self {
            inner: Mutex::new(Inner {
                buckets: HashMap::new(),
                last_sweep: now_ms,
            }),
        }
    }

    /// `hit(ip, { perMinute, perDay, now })`.
    pub fn hit(&self, ip: &str, now: i64) -> Decision {
        self.hit_with(ip, now, PER_MINUTE, PER_DAY)
    }

    pub fn hit_with(&self, ip: &str, now: i64, per_minute: i64, per_day: i64) -> Decision {
        let mut inner = self.inner.lock().expect("ratelimit lock");
        let now_sweep = inner.last_sweep;
        if now - now_sweep >= SWEEP_EVERY {
            inner.last_sweep = now;
            inner
                .buckets
                .retain(|_, b| !(now - b.day_start > DAY && now - b.minute_start > MINUTE));
        }

        let key = if ip.is_empty() { "unknown" } else { ip };
        let bucket = inner
            .buckets
            .entry(key.to_owned())
            .or_insert_with(|| Bucket {
                minute_start: now,
                minute_count: 0,
                day_start: now,
                day_count: 0,
            });
        if now - bucket.minute_start >= MINUTE {
            bucket.minute_start = now;
            bucket.minute_count = 0;
        }
        if now - bucket.day_start >= DAY {
            bucket.day_start = now;
            bucket.day_count = 0;
        }

        let minute_exceeded = bucket.minute_count >= per_minute;
        let day_exceeded = bucket.day_count >= per_day;
        let reset_at = iso_from_ms(bucket.day_start + DAY);
        if minute_exceeded || day_exceeded {
            let retry_after_ms = if minute_exceeded {
                MINUTE - (now - bucket.minute_start)
            } else {
                DAY - (now - bucket.day_start)
            };
            return Decision {
                allowed: false,
                reason: Some(if minute_exceeded { "minute" } else { "day" }),
                retry_after_seconds: Some((retry_after_ms + 999).div_euclid(1000).max(1)),
                remaining_minute: None,
                remaining_day: (per_day - bucket.day_count).max(0),
                reset_at,
            };
        }

        bucket.minute_count += 1;
        bucket.day_count += 1;
        Decision {
            allowed: true,
            reason: None,
            retry_after_seconds: None,
            remaining_minute: Some(per_minute - bucket.minute_count),
            remaining_day: per_day - bucket.day_count,
            reset_at,
        }
    }

    /// `reset()`.
    pub fn reset(&self) {
        self.inner.lock().expect("ratelimit lock").buckets.clear();
    }

    /// `size()`.
    pub fn size(&self) -> usize {
        self.inner.lock().expect("ratelimit lock").buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_798_804_800_000; // 2027-01-01T12:00:00.000Z

    #[test]
    fn ten_a_minute_then_retry_after_rounds_up() {
        let limiter = RateLimiter::new(T0);
        for i in 0..10 {
            let d = limiter.hit("1.2.3.4", T0 + i);
            assert!(d.allowed, "hit {i} must pass");
            assert_eq!(d.remaining_minute, Some(10 - (i + 1)));
        }
        // Eleventh hit, 9 ms into the minute: 60_000 - 9 = 59_991 ms → ceil 60 s.
        let denied = limiter.hit("1.2.3.4", T0 + 9);
        assert!(!denied.allowed);
        assert_eq!(denied.reason, Some("minute"));
        assert_eq!(denied.retry_after_seconds, Some(60));
        assert_eq!(denied.remaining_day, 90);
        assert_eq!(denied.reset_at, "2027-01-02T12:00:00.000Z");
    }

    #[test]
    fn minute_window_is_relative_to_first_hit() {
        let limiter = RateLimiter::new(T0);
        for _ in 0..10 {
            assert!(limiter.hit("ip", T0).allowed);
        }
        assert!(!limiter.hit("ip", T0 + 59_999).allowed);
        // At T0 + 60_000 the minute window restarts from that now.
        assert!(limiter.hit("ip", T0 + 60_000).allowed);
    }

    #[test]
    fn an_empty_ip_uses_unknown() {
        let limiter = RateLimiter::new(T0);
        let _ = limiter.hit("", T0);
        assert_eq!(limiter.size(), 1);
        let _ = limiter.hit("unknown", T0);
        assert!(limiter.hit("", T0 + 1).allowed);
    }

    #[test]
    fn day_limit_uses_the_day_reset() {
        let limiter = RateLimiter::new(T0);
        // Burn 100 hits across 10 minutes.
        for minute in 0..10 {
            for i in 0..10 {
                let d = limiter.hit("ip", T0 + minute * 60_000 + i);
                assert!(d.allowed, "minute {minute} hit {i}");
            }
        }
        let denied = limiter.hit("ip", T0 + 10 * 60_000);
        assert!(!denied.allowed);
        assert_eq!(denied.reason, Some("day"));
        // Window ends at T0 + DAY: retry is DAY - (now - dayStart) = DAY - 600_000.
        assert_eq!(denied.retry_after_seconds, Some((DAY - 600_000) / 1000));
        assert_eq!(denied.remaining_day, 0);
        assert!(limiter.hit("ip", T0 + DAY).allowed, "day window resets");
    }

    #[test]
    fn sweep_drops_only_fully_stale_buckets() {
        let limiter = RateLimiter::new(T0);
        let _ = limiter.hit("old", T0);
        // 20 minutes on: the sweep runs (20 min >= 10 min) but "old" is not a day stale yet.
        let mid_at = T0 + 20 * MINUTE;
        let _ = limiter.hit("mid", mid_at);
        assert_eq!(limiter.size(), 2);
        // A day and a minute later: sweep drops "old" (both windows lapsed) but keeps "mid"
        // (its day window is 19 minutes short of a day).
        let later = T0 + DAY + MINUTE + 1;
        let _ = limiter.hit("x", later);
        assert_eq!(limiter.size(), 2, "old removed, mid + x kept");
    }

    #[test]
    fn different_ips_are_independent() {
        let limiter = RateLimiter::new(T0);
        for _ in 0..10 {
            assert!(limiter.hit("a", T0).allowed);
        }
        assert!(!limiter.hit("a", T0).allowed);
        assert!(limiter.hit("b", T0).allowed);
    }
}
