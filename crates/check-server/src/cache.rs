//! `lib/cache.mjs`, line for line: an in-memory TTL map with a 5000-entry cap and FIFO eviction.
//!
//! The Node original is a `Map`: `set()` on an existing key replaces the value **without moving
//! it** in insertion order, and a new key is appended. Once the map has reached `MAX_ENTRIES`, the
//! next `set()` first deletes the oldest live entry — even when the key being set already exists.
//!
//! Keeping that order in Rust needs a sequence number per insertion: a queue of `(seq, key)`
//! tombstones would otherwise let a `get()`-expired or dropped key come back as a stale head and
//! evict a freshly inserted entry of the same name. `seq` makes the tombstone self-invalidating.

use std::collections::{HashMap, VecDeque};

/// `MAX_ENTRIES` in `lib/cache.mjs`.
pub const MAX_ENTRIES: usize = 5000;

#[derive(Debug, Clone)]
struct Entry<V> {
    value: V,
    expires_at: i64,
    seq: u64,
}

/// A faithful port of the oracle's cache module.
#[derive(Debug)]
pub struct TtlCache<V> {
    map: HashMap<String, Entry<V>>,
    order: VecDeque<(u64, String)>,
    seq: u64,
}

impl<V> Default for TtlCache<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> TtlCache<V> {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
        }
    }

    /// `get(key)`: expired entries are deleted and answer `None`.
    pub fn get(&mut self, key: &str, now: i64) -> Option<V>
    where
        V: Clone,
    {
        let hit = self.map.get(key)?;
        if hit.expires_at <= now {
            self.map.remove(key);
            return None;
        }
        Some(hit.value.clone())
    }

    /// `set(key, value, ttlMs)`: evict the oldest insertion first when the map is at the cap,
    /// then insert or replace in place.
    pub fn set(&mut self, key: &str, value: V, ttl_ms: i64, now: i64) {
        // Dead tombstones (expired or dropped keys) normally leave lazily when the map is at
        // the cap. A long-lived server that churns through short-TTL keys without ever filling
        // the map would otherwise grow `order` without bound, so compact once it holds twice
        // the cap: keep only entries whose `seq` still matches the live map, in order.
        if self.order.len() > MAX_ENTRIES * 2 {
            let map = &self.map;
            self.order
                .retain(|(seq, key)| map.get(key).is_some_and(|entry| entry.seq == *seq));
        }
        if self.map.len() >= MAX_ENTRIES {
            while let Some((seq, oldest)) = self.order.pop_front() {
                if self.map.get(&oldest).is_some_and(|entry| entry.seq == seq) {
                    self.map.remove(&oldest);
                    break;
                }
            }
        }
        let expires_at = now + ttl_ms;
        if let Some(entry) = self.map.get_mut(key) {
            entry.value = value;
            entry.expires_at = expires_at;
        } else {
            self.seq += 1;
            let seq = self.seq;
            self.map.insert(
                key.to_owned(),
                Entry {
                    value,
                    expires_at,
                    seq,
                },
            );
            self.order.push_back((seq, key.to_owned()));
        }
    }

    /// `drop(key)`.
    pub fn drop_key(&mut self, key: &str) {
        self.map.remove(key);
    }

    /// `clear()`.
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    /// `size()`.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// `ttlFor(state)`: a clean result is worth an hour, anything else five minutes.
pub fn ttl_for(state: check_core::State) -> i64 {
    if state == check_core::State::Ok {
        3_600_000
    } else {
        300_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_expires_and_deletes() {
        let mut cache = TtlCache::new();
        cache.set("a", 1, 1000, 0);
        assert_eq!(cache.get("a", 999), Some(1));
        assert_eq!(cache.get("a", 1000), None, "expiresAt <= now is expired");
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.get("missing", 0), None);
    }

    #[test]
    fn set_replaces_in_place_without_moving_order() {
        let mut cache = TtlCache::new();
        cache.set("a", 1, 10_000, 0);
        cache.set("b", 2, 10_000, 0);
        cache.set("a", 11, 20_000, 0); // replaces a; order stays a, b
        assert_eq!(cache.get("a", 1), Some(11));
        assert_eq!(cache.order.front().map(|(_, k)| k.as_str()), Some("a"));
    }

    #[test]
    fn eviction_drops_the_oldest_insertion_first() {
        let mut cache = TtlCache::new();
        for i in 0..MAX_ENTRIES {
            cache.set(&format!("k{i}"), i, 60_000, 0);
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
        cache.set("new", 7, 60_000, 0);
        assert_eq!(cache.len(), MAX_ENTRIES, "cap stays at MAX_ENTRIES");
        assert_eq!(cache.get("k0", 1), None, "oldest insertion was evicted");
        assert_eq!(cache.get("k1", 1), Some(1));
        assert_eq!(cache.get("new", 1), Some(7));
    }

    #[test]
    fn updating_an_existing_key_at_the_cap_still_evicts_the_oldest() {
        let mut cache = TtlCache::new();
        for i in 0..MAX_ENTRIES {
            cache.set(&format!("k{i}"), i, 60_000, 0);
        }
        // cache.mjs: `if (store.size >= MAX_ENTRIES)` runs unconditionally, so setting an
        // existing key at the cap first deletes the oldest entry (k0), then updates k5 in place.
        cache.set("k5", 555, 60_000, 0);
        assert_eq!(cache.len(), MAX_ENTRIES - 1);
        assert_eq!(cache.get("k0", 1), None);
        assert_eq!(cache.get("k5", 1), Some(555));
    }

    #[test]
    fn a_tombstone_does_not_evict_a_reinserted_key() {
        let mut cache = TtlCache::new();
        // Fill with MAX-1, drop k0, reinsert k0 (new seq, appended), then push over the cap.
        for i in 0..MAX_ENTRIES - 1 {
            cache.set(&format!("k{i}"), i, 60_000, 0);
        }
        cache.drop_key("k0");
        cache.set("k0", 999, 60_000, 0);
        cache.set("overflow", 1, 60_000, 0); // size == MAX now (MAX-2 + k0 + overflow)
        assert_eq!(cache.len(), MAX_ENTRIES);
        // Next set evicts in insertion order: k1 is the oldest live entry (k0's tombstone is
        // skipped), so the reinserted k0 must survive.
        cache.set("overflow2", 2, 60_000, 0);
        assert_eq!(cache.get("k0", 1), Some(999));
        assert_eq!(cache.get("k1", 1), None);
    }

    #[test]
    fn drop_and_clear() {
        let mut cache = TtlCache::new();
        cache.set("a", 1, 60_000, 0);
        cache.drop_key("a");
        assert_eq!(cache.get("a", 1), None);
        cache.set("b", 2, 60_000, 0);
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn tombstones_are_compacted_so_the_order_queue_stays_bounded() {
        let mut cache = TtlCache::new();
        // Churn 3 × MAX_ENTRIES short-lived keys: each previous key expires (get → map remove)
        // before the next set, so the map never reaches the cap and cap eviction never runs.
        for i in 0..(MAX_ENTRIES * 3) {
            let now = i as i64 * 10;
            if i > 0 {
                let previous = format!("k{}", i - 1);
                assert_eq!(cache.get(&previous, now), None, "previous key expired");
            }
            cache.set(&format!("k{i}"), i, 5, now);
        }
        assert_eq!(cache.len(), 1, "only the last key is live");
        assert!(
            cache.order.len() <= MAX_ENTRIES * 2 + 1,
            "order queue grew to {} — compaction did not run",
            cache.order.len()
        );
        let last_key = format!("k{}", MAX_ENTRIES * 3 - 1);
        let last_now = (MAX_ENTRIES * 3 - 1) as i64 * 10;
        assert_eq!(cache.get(&last_key, last_now), Some(MAX_ENTRIES * 3 - 1));
    }

    #[test]
    fn ttl_for_is_one_hour_clean_five_minutes_otherwise() {
        use check_core::State;
        assert_eq!(ttl_for(State::Ok), 3_600_000);
        assert_eq!(ttl_for(State::Warn), 300_000);
        assert_eq!(ttl_for(State::Fail), 300_000);
        assert_eq!(ttl_for(State::NotEvaluated), 300_000);
    }
}
