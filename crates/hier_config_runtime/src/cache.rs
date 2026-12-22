//! Deterministic bounded LRU cache backed by `BTreeMap` (zero external dependencies).

use std::collections::BTreeMap;

/// Bounded least-recently-used (LRU) cache with deterministic `BTreeMap` eviction order.
#[derive(Debug)]
pub struct BoundedLru<K, V> {
    max_entries: usize,
    next_tick: u64,
    entries: BTreeMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
}

impl<K: Ord + Clone, V> BoundedLru<K, V> {
    /// Creates an empty LRU cache with at most `max_entries` retained entries.
    pub const fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            next_tick: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    /// Number of entries currently stored in the cache.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the cache contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    const fn alloc_tick(&mut self) -> u64 {
        self.next_tick = self.next_tick.wrapping_add(1);
        self.next_tick
    }

    /// Looks up `key`, promoting it to most-recently-used on hit.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        let new_tick = self.alloc_tick();
        if let Some((old_tick, _)) = self.entries.get_mut(key) {
            let prev = *old_tick;
            *old_tick = new_tick;
            self.order.remove(&prev);
            self.order.insert(new_tick, key.clone());
            self.entries.get(key).map(|(_, v)| v)
        } else {
            None
        }
    }

    /// Inserts or updates `key`, evicting the least-recently-used entry when at capacity.
    pub fn insert(&mut self, key: K, value: V) {
        if self.max_entries == 0 {
            return;
        }
        let new_tick = self.alloc_tick();
        if let Some((old_tick, old_val)) = self.entries.get_mut(&key) {
            let prev = *old_tick;
            *old_tick = new_tick;
            *old_val = value;
            self.order.remove(&prev);
            self.order.insert(new_tick, key);
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
        self.order.insert(new_tick, key.clone());
        self.entries.insert(key, (new_tick, value));
    }

    /// Retains only entries matching `pred`, keeping the LRU order index synchronized.
    pub fn retain(&mut self, mut pred: impl FnMut(&K, &V) -> bool) {
        let order = &mut self.order;
        self.entries.retain(|k, (tick, v)| {
            let keep = pred(k, v);
            if !keep {
                order.remove(tick);
            }
            keep
        });
    }

    /// Iterates over all currently cached values without changing LRU recency.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values().map(|(_, v)| v)
    }

    /// Drops all entries from the cache and returns the number of removed items.
    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        self.order.clear();
        n
    }
}
