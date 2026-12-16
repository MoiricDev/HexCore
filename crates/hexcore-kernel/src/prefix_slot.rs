//! Bounded physical GPU `PrefixSlotTable` metadata and KV-slot restore planner.
//!
//! Tracks active `(zone1_sha256, zone2_sha256)` prefix hashes mapped to physical
//! backend KV-cache slot identifiers with deterministic LRU eviction so repeated
//! turns and `1`-step `[COUNTEREXAMPLE]` CEGIS repair passes restore resident KV
//! prefixes in `O(T_z3)` prefill work instead of recomputing Zones 1 and 2.
//!
//! Time complexity: `O(PREFIX_SLOT_CAPACITY)` = `O(1)` per lookup, commit, or invalidation.
//! Space complexity: `O(PREFIX_SLOT_CAPACITY)` = `O(1)` fixed inline array (`0` heap allocs).

/// Fixed maximum number of concurrent physical prefix KV slots tracked per client.
pub const PREFIX_SLOT_CAPACITY: usize = 8;

/// Cryptographic identity of an immutable `(Zone 1, Zone 2)` prefix snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixSlotKey {
    pub zone1_sha256: [u8; 32],
    pub zone2_sha256: [u8; 32],
}

impl PrefixSlotKey {
    /// Constructs a [`PrefixSlotKey`] from SHA-256 digests of Zones 1 and 2 (`O(1)`).
    #[must_use]
    pub const fn new(zone1_sha256: [u8; 32], zone2_sha256: [u8; 32]) -> Self {
        Self {
            zone1_sha256,
            zone2_sha256,
        }
    }
}

/// Active binding between a [`PrefixSlotKey`] and a physical GPU KV-cache slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixSlotEntry {
    pub slot_id: u32,
    pub key: PrefixSlotKey,
    pub kv_epoch: u64,
    pub cached_prefix_tokens: u64,
    pub last_touch_tick: u64,
}

/// Deterministic KV-prefill plan emitted before dispatching a turn to a sovereign engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixRestorePlan {
    /// Restore resident KV prefix from physical `slot_id` and prefill only `Zone 3` (`O(T_z3)`).
    RestoreSlot {
        slot_id: u32,
        kv_epoch: u64,
        cached_prefix_tokens: u64,
    },
    /// Prefix absent from table; full Zone 1+2+3 prefill is required.
    FullPrefill,
}

/// Pure `#![no_std]` bounded LRU table mapping `(zone1_sha256, zone2_sha256)` to physical KV slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixSlotTable {
    entries: [Option<PrefixSlotEntry>; PREFIX_SLOT_CAPACITY],
    tick: u64,
}

impl Default for PrefixSlotTable {
    /// Returns an empty [`PrefixSlotTable`] (`O(1)`).
    fn default() -> Self {
        Self::new()
    }
}

impl PrefixSlotTable {
    /// Creates an empty fixed-capacity [`PrefixSlotTable`] (`O(1)` time & aux space, `0` allocs).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; PREFIX_SLOT_CAPACITY],
            tick: 0,
        }
    }

    /// Looks up `key` and returns a [`PrefixRestorePlan`], updating the LRU touch tick on hit (`O(1)`).
    pub fn plan_restore(&mut self, key: PrefixSlotKey) -> PrefixRestorePlan {
        self.tick = self.tick.saturating_add(1);
        let now = self.tick;
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.key == key
            {
                entry.last_touch_tick = now;
                return PrefixRestorePlan::RestoreSlot {
                    slot_id: entry.slot_id,
                    kv_epoch: entry.kv_epoch,
                    cached_prefix_tokens: entry.cached_prefix_tokens,
                };
            }
        }
        PrefixRestorePlan::FullPrefill
    }

    /// Records a committed physical GPU KV-slot binding returned by the serving engine (`O(1)`).
    ///
    /// Maintains a 1-to-1 bijection between active `key`s and `slot_id`s: if either the same `key`
    /// or the same physical `slot_id` was previously occupied, the stale entry is replaced cleanly.
    /// When full, evicts the least-recently-touched entry deterministically.
    pub fn record_commit(
        &mut self,
        key: PrefixSlotKey,
        slot_id: u32,
        kv_epoch: u64,
        cached_prefix_tokens: u64,
    ) -> PrefixSlotEntry {
        self.tick = self.tick.saturating_add(1);
        let new_entry = PrefixSlotEntry {
            slot_id,
            key,
            kv_epoch,
            cached_prefix_tokens,
            last_touch_tick: self.tick,
        };

        // Clear any stale alias for either `key` or physical `slot_id`.
        let mut reuse_idx: Option<usize> = None;
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            if let Some(existing) = slot
                && (existing.key == key || existing.slot_id == slot_id)
            {
                *slot = None;
                if reuse_idx.is_none() {
                    reuse_idx = Some(idx);
                }
            }
        }
        if let Some(idx) = reuse_idx {
            self.entries[idx] = Some(new_entry);
            return new_entry;
        }

        // Prefer the first empty slot.
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(new_entry);
                return new_entry;
            }
        }

        // Full: evict lowest `last_touch_tick` (deterministic tie-break by lowest index).
        let mut victim_idx = 0usize;
        let mut min_tick = u64::MAX;
        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot
                && entry.last_touch_tick < min_tick
            {
                min_tick = entry.last_touch_tick;
                victim_idx = idx;
            }
        }
        self.entries[victim_idx] = Some(new_entry);
        new_entry
    }

    /// Returns a read-only view of the slot bound to `key` without mutating LRU order (`O(1)`).
    #[must_use]
    pub fn get_by_key(&self, key: PrefixSlotKey) -> Option<PrefixSlotEntry> {
        for slot in self.entries.iter().flatten() {
            if slot.key == key {
                return Some(*slot);
            }
        }
        None
    }

    /// Invalidates any entry mapped to physical `slot_id` (`O(1)`).
    pub fn invalidate_slot(&mut self, slot_id: u32) -> bool {
        let mut removed = false;
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.slot_id == slot_id
            {
                *slot = None;
                removed = true;
            }
        }
        removed
    }

    /// Invalidates any entry mapped to `key` (`O(1)`).
    pub fn invalidate_key(&mut self, key: PrefixSlotKey) -> bool {
        let mut removed = false;
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.key == key
            {
                *slot = None;
                removed = true;
            }
        }
        removed
    }

    /// Returns the number of occupied prefix slots (`O(1)`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` when no prefix slots are occupied (`O(1)`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all cached slot bindings (`O(1)`).
    pub fn clear(&mut self) {
        self.entries = [None; PREFIX_SLOT_CAPACITY];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(tag: u8) -> PrefixSlotKey {
        PrefixSlotKey::new([tag; 32], [tag.wrapping_add(1); 32])
    }

    #[test]
    fn commit_then_plan_restore_hits_and_tracks_epoch() {
        let mut table = PrefixSlotTable::new();
        assert!(table.is_empty());
        assert_eq!(table.plan_restore(key(1)), PrefixRestorePlan::FullPrefill);

        table.record_commit(key(1), 3, 10, 512);
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.plan_restore(key(1)),
            PrefixRestorePlan::RestoreSlot {
                slot_id: 3,
                kv_epoch: 10,
                cached_prefix_tokens: 512,
            }
        );
    }

    #[test]
    fn physical_slot_reassignment_evicts_previous_key_on_same_slot_id() {
        let mut table = PrefixSlotTable::new();
        table.record_commit(key(1), 0, 1, 100);
        table.record_commit(key(2), 0, 2, 200);
        assert_eq!(table.len(), 1);
        assert_eq!(table.plan_restore(key(1)), PrefixRestorePlan::FullPrefill);
        assert_eq!(
            table.plan_restore(key(2)),
            PrefixRestorePlan::RestoreSlot {
                slot_id: 0,
                kv_epoch: 2,
                cached_prefix_tokens: 200,
            }
        );
    }

    #[test]
    fn lru_eviction_replaces_least_recently_touched_entry() {
        let mut table = PrefixSlotTable::new();
        for i in 0..PREFIX_SLOT_CAPACITY {
            table.record_commit(key(i as u8), i as u32, i as u64, 64);
        }
        assert_eq!(table.len(), PREFIX_SLOT_CAPACITY);
        // Touch key(0) so key(1) becomes the LRU victim.
        assert!(matches!(
            table.plan_restore(key(0)),
            PrefixRestorePlan::RestoreSlot { slot_id: 0, .. }
        ));
        table.record_commit(key(99), 99, 99, 128);
        assert_eq!(table.len(), PREFIX_SLOT_CAPACITY);
        assert_eq!(table.plan_restore(key(1)), PrefixRestorePlan::FullPrefill);
        assert!(table.get_by_key(key(0)).is_some());
        assert!(table.get_by_key(key(99)).is_some());
    }
}
