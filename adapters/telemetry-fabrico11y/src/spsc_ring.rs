//! Lock-free, `#![forbid(unsafe_code)]`, cache-line-aligned SPSC telemetry ring.
//!
//! Producer stalls never propagate into LLM token ingestion: when the ring is full,
//! `try_push` drops conservatively if the next slot's consumer has not yet released
//! `slot.seq`, atomically increments `dropped_facts_count`, and returns `false`.
//! `Slot` is `64`-byte aligned (`#[repr(align(64))]`) to eliminate adjacent-slot false
//! sharing and split-cache-line tears.
//!
//! # Time and Space Complexity
//! - `try_push` / `try_pop`: `O(1)` lock-free under single-producer / single-consumer
//!   execution (bounded Vyukov sequence-tagged CAS slots safe for concurrent `&self`
//!   callers; not wait-free under contention).
//! - Space: `O(C)` for power-of-two capacity `C`, with `64`-byte aligned slots plus
//!   `64`-byte padded head/tail/drop cursors.
//!
//! # Driving Complexity Lower
//! Lower bound is `Omega(1)` per fact with `Omega(1)` cross-core cache-line bounce when
//! producer and consumer run on separate cores. Next lowering batches `B` facts per
//! consumer-visible sequence publish to amortize cross-core invalidation by `1/B`.

use std::sync::atomic::{AtomicU64, Ordering};

/// Cache-line-aligned (`64 B`) atomic cursor eliminating false sharing between cores.
#[repr(align(64))]
#[derive(Debug)]
pub struct CacheAlignedAtomicU64(pub AtomicU64);

impl CacheAlignedAtomicU64 {
    /// Creates a new cache-line-aligned atomic initialized to `value`.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }
}

/// Compact 16-byte telemetry fact stored inside [`SpscTelemetryRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpscTelemetryFact {
    /// Packed fact kind tag and turn/event sequence identifier.
    pub kind_and_seq: u64,
    /// Measured duration in nanoseconds or counter payload.
    pub value_ns: u64,
}

#[repr(align(64))]
#[derive(Debug)]
struct Slot {
    seq: AtomicU64,
    kind_and_seq: AtomicU64,
    value_ns: AtomicU64,
}

const _: () = assert!(core::mem::align_of::<Slot>() == 64 && core::mem::size_of::<Slot>() == 64);

/// Bounded `#![forbid(unsafe_code)]` lock-free SPSC ring buffer for telemetry facts.
#[derive(Debug)]
pub struct SpscTelemetryRing {
    slots: Box<[Slot]>,
    mask: usize,
    head: CacheAlignedAtomicU64,
    tail: CacheAlignedAtomicU64,
    dropped: CacheAlignedAtomicU64,
}

impl SpscTelemetryRing {
    /// Allocates a bounded power-of-two ring (`capacity >= 2`).
    pub fn new(capacity: usize) -> Result<Self, &'static str> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return Err("SPSC capacity must be a power of two >= 2");
        }
        let slots = (0..capacity)
            .map(|i| Slot {
                seq: AtomicU64::new(i as u64),
                kind_and_seq: AtomicU64::new(0),
                value_ns: AtomicU64::new(0),
            })
            .collect();
        Ok(Self {
            slots,
            mask: capacity - 1,
            head: CacheAlignedAtomicU64::new(0),
            tail: CacheAlignedAtomicU64::new(0),
            dropped: CacheAlignedAtomicU64::new(0),
        })
    }

    /// Non-blocking enqueue (safe for concurrent `&self` callers); increments drop counter on full.
    pub fn try_push(&self, fact: SpscTelemetryFact) -> bool {
        let mut pos = self.head.0.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[(pos as usize) & self.mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos);
            if diff == 0 {
                match self.head.0.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Release,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        slot.kind_and_seq
                            .store(fact.kind_and_seq, Ordering::Relaxed);
                        slot.value_ns.store(fact.value_ns, Ordering::Relaxed);
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return true;
                    }
                    Err(next) => pos = next,
                }
            } else if diff > (u64::MAX / 2) {
                self.dropped.0.fetch_add(1, Ordering::Relaxed);
                return false;
            } else {
                pos = self.head.0.load(Ordering::Relaxed);
            }
        }
    }

    /// Non-blocking dequeue (safe for concurrent `&self` callers); returns `None` when empty.
    pub fn try_pop(&self) -> Option<SpscTelemetryFact> {
        let mut pos = self.tail.0.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[(pos as usize) & self.mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos.wrapping_add(1));
            if diff == 0 {
                match self.tail.0.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Release,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let fact = SpscTelemetryFact {
                            kind_and_seq: slot.kind_and_seq.load(Ordering::Relaxed),
                            value_ns: slot.value_ns.load(Ordering::Relaxed),
                        };
                        slot.seq
                            .store(pos.wrapping_add(self.slots.len() as u64), Ordering::Release);
                        return Some(fact);
                    }
                    Err(next) => pos = next,
                }
            } else if diff > (u64::MAX / 2) {
                return None;
            } else {
                pos = self.tail.0.load(Ordering::Relaxed);
            }
        }
    }

    /// Number of facts dropped due to full-ring backpressure.
    #[must_use]
    pub fn dropped_facts_count(&self) -> u64 {
        self.dropped.0.load(Ordering::Relaxed)
    }

    /// Ring slot capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Approximate queued fact count.
    #[must_use]
    pub fn len(&self) -> usize {
        let t = self.tail.0.load(Ordering::Acquire);
        let h = self.head.0.load(Ordering::Acquire);
        let diff = h.wrapping_sub(t);
        if diff > (u64::MAX / 2) {
            0
        } else {
            (diff as usize).min(self.slots.len())
        }
    }

    /// Returns whether the ring appears empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
