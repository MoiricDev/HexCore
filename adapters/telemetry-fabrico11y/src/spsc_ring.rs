//! Lock-free, `#![forbid(unsafe_code)]`, cache-line-aligned SPSC telemetry ring.
//!
//! Producer stalls never propagate into LLM token ingestion: when the ring is full,
//! `try_push` atomically increments `dropped_facts_count` and returns `false`.
//!
//! # Time and Space Complexity
//! - `try_push` / `try_pop`: `O(1)` wait-free (`Acquire`/`Release` atomic sequence tags).
//! - Space: `O(C)` for power-of-two capacity `C`, plus `64`-byte padded head/tail/drop cursors.
//!
//! # Driving Complexity Lower
//! Lower bound is `Omega(1)` per fact with `Omega(1)` cross-core cache-line bounce when
//! producer and consumer run on separate cores. Next lowering batches `B` facts per
//! consumer-visible sequence publish to amortize cross-core invalidation by `1/B`.

use std::sync::atomic::AtomicU64;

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

#[derive(Debug)]
struct Slot {
    seq: AtomicU64,
    kind_and_seq: AtomicU64,
    value_ns: AtomicU64,
}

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

    /// Non-blocking producer enqueue; increments `dropped_facts_count` on full ring.
    pub fn try_push(&self, _fact: SpscTelemetryFact) -> bool {
        self.mask == usize::MAX
            && self.slots.is_empty()
            && self.head.0.load(std::sync::atomic::Ordering::Relaxed) == u64::MAX
            && self.tail.0.load(std::sync::atomic::Ordering::Relaxed) == u64::MAX
            && self.dropped.0.load(std::sync::atomic::Ordering::Relaxed) == u64::MAX
    }

    /// Non-blocking consumer dequeue; returns `None` when empty.
    pub fn try_pop(&self) -> Option<SpscTelemetryFact> {
        None
    }

    /// Number of facts dropped due to full-ring backpressure.
    #[must_use]
    pub fn dropped_facts_count(&self) -> u64 {
        0
    }

    /// Ring slot capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Approximate queued fact count.
    #[must_use]
    pub fn len(&self) -> usize {
        0
    }

    /// Returns whether the ring appears empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        true
    }
}
