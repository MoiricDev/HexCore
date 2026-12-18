//! Pure-Rust `GlobalAlloc` wrapper and differential allocation scaling ratchet.
//!
//! Replaces heavyweight external heap profilers on deterministic verification lanes:
//! tracks total allocations, bytes allocated, live bytes, and peak live bytes using
//! lock-free atomics over [`std::alloc::System`].
//!
//! Time complexity: `O(1)` per allocation/deallocation and per ratchet check.
//! Space complexity: `O(1)` (four `AtomicUsize` counters, zero heap overhead).

use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::{AtomicUsize, Ordering};
use std::alloc::System;

/// Cumulative and live heap allocation snapshot captured from [`CountingAlloc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocSnapshot {
    pub allocs: usize,
    pub bytes: usize,
    pub live_bytes: usize,
    pub peak_live_bytes: usize,
}

/// Allocation delta observed across a single measured closure invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocDelta {
    pub allocs: usize,
    pub bytes: usize,
    pub peak_live_bytes: usize,
}

/// Target allocation scaling envelope enforced by [`check_alloc_scaling`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalingBudget {
    /// Strict zero-allocation hot path (e.g., `StepArena`-backed projections).
    ZeroAlloc,
    /// Linear-or-better scaling between `small_n` and `large_n` where
    /// `large.allocs <= max_ratio * small.allocs.max(1)` (e.g., `N=32` vs `N=512`, `max_ratio=20`).
    Linear {
        small_n: usize,
        large_n: usize,
        max_ratio: usize,
    },
}

/// Minimal lock-free [`GlobalAlloc`] wrapper over [`std::alloc::System`].
pub struct CountingAlloc {
    allocs: AtomicUsize,
    bytes: AtomicUsize,
    live_bytes: AtomicUsize,
    peak_live_bytes: AtomicUsize,
}

impl CountingAlloc {
    /// Creates a zero-initialized [`CountingAlloc`] suitable for `#[global_allocator]` (`O(1)`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allocs: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            live_bytes: AtomicUsize::new(0),
            peak_live_bytes: AtomicUsize::new(0),
        }
    }

    /// Reads current counter values (`O(1)`).
    #[must_use]
    pub fn snapshot(&self) -> AllocSnapshot {
        AllocSnapshot {
            allocs: self.allocs.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            live_bytes: self.live_bytes.load(Ordering::Relaxed),
            peak_live_bytes: self.peak_live_bytes.load(Ordering::Relaxed),
        }
    }

    /// Resets cumulative counters and re-baselines `peak_live_bytes` to current `live_bytes` (`O(1)`).
    pub fn reset(&self) {
        self.allocs.store(0, Ordering::Relaxed);
        self.bytes.store(0, Ordering::Relaxed);
        let live = self.live_bytes.load(Ordering::Relaxed);
        self.peak_live_bytes.store(live, Ordering::Relaxed);
    }

    /// Executes `f` and returns its result alongside the exact [`AllocDelta`] incurred (`O(1)` overhead).
    pub fn measure<R>(&self, f: impl FnOnce() -> R) -> (R, AllocDelta) {
        let live_before = self.live_bytes.load(Ordering::Relaxed);
        self.peak_live_bytes.store(live_before, Ordering::Relaxed);
        let before = self.snapshot();
        let res = f();
        let after = self.snapshot();
        let delta = AllocDelta {
            allocs: after.allocs.saturating_sub(before.allocs),
            bytes: after.bytes.saturating_sub(before.bytes),
            peak_live_bytes: after.peak_live_bytes.saturating_sub(live_before),
        };
        (res, delta)
    }

    #[inline]
    fn record_alloc(&self, size: usize) {
        self.allocs.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(size, Ordering::Relaxed);
        let now_live = self.live_bytes.fetch_add(size, Ordering::Relaxed) + size;
        let _ = self.peak_live_bytes.fetch_max(now_live, Ordering::Relaxed);
    }

    #[inline]
    fn record_dealloc(&self, size: usize) {
        let _ = self
            .live_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(size))
            });
    }
}

impl Default for CountingAlloc {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(unsafe_code)]
// SAFETY: Delegates all raw allocation invariants directly to `std::alloc::System`
// without modifying layout, alignment, or returned pointers; atomic counter updates
// are lock-free and never recurse into the global allocator.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.record_dealloc(layout.size());
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            self.record_dealloc(layout.size());
            self.record_alloc(new_size);
        }
        out
    }
}

/// Verifies that `small` and `large` measured allocation deltas stay within `budget` (`O(1)`).
pub fn check_alloc_scaling(
    label: &str,
    budget: ScalingBudget,
    small: AllocDelta,
    large: AllocDelta,
) -> Result<(), String> {
    match budget {
        ScalingBudget::ZeroAlloc => {
            if small.allocs > 0 || large.allocs > 0 {
                return Err(format!(
                    "alloc ratchet `{label}` violated ZeroAlloc: small={} allocs ({} B), large={} allocs ({} B)",
                    small.allocs, small.bytes, large.allocs, large.bytes
                ));
            }
            Ok(())
        }
        ScalingBudget::Linear {
            small_n,
            large_n,
            max_ratio,
        } => {
            let baseline = small.allocs.max(1);
            let ceiling = baseline.saturating_mul(max_ratio);
            if large.allocs > ceiling {
                return Err(format!(
                    "alloc ratchet `{label}` violated Linear bound (N={small_n}->{large_n}, max_ratio={max_ratio}x): small={} allocs ({} B), large={} allocs ({} B), ceiling={} allocs",
                    small.allocs, small.bytes, large.allocs, large.bytes, ceiling
                ));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_alloc_scaling_enforces_zero_alloc_and_linear_bounds() {
        let zero = AllocDelta {
            allocs: 0,
            bytes: 0,
            peak_live_bytes: 0,
        };
        let one = AllocDelta {
            allocs: 1,
            bytes: 64,
            peak_live_bytes: 64,
        };
        assert!(check_alloc_scaling("arena", ScalingBudget::ZeroAlloc, zero, zero).is_ok());
        assert!(check_alloc_scaling("arena", ScalingBudget::ZeroAlloc, zero, one).is_err());

        let linear = ScalingBudget::Linear {
            small_n: 32,
            large_n: 512,
            max_ratio: 20,
        };
        let s32 = AllocDelta {
            allocs: 4,
            bytes: 1_024,
            peak_live_bytes: 512,
        };
        let ok512 = AllocDelta {
            allocs: 64,
            bytes: 16_384,
            peak_live_bytes: 8_192,
        };
        let quad512 = AllocDelta {
            allocs: 1_024,
            bytes: 262_144,
            peak_live_bytes: 65_536,
        };
        assert!(check_alloc_scaling("linear_ok", linear, s32, ok512).is_ok());
        assert!(check_alloc_scaling("quadratic_fail", linear, s32, quad512).is_err());
    }
}
