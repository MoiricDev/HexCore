//! Pure Sans-I/O QUIC mesh transport adapter (`quinn-proto 0.11.19`).
//!
//! Zero OS sockets, zero ambient clocks: all I/O and `Instant` values are injected
//! by the caller so packet loss, jitter, reordering, and NAT migration replay
//! deterministically in unit tests.
//!
//! # Time and Space Complexity
//! - `0-RTT` guard: `O(1)` time, `0 B` phantom typestate (`FrameGate<Phase>`).
//! - 4-urgency scheduler push/pop: `O(1)` over `[VecDeque; 4]` buckets.
//! - Bao/BLAKE3 eager manifest build: `O(B + (B/1024) log(B/1024))` time and space
//!   for a `B`-byte blob; single-chunk proof size `O(log(B/1024))`.
//! - Incremental chunk verify: `O(C + log(B/1024))` for chunk `C <= 1024` bytes.
//!
//! # Driving Complexity Lower
//! Lower bound is `Omega(B)` for hashing every byte of an unseen CAS blob and
//! `Omega(log(B/1024))` per independent chunk Merkle proof. Next lowerings store
//! only the `O(B)` tree levels (generating per-chunk proofs on demand instead of
//! eagerly) and coalesce adjacent verified ranges via Bao outboard interval proofs.

#![forbid(unsafe_code)]

pub mod bao_cas;
pub mod scheduler;
pub mod zero_rtt_guard;

use core::fmt;

pub use bao_cas::*;
pub use scheduler::*;
pub use zero_rtt_guard::*;

/// Explicit error type for the Sans-I/O QUIC mesh transport adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicMeshError {
    /// Non-idempotent state-mutating frame rejected prior to `HandshakeConfirmed`.
    ZeroRttMutationForbidden(MeshFrameKind),
    /// Incremental Bao/BLAKE3 verification failed on the indicated 1 KiB chunk.
    BaoChunkCorrupted { chunk_index: u32 },
    /// Chunk metadata length or index did not match the declared total blob length.
    BaoLengthMismatch,
    /// Scheduler urgency class outside `{0, 1, 2, 4}`.
    InvalidUrgency(u8),
    /// Scheduler bucket reached configured capacity bound.
    QueueFull,
    /// Invalid zero capacity passed to scheduler constructor.
    InvalidCapacity,
}

impl fmt::Display for QuicMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for QuicMeshError {}
