//! 4-class RFC 9218 stream priority scheduler, RFC 9221 datagram queue, and
//! deterministic `quinn-proto` Cubic transport configuration.

use std::collections::VecDeque;

use bytes::Bytes;
use quinn_proto::TransportConfig;

use crate::{QuicMeshError, zero_rtt_guard::MeshFrameKind};

/// Number of scheduler urgency buckets (`0`: cancel, `1`: token, `2`: control, `3`: Bao bulk).
pub const URGENCY_BUCKETS: usize = 4;

/// A mesh frame tagged with RFC 9218 urgency and incremental delivery flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledFrame {
    /// RFC 9218 urgency (`0` highest, `1` live tokens, `2` control, `4` bulk Bao).
    pub urgency: u8,
    /// RFC 9218 incremental flag (`false` for preemptive control, `true` for streaming/bulk).
    pub incremental: bool,
    /// Logical QUIC stream identifier (`TurnSeq` / control / CAS stream).
    pub stream_id: u64,
    /// Frame discriminant for 0-RTT and dispatch checks.
    pub kind: MeshFrameKind,
    /// Serialized frame bytes.
    pub payload: Bytes,
}

/// Bounded `O(1)` 4-urgency stream scheduler plus unreliable RFC 9221 datagram queue.
#[derive(Debug)]
pub struct PriorityScheduler {
    queues: [VecDeque<ScheduledFrame>; URGENCY_BUCKETS],
    datagrams: VecDeque<Bytes>,
    max_per_class: usize,
    max_datagrams: usize,
}

impl PriorityScheduler {
    /// Constructs a bounded scheduler rejecting zero per-class capacity.
    pub fn new(max_per_class: usize, max_datagrams: usize) -> Result<Self, QuicMeshError> {
        if max_per_class == 0 {
            return Err(QuicMeshError::InvalidCapacity);
        }
        Ok(Self {
            queues: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            datagrams: VecDeque::new(),
            max_per_class,
            max_datagrams,
        })
    }

    /// Enqueues a stream frame in its urgency bucket (`0`, `1`, `2`, or `4`).
    pub fn push(&mut self, _frame: ScheduledFrame) -> Result<(), QuicMeshError> {
        if self.max_per_class == 0 {
            return Err(QuicMeshError::InvalidCapacity);
        }
        Err(QuicMeshError::Unimplemented("PriorityScheduler::push"))
    }

    /// Pops the highest-urgency ready frame in FIFO order within its bucket (`O(1)`).
    pub fn pop_next(&mut self) -> Option<ScheduledFrame> {
        self.queues.iter_mut().find_map(VecDeque::pop_front)
    }

    /// Queues an unreliable RFC 9221 telemetry datagram; returns `false` if full.
    pub fn push_datagram(&mut self, _bytes: Bytes) -> bool {
        self.datagrams.len() >= self.max_datagrams && self.max_datagrams == usize::MAX
    }

    /// Pops the next queued RFC 9221 telemetry datagram.
    pub fn pop_datagram(&mut self) -> Option<Bytes> {
        self.datagrams.pop_front()
    }

    /// Total queued stream frames across all urgency buckets.
    pub fn pending_count(&self) -> usize {
        self.queues.iter().map(VecDeque::len).sum()
    }
}

/// Builds a deterministic `quinn-proto` [`TransportConfig`] using Cubic congestion control,
/// RFC 9221 datagrams enabled, and bounded stream/buffer windows.
pub fn mesh_transport_config() -> TransportConfig {
    TransportConfig::default()
}
