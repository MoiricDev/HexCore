//! Zero-cost typestate and runtime replay guard banning mutating frames in 0-RTT.

use core::marker::PhantomData;

use crate::QuicMeshError;

/// Mesh frame discriminants carried over QUIC streams and RFC 9221 datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshFrameKind {
    /// Idempotent read: fetch current session summary digest.
    GetSessionDigest,
    /// Idempotent read: subscribe to telemetry facts from a sequence cursor.
    SubscribeTelemetryFromSeq,
    /// State-mutating: submit a prompt turn (1-RTT only).
    SubmitPrompt,
    /// State-mutating: approve a tool warrant (1-RTT only).
    ApproveTool,
    /// State-mutating: spawn a worker swarm (1-RTT only).
    SpawnSwarm,
    /// Preemptive control: cancel an active worktree (Urgency 0).
    CancelWorktree,
    /// Preemptive control: abort via circuit breaker (Urgency 0).
    CircuitBreakerAbort,
    /// Live unidirectional token delta (Urgency 1).
    TokenDelta,
    /// Verified 1 KiB Bao/BLAKE3 CAS chunk (Urgency 4).
    BaoCasChunk,
    /// Ephemeral unreliable RFC 9221 telemetry datagram.
    TelemetryDatagram,
}

/// Returns `true` strictly for pure idempotent read queries permitted on 0-RTT streams.
pub const fn is_idempotent_read(kind: MeshFrameKind) -> bool {
    matches!(
        kind,
        MeshFrameKind::GetSessionDigest | MeshFrameKind::SubscribeTelemetryFromSeq
    )
}

mod sealed {
    pub trait Phase {}
}

/// Zero-sized typestate marker before `HandshakeConfirmed` (0-RTT early data).
#[derive(Debug, PartialEq, Eq)]
pub struct ZeroRttPhase(());

/// Zero-sized typestate marker after `HandshakeConfirmed` (1-RTT forward secrecy).
#[derive(Debug, PartialEq, Eq)]
pub struct Confirmed1RttPhase(());

impl sealed::Phase for ZeroRttPhase {}
impl sealed::Phase for Confirmed1RttPhase {}

/// Zero-sized linear frame admission gate parameterized by QUIC handshake phase.
#[derive(Debug, PartialEq, Eq)]
pub struct FrameGate<Phase: sealed::Phase>(PhantomData<Phase>);

impl Default for FrameGate<ZeroRttPhase> {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameGate<ZeroRttPhase> {
    /// Constructs a 0-RTT frame gate permitting only idempotent read queries.
    pub const fn new() -> Self {
        Self(PhantomData)
    }

    /// Admits `kind` only if it is idempotent; rejects mutating frames fail-closed.
    pub fn admit_early(&self, kind: MeshFrameKind) -> Result<MeshFrameKind, QuicMeshError> {
        validate_early_data_frame(false, kind)
    }

    /// Transitions into `Confirmed1RttPhase` strictly after QUIC `HandshakeConfirmed`.
    pub const fn confirm_1rtt(self) -> FrameGate<Confirmed1RttPhase> {
        FrameGate(PhantomData)
    }
}

impl FrameGate<Confirmed1RttPhase> {
    /// Admits any frame once 1-RTT forward secrecy is confirmed.
    pub const fn admit(&self, kind: MeshFrameKind) -> MeshFrameKind {
        kind
    }
}

/// Runtime admission guard matching [`FrameGate`] for decoded incoming frames.
pub fn validate_early_data_frame(
    confirmed: bool,
    kind: MeshFrameKind,
) -> Result<MeshFrameKind, QuicMeshError> {
    if confirmed || is_idempotent_read(kind) {
        Ok(kind)
    } else {
        Err(QuicMeshError::ZeroRttMutationForbidden(kind))
    }
}
