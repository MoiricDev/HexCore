//! Split-pool outbound egress isolating `ControlPlane`, `InteractiveStream`, and
//! `BulkAndCompaction` onto distinct kernel TCP/TLS socket pools (zero cross-class HoL).
//!
//! Time & space complexity:
//! - Pool dispatch (`SplitEgressPool::agent_for`): `O(1)` time / `O(1)` space via enum-indexed
//!   3-slot lookup over three independently constructed `ureq::Agent` connection pools.
//! - Sticky prefix affinity (`derive_sticky_affinity_key`): `O(|Zone1|)` time / `O(1)` auxiliary
//!   space once per compaction epoch, memoized to `O(1)` per repeat turn inside
//!   [`crate::OpenAiCompatAdapter`].
//! - Request compression (`encode_request_body`): `O(B_payload)` time and owned `Vec<u8>` buffer
//!   space (gzip when `RequestCompressionPolicy::Gzip` is active and `payload.len() >= GZIP_MIN_PAYLOAD_BYTES`).
//! - SSE stream buffering: `O(1)` bounded per-line memory via `64 KiB` `BufReader`
//!   (`SSE_READ_BUFFER_BYTES`) + bounded `<= 256 KiB` line reads (`SSE_MAX_PENDING_BYTES`).
//!
//! Driving Complexity Lower:
//! Reducing outbound wire bytes per turn from `O(B_z1 + B_z2 + B_z3)` to `O(B_delta)` requires
//! server-side `previous_response_id` / prefix-slot handles so clients transmit only incremental
//! delta turns rather than re-sending immutable Zone 1 and Zone 2 prefixes.

use std::io::{BufRead, Read, Write};

use hexcore_ports::egress_policy::{EgressTrafficClass, RequestCompressionPolicy};
use hexcore_ports::model::{ModelDialect, ModelPortError};
use hexcore_ports::provider::ReasoningEffort;

impl crate::OpenAiCompatAdapter {
    /// Overrides the [`hexcore_ports::model::ModelDescriptor`] advertised by this adapter.
    #[must_use]
    pub fn with_descriptor(mut self, descriptor: hexcore_ports::model::ModelDescriptor) -> Self {
        self.descriptor = descriptor;
        let d = self.descriptor.dialect;
        self.ensure_agent_timeout(&d);
        self
    }

    /// Selects the isolated egress pool (`ControlPlane`, `InteractiveStream`, `BulkAndCompaction`).
    #[must_use]
    pub fn with_traffic_class(mut self, class: EgressTrafficClass) -> Self {
        self.traffic_class = class;
        self
    }

    /// Configures opt-in request body compression (`None` by default until `UC-FW-05` verifies live).
    #[must_use]
    pub fn with_request_compression(mut self, policy: RequestCompressionPolicy) -> Self {
        self.request_compression = policy;
        self
    }

    /// Applies an optional `RequestCompressionPolicy` from validated `config.toml`.
    #[must_use]
    pub fn with_optional_compression(self, policy: Option<RequestCompressionPolicy>) -> Self {
        match policy {
            Some(p) => self.with_request_compression(p),
            None => self,
        }
    }
}

/// Bounded `BufReader` capacity (`64 KiB`) keeping TCP receive-window backpressure responsive.
pub const SSE_READ_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum queued decoded delta bytes (`256 KiB`) buffered inside `OpenAiSseStream`.
pub const SSE_MAX_PENDING_BYTES: usize = 256 * 1024;
/// Minimum JSON request payload size eligible for opt-in `gzip` body compression (`32 KiB`).
pub const GZIP_MIN_PAYLOAD_BYTES: usize = 32 * 1024;

const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

/// Three isolated `ureq::Agent` pools keyed by [`EgressTrafficClass`].
pub struct SplitEgressPool {
    control_plane: ureq::Agent,
    interactive: ureq::Agent,
    bulk_compaction: ureq::Agent,
    timeout_secs: u64,
}

impl SplitEgressPool {
    /// Builds three distinct `ureq::Agent` instances with independent connection pools and
    /// TCP/TLS sockets so stalled `BulkAndCompaction` traffic never blocks `ControlPlane`.
    #[must_use]
    pub fn new(
        base_timeout_secs: u64,
        effort: ReasoningEffort,
        dialect: &ModelDialect,
        is_private_or_local: bool,
    ) -> Self {
        let timeout_secs =
            crate::dialect_wire::effective_timeout_secs(base_timeout_secs, effort, dialect);
        let control_plane = crate::dialect_timeout::build_ureq_agent(
            base_timeout_secs,
            effort,
            dialect,
            is_private_or_local,
        );
        let interactive = crate::dialect_timeout::build_ureq_agent(
            base_timeout_secs,
            effort,
            dialect,
            is_private_or_local,
        );
        let bulk_compaction = crate::dialect_timeout::build_ureq_agent(
            base_timeout_secs,
            effort,
            dialect,
            is_private_or_local,
        );
        Self {
            control_plane,
            interactive,
            bulk_compaction,
            timeout_secs,
        }
    }

    /// Returns the isolated [`ureq::Agent`] pool for `class` in `O(1)`.
    #[must_use]
    pub fn agent_for(&self, class: EgressTrafficClass) -> &ureq::Agent {
        match class {
            EgressTrafficClass::ControlPlane => &self.control_plane,
            EgressTrafficClass::InteractiveStream => &self.interactive,
            EgressTrafficClass::BulkAndCompaction => &self.bulk_compaction,
        }
    }

    /// Returns the effective read timeout configured across all three pools.
    #[must_use]
    pub const fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }

    /// Rebuilds all three isolated pools after a dialect or effort timeout change.
    pub fn rebuild(
        &mut self,
        base_timeout_secs: u64,
        effort: ReasoningEffort,
        dialect: &ModelDialect,
        is_private_or_local: bool,
    ) {
        *self = Self::new(base_timeout_secs, effort, dialect, is_private_or_local);
    }
}

/// Compresses `payload` with fast `gzip` encoding (`O(B)`).
pub(crate) fn gzip_compress_bytes(payload: &[u8]) -> Result<Vec<u8>, ModelPortError> {
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity(payload.len() / 2),
        flate2::Compression::fast(),
    );
    encoder.write_all(payload).map_err(|err| {
        ModelPortError::MalformedProtocolFrame(format!("gzip encoding failed: {err}"))
    })?;
    encoder.finish().map_err(|err| {
        ModelPortError::MalformedProtocolFrame(format!("gzip finalization failed: {err}"))
    })
}

/// Optionally gzip-compresses large request payloads when `RequestCompressionPolicy::Gzip` is active.
pub fn encode_request_body(
    payload: &[u8],
    policy: RequestCompressionPolicy,
) -> Result<(Vec<u8>, bool), ModelPortError> {
    if policy == RequestCompressionPolicy::Gzip && payload.len() >= GZIP_MIN_PAYLOAD_BYTES {
        return Ok((gzip_compress_bytes(payload)?, true));
    }
    Ok((payload.to_vec(), false))
}

/// Reads a single SSE line bounded to `SSE_MAX_PENDING_BYTES` (`256 KiB`) to prevent unbounded RAM growth.
pub(crate) fn read_bounded_sse_line<R: BufRead>(
    reader: &mut R,
    line_buf: &mut String,
    partial_visible_bytes: usize,
) -> Result<usize, ModelPortError> {
    let n = reader
        .take((SSE_MAX_PENDING_BYTES + 1) as u64)
        .read_line(line_buf)
        .map_err(|_| ModelPortError::StreamDisconnected {
            partial_visible_bytes,
        })?;
    if n > SSE_MAX_PENDING_BYTES {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "SSE line exceeded maximum {SSE_MAX_PENDING_BYTES} bytes"
        )));
    }
    Ok(n)
}

/// Derives a deterministic non-secret sticky session/prefix affinity token from `zone1` bytes.
#[must_use]
pub fn derive_sticky_affinity_key(
    explicit: Option<&str>,
    zone1: &[u8],
    epoch: u64,
) -> Option<String> {
    if let Some(key) = explicit.map(str::trim).filter(|k| !k.is_empty()) {
        return Some(key.to_owned());
    }
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for byte in epoch.to_le_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    for &byte in zone1 {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    Some(format!("hx-z1-{epoch}-{hash:016x}"))
}
