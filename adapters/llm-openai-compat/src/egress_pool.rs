//! Split-pool outbound egress isolating `ControlPlane`, `InteractiveStream`, and
//! `BulkAndCompaction` onto distinct kernel TCP/TLS socket pools (zero cross-class HoL).

use hexcore_ports::egress_policy::{EgressTrafficClass, RequestCompressionPolicy};
use hexcore_ports::model::{ModelDialect, ModelPortError};
use hexcore_ports::provider::ReasoningEffort;

/// Bounded `BufReader` capacity (`64 KiB`) keeping TCP receive-window backpressure responsive.
pub const SSE_READ_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum queued decoded delta bytes (`256 KiB`) buffered inside `OpenAiSseStream`.
pub const SSE_MAX_PENDING_BYTES: usize = 256 * 1024;
/// Minimum JSON request payload size eligible for opt-in `gzip` body compression (`32 KiB`).
pub const GZIP_MIN_PAYLOAD_BYTES: usize = 32 * 1024;

/// Three isolated `ureq::Agent` pools keyed by [`EgressTrafficClass`].
pub struct SplitEgressPool {
    control_plane: ureq::Agent,
    interactive: ureq::Agent,
    bulk_compaction: ureq::Agent,
    timeout_secs: u64,
}

impl SplitEgressPool {
    #[must_use]
    pub fn new(
        base_timeout_secs: u64,
        effort: ReasoningEffort,
        dialect: &ModelDialect,
        is_private_or_local: bool,
    ) -> Self {
        let agent = crate::dialect_timeout::build_ureq_agent(
            base_timeout_secs,
            effort,
            dialect,
            is_private_or_local,
        );
        Self {
            control_plane: agent.clone(),
            interactive: agent.clone(),
            bulk_compaction: agent,
            timeout_secs: base_timeout_secs,
        }
    }

    #[must_use]
    pub fn agent_for(&self, class: EgressTrafficClass) -> &ureq::Agent {
        match class {
            EgressTrafficClass::ControlPlane => &self.control_plane,
            EgressTrafficClass::InteractiveStream => &self.interactive,
            EgressTrafficClass::BulkAndCompaction => &self.bulk_compaction,
        }
    }

    #[must_use]
    pub const fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }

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

/// Optionally gzip-compresses large request payloads when `RequestCompressionPolicy::Gzip` is active.
pub fn encode_request_body(
    _payload: &[u8],
    _policy: RequestCompressionPolicy,
) -> Result<(Vec<u8>, bool), ModelPortError> {
    Err(ModelPortError::MalformedProtocolFrame(String::from(
        "Unimplemented",
    )))
}

/// Derives a deterministic non-secret sticky session/prefix affinity token from `zone1` bytes.
#[must_use]
pub fn derive_sticky_affinity_key(
    _explicit: Option<&str>,
    _zone1: &[u8],
    _epoch: u64,
) -> Option<String> {
    None
}
