#![forbid(unsafe_code)]

//! Zero-dependency `UnixStream` and loopback HTTP/1.1 dev-serve adapter for Acumen.

use std::path::{Component, Path, PathBuf};

use hexcore_kernel::json::Json;
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_ports::model::{
    CanonicalJsonSchema, CapabilityMask, DecisionOutcome, DeliberativeStreamPort, DispatchTiming,
    ModelDescriptor, ModelDialect, ModelPortError, ModelStreamDelta, ModelStreamPort,
    SamplingPolicy, ServingCustody, StochasticModelPort, StochasticReceipt, StratifiedPrompt,
    StructuredDecisionPort, TokenBreakdown, ToolGrammarMode, WeightFidelity,
};
use hexcore_ports::verification::sha256_bytes;

pub mod http_dev;
pub mod wire;

/// Transport endpoint mode for [`AcumenClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcumenTransportMode {
    /// Local Unix domain socket with 4B BE length-prefixed framing + 32B LE step trailers.
    UnixSocket {
        path: PathBuf,
        allow_ephemeral_dev: bool,
    },
    /// Local loopback HTTP/1.1 `POST /v1/chat/completions` dev-serve endpoint.
    LoopbackDevHttp { addr: String },
}

/// Configuration for [`AcumenClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcumenConfig {
    pub transport: AcumenTransportMode,
    pub model_id: String,
    pub read_timeout_ms: u64,
}

/// Normalizes a path lexically without requiring the leaf to exist (`O(D)`).
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Validates an Acumen Unix socket path, rejecting ephemeral shared dirs unless `allow_ephemeral_dev` is set.
///
/// Complexity: `O(D)` time & auxiliary space where `D` is path depth.
pub fn validate_acumen_socket_path(
    path: &Path,
    allow_ephemeral_dev: bool,
) -> Result<(), ModelPortError> {
    if path.as_os_str().is_empty() {
        return Err(ModelPortError::MalformedProtocolFrame(
            "empty Acumen socket path".into(),
        ));
    }
    if allow_ephemeral_dev {
        return Ok(());
    }
    if !path.is_absolute() {
        return Err(ModelPortError::MalformedProtocolFrame(
            "Acumen socket path must be absolute when allow_ephemeral_dev is false".into(),
        ));
    }
    let normalized = lexical_normalize(path);
    for forbidden in ["/tmp", "/dev/shm", "/run/shm"] {
        if normalized.starts_with(forbidden) {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "forbidden ephemeral socket directory `{forbidden}`"
            )));
        }
        if let Some(parent) = normalized.parent()
            && let Ok(canon) = std::fs::canonicalize(parent)
            && canon.starts_with(forbidden)
        {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "socket parent resolves under forbidden `{forbidden}`"
            )));
        }
    }
    Ok(())
}

/// Validates that `addr` is strictly a loopback `host:port` (`127.0.0.1:<port>`, `[::1]:<port>`, `localhost:<port>`).
///
/// Complexity: `O(|addr|)` time, `O(|addr|)` auxiliary space.
pub fn validate_loopback_dev_addr(addr: &str) -> Result<String, ModelPortError> {
    let trimmed = addr.trim();
    let port_str = trimmed
        .strip_prefix("127.0.0.1:")
        .or_else(|| trimmed.strip_prefix("[::1]:"))
        .or_else(|| trimmed.strip_prefix("localhost:"));
    let Some(port_raw) = port_str else {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "non-loopback dev-serve address `{trimmed}` rejected fail-closed"
        )));
    };
    let port: u16 = port_raw.parse().map_err(|_| {
        ModelPortError::MalformedProtocolFrame(format!("invalid loopback port in `{trimmed}`"))
    })?;
    if port == 0 {
        return Err(ModelPortError::MalformedProtocolFrame(
            "loopback port must be non-zero".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Computes deterministic SHA-256 prefix slot keys `(zone1_sha256, zone2_sha256)` (`O(|Z1| + |Z2|)`).
#[must_use]
pub fn compute_prefix_slot_keys(prompt: &StratifiedPrompt) -> ([u8; 32], [u8; 32]) {
    (
        sha256_bytes(&prompt.zone1_immutable_prefix),
        sha256_bytes(&prompt.zone2_event_surface),
    )
}

/// Acumen stochastic model adapter over `UnixStream` or loopback HTTP/1.1.
#[derive(Debug, Clone)]
pub struct AcumenClient {
    config: AcumenConfig,
    descriptor: ModelDescriptor,
    last_prefix_keys: Option<([u8; 32], [u8; 32])>,
    last_step_frames: Vec<EpistemicStepFrame>,
    last_prefix_slot_hit: bool,
    voc_force_close_think: bool,
}

impl AcumenClient {
    /// Creates and validates an [`AcumenClient`] (`O(|path| + |addr|)` time & space).
    pub fn new(mut config: AcumenConfig) -> Result<Self, ModelPortError> {
        match &mut config.transport {
            AcumenTransportMode::UnixSocket {
                path,
                allow_ephemeral_dev,
            } => {
                validate_acumen_socket_path(path, *allow_ephemeral_dev)?;
            }
            AcumenTransportMode::LoopbackDevHttp { addr } => {
                *addr = validate_loopback_dev_addr(addr)?;
            }
        }
        let descriptor = ModelDescriptor {
            custody: ServingCustody::PinnedEngine {
                non_folding_template: false,
            },
            fidelity: WeightFidelity::ReferencePrecision,
            capabilities: CapabilityMask::ALL_LANGUAGE,
            supports_logit_tool_subset: false,
            dialect: ModelDialect::generic(),
        };
        Ok(Self {
            config,
            descriptor,
            last_prefix_keys: None,
            last_step_frames: Vec::new(),
            last_prefix_slot_hit: false,
            voc_force_close_think: false,
        })
    }

    /// Enables or disables `voc_force_close_think` on UDS inference requests (`O(1)`).
    pub fn set_voc_force_close_think(&mut self, enabled: bool) {
        self.voc_force_close_think = enabled;
    }

    /// Returns whether the most recent UDS turn hit Acumen's `PrefixSlotTable` (`O(1)`).
    #[must_use]
    pub const fn last_prefix_slot_hit(&self) -> bool {
        self.last_prefix_slot_hit
    }

    /// Returns the SHA-256 `(zone1, zone2)` prefix keys from the most recent turn (`O(1)`).
    #[must_use]
    pub fn last_prefix_keys(&self) -> Option<([u8; 32], [u8; 32])> {
        self.last_prefix_keys
    }

    /// Returns all [`EpistemicStepFrame`] trailers captured on the most recent UDS turn (`O(K)`).
    #[must_use]
    pub fn last_step_frames(&self) -> Vec<EpistemicStepFrame> {
        self.last_step_frames.clone()
    }

    /// Streams a turn over UDS with a live `EpistemicStepFrame` callback (`O(B_req + B_resp)`).
    ///
    /// Returns `(deltas, halted_by_voc)`. Returning `false` from `on_step` halts the UDS stream early.
    pub fn stream_turn_with_voc<F>(
        &mut self,
        prompt: &StratifiedPrompt,
        on_step: F,
    ) -> Result<(Vec<ModelStreamDelta>, bool), ModelPortError>
    where
        F: FnMut(&EpistemicStepFrame) -> bool,
    {
        self.execute_inner(prompt, None, on_step)
    }

    fn execute(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: Option<&CanonicalJsonSchema>,
    ) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
        Ok(self.execute_inner(prompt, schema, |_| true)?.0)
    }

    fn execute_inner<F>(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: Option<&CanonicalJsonSchema>,
        on_step: F,
    ) -> Result<(Vec<ModelStreamDelta>, bool), ModelPortError>
    where
        F: FnMut(&EpistemicStepFrame) -> bool,
    {
        let keys = compute_prefix_slot_keys(prompt);
        self.last_prefix_keys = Some(keys);
        self.last_step_frames.clear();
        self.last_prefix_slot_hit = false;
        match &self.config.transport {
            AcumenTransportMode::UnixSocket { path, .. } => {
                let (deltas, frames, halted, hit) = wire::exchange_uds_with_voc(
                    path,
                    self.config.read_timeout_ms,
                    &self.config.model_id,
                    prompt,
                    keys,
                    schema,
                    self.voc_force_close_think,
                    on_step,
                )?;
                self.last_step_frames = frames;
                self.last_prefix_slot_hit = hit;
                Ok((deltas, halted))
            }
            AcumenTransportMode::LoopbackDevHttp { addr } => Ok((
                http_dev::exchange_loopback_http(
                    addr,
                    self.config.read_timeout_ms,
                    &self.config.model_id,
                    prompt,
                    schema,
                )?,
                false,
            )),
        }
    }
}

impl StochasticModelPort for AcumenClient {
    /// Returns the sovereign local [`ModelDescriptor`] (`O(1)`).
    fn descriptor(&self) -> &ModelDescriptor {
        &self.descriptor
    }

    /// Returns the configured model identifier (`O(1)`).
    fn model_fingerprint(&self) -> &str {
        &self.config.model_id
    }
}

impl DeliberativeStreamPort for AcumenClient {
    type Err = ModelPortError;
    type Stream = std::vec::IntoIter<Result<ModelStreamDelta, ModelPortError>>;

    /// Streams deliberative deltas over UDS or loopback HTTP (`O(B_req + B_resp)`).
    fn stream_turn(
        &mut self,
        prompt: &StratifiedPrompt,
        _tool_grammar: ToolGrammarMode<'_>,
        _sampling: SamplingPolicy,
    ) -> Result<Self::Stream, Self::Err> {
        let deltas = self.execute(prompt, None)?;
        let items: Vec<Result<ModelStreamDelta, ModelPortError>> =
            deltas.into_iter().map(Ok).collect();
        Ok(items.into_iter())
    }
}

impl ModelStreamPort for AcumenClient {
    type Err = ModelPortError;
    type Stream = std::vec::IntoIter<Result<ModelStreamDelta, ModelPortError>>;

    /// Legacy stream port executing a single turn (`O(B_req + B_resp)`).
    fn stream(&mut self, prompt: &StratifiedPrompt) -> Result<Self::Stream, Self::Err> {
        let deltas = self.execute(prompt, None)?;
        let items: Vec<Result<ModelStreamDelta, ModelPortError>> =
            deltas.into_iter().map(Ok).collect();
        Ok(items.into_iter())
    }
}

impl StructuredDecisionPort for AcumenClient {
    type Err = ModelPortError;

    /// Executes a schema-constrained decision (`O(B_req + B_resp)`).
    fn decide(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: &CanonicalJsonSchema,
        _sampling: SamplingPolicy,
    ) -> Result<StochasticReceipt<DecisionOutcome>, Self::Err> {
        let deltas = self.execute(prompt, Some(schema))?;
        let mut raw_json = String::new();
        let mut usage = TokenBreakdown::default();
        let mut timing = DispatchTiming::default();
        let mut cache_hit_bytes = 0usize;
        for d in deltas {
            match d {
                ModelStreamDelta::VisibleTextDelta(s) => raw_json.push_str(&s),
                ModelStreamDelta::TurnSealed(r) => {
                    usage = r.usage;
                    timing = r.timing;
                    cache_hit_bytes = r.cache_hit_bytes;
                }
                _ => {}
            }
        }
        Json::parse(&raw_json).map_err(ModelPortError::InvalidSchema)?;
        Ok(StochasticReceipt {
            output: DecisionOutcome {
                raw_json: raw_json.into_boxed_str(),
            },
            usage,
            timing,
            cache_hit_bytes,
            model_fingerprint: Box::from(self.config.model_id.as_str()),
        })
    }
}
