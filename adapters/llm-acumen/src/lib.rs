#![forbid(unsafe_code)]

//! Zero-dependency `UnixStream`, loopback HTTP/1.1 dev-serve, and authenticated
//! private-mesh HTTP/1.1 streaming adapter for Acumen.

use core::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use hexcore_kernel::json::Json;
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_ports::containment::SecretLeaseMaterial;
use hexcore_ports::model::{
    CanonicalJsonSchema, CapabilityMask, DecisionOutcome, DeliberativeStreamPort, DispatchTiming,
    ModelDescriptor, ModelDialect, ModelPortError, ModelStreamDelta, ModelStreamPort,
    PrefixRestorePlan, PrefixSlotKey, PrefixSlotModelPort, PrefixSlotReceipt, PrefixSlotTable,
    SamplingPolicy, ServingCustody, StochasticModelPort, StochasticReceipt, StratifiedPrompt,
    StructuredDecisionPort, TokenBreakdown, ToolGrammarMode, WeightFidelity,
};
use hexcore_ports::verification::sha256_bytes;

pub mod escalation;
pub mod http_dev;
pub mod ragged_client;
pub mod wire;
pub use http_dev::{AcumenEdgeMetadata, AcumenEdgeStatusReport, HttpChatStream, IncrementalSseStream, MeshHostKind, ParsedMeshEndpoint, is_allowed_mesh_ip, is_allowed_mesh_or_loopback_ip, validate_bearer_material, validate_mesh_http_endpoint};
pub use ragged_client::{AcumenRaggedClient, RaggedEmbedding};

/// Transport endpoint mode for [`AcumenClient`].
pub enum AcumenTransportMode {
    /// Local Unix domain socket with 4B BE length-prefixed framing + 32B LE step trailers.
    UnixSocket {
        path: PathBuf,
        allow_ephemeral_dev: bool,
    },
    /// Local loopback HTTP/1.1 `POST /v1/chat/completions` dev-serve endpoint.
    LoopbackDevHttp { addr: String },
    /// Authenticated loopback or encrypted private-mesh HTTP/1.1 endpoint with `TCP_NODELAY`
    /// and true incremental line-by-line SSE streaming (`0` external HTTP crates).
    AuthenticatedMeshHttp {
        endpoint: String,
        bearer_token: SecretLeaseMaterial,
    },
}

impl fmt::Debug for AcumenTransportMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket {
                path,
                allow_ephemeral_dev,
            } => f
                .debug_struct("UnixSocket")
                .field("path", path)
                .field("allow_ephemeral_dev", allow_ephemeral_dev)
                .finish(),
            Self::LoopbackDevHttp { addr } => f
                .debug_struct("LoopbackDevHttp")
                .field("addr", addr)
                .finish(),
            Self::AuthenticatedMeshHttp { endpoint, .. } => f
                .debug_struct("AuthenticatedMeshHttp")
                .field("endpoint", endpoint)
                .field("bearer_token", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Configuration for [`AcumenClient`].
#[derive(Debug)]
pub struct AcumenConfig {
    pub transport: AcumenTransportMode,
    pub model_id: String,
    pub read_timeout_ms: u64,
}

/// Lazy delta stream yielded by [`AcumenClient`] over incremental HTTP SSE or UDS.
pub enum AcumenDeltaStream {
    Http(HttpChatStream),
    Buffered(std::vec::IntoIter<Result<ModelStreamDelta, ModelPortError>>),
}

impl Iterator for AcumenDeltaStream {
    type Item = Result<ModelStreamDelta, ModelPortError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Http(stream) => stream.next(),
            Self::Buffered(iter) => iter.next(),
        }
    }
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

/// Acumen stochastic model adapter over `UnixStream`, loopback HTTP/1.1, or
/// authenticated private-mesh HTTP/1.1 with true incremental SSE streaming.
#[derive(Debug)]
pub struct AcumenClient {
    config: AcumenConfig,
    parsed_http: Option<ParsedMeshEndpoint>,
    descriptor: ModelDescriptor,
    prefix_slots: PrefixSlotTable,
    last_prefix_keys: Option<([u8; 32], [u8; 32])>,
    last_step_frames: Vec<EpistemicStepFrame>,
    last_prefix_slot_hit: bool,
    last_prefix_receipt: PrefixSlotReceipt,
    last_edge_meta: Arc<Mutex<AcumenEdgeMetadata>>,
    restore_slot_hint: Option<(u32, u64)>,
    voc_force_close_think: bool,
}

impl AcumenClient {
    /// Creates and validates an [`AcumenClient`] (`O(|path| + |endpoint|)` time & space).
    pub fn new(mut config: AcumenConfig) -> Result<Self, ModelPortError> {
        let parsed_http = match &mut config.transport {
            AcumenTransportMode::UnixSocket {
                path,
                allow_ephemeral_dev,
            } => {
                validate_acumen_socket_path(path, *allow_ephemeral_dev)?;
                None
            }
            AcumenTransportMode::LoopbackDevHttp { addr } => {
                *addr = validate_loopback_dev_addr(addr)?;
                Some(validate_mesh_http_endpoint(addr)?)
            }
            AcumenTransportMode::AuthenticatedMeshHttp {
                endpoint,
                bearer_token,
            } => {
                let parsed = validate_mesh_http_endpoint(endpoint)?;
                validate_bearer_material(bearer_token)?;
                *endpoint = parsed.endpoint.clone();
                Some(parsed)
            }
        };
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
            parsed_http,
            descriptor,
            prefix_slots: PrefixSlotTable::new(),
            last_prefix_keys: None,
            last_step_frames: Vec::new(),
            last_prefix_slot_hit: false,
            last_prefix_receipt: PrefixSlotReceipt::default(),
            last_edge_meta: Arc::new(Mutex::new(AcumenEdgeMetadata::default())),
            restore_slot_hint: None,
            voc_force_close_think: false,
        })
    }

    /// Borrows the client-side physical GPU [`PrefixSlotTable`] (`O(1)`).
    #[must_use]
    pub const fn prefix_slot_table(&self) -> &PrefixSlotTable {
        &self.prefix_slots
    }

    /// Returns the most recent physical GPU [`PrefixSlotReceipt`] (`O(1)`).
    #[must_use]
    pub const fn last_prefix_slot_receipt(&self) -> PrefixSlotReceipt {
        self.last_prefix_receipt
    }

    /// Returns the most recent parsed `X-Acumen-*` / SSE [`AcumenEdgeMetadata`] (`O(H)`).
    #[must_use]
    pub fn last_edge_metadata(&self) -> AcumenEdgeMetadata {
        self.last_edge_meta
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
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

    /// Streams a turn incrementally, invoking `on_delta` immediately as each SSE burst
    /// arrives over `BufReader<TcpStream>` without buffering to EOF (`O(B_req + B_resp)`).
    pub fn stream_chat<F>(
        &mut self,
        prompt: &StratifiedPrompt,
        mut on_delta: F,
    ) -> Result<AcumenEdgeMetadata, ModelPortError>
    where
        F: FnMut(ModelStreamDelta) -> Result<(), ModelPortError>,
    {
        let stream = self.open_stream(prompt, None)?;
        for item in stream {
            let delta = item?;
            on_delta(delta)?;
        }
        Ok(self.last_edge_metadata())
    }

    /// Queries `GET /health` and `GET /v1/edge/status` over the configured HTTP transport
    /// to verify 3-pipe VRAM/RAM/NVMe health, `SkillCapsule` epoch, draft tau, and dual-rail
    /// GPU NVML + CPU RAPL energy per turn (`O(B_resp)`).
    pub fn verify_edge_status(&self) -> Result<AcumenEdgeStatusReport, ModelPortError> {
        let Some(parsed) = &self.parsed_http else {
            return Err(ModelPortError::UnsupportedCapability(
                "edge status HTTP verification requires LoopbackDevHttp or AuthenticatedMeshHttp transport",
            ));
        };
        let bearer = match &self.config.transport {
            AcumenTransportMode::AuthenticatedMeshHttp { bearer_token, .. } => Some(bearer_token),
            _ => None,
        };
        http_dev::verify_edge_status(parsed, bearer, self.config.read_timeout_ms)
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

    fn open_stream(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: Option<&CanonicalJsonSchema>,
    ) -> Result<AcumenDeltaStream, ModelPortError> {
        let keys = compute_prefix_slot_keys(prompt);
        self.last_prefix_keys = Some(keys);
        self.last_step_frames.clear();
        self.last_prefix_slot_hit = false;
        self.last_prefix_receipt = PrefixSlotReceipt::default();
        if let Ok(mut guard) = self.last_edge_meta.lock() {
            *guard = AcumenEdgeMetadata::default();
        }
        match &self.config.transport {
            AcumenTransportMode::UnixSocket { .. } => {
                let (deltas, _) = self.execute_inner(prompt, schema, |_| true)?;
                let items: Vec<Result<ModelStreamDelta, ModelPortError>> =
                    deltas.into_iter().map(Ok).collect();
                Ok(AcumenDeltaStream::Buffered(items.into_iter()))
            }
            AcumenTransportMode::LoopbackDevHttp { .. } => {
                let parsed = self.parsed_http.as_ref().ok_or_else(|| {
                    ModelPortError::MalformedProtocolFrame(
                        "missing parsed loopback endpoint".into(),
                    )
                })?;
                let http_stream = http_dev::open_http_chat_stream(
                    parsed,
                    None,
                    self.config.read_timeout_ms,
                    &self.config.model_id,
                    prompt,
                    schema,
                    Arc::clone(&self.last_edge_meta),
                )?;
                Ok(AcumenDeltaStream::Http(http_stream))
            }
            AcumenTransportMode::AuthenticatedMeshHttp { bearer_token, .. } => {
                let parsed = self.parsed_http.as_ref().ok_or_else(|| {
                    ModelPortError::MalformedProtocolFrame("missing parsed mesh endpoint".into())
                })?;
                let http_stream = http_dev::open_http_chat_stream(
                    parsed,
                    Some(bearer_token),
                    self.config.read_timeout_ms,
                    &self.config.model_id,
                    prompt,
                    schema,
                    Arc::clone(&self.last_edge_meta),
                )?;
                Ok(AcumenDeltaStream::Http(http_stream))
            }
        }
    }

    fn execute(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: Option<&CanonicalJsonSchema>,
    ) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
        let stream = self.open_stream(prompt, schema)?;
        stream.collect()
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
        let slot_key = PrefixSlotKey::new(keys.0, keys.1);
        let planned_restore = self.restore_slot_hint.take().or_else(|| {
            match self.prefix_slots.plan_restore(slot_key) {
                PrefixRestorePlan::RestoreSlot {
                    slot_id, kv_epoch, ..
                } => Some((slot_id, kv_epoch)),
                PrefixRestorePlan::FullPrefill => None,
            }
        });
        self.last_prefix_keys = Some(keys);
        self.last_step_frames.clear();
        self.last_prefix_slot_hit = false;
        self.last_prefix_receipt = PrefixSlotReceipt::default();
        match &self.config.transport {
            AcumenTransportMode::UnixSocket { path, .. } => {
                let (deltas, frames, halted, slot_receipt) = wire::exchange_uds_with_slot(
                    path,
                    self.config.read_timeout_ms,
                    &self.config.model_id,
                    prompt,
                    keys,
                    schema,
                    self.voc_force_close_think,
                    planned_restore,
                    on_step,
                )?;
                self.last_step_frames = frames;
                self.last_prefix_slot_hit = slot_receipt.hit;
                self.last_prefix_receipt = slot_receipt;
                if let Some(slot_id) = slot_receipt.slot_id {
                    self.prefix_slots.record_commit(
                        slot_key,
                        slot_id,
                        slot_receipt.kv_epoch,
                        slot_receipt.cached_prefix_tokens,
                    );
                } else if slot_receipt.hit {
                    self.prefix_slots.record_commit(
                        slot_key,
                        0,
                        slot_receipt.kv_epoch,
                        slot_receipt.cached_prefix_tokens,
                    );
                }
                Ok((deltas, halted))
            }
            AcumenTransportMode::LoopbackDevHttp { .. }
            | AcumenTransportMode::AuthenticatedMeshHttp { .. } => {
                let deltas = self.execute(prompt, schema)?;
                Ok((deltas, false))
            }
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
    type Stream = AcumenDeltaStream;

    /// Streams deliberative deltas incrementally over UDS, loopback HTTP, or authenticated mesh HTTP (`O(B_req)`).
    fn stream_turn(
        &mut self,
        prompt: &StratifiedPrompt,
        _tool_grammar: ToolGrammarMode<'_>,
        _sampling: SamplingPolicy,
    ) -> Result<Self::Stream, Self::Err> {
        self.open_stream(prompt, None)
    }
}

impl hexcore_ports::model::ModelBackendPort for AcumenClient {
    fn as_deliberative(&self) -> &dyn hexcore_ports::model::DynDeliberativePort {
        self
    }

    fn as_deliberative_mut(&mut self) -> &mut dyn hexcore_ports::model::DynDeliberativePort {
        self
    }

    fn as_decider_mut(&mut self) -> Option<&mut dyn hexcore_ports::model::DynDecisionPort> {
        Some(self)
    }

    fn switch_model(&mut self, model_id: &str) -> Result<(), hexcore_ports::model::ModelPortError> {
        let trimmed = model_id.trim();
        if trimmed.is_empty() {
            return Err(hexcore_ports::model::ModelPortError::InvalidSchema(
                String::from("model_id must be non-empty"),
            ));
        }
        self.config.model_id = trimmed.to_owned();
        self.last_prefix_keys = None;
        Ok(())
    }

    fn set_reasoning_effort(
        &mut self,
        effort: hexcore_ports::provider::ReasoningEffort,
    ) -> Result<(), hexcore_ports::model::ModelPortError> {
        if effort == hexcore_ports::provider::ReasoningEffort::Auto {
            Ok(())
        } else {
            Err(hexcore_ports::model::ModelPortError::UnsupportedCapability(
                "Acumen edge transport does not support remote reasoning_effort overrides",
            ))
        }
    }
}

impl ModelStreamPort for AcumenClient {
    type Err = ModelPortError;
    type Stream = AcumenDeltaStream;

    /// Legacy stream port executing an incremental turn (`O(B_req)`).
    fn stream(&mut self, prompt: &StratifiedPrompt) -> Result<Self::Stream, Self::Err> {
        self.open_stream(prompt, None)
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

impl PrefixSlotModelPort for AcumenClient {
    /// Returns the most recent physical GPU KV-slot restore receipt (`O(1)`).
    fn last_prefix_slot_receipt(&self) -> PrefixSlotReceipt {
        self.last_prefix_receipt
    }

    /// Advises the next request to restore physical KV `(slot_id, kv_epoch)` (`O(1)`).
    fn set_restore_slot_hint(&mut self, hint: Option<(u32, u64)>) {
        self.restore_slot_hint = hint;
    }

    /// Streams a turn forwarding every `32 B` `EpistemicStepFrame` to `on_step` (`O(B_req + B_resp)`).
    fn stream_turn_observing_steps(
        &mut self,
        prompt: &StratifiedPrompt,
        _tool_grammar: ToolGrammarMode<'_>,
        _sampling: SamplingPolicy,
        on_step: &mut dyn FnMut(&EpistemicStepFrame) -> bool,
    ) -> Result<(Vec<ModelStreamDelta>, PrefixSlotReceipt, bool), ModelPortError> {
        let (deltas, halted) = self.execute_inner(prompt, None, on_step)?;
        Ok((deltas, self.last_prefix_receipt, halted))
    }
}
