#![forbid(unsafe_code)]

//! Zero-dependency `UnixStream` and loopback HTTP/1.1 dev-serve adapter for Acumen.

use std::path::{Component, Path, PathBuf};

use hexcore_kernel::json::Json;
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_ports::model::{
    CanonicalJsonSchema, CapabilityMask, DecisionOutcome, DeliberativeStreamPort, DispatchTiming,
    ModelDescriptor, ModelDialect, ModelPortError, ModelStreamDelta, ModelStreamPort,
    PrefixRestorePlan, PrefixSlotKey, PrefixSlotModelPort, PrefixSlotReceipt, PrefixSlotTable,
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
    prefix_slots: PrefixSlotTable,
    last_prefix_keys: Option<([u8; 32], [u8; 32])>,
    last_step_frames: Vec<EpistemicStepFrame>,
    last_prefix_slot_hit: bool,
    last_prefix_receipt: PrefixSlotReceipt,
    restore_slot_hint: Option<(u32, u64)>,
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
            prefix_slots: PrefixSlotTable::new(),
            last_prefix_keys: None,
            last_step_frames: Vec::new(),
            last_prefix_slot_hit: false,
            last_prefix_receipt: PrefixSlotReceipt::default(),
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
