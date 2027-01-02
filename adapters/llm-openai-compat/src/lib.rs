#![forbid(unsafe_code)]

//! OpenAI-compatible HTTP/SSE streaming adapter (`ModelStreamPort`) for
//! Fireworks AI and local OpenAI-compatible inference servers (`vLLM`,
//! `llama.cpp`, `Ollama`, `mistral.rs`).
//!
//! Security & prefix-cache invariants:
//! - Raw API keys are held in zeroizing [`SecretLeaseMaterial`] values and injected
//!   exclusively at this L7 egress boundary; plaintext `http://` with an API
//!   key is rejected fail-closed for non-loopback hosts.
//! - Zone 1 and Zone 2 byte prefixes are tracked across turns and checked for
//!   immutability before any HTTP request is dispatched.
//! - Routine unit and integration tests run offline against an in-process
//!   loopback `127.0.0.1` server (`$0` live LLM spend).
//!
//! Time complexity: O(B_req + B_sse), where B_req is the serialized request
//! payload size and B_sse is the total SSE response stream size.
//! Space complexity: O(B_z1 + B_z2 + B_line), holding the tracked prefix
//! bytes and a single bounded SSE line buffer.
mod dialect_timeout;
pub mod dialect_wire;
pub mod egress_pool;
pub mod typed_decision;
pub mod wire_errors;
pub use dialect_wire::{RunawayThinkingGuard, effective_timeout_secs, step_down_effort_for_codec};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::time::{Duration, Instant};

use hexcore_ports::compaction::{
    CompactionNode, CompactionRequest, DerivedTurnEntry, SpanCompressionPort,
};
use hexcore_ports::containment::SecretLeaseMaterial;
use hexcore_ports::egress_policy::{EgressTrafficClass, RequestCompressionPolicy};
use hexcore_ports::model::{
    CanonicalJsonSchema, CapabilityMask, DecisionOutcome, DeliberativeStreamPort, DispatchTiming,
    ModelDescriptor, ModelDialect, ModelPortError, ModelStreamDelta, ModelStreamError,
    ModelStreamPort, ProjectedMessage, ReasoningWireMode, SamplingPolicy, StochasticModelPort,
    StochasticReceipt, StopReason, StratifiedPrompt, StructuredDecisionPort, StructuredPromptView,
    TokenBreakdown, ToolGrammarMode,
};
pub use hexcore_ports::model::{ToolCallRecord, ToolChoiceMode, ToolSpec};
pub use hexcore_ports::provider::{
    FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL, LOCAL_BASE_URL, LOCAL_DEFAULT_MODEL,
    ProviderPreset, ReasoningEffort, ReasoningWireValue, RetryPolicy, ServiceTier, SpotFallback,
    is_fireworks_endpoint, resolve_provider_wire_target,
};

use hexcore_ports::json::{Json, push_json_escaped as push_json_str};

/// Model descriptor returned by `GET <base_url>/models`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelInfo {
    pub id: String,
    pub owned_by: Option<String>,
    pub context_length: Option<u64>,
}

/// Configuration for [`OpenAiCompatAdapter`].
pub struct OpenAiCompatConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<SecretLeaseMaterial>,
    pub service_tier: ServiceTier,
    pub reasoning_effort: ReasoningEffort,
    pub retry_policy: RetryPolicy,
    pub timeout_secs: u64,
}

impl OpenAiCompatConfig {
    #[must_use]
    pub fn from_preset(preset: ProviderPreset, api_key: Option<SecretLeaseMaterial>) -> Self {
        Self {
            base_url: preset.default_base_url().to_owned(),
            model: preset.default_model().to_owned(),
            api_key,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: RetryPolicy::default(),
            timeout_secs: 120,
        }
    }

    /// Wraps a raw bearer API key into a zeroizing [`SecretLeaseMaterial`].
    #[must_use]
    pub fn bearer_secret(raw_key: &str) -> SecretLeaseMaterial {
        hexcore_ports::provider::bearer_secret(raw_key)
    }
}

/// Driven HTTP/SSE adapter implementing [`DeliberativeStreamPort`],
/// [`StructuredDecisionPort`], [`SpanCompressionPort`], and [`ModelStreamPort`].
pub struct OpenAiCompatAdapter {
    config: OpenAiCompatConfig,
    descriptor: ModelDescriptor,
    fingerprint: Box<str>,
    egress_pool: egress_pool::SplitEgressPool,
    traffic_class: EgressTrafficClass,
    request_compression: RequestCompressionPolicy,
    is_private_or_local: bool,
    committed_session: Option<String>,
    committed_epoch: u64,
    committed_turn_id: Option<u64>,
    committed_sealed_len: usize,
    committed_zone1: Option<Vec<u8>>,
    committed_zone1_affinity: Option<String>,
    committed_zone2: Vec<u8>,
}

impl OpenAiCompatAdapter {
    /// Creates a new adapter after validating the configured egress URL and
    /// credential transport policy.
    pub fn new(config: OpenAiCompatConfig) -> Result<Self, ModelStreamError> {
        hexcore_ports::egress_policy::validate_endpoint_runtime_bounds(
            &config.base_url,
            &config.model,
            config.timeout_secs,
            config.retry_policy.base_backoff_ms,
            config.retry_policy.max_backoff_ms,
        )
        .map_err(ModelPortError::InvalidSchema)?;
        let (_endpoint, is_loopback, host) =
            validate_endpoint_parts(&config.base_url, config.api_key.is_some())?;
        let is_private_or_local = is_loopback || is_private_or_local_host(host);
        let is_pinned_local =
            is_loopback || (config.api_key.is_none() && is_private_or_local_host(host));
        let d = &config;
        let descriptor =
            dialect_timeout::resolve_openai_descriptor(&d.base_url, &d.model, is_pinned_local);
        let fingerprint = format!("{}@{}", d.model, d.base_url).into_boxed_str();
        let dia = &descriptor.dialect;
        let egress_pool = egress_pool::SplitEgressPool::new(
            d.timeout_secs,
            d.reasoning_effort,
            dia,
            is_private_or_local,
        );
        Ok(Self {
            config,
            descriptor,
            fingerprint,
            egress_pool,
            traffic_class: EgressTrafficClass::default(),
            request_compression: RequestCompressionPolicy::default(),
            is_private_or_local,
            committed_session: None,
            committed_epoch: 0,
            committed_turn_id: None,
            committed_sealed_len: 0,
            committed_zone1: None,
            committed_zone1_affinity: None,
            committed_zone2: Vec::new(),
        })
    }

    fn ensure_agent_timeout(&mut self, dialect: &ModelDialect) {
        let (t, r) = (self.config.timeout_secs, self.config.reasoning_effort);
        let eff_secs = effective_timeout_secs(t, r, dialect);
        if eff_secs != self.egress_pool.timeout_secs() {
            self.egress_pool
                .rebuild(t, r, dialect, self.is_private_or_local);
        }
    }

    /// Overrides the [`ModelDescriptor`] advertised by this adapter.
    #[must_use]
    pub fn with_descriptor(mut self, descriptor: ModelDescriptor) -> Self {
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

    fn resolve_sticky_affinity<'a>(
        &'a self,
        prompt: &'a StratifiedPrompt,
        dialect: &ModelDialect,
    ) -> Option<&'a str> {
        if !dialect.require_sticky_session_affinity {
            return None;
        }
        prompt
            .session_affinity_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(self.committed_zone1_affinity.as_deref())
    }

    fn enforce_prefix_immutability(
        &mut self,
        prompt: &StratifiedPrompt,
    ) -> Result<usize, ModelStreamError> {
        // Multi-task adapter reuse: reset prefix baselines when session affinity switches.
        if self.committed_zone1.is_some() && prompt.session_affinity_key != self.committed_session {
            self.committed_zone1 = None;
            self.committed_zone1_affinity = None;
            self.committed_zone2.clear();
            self.committed_epoch = prompt.cache_breakpoint_id;
            self.committed_turn_id = prompt.active_turn_id;
            self.committed_sealed_len = prompt.sealed_zone2_bytes_len;
        }

        let cold_start = self.committed_zone1.is_none();
        if let Some(prev_z1) = &self.committed_zone1 {
            if prompt.zone1_immutable_prefix != *prev_z1 {
                let mismatch = first_mismatch(prev_z1, &prompt.zone1_immutable_prefix);
                return Err(ModelStreamError::PrefixCacheMutationViolation {
                    zone: "zone1",
                    expected_len: prev_z1.len(),
                    mismatch_offset: mismatch,
                });
            }
        } else {
            self.committed_session = prompt.session_affinity_key.clone();
            self.committed_epoch = prompt.cache_breakpoint_id;
            self.committed_turn_id = prompt.active_turn_id;
            self.committed_sealed_len = prompt.sealed_zone2_bytes_len;
            self.committed_zone1_affinity = egress_pool::derive_sticky_affinity_key(
                None,
                &prompt.zone1_immutable_prefix,
                prompt.cache_breakpoint_id,
            );
            self.committed_zone1 = Some(prompt.zone1_immutable_prefix.clone());
        }

        // Compaction rollover: strictly reject backward epoch jumps; reset Zone 2 baseline on forward compaction.
        if prompt.cache_breakpoint_id < self.committed_epoch {
            return Err(ModelStreamError::PrefixCacheMutationViolation {
                zone: "zone2",
                expected_len: self.committed_zone2.len(),
                mismatch_offset: 0,
            });
        }
        if prompt.cache_breakpoint_id > self.committed_epoch {
            self.committed_epoch = prompt.cache_breakpoint_id;
            self.committed_turn_id = prompt.active_turn_id;
            self.committed_sealed_len = prompt.sealed_zone2_bytes_len;
            if let Some(z1) = &self.committed_zone1 {
                self.committed_zone1_affinity =
                    egress_pool::derive_sticky_affinity_key(None, z1, self.committed_epoch);
            }
            self.committed_zone2.clear();
            self.committed_zone2
                .extend_from_slice(&prompt.zone2_event_surface);
            return Ok(self.committed_zone1.as_ref().map_or(0, Vec::len));
        }

        let same_turn = prompt.active_turn_id == self.committed_turn_id;
        let baseline_len = if same_turn || !prompt.dialect.user_msg_folds_prior_reasoning {
            self.committed_zone2.len()
        } else {
            self.committed_sealed_len.min(self.committed_zone2.len())
        };
        let baseline = &self.committed_zone2[..baseline_len];
        if !prompt.zone2_event_surface.starts_with(baseline) {
            let mismatch = first_mismatch(baseline, &prompt.zone2_event_surface);
            return Err(ModelStreamError::PrefixCacheMutationViolation {
                zone: "zone2",
                expected_len: baseline.len(),
                mismatch_offset: mismatch,
            });
        }

        let cache_hit_bytes = if cold_start {
            0
        } else {
            self.committed_zone1
                .as_ref()
                .map_or(0, Vec::len)
                .saturating_add(baseline.len())
        };

        self.committed_turn_id = prompt.active_turn_id;
        self.committed_sealed_len = prompt.sealed_zone2_bytes_len;
        self.committed_zone2.clear();
        self.committed_zone2
            .extend_from_slice(&prompt.zone2_event_surface);
        Ok(cache_hit_bytes)
    }

    /// Lists available models from `GET <base_url>/models`.
    pub fn list_models(&self) -> Result<Vec<ModelInfo>, ModelStreamError> {
        let (models_url, _) =
            normalize_models_endpoint(&self.config.base_url, self.config.api_key.is_some())?;
        let mut req = self
            .egress_pool
            .agent_for(EgressTrafficClass::ControlPlane)
            .get(&models_url)
            .header("Accept", "application/json");
        if let Some(secret) = &self.config.api_key {
            let header_val = std::str::from_utf8(&secret.raw_value).map_err(|_| {
                ModelStreamError::CredentialBoundaryViolation(String::from(
                    "stored credential is not valid UTF-8",
                ))
            })?;
            req = req.header(&secret.header_name, header_val);
        }
        let response = req.call().map_err(|err| ModelStreamError::ProviderFault {
            status: 0,
            message: format!("HTTP transport error: {err}"),
        })?;
        let status = response.status().as_u16();
        let body = response.into_body().read_to_string().map_err(|err| {
            ModelStreamError::ProviderFault {
                status,
                message: format!("failed to read /models response: {err}"),
            }
        })?;
        if !(200..300).contains(&status) {
            let trimmed: String = body.chars().take(512).collect();
            return Err(ModelStreamError::ProviderFault {
                status,
                message: trimmed,
            });
        }
        let root = Json::parse(&body).map_err(ModelStreamError::MalformedProtocolFrame)?;
        let items = root.field("data").and_then(Json::as_array).ok_or_else(|| {
            ModelStreamError::MalformedProtocolFrame(String::from(
                "/models response missing `data` array",
            ))
        })?;
        let mut models = Vec::with_capacity(items.len());
        for entry in items {
            if let Some(id) = entry.field("id").and_then(Json::as_str) {
                let owned_by = entry
                    .field("owned_by")
                    .and_then(Json::as_str)
                    .map(str::to_owned);
                let context_length = entry
                    .field("context_length")
                    .or_else(|| entry.field("max_model_len"))
                    .and_then(Json::as_u64);
                models.push(ModelInfo {
                    id: id.to_owned(),
                    owned_by,
                    context_length,
                });
            }
        }
        models.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(models)
    }

    fn send_http_once(
        &self,
        class: EgressTrafficClass,
        endpoint: &str,
        accept: &str,
        payload: &str,
        session_affinity: Option<&str>,
        active_is_spot: bool,
    ) -> Result<(ureq::http::Response<ureq::Body>, Instant), wire_errors::RetryDisposition> {
        let (wire_body, is_gzip) =
            egress_pool::encode_request_body(payload.as_bytes(), self.request_compression)
                .map_err(wire_errors::RetryDisposition::Terminal)?;
        let mut attempt = 0u8;
        let (response, dispatch_instant) = loop {
            let mut req = self
                .egress_pool
                .agent_for(class)
                .post(endpoint)
                .header("Content-Type", "application/json")
                .header("Accept", accept);
            if is_gzip {
                req = req.header("Content-Encoding", "gzip");
            }
            if let Some(affinity) = session_affinity {
                req = req.header("x-session-affinity", affinity);
            }
            if let Some(secret) = &self.config.api_key {
                let header_val = std::str::from_utf8(&secret.raw_value).map_err(|_| {
                    wire_errors::RetryDisposition::Terminal(
                        ModelPortError::CredentialBoundaryViolation(String::from(
                            "stored credential is not valid UTF-8",
                        )),
                    )
                })?;
                req = req.header(&secret.header_name, header_val);
            }
            let dispatch_instant = Instant::now();
            match req.send(wire_body.as_slice()) {
                Ok(resp) => break (resp, dispatch_instant),
                Err(err) => {
                    let msg = format!("HTTP transport error: {err}");
                    if dialect_wire::should_retry_timeout(attempt, self.config.retry_policy, &msg) {
                        attempt += 1;
                        std::thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                    return Err(wire_errors::RetryDisposition::Terminal(
                        ModelPortError::ProviderFault {
                            status: 0,
                            message: msg,
                        },
                    ));
                }
            }
        };

        let response =
            wire_errors::classify_response(response, active_is_spot, self.config.retry_policy)?;
        Ok((response, dispatch_instant))
    }

    fn wire_target_and_cache_key<'a>(
        &self,
        tier: ServiceTier,
        affinity: Option<&'a str>,
    ) -> (String, Option<&'static str>, Option<&'a str>) {
        let (wire_model, wire_tier) =
            resolve_provider_wire_target(&self.config.base_url, &self.config.model, tier);
        let cache_key = (is_fireworks_endpoint(&self.config.base_url)
            || self.config.model.trim().starts_with("accounts/fireworks/"))
        .then_some(affinity)
        .flatten();
        (wire_model, wire_tier, cache_key)
    }

    fn send_http_with_retry<F>(
        &self,
        endpoint: &str,
        accept: &str,
        attempt_seed: u64,
        session_affinity: Option<&str>,
        build_payload: F,
    ) -> Result<(ureq::http::Response<ureq::Body>, Instant, u32), ModelPortError>
    where
        F: Fn(ServiceTier) -> String,
    {
        self.send_http_with_retry_for_class(
            self.traffic_class,
            endpoint,
            accept,
            attempt_seed,
            session_affinity,
            build_payload,
        )
    }

    fn send_http_with_retry_for_class<F>(
        &self,
        class: EgressTrafficClass,
        endpoint: &str,
        accept: &str,
        attempt_seed: u64,
        session_affinity: Option<&str>,
        build_payload: F,
    ) -> Result<(ureq::http::Response<ureq::Body>, Instant, u32), ModelPortError>
    where
        F: Fn(ServiceTier) -> String,
    {
        let policy = self.config.retry_policy;
        let mut active_tier = self.config.service_tier;
        let mut attempt: u32 = 0;

        loop {
            let payload = build_payload(active_tier);
            match self.send_http_once(
                class,
                endpoint,
                accept,
                &payload,
                session_affinity,
                active_tier.is_spot_family(),
            ) {
                Ok((resp, instant)) => return Ok((resp, instant, attempt)),
                Err(wire_errors::RetryDisposition::RetryAfter {
                    status,
                    retry_after_ms,
                }) => {
                    let bounded_hint = retry_after_ms.min(policy.max_backoff_ms);
                    if attempt < policy.max_capacity_retries {
                        let seed = attempt_seed
                            .wrapping_add(u64::from(attempt))
                            .wrapping_add(u64::from(std::process::id()));
                        let delay_ms = policy
                            .compute_backoff_ms(attempt, bounded_hint, seed)
                            .min(policy.max_backoff_ms);
                        std::thread::sleep(Duration::from_millis(delay_ms));
                        attempt += 1;
                        continue;
                    }
                    if active_tier.is_spot_family()
                        && policy.spot_fallback == SpotFallback::Standard
                    {
                        active_tier = active_tier.without_spot();
                        attempt = 0;
                        continue;
                    }
                    if status == 429 {
                        return Err(ModelPortError::RateLimited { retry_after_ms });
                    }
                    return Err(ModelPortError::ProviderFault {
                        status,
                        message: format!(
                            "upstream HTTP {status} persisted after {attempt} retries"
                        ),
                    });
                }
                Err(wire_errors::RetryDisposition::SpotFallback403) => {
                    active_tier = active_tier.without_spot();
                    attempt = 0;
                    continue;
                }
                Err(wire_errors::RetryDisposition::Terminal(other)) => return Err(other),
            }
        }
    }

    fn send_stream_with_retry<F>(
        &self,
        endpoint: &str,
        attempt_seed: u64,
        session_affinity: Option<&str>,
        emit_turn_sealed: bool,
        cache_hit_bytes: usize,
        build_payload: F,
    ) -> Result<OpenAiSseStream, ModelPortError>
    where
        F: Fn(ServiceTier) -> String,
    {
        let (response, dispatch_instant, capacity_retries) = self.send_http_with_retry(
            endpoint,
            "text/event-stream",
            attempt_seed,
            session_affinity,
            build_payload,
        )?;
        let reader: Box<dyn Read + Send> = Box::new(response.into_body().into_reader());
        let mut stream = OpenAiSseStream::with_dispatch(
            reader,
            dispatch_instant,
            emit_turn_sealed,
            cache_hit_bytes,
            self.fingerprint.clone(),
        );
        stream.capacity_retries = capacity_retries;
        Ok(stream)
    }

    fn send_json_completion<F>(
        &self,
        class: EgressTrafficClass,
        endpoint: &str,
        attempt_seed: u64,
        session_affinity: Option<&str>,
        build_payload: F,
    ) -> Result<(String, TokenBreakdown, DispatchTiming), ModelPortError>
    where
        F: Fn(ServiceTier) -> String,
    {
        let (response, dispatch_instant, capacity_retries) = self.send_http_with_retry_for_class(
            class,
            endpoint,
            "application/json",
            attempt_seed,
            session_affinity,
            build_payload,
        )?;
        let ttft_ns = dispatch_instant
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64;
        let body = response.into_body().read_to_string().map_err(|err| {
            ModelPortError::StreamDisconnected {
                partial_visible_bytes: err.to_string().len(),
            }
        })?;
        let stream_ns = dispatch_instant
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64;
        let root = Json::parse(&body)
            .map_err(|err| ModelPortError::MalformedProtocolFrame(format!("{err}: {body}")))?;
        let content = root
            .field("choices")
            .and_then(Json::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.field("message"))
            .and_then(|m| m.field("content"))
            .and_then(Json::as_str)
            .ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(String::from(
                    "completion response missing choices[0].message.content",
                ))
            })?
            .to_owned();
        let usage = root
            .field("usage")
            .map(|u| {
                let (input, cached, output, reasoning, _) = parse_usage_fields(u);
                TokenBreakdown::from_provider_usage(input, cached, output, reasoning)
            })
            .unwrap_or_default();
        let timing = DispatchTiming {
            ttft_ns,
            stream_ns,
            sse_frames: 1,
            capacity_retries,
        };
        Ok((content, usage, timing))
    }
}

impl StochasticModelPort for OpenAiCompatAdapter {
    fn descriptor(&self) -> &ModelDescriptor {
        &self.descriptor
    }

    fn model_fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl DeliberativeStreamPort for OpenAiCompatAdapter {
    type Err = ModelPortError;
    type Stream = OpenAiSseStream;

    fn stream_turn(
        &mut self,
        prompt: &StratifiedPrompt,
        tool_grammar: ToolGrammarMode<'_>,
        sampling: SamplingPolicy,
    ) -> Result<Self::Stream, Self::Err> {
        if !self
            .descriptor
            .capabilities
            .contains(CapabilityMask::DELIBERATION)
        {
            return Err(ModelPortError::UnsupportedCapability("deliberation"));
        }
        let (endpoint, _) =
            normalize_and_validate_endpoint(&self.config.base_url, self.config.api_key.is_some())?;
        let cache_hit_bytes = self.enforce_prefix_immutability(prompt)?;
        let eff_dialect =
            *dialect_timeout::effective_prompt_dialect(&prompt.dialect, &self.descriptor.dialect);
        self.ensure_agent_timeout(&eff_dialect);
        let affinity = self.resolve_sticky_affinity(prompt, &eff_dialect);
        let supports_logit_subset = self.descriptor.supports_logit_tool_subset;
        let mut stream = self.send_stream_with_retry(
            &endpoint,
            prompt.attempt_id,
            affinity,
            true,
            cache_hit_bytes,
            |tier| {
                let (wire_model, wire_tier, cache_key) =
                    self.wire_target_and_cache_key(tier, affinity);
                if let Some(view) = &prompt.structured {
                    build_structured_payload_with_wire(
                        &wire_model,
                        wire_tier,
                        self.config.reasoning_effort,
                        cache_key,
                        view,
                        &eff_dialect,
                        prompt.max_output_tokens,
                        tool_grammar,
                        sampling,
                        supports_logit_subset,
                    )
                } else {
                    dialect_timeout::build_chat_payload_with_dialect(
                        (&wire_model, wire_tier),
                        self.config.reasoning_effort,
                        cache_key,
                        prompt,
                        &eff_dialect,
                        sampling,
                    )
                }
            },
        )?;
        stream.runaway_guard =
            RunawayThinkingGuard::new(eff_dialect.execution.max_reasoning_tokens_before_visible);
        Ok(stream)
    }
}

impl StructuredDecisionPort for OpenAiCompatAdapter {
    type Err = ModelPortError;

    fn decide(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: &CanonicalJsonSchema,
        sampling: SamplingPolicy,
    ) -> Result<StochasticReceipt<DecisionOutcome>, Self::Err> {
        if !self
            .descriptor
            .capabilities
            .contains(CapabilityMask::DECISION)
        {
            return Err(ModelPortError::UnsupportedCapability("decision"));
        }
        let parsed_schema =
            Json::parse(&schema.schema_json).map_err(ModelPortError::InvalidSchema)?;
        if parsed_schema.as_object().is_none() {
            return Err(ModelPortError::InvalidSchema(String::from(
                "JSON schema root must be an object",
            )));
        }
        let (endpoint, _) =
            normalize_and_validate_endpoint(&self.config.base_url, self.config.api_key.is_some())?;
        let cache_hit_bytes = self.enforce_prefix_immutability(prompt)?;
        let eff_dialect =
            *dialect_timeout::effective_prompt_dialect(&prompt.dialect, &self.descriptor.dialect);
        self.ensure_agent_timeout(&eff_dialect);
        let affinity = self.resolve_sticky_affinity(prompt, &eff_dialect);
        let (raw_json, usage, timing) = self.send_json_completion(
            self.traffic_class,
            &endpoint,
            prompt.attempt_id,
            affinity,
            |tier| {
                let (wire_model, wire_tier, cache_key) =
                    self.wire_target_and_cache_key(tier, affinity);
                build_decision_payload_with_wire(
                    &wire_model,
                    wire_tier,
                    self.config.reasoning_effort,
                    cache_key,
                    prompt,
                    &eff_dialect,
                    schema,
                    sampling,
                )
            },
        )?;
        Json::parse(&raw_json).map_err(ModelPortError::InvalidSchema)?;
        Ok(StochasticReceipt {
            output: DecisionOutcome {
                raw_json: raw_json.into_boxed_str(),
            },
            usage,
            timing,
            cache_hit_bytes,
            model_fingerprint: self.fingerprint.clone(),
        })
    }
}

impl SpanCompressionPort for OpenAiCompatAdapter {
    type Err = ModelPortError;

    fn compress_span(
        &mut self,
        req: CompactionRequest<'_>,
    ) -> Result<StochasticReceipt<CompactionNode>, Self::Err> {
        if !self
            .descriptor
            .capabilities
            .contains(CapabilityMask::COMPRESSION)
        {
            return Err(ModelPortError::UnsupportedCapability("compression"));
        }
        let (endpoint, _) =
            normalize_and_validate_endpoint(&self.config.base_url, self.config.api_key.is_some())?;
        let (summary_utf8, usage, timing) = self.send_json_completion(
            EgressTrafficClass::BulkAndCompaction,
            &endpoint,
            req.epoch,
            None,
            |tier| {
                let (wire_model, wire_tier) =
                    resolve_provider_wire_target(&self.config.base_url, &self.config.model, tier);
                build_compression_payload_with_wire(
                    &wire_model,
                    wire_tier,
                    &self.descriptor.dialect,
                    req,
                )
            },
        )?;
        let summary_tokens_estimate = if usage.visible_output_tokens > 0 {
            usage.visible_output_tokens
        } else {
            (summary_utf8.len() as u64).div_ceil(3).max(1)
        };
        Ok(StochasticReceipt {
            output: CompactionNode {
                epoch: req.epoch,
                covered_through_event: req.covered_through_event,
                covered_through_seq: req.covered_through_seq,
                summary_utf8,
                summary_tokens_estimate,
            },
            usage,
            timing,
            cache_hit_bytes: 0,
            model_fingerprint: self.fingerprint.clone(),
        })
    }
}

impl hexcore_ports::model::ModelBackendPort for OpenAiCompatAdapter {
    fn as_deliberative(&self) -> &dyn hexcore_ports::model::DynDeliberativePort {
        self
    }

    fn as_deliberative_mut(&mut self) -> &mut dyn hexcore_ports::model::DynDeliberativePort {
        self
    }

    fn as_decider_mut(&mut self) -> Option<&mut dyn hexcore_ports::model::DynDecisionPort> {
        Some(self)
    }

    fn as_compressor_mut(&mut self) -> Option<&mut dyn hexcore_ports::model::DynCompressionPort> {
        Some(self)
    }

    fn switch_model(&mut self, model_id: &str) -> Result<(), ModelPortError> {
        let trimmed = model_id.trim();
        if trimmed.is_empty() {
            return Err(ModelPortError::InvalidSchema(String::from(
                "model_id must be non-empty",
            )));
        }
        self.config.model = trimmed.to_owned();
        let (_, is_loopback, host) =
            validate_endpoint_parts(&self.config.base_url, self.config.api_key.is_some())?;
        let is_pinned_local =
            is_loopback || (self.config.api_key.is_none() && is_private_or_local_host(host));
        self.descriptor = dialect_timeout::resolve_openai_descriptor(
            &self.config.base_url,
            &self.config.model,
            is_pinned_local,
        );
        self.fingerprint =
            format!("{}@{}", self.config.model, self.config.base_url).into_boxed_str();
        self.committed_zone1 = None;
        self.committed_zone1_affinity = None;
        self.committed_zone2.clear();
        let d = self.descriptor.dialect;
        self.ensure_agent_timeout(&d);
        Ok(())
    }

    fn reasoning_effort(&self) -> ReasoningEffort {
        self.config.reasoning_effort
    }

    fn set_reasoning_effort(&mut self, effort: ReasoningEffort) -> Result<(), ModelPortError> {
        self.config.reasoning_effort = effort;
        let d = self.descriptor.dialect;
        self.ensure_agent_timeout(&d);
        Ok(())
    }

    fn set_service_tier(&mut self, tier: ServiceTier) -> Result<(), ModelPortError> {
        self.config.service_tier = tier;
        Ok(())
    }

    fn set_descriptor(&mut self, descriptor: ModelDescriptor) {
        self.descriptor = descriptor;
        let d = self.descriptor.dialect;
        self.ensure_agent_timeout(&d);
    }
}

impl ModelStreamPort for OpenAiCompatAdapter {
    type Err = ModelStreamError;
    type Stream = OpenAiSseStream;

    fn stream(&mut self, prompt: &StratifiedPrompt) -> Result<Self::Stream, Self::Err> {
        let (endpoint, _) =
            normalize_and_validate_endpoint(&self.config.base_url, self.config.api_key.is_some())?;
        let cache_hit_bytes = self.enforce_prefix_immutability(prompt)?;
        let eff_dialect =
            *dialect_timeout::effective_prompt_dialect(&prompt.dialect, &self.descriptor.dialect);
        self.ensure_agent_timeout(&eff_dialect);
        let affinity = self.resolve_sticky_affinity(prompt, &eff_dialect);
        let mut stream = self.send_stream_with_retry(
            &endpoint,
            prompt.attempt_id,
            affinity,
            false,
            cache_hit_bytes,
            |tier| {
                let (wire_model, wire_tier, cache_key) =
                    self.wire_target_and_cache_key(tier, affinity);
                if let Some(view) = &prompt.structured {
                    build_structured_payload_with_wire(
                        &wire_model,
                        wire_tier,
                        self.config.reasoning_effort,
                        cache_key,
                        view,
                        &eff_dialect,
                        prompt.max_output_tokens,
                        ToolGrammarMode::from(view.tool_choice),
                        SamplingPolicy::default(),
                        false,
                    )
                } else {
                    dialect_timeout::build_chat_payload_with_dialect(
                        (&wire_model, wire_tier),
                        self.config.reasoning_effort,
                        cache_key,
                        prompt,
                        &eff_dialect,
                        SamplingPolicy::default(),
                    )
                }
            },
        )?;
        stream.runaway_guard =
            RunawayThinkingGuard::new(eff_dialect.execution.max_reasoning_tokens_before_visible);
        Ok(stream)
    }
}

/// Streaming SSE iterator translating OpenAI-compatible `data:` frames into
/// normalized [`ModelStreamDelta`] events.
pub struct OpenAiSseStream {
    reader: BufReader<Box<dyn Read + Send>>,
    pending: VecDeque<ModelStreamDelta>,
    line_buf: String,
    partial_visible_bytes: usize,
    pending_stop: Option<StopReason>,
    finished: bool,
    dispatch_instant: Instant,
    ttft_ns: Option<u64>,
    stream_ns: u64,
    sse_frames: u32,
    capacity_retries: u32,
    emit_turn_sealed: bool,
    cache_hit_bytes: usize,
    model_fingerprint: Box<str>,
    last_usage: TokenBreakdown,
    last_heartbeat_ns: u64,
    runaway_guard: RunawayThinkingGuard,
    saw_tool_call: bool,
}

impl OpenAiSseStream {
    fn with_dispatch(
        reader: Box<dyn Read + Send>,
        dispatch_instant: Instant,
        emit_turn_sealed: bool,
        cache_hit_bytes: usize,
        model_fingerprint: Box<str>,
    ) -> Self {
        Self {
            reader: BufReader::with_capacity(egress_pool::SSE_READ_BUFFER_BYTES, reader),
            pending: VecDeque::new(),
            line_buf: String::new(),
            partial_visible_bytes: 0,
            pending_stop: None,
            finished: false,
            dispatch_instant,
            ttft_ns: None,
            stream_ns: 0,
            sse_frames: 0,
            capacity_retries: 0,
            emit_turn_sealed,
            cache_hit_bytes,
            model_fingerprint,
            last_usage: TokenBreakdown::default(),
            last_heartbeat_ns: 0,
            runaway_guard: RunawayThinkingGuard::new(None),
            saw_tool_call: false,
        }
    }

    /// Returns measured stream timing `(ttft_ns, stream_ns, sse_frames, capacity_retries)` (`O(1)`).
    #[must_use]
    pub fn timing(&self) -> (u64, u64, u32, u32) {
        (
            self.ttft_ns.unwrap_or(self.stream_ns),
            self.stream_ns,
            self.sse_frames,
            self.capacity_retries,
        )
    }

    fn elapsed_ns(&self) -> u64 {
        self.dispatch_instant
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64
    }

    fn finish_stream_now(&mut self) {
        self.stream_ns = self.elapsed_ns();
        let ttft_ns = self.ttft_ns.unwrap_or(self.stream_ns);
        self.pending.push_back(ModelStreamDelta::StreamTiming {
            ttft_ns,
            stream_ns: self.stream_ns,
            sse_frames: self.sse_frames,
            capacity_retries: self.capacity_retries,
        });
        let reason = self.pending_stop.take().unwrap_or(StopReason::EndTurn);
        if self.emit_turn_sealed {
            self.pending
                .push_back(ModelStreamDelta::TurnSealed(StochasticReceipt {
                    output: reason,
                    usage: self.last_usage,
                    timing: DispatchTiming {
                        ttft_ns,
                        stream_ns: self.stream_ns,
                        sse_frames: self.sse_frames,
                        capacity_retries: self.capacity_retries,
                    },
                    cache_hit_bytes: self.cache_hit_bytes,
                    model_fingerprint: self.model_fingerprint.clone(),
                }));
        } else {
            self.pending.push_back(ModelStreamDelta::Terminal(reason));
        }
        self.finished = true;
    }

    fn parse_sse_data(&mut self, data: &str) -> Result<(), ModelStreamError> {
        let trimmed = data.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed == "[DONE]" {
            self.finish_stream_now();
            return Ok(());
        }

        if self.ttft_ns.is_none() {
            self.ttft_ns = Some(self.elapsed_ns());
        }
        self.sse_frames = self.sse_frames.saturating_add(1);
        let now_ns = self.elapsed_ns();
        if now_ns.saturating_sub(self.last_heartbeat_ns) >= 10_000_000_000 {
            self.last_heartbeat_ns = now_ns;
            self.pending.push_back(ModelStreamDelta::StreamTiming {
                ttft_ns: self.ttft_ns.unwrap_or(now_ns),
                stream_ns: now_ns,
                sse_frames: self.sse_frames,
                capacity_retries: self.capacity_retries,
            });
        }

        let root = Json::parse(trimmed)
            .map_err(|err| ModelStreamError::MalformedProtocolFrame(format!("{err}: {trimmed}")))?;

        if let Some(choices) = root.field("choices").and_then(Json::as_array)
            && let Some(first) = choices.first()
        {
            if let Some(delta) = first.field("delta") {
                if let Some(reasoning) = delta
                    .field("reasoning_content")
                    .or_else(|| delta.field("reasoning"))
                    .and_then(Json::as_str)
                    && !reasoning.is_empty()
                {
                    let rlen = reasoning.len();
                    self.pending
                        .push_back(ModelStreamDelta::ReasoningDelta(reasoning.to_owned()));
                    if let Some(fault) = self.runaway_guard.observe_reasoning_bytes(
                        rlen,
                        self.partial_visible_bytes,
                        self.saw_tool_call,
                    ) {
                        self.pending_stop = Some(StopReason::Fault(fault));
                        self.finish_stream_now();
                        return Ok(());
                    }
                }
                if let Some(content) = delta.field("content").and_then(Json::as_str)
                    && !content.is_empty()
                {
                    self.partial_visible_bytes += content.len();
                    self.pending
                        .push_back(ModelStreamDelta::VisibleTextDelta(content.to_owned()));
                }
                if let Some(tool_calls) = delta.field("tool_calls").and_then(Json::as_array) {
                    if !tool_calls.is_empty() {
                        self.saw_tool_call = true;
                    }
                    for tc in tool_calls {
                        let index = tc
                            .field("index")
                            .and_then(Json::as_u64)
                            .unwrap_or(0)
                            .min(u64::from(u16::MAX)) as u16;
                        let call_id = tc
                            .field("id")
                            .and_then(Json::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        let func = tc.field("function");
                        let tool_name = func
                            .and_then(|f| f.field("name"))
                            .and_then(Json::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        let json_args_fragment = func
                            .and_then(|f| f.field("arguments"))
                            .and_then(Json::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        self.pending.push_back(ModelStreamDelta::ToolCallFragment {
                            index,
                            call_id,
                            tool_name,
                            json_args_fragment,
                        });
                    }
                }
            }

            if let Some(reason_str) = first.field("finish_reason").and_then(Json::as_str) {
                self.pending_stop = Some(match reason_str {
                    "stop" => StopReason::EndTurn,
                    "tool_calls" => StopReason::ToolUse,
                    "length" => StopReason::MaxTokens,
                    other => StopReason::Fault(format!("unexpected finish_reason `{other}`")),
                });
            }
        }

        if let Some(usage) = root.field("usage")
            && usage.field("prompt_tokens").is_some()
        {
            let (
                input_tokens,
                cached_input_tokens,
                output_tokens,
                reasoning_tokens,
                pressure_tokens,
            ) = parse_usage_fields(usage);
            self.last_usage = TokenBreakdown::from_provider_usage(
                input_tokens,
                cached_input_tokens,
                output_tokens,
                reasoning_tokens,
            );
            self.pending.push_back(ModelStreamDelta::UsageTelemetry {
                input_tokens,
                cached_input_tokens,
                output_tokens,
                reasoning_tokens,
                pressure_tokens,
            });
        }

        Ok(())
    }
}

impl Iterator for OpenAiSseStream {
    type Item = Result<ModelStreamDelta, ModelStreamError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(delta) = self.pending.pop_front() {
                return Some(Ok(delta));
            }
            if self.finished {
                return None;
            }
            self.line_buf.clear();
            match egress_pool::read_bounded_sse_line(&mut self.reader, &mut self.line_buf) {
                Ok(0) => {
                    self.stream_ns = self.elapsed_ns();
                    self.finished = true;
                    return Some(Err(ModelStreamError::StreamDisconnected {
                        partial_visible_bytes: self.partial_visible_bytes,
                    }));
                }
                Ok(_) => {
                    let mut buf = std::mem::take(&mut self.line_buf);
                    let res = if let Some(data) =
                        buf.trim_end_matches(['\r', '\n']).strip_prefix("data:")
                    {
                        self.parse_sse_data(data)
                    } else {
                        Ok(())
                    };
                    buf.clear();
                    self.line_buf = buf;
                    if let Err(err) = res {
                        self.stream_ns = self.elapsed_ns();
                        self.finished = true;
                        return Some(Err(err));
                    }
                }
                Err(ModelPortError::StreamDisconnected { .. }) => {
                    self.stream_ns = self.elapsed_ns();
                    self.finished = true;
                    return Some(Err(ModelStreamError::StreamDisconnected {
                        partial_visible_bytes: self.partial_visible_bytes,
                    }));
                }
                Err(err) => {
                    self.stream_ns = self.elapsed_ns();
                    self.finished = true;
                    return Some(Err(err));
                }
            }
        }
    }
}

/// Returns `true` when `host` is a loopback address, a `.local` or `wg-nomos`
/// domain (`*.nomos.internal`, `*.mesh.mosoti.dev`), a known direct-link host
/// (`g15`, `g15-01`, `g15-01-wired`), an IPv6 ULA (`fc00::/7`), or an RFC 1918
/// IPv4 address (`10.*`, `192.168.*`, `172.16..=31.*`) (`O(|host|)`).
#[must_use]
pub fn is_private_or_local_host(host: &str) -> bool {
    let lower = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "127.0.0.1" | "localhost" | "::1" | "g15" | "g15-01" | "g15-01-wired"
    ) || lower.ends_with(".local")
        || lower.ends_with(".nomos.internal")
        || lower.ends_with(".mesh.mosoti.dev")
    {
        return true;
    }
    match lower.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let [a, b, _, _] = v4.octets();
            a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b))
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.to_ipv4_mapped().is_none() && (v6.segments()[0] & 0xfe00) == 0xfc00
        }
        Err(_) => false,
    }
}

fn validate_endpoint_parts(
    base_url: &str,
    has_api_key: bool,
) -> Result<(String, bool, &str), ModelStreamError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(ModelStreamError::CredentialBoundaryViolation(format!(
            "unsupported endpoint scheme in `{base_url}`; expected https:// or loopback http://"
        )));
    };

    let authority = rest.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map_or("", |s| s.trim_start_matches('['))
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(ModelStreamError::CredentialBoundaryViolation(format!(
            "missing host in endpoint `{base_url}`"
        )));
    }

    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    if !is_https && has_api_key && !is_loopback {
        return Err(ModelStreamError::CredentialBoundaryViolation(format!(
            "refusing to transmit bearer credential over plaintext http:// to non-loopback host `{host}`"
        )));
    }

    let endpoint = if trimmed.ends_with("/chat/completions") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/chat/completions")
    };
    Ok((endpoint, is_loopback, host))
}

/// Validates transport security and normalizes the OpenAI Chat Completions URL,
/// returning `(endpoint_url, is_loopback)`.
pub fn normalize_and_validate_endpoint(
    base_url: &str,
    has_api_key: bool,
) -> Result<(String, bool), ModelStreamError> {
    let (endpoint, is_loopback, _) = validate_endpoint_parts(base_url, has_api_key)?;
    Ok((endpoint, is_loopback))
}

/// Validates transport security and normalizes the OpenAI `GET /models` URL.
pub fn normalize_models_endpoint(
    base_url: &str,
    has_api_key: bool,
) -> Result<(String, bool), ModelStreamError> {
    let (chat_url, is_loopback) = normalize_and_validate_endpoint(base_url, has_api_key)?;
    let root = chat_url
        .strip_suffix("/chat/completions")
        .unwrap_or(&chat_url);
    Ok((format!("{root}/models"), is_loopback))
}

/// Returns up to `limit` model IDs from `available` best matching `requested`
/// by case-insensitive token overlap (`O(M * T)`).
#[must_use]
pub fn suggest_models(requested: &str, available: &[ModelInfo], limit: usize) -> Vec<String> {
    if limit == 0 || available.is_empty() {
        return Vec::new();
    }
    let req_lower = requested.to_ascii_lowercase();
    let req_leaf = req_lower.rsplit('/').next().unwrap_or(&req_lower);
    let tokens: Vec<&str> = req_leaf
        .split(['-', '_', '.', ' '])
        .filter(|t| t.len() >= 2)
        .collect();

    let mut scored: Vec<(usize, &str)> = available
        .iter()
        .filter_map(|m| {
            let id_lower = m.id.to_ascii_lowercase();
            let mut score = 0usize;
            if id_lower.contains(req_leaf) {
                score += 100;
            }
            for tok in &tokens {
                if id_lower.contains(tok) {
                    score += tok.len();
                }
            }
            (score > 0).then_some((score, m.id.as_str()))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, id)| id.to_owned())
        .collect()
}

fn parse_usage_fields(usage: &Json) -> (u64, u64, u64, u64, u64) {
    let input_tokens = usage
        .field("prompt_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let cached_input_tokens = usage
        .field("prompt_tokens_details")
        .and_then(|d| d.field("cached_tokens"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let output_tokens = usage
        .field("completion_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let reasoning_tokens = usage
        .field("completion_tokens_details")
        .and_then(|d| d.field("reasoning_tokens"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let pressure_tokens = usage
        .field("total_tokens")
        .and_then(Json::as_u64)
        .unwrap_or_else(|| input_tokens.saturating_add(output_tokens));
    (
        input_tokens,
        cached_input_tokens,
        output_tokens,
        reasoning_tokens,
        pressure_tokens,
    )
}

pub(crate) fn push_sampling_fields(
    out: &mut String,
    sampling: SamplingPolicy,
    omit_temperature: bool,
) {
    if let Some(temp_milli) = sampling.temperature_milli
        && !omit_temperature
    {
        out.push_str(",\"temperature\":");
        out.push_str(&format!("{}.{:03}", temp_milli / 1000, temp_milli % 1000));
    }
    if let Some(top_p_bps) = sampling.top_p_bps {
        out.push_str(",\"top_p\":");
        out.push_str(&format!("{}.{:04}", top_p_bps / 10_000, top_p_bps % 10_000));
    }
    if let Some(seed) = sampling.seed {
        out.push_str(",\"seed\":");
        out.push_str(&seed.to_string());
    }
}

#[cfg(test)]
fn build_chat_completions_payload_with_wire(
    model: &str,
    wire_tier: Option<&str>,
    reasoning_effort: ReasoningEffort,
    prompt_cache_key: Option<&str>,
    prompt: &StratifiedPrompt,
    sampling: SamplingPolicy,
) -> String {
    dialect_timeout::build_chat_payload_with_dialect(
        (model, wire_tier),
        reasoning_effort,
        prompt_cache_key,
        prompt,
        &prompt.dialect,
        sampling,
    )
}

pub use hexcore_ports::json::push_json_escaped;

#[cfg(test)]
fn build_structured_payload(
    model: &str,
    view: &StructuredPromptView,
    dialect: &ModelDialect,
    max_output_tokens: u32,
    service_tier: ServiceTier,
) -> String {
    build_structured_payload_with_wire(
        model,
        service_tier.wire_value(),
        ReasoningEffort::Auto,
        None,
        view,
        dialect,
        max_output_tokens,
        ToolGrammarMode::from(view.tool_choice),
        SamplingPolicy::default(),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_structured_payload_with_wire(
    model: &str,
    wire_tier: Option<&str>,
    reasoning_effort: ReasoningEffort,
    prompt_cache_key: Option<&str>,
    view: &StructuredPromptView,
    dialect: &ModelDialect,
    max_output_tokens: u32,
    tool_grammar: ToolGrammarMode<'_>,
    sampling: SamplingPolicy,
    supports_logit_tool_subset: bool,
) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("{\"model\":");
    push_json_str(&mut out, model);
    dialect_wire::push_dialect_wire_fields(
        &mut out,
        model,
        wire_tier,
        reasoning_effort,
        dialect,
        prompt_cache_key,
    );
    out.push_str(",\"stream\":true,\"stream_options\":{\"include_usage\":true}");
    if max_output_tokens > 0 {
        out.push_str(",\"max_tokens\":");
        out.push_str(&max_output_tokens.to_string());
    }
    push_sampling_fields(&mut out, sampling, dialect.omit_temperature_when_thinking);
    if !view.tools.is_empty() {
        // Zone 1 `tools` array is always emitted verbatim to preserve prefix KV caches.
        out.push_str(",\"tools\":[");
        for (i, tool) in view.tools.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"type\":\"function\",\"function\":{\"name\":");
            push_json_str(&mut out, &tool.name);
            out.push_str(",\"description\":");
            push_json_str(&mut out, &tool.description);
            out.push_str(",\"parameters\":");
            out.push_str(&tool.parameters_json);
            out.push_str("}}");
        }
        out.push_str("],\"tool_choice\":");
        match tool_grammar {
            ToolGrammarMode::Auto => push_json_str(&mut out, "auto"),
            ToolGrammarMode::None => push_json_str(&mut out, "none"),
            ToolGrammarMode::Required => push_json_str(&mut out, "required"),
            ToolGrammarMode::AllowedSubset(allowed) => {
                if allowed.is_empty() {
                    push_json_str(&mut out, "none");
                } else if supports_logit_tool_subset {
                    out.push_str("{\"type\":\"allowed_tools\",\"mode\":\"auto\",\"tools\":[");
                    for (idx, name) in allowed.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        out.push_str("{\"type\":\"function\",\"function\":{\"name\":");
                        push_json_str(&mut out, name);
                        out.push_str("}}");
                    }
                    out.push_str("]}");
                } else {
                    // Never mutate Zone 1 `tools` when logit subsetting is unavailable.
                    push_json_str(&mut out, "auto");
                }
            }
        }
    }
    out.push_str(",\"messages\":[");
    append_projected_messages(&mut out, &view.messages, dialect);
    out.push_str("]}");
    out
}

fn append_projected_messages(
    out: &mut String,
    messages: &[ProjectedMessage],
    dialect: &ModelDialect,
) {
    for (i, msg) in messages.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match msg {
            ProjectedMessage::System(s) => {
                out.push_str("{\"role\":");
                push_json_str(out, dialect.system_role_name);
                out.push_str(",\"content\":");
                push_json_str(out, s);
                out.push('}');
            }
            ProjectedMessage::User(u) => {
                out.push_str("{\"role\":\"user\",\"content\":");
                push_json_str(out, u);
                out.push('}');
            }
            ProjectedMessage::Assistant {
                content,
                reasoning_content,
                tool_calls,
            } => {
                out.push_str("{\"role\":\"assistant\",\"content\":");
                match (dialect.reasoning_wire_mode, reasoning_content) {
                    (ReasoningWireMode::InlineThinkTags, Some(rc)) if !rc.is_empty() => {
                        let wrapped = format!("<think>\n{rc}\n</think>\n{content}");
                        push_json_str(out, &wrapped);
                    }
                    _ if content.is_empty() && !tool_calls.is_empty() => out.push_str("null"),
                    _ => push_json_str(out, content),
                }
                if let (ReasoningWireMode::SeparateField(field), Some(rc)) =
                    (dialect.reasoning_wire_mode, reasoning_content)
                    && !rc.is_empty()
                {
                    out.push(',');
                    push_json_str(out, field);
                    out.push(':');
                    push_json_str(out, rc);
                }
                if !tool_calls.is_empty() {
                    out.push_str(",\"tool_calls\":[");
                    for (j, tc) in tool_calls.iter().enumerate() {
                        if j > 0 {
                            out.push(',');
                        }
                        out.push_str("{\"id\":");
                        push_json_str(out, &tc.id);
                        out.push_str(",\"type\":\"function\",\"function\":{\"name\":");
                        push_json_str(out, &tc.name);
                        out.push_str(",\"arguments\":");
                        push_json_str(out, &tc.arguments_json);
                        out.push_str("}}");
                    }
                    out.push(']');
                }
                out.push('}');
            }
            ProjectedMessage::Tool {
                tool_call_id,
                name,
                content,
            } => {
                out.push_str("{\"role\":\"tool\",\"tool_call_id\":");
                push_json_str(out, tool_call_id);
                out.push_str(",\"name\":");
                push_json_str(out, name);
                out.push_str(",\"content\":");
                push_json_str(out, content);
                out.push('}');
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_decision_payload_with_wire(
    model: &str,
    wire_tier: Option<&str>,
    reasoning_effort: ReasoningEffort,
    prompt_cache_key: Option<&str>,
    prompt: &StratifiedPrompt,
    dialect: &ModelDialect,
    schema: &CanonicalJsonSchema,
    sampling: SamplingPolicy,
) -> String {
    let mut out = String::with_capacity(512 + schema.schema_json.len());
    out.push_str("{\"model\":");
    push_json_str(&mut out, model);
    dialect_wire::push_dialect_wire_fields(
        &mut out,
        model,
        wire_tier,
        reasoning_effort,
        dialect,
        prompt_cache_key,
    );
    out.push_str(",\"stream\":false");
    if prompt.max_output_tokens > 0 {
        out.push_str(",\"max_tokens\":");
        out.push_str(&prompt.max_output_tokens.to_string());
    }
    push_sampling_fields(&mut out, sampling, dialect.omit_temperature_when_thinking);
    out.push_str(",\"response_format\":{\"type\":\"json_schema\",\"json_schema\":{\"name\":");
    push_json_str(&mut out, &schema.name);
    out.push_str(",\"strict\":");
    out.push_str(if schema.strict { "true" } else { "false" });
    out.push_str(",\"schema\":");
    out.push_str(&schema.schema_json);
    out.push_str("}},\"messages\":[");
    if let Some(view) = &prompt.structured {
        append_projected_messages(&mut out, &view.messages, dialect);
    } else {
        let z1 = String::from_utf8_lossy(&prompt.zone1_immutable_prefix);
        let z2 = String::from_utf8_lossy(&prompt.zone2_event_surface);
        let z3 = String::from_utf8_lossy(&prompt.zone3_volatile_tail);
        let mut user_content = String::with_capacity(z2.len() + z3.len() + 2);
        user_content.push_str(&z2);
        if !z2.is_empty() && !z3.is_empty() {
            user_content.push_str("\n\n");
        }
        user_content.push_str(&z3);
        let mut need_comma = false;
        if !z1.is_empty() {
            out.push_str("{\"role\":");
            push_json_str(&mut out, dialect.system_role_name);
            out.push_str(",\"content\":");
            push_json_str(&mut out, &z1);
            out.push('}');
            need_comma = true;
        }
        if need_comma {
            out.push(',');
        }
        out.push_str("{\"role\":\"user\",\"content\":");
        push_json_str(&mut out, &user_content);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn build_compression_payload_with_wire(
    model: &str,
    wire_tier: Option<&str>,
    dialect: &ModelDialect,
    req: CompactionRequest<'_>,
) -> String {
    let mut user_text = String::with_capacity(512);
    if let Some(prior) = req.prior_summary {
        user_text.push_str("[Prior Summary]\n");
        user_text.push_str(prior);
        user_text.push_str("\n\n");
    }
    user_text.push_str("[Events To Fold]\n");
    for entry in req.events_to_fold {
        match entry {
            DerivedTurnEntry::UserMessage { turn_id, text } => {
                user_text.push_str(&format!("turn={}: user: {text}\n", turn_id.0));
            }
            DerivedTurnEntry::AssistantStep {
                turn_id,
                visible_text,
                tool_calls,
                ..
            } => {
                user_text.push_str(&format!(
                    "turn={}: assistant: {visible_text} (tools={})\n",
                    turn_id.0,
                    tool_calls.len()
                ));
            }
            DerivedTurnEntry::ToolResult {
                turn_id, tool_name, ..
            } => {
                user_text.push_str(&format!("turn={}: tool_result:{tool_name}\n", turn_id.0));
            }
            DerivedTurnEntry::CompactionSummary {
                epoch,
                summary_utf8,
                ..
            } => {
                user_text.push_str(&format!("compaction_epoch={epoch}: {summary_utf8}\n"));
            }
        }
    }

    let mut out = String::with_capacity(384 + user_text.len());
    out.push_str("{\"model\":");
    push_json_str(&mut out, model);
    if let Some(tier) = wire_tier {
        out.push_str(",\"service_tier\":");
        push_json_str(&mut out, tier);
    }
    out.push_str(",\"stream\":false");
    if req.target_max_tokens > 0 {
        out.push_str(",\"max_tokens\":");
        out.push_str(&req.target_max_tokens.to_string());
    }
    push_sampling_fields(
        &mut out,
        req.sampling,
        dialect.omit_temperature_when_thinking,
    );
    out.push_str(",\"messages\":[{\"role\":");
    push_json_str(&mut out, dialect.system_role_name);
    out.push_str(",\"content\":");
    push_json_str(
        &mut out,
        "Compress the session history into a dense, factual state summary preserving file paths, decisions, and open errors.",
    );
    out.push_str("},{\"role\":\"user\",\"content\":");
    push_json_str(&mut out, &user_text);
    out.push_str("}]}");
    out
}

fn first_mismatch(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b.iter())
        .position(|(x, y)| x != y)
        .unwrap_or_else(|| a.len().min(b.len()))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use hexcore_ports::model::{ModelStreamDelta, ModelStreamError, ModelStreamPort, StopReason};

    use super::*;

    fn spawn_once_server(response: String) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (format!("http://{addr}/v1"), handle)
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> String {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if expected_total.is_none()
                && let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let headers = String::from_utf8_lossy(&raw[..hdr_end]);
                let content_len = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                expected_total = Some(hdr_end + 4 + content_len);
            }
            if let Some(total) = expected_total
                && raw.len() >= total
            {
                break;
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    fn spawn_seq_server(responses: Vec<String>) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let handle = thread::spawn(move || {
            let mut reqs = Vec::with_capacity(responses.len());
            for response in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let req = read_http_request(&mut stream);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                reqs.push(req);
            }
            reqs
        });
        (format!("http://{addr}/v1"), handle)
    }

    fn no_retry_policy() -> RetryPolicy {
        RetryPolicy {
            max_capacity_retries: 0,
            base_backoff_ms: 1,
            max_backoff_ms: 10,
            spot_fallback: SpotFallback::None,
        }
    }

    fn sample_prompt(z1: &[u8], z2: &[u8], z3: &[u8]) -> StratifiedPrompt {
        StratifiedPrompt::flat(z1.to_vec(), z2.to_vec(), 1, z3.to_vec(), 256, 1)
    }

    #[test]
    fn streams_fireworks_sse_reasoning_visible_tools_and_usage() {
        let sse = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"think \"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Fireworks!\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"README.md\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"prompt_tokens_details\":{\"cached_tokens\":80},\"completion_tokens\":25,\"completion_tokens_details\":{\"reasoning_tokens\":10},\"total_tokens\":125}}\n\n",
            "data: [DONE]\n\n"
        );
        let (base_url, handle) = spawn_once_server(sse.to_owned());
        let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url,
            model: FIREWORKS_DEFAULT_MODEL.to_owned(),
            api_key: Some(OpenAiCompatConfig::bearer_secret("fw_test_secret")),
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("adapter");

        let prompt = sample_prompt(b"You are HexCore.", b"Say hi.", b"cwd=/repo");
        let deltas: Vec<_> = adapter
            .stream(&prompt)
            .expect("stream")
            .collect::<Result<Vec<_>, _>>()
            .expect("all deltas ok");

        assert_eq!(deltas.len(), 7);
        assert_eq!(
            &deltas[..5],
            &[
                ModelStreamDelta::ReasoningDelta(String::from("think ")),
                ModelStreamDelta::VisibleTextDelta(String::from("Hello ")),
                ModelStreamDelta::VisibleTextDelta(String::from("Fireworks!")),
                ModelStreamDelta::ToolCallFragment {
                    index: 0,
                    call_id: String::from("call_1"),
                    tool_name: String::from("read_file"),
                    json_args_fragment: String::from("{\"path\":\"README.md\"}"),
                },
                ModelStreamDelta::UsageTelemetry {
                    input_tokens: 100,
                    cached_input_tokens: 80,
                    output_tokens: 25,
                    reasoning_tokens: 10,
                    pressure_tokens: 125,
                },
            ]
        );
        assert!(matches!(deltas[5], ModelStreamDelta::StreamTiming { .. }));
        assert_eq!(deltas[6], ModelStreamDelta::Terminal(StopReason::ToolUse));

        let raw_req = handle.join().expect("server thread");
        assert!(raw_req.contains("POST /v1/chat/completions HTTP/1.1"));
        assert!(
            raw_req
                .to_ascii_lowercase()
                .contains("authorization: bearer fw_test_secret")
        );
    }

    #[test]
    fn maps_429_disconnect_and_malformed_frames() {
        let (url_429, h1) = spawn_once_server(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned(),
        );
        let mut a1 = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url_429,
            model: String::from("m"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("a1");
        let err = a1
            .stream(&sample_prompt(b"s", b"u", b""))
            .err()
            .expect("429");
        assert_eq!(
            err,
            ModelStreamError::RateLimited {
                retry_after_ms: 3000
            }
        );
        let _ = h1.join();

        let (url_eof, h2) = spawn_once_server(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"abc\"}}]}\n\n".to_owned(),
        );
        let mut a2 = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url_eof,
            model: String::from("m"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("a2");
        let items: Vec<_> = a2
            .stream(&sample_prompt(b"s", b"u", b""))
            .expect("s")
            .collect();
        assert_eq!(
            items,
            vec![
                Ok(ModelStreamDelta::VisibleTextDelta(String::from("abc"))),
                Err(ModelStreamError::StreamDisconnected {
                    partial_visible_bytes: 3,
                }),
            ]
        );
        let _ = h2.join();

        let (url_bad, h3) = spawn_once_server(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {not-json}\n\n".to_owned(),
        );
        let mut a3 = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url_bad,
            model: String::from("m"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("a3");
        let mut stream = a3.stream(&sample_prompt(b"s", b"u", b"")).expect("s");
        assert!(matches!(
            stream.next(),
            Some(Err(ModelStreamError::MalformedProtocolFrame(_)))
        ));
        let _ = h3.join();
    }

    #[test]
    fn rejects_plaintext_bearer_credential_on_non_loopback_host() {
        let err = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: String::from("http://api.fireworks.ai/inference/v1"),
            model: FIREWORKS_DEFAULT_MODEL.to_owned(),
            api_key: Some(OpenAiCompatConfig::bearer_secret("fw_live_key")),
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .err()
        .expect("must fail closed");
        assert!(matches!(
            err,
            ModelStreamError::CredentialBoundaryViolation(_)
        ));
    }

    #[test]
    fn enforces_prefix_cache_immutability_across_turns() {
        let (url, h) = spawn_once_server(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: [DONE]\n\n".to_owned(),
        );
        let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url,
            model: String::from("m"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("adapter");
        let _ = adapter
            .stream(&sample_prompt(b"zone1", b"turn1", b"tail1"))
            .expect("first turn")
            .collect::<Vec<_>>();
        let _ = h.join();

        let err = adapter
            .stream(&sample_prompt(b"zone1-mutated", b"turn1", b"tail2"))
            .err()
            .expect("zone1 mutation must fail");
        assert_eq!(
            err,
            ModelStreamError::PrefixCacheMutationViolation {
                zone: "zone1",
                expected_len: 5,
                mismatch_offset: 5,
            }
        );
    }

    #[test]
    fn lists_models_and_suggests_closest_matches() {
        let body = r#"{"object":"list","data":[{"id":"accounts/fireworks/models/nemotron-3-5-lightning-30b-a3b","owned_by":"fireworks"},{"id":"accounts/fireworks/models/deepseek-v4p1-flash-1017","owned_by":"fireworks"}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let (url, h) = spawn_once_server(resp);
        let adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url,
            model: String::from("m"),
            api_key: Some(OpenAiCompatConfig::bearer_secret("fw_key")),
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("adapter");
        let models = adapter.list_models().expect("list_models");
        assert_eq!(models.len(), 2);
        assert_eq!(
            models[0].id,
            "accounts/fireworks/models/deepseek-v4p1-flash-1017"
        );
        assert_eq!(
            models[1].id,
            "accounts/fireworks/models/nemotron-3-5-lightning-30b-a3b"
        );
        let req = h.join().expect("server");
        assert!(req.contains("GET /v1/models HTTP/1.1"));

        let suggestions = suggest_models("deepseek-v3p1", &models, 3);
        assert_eq!(
            suggestions,
            vec![String::from(
                "accounts/fireworks/models/deepseek-v4p1-flash-1017"
            )]
        );
    }

    #[test]
    fn retries_503_spot_without_silent_fallback_and_respects_explicit_fallback() {
        let ok_sse = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n".to_owned();
        let err_503 =
            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned();

        // Retry succeeds on attempt 2 while staying on Spot
        let (url1, h1) = spawn_seq_server(vec![err_503.clone(), ok_sse.clone()]);
        let mut a1 = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url1,
            model: String::from("m"),
            api_key: None,
            service_tier: ServiceTier::Spot,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: RetryPolicy {
                max_capacity_retries: 2,
                base_backoff_ms: 1,
                max_backoff_ms: 5,
                spot_fallback: SpotFallback::None,
            },
            timeout_secs: 5,
        })
        .expect("a1");
        let deltas: Vec<_> = a1
            .stream(&sample_prompt(b"s", b"u", b""))
            .expect("retry succeeds")
            .collect::<Result<Vec<_>, _>>()
            .expect("ok");
        assert_eq!(
            deltas[0],
            ModelStreamDelta::VisibleTextDelta(String::from("ok"))
        );
        let reqs1 = h1.join().expect("reqs1");
        assert_eq!(reqs1.len(), 2);
        assert!(reqs1[0].contains("\"service_tier\":\"spot\""));
        assert!(reqs1[1].contains("\"service_tier\":\"spot\""));

        // Explicit SpotFallback::Standard drops service_tier after retries exhaust
        let (url2, h2) = spawn_seq_server(vec![err_503, ok_sse]);
        let mut a2 = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url2,
            model: String::from("m"),
            api_key: None,
            service_tier: ServiceTier::Spot,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: RetryPolicy {
                max_capacity_retries: 0,
                base_backoff_ms: 1,
                max_backoff_ms: 5,
                spot_fallback: SpotFallback::Standard,
            },
            timeout_secs: 5,
        })
        .expect("a2");
        let _ = a2
            .stream(&sample_prompt(b"s", b"u", b""))
            .expect("fallback succeeds")
            .collect::<Vec<_>>();
        let reqs2 = h2.join().expect("reqs2");
        assert_eq!(reqs2.len(), 2);
        assert!(reqs2[0].contains("\"service_tier\":\"spot\""));
        assert!(!reqs2[1].contains("\"service_tier\""));
    }

    #[test]
    fn seq_server_503_keepalive_never_resets_across_50_zero_delay_bursts() {
        let ok_sse = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n".to_owned();
        let err_503 = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        for _ in 0..50 {
            let (url, handle) = spawn_seq_server(vec![err_503.clone(), ok_sse.clone()]);
            let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
                base_url: url,
                model: String::from("m"),
                api_key: None,
                service_tier: ServiceTier::Spot,
                reasoning_effort: ReasoningEffort::Auto,
                retry_policy: RetryPolicy {
                    max_capacity_retries: 1,
                    base_backoff_ms: 0,
                    max_backoff_ms: 1,
                    spot_fallback: SpotFallback::None,
                },
                timeout_secs: 5,
            })
            .expect("adapter");
            let deltas: Vec<_> = adapter
                .stream(&sample_prompt(b"s", b"u", b""))
                .expect("zero ECONNRESET on Retry-After: 0")
                .collect::<Result<Vec<_>, _>>()
                .expect("stream ok");
            assert_eq!(
                deltas[0],
                ModelStreamDelta::VisibleTextDelta(String::from("ok"))
            );
            assert_eq!(handle.join().expect("server join").len(), 2);
        }
    }

    #[test]
    fn structured_port_preserves_reasoning_dialect_affinity_and_pre_send_ttft() {
        let msgs = vec![
            ProjectedMessage::System(String::from("sys")),
            ProjectedMessage::User(String::from("audit")),
            ProjectedMessage::Assistant {
                content: String::new(),
                reasoning_content: Some(String::from("checking tool first")),
                tool_calls: vec![ToolCallRecord {
                    id: String::from("call_1"),
                    name: String::from("read_file_slice"),
                    arguments_json: String::from("{\"path\":\"lib.rs\"}"),
                }],
            },
            ProjectedMessage::Tool {
                tool_call_id: String::from("call_1"),
                name: String::from("read_file_slice"),
                content: String::from("fn ok() {}"),
            },
        ];
        let view = StructuredPromptView {
            tools: vec![ToolSpec {
                name: String::from("read_file_slice"),
                description: String::from("read"),
                parameters_json: String::from("{}"),
            }],
            tool_choice: ToolChoiceMode::None,
            messages: msgs,
        };
        let mut folding_dialect = ModelDialect::generic();
        folding_dialect.reasoning_wire_mode =
            hexcore_ports::model::ReasoningWireMode::SeparateField("reasoning_content");
        folding_dialect.user_msg_folds_prior_reasoning = true;
        let payload = build_structured_payload(
            "gpt-5-codex",
            &view,
            &folding_dialect,
            512,
            ServiceTier::Standard,
        );
        assert!(payload.contains("\"reasoning_content\":\"checking tool first\""));
        assert!(payload.contains("\"tool_choice\":\"none\""));

        let ok_sse = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"step1\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":8},\"completion_tokens\":5,\"completion_tokens_details\":{\"reasoning_tokens\":3},\"total_tokens\":15}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_owned();
        let err_429 =
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let h = thread::spawn(move || {
            let mut captured = Vec::new();
            for resp in [err_429, ok_sse] {
                let (mut stream, _) = listener.accept().expect("accept");
                let req = read_http_request(&mut stream);
                captured.push(req);
                if captured.len() == 2 {
                    thread::sleep(Duration::from_millis(6));
                }
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: format!("http://{addr}/v1"),
            model: String::from("nemotron-lightning"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: RetryPolicy {
                max_capacity_retries: 1,
                base_backoff_ms: 1,
                max_backoff_ms: 5,
                spot_fallback: SpotFallback::None,
            },
            timeout_secs: 5,
        })
        .expect("adapter");
        let mut prompt = sample_prompt(b"sys", b"z2", b"");
        prompt.dialect = folding_dialect;
        prompt.session_affinity_key = Some(String::from("sess-affinity-42"));
        prompt.structured = Some(view);

        let mut stream = adapter.stream(&prompt).expect("stream");
        let deltas: Vec<_> = (&mut stream)
            .collect::<Result<Vec<_>, _>>()
            .expect("deltas");
        let timing = deltas.iter().find_map(|d| match d {
            ModelStreamDelta::StreamTiming {
                ttft_ns,
                stream_ns,
                sse_frames,
                capacity_retries,
            } => Some((*ttft_ns, *stream_ns, *sse_frames, *capacity_retries)),
            _ => None,
        });
        let (ttft_ns, stream_ns, sse_frames, capacity_retries) =
            timing.expect("StreamTiming delta");
        assert!(
            ttft_ns >= 4_000_000,
            "pre-send dispatch anchor must include HTTP TTFB ({ttft_ns}ns)"
        );
        assert!(stream_ns >= ttft_ns);
        assert_eq!(sse_frames, 2);
        assert_eq!(capacity_retries, 1);

        let reqs = h.join().expect("reqs");
        assert!(
            reqs[1]
                .to_ascii_lowercase()
                .contains("x-session-affinity: sess-affinity-42")
        );
    }

    #[test]
    fn prefix_check_allows_turn_seals_compaction_rollover_and_session_switches_while_blocking_intra_turn_mutations()
     {
        let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: String::from("http://127.0.0.1:8000/v1"),
            model: String::from("nemotron-lightning-3p5"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("adapter");

        let mut nem = ModelDialect::generic();
        nem.user_msg_folds_prior_reasoning = true;
        nem.reasoning_wire_mode =
            hexcore_ports::model::ReasoningWireMode::SeparateField("reasoning_content");
        let make_p =
            |sess: &str, epoch: u64, turn: Option<u64>, sealed_len: usize, z1: &[u8], z2: &[u8]| {
                let mut p = StratifiedPrompt::flat(z1.to_vec(), z2.to_vec(), epoch, vec![], 128, 1);
                p.dialect = nem;
                p.session_affinity_key = Some(sess.to_owned());
                p.active_turn_id = turn;
                p.sealed_zone2_bytes_len = sealed_len;
                p
            };

        // Turn 1 open step 1: baseline U1 + A1(V)
        adapter
            .enforce_prefix_immutability(&make_p("s1", 0, Some(1), 2, b"z1", b"U1A1V"))
            .expect("t1 s1");
        // Same open turn with mutated A1V fails closed.
        assert!(matches!(
            adapter.enforce_prefix_immutability(&make_p("s1", 0, Some(1), 2, b"z1", b"U1A1X")),
            Err(ModelStreamError::PrefixCacheMutationViolation { zone: "zone2", .. })
        ));
        // Turn 1 seals -> Turn 2 begins on folding dialect: A1(V) folds to A1(F), U1 preserved.
        adapter
            .enforce_prefix_immutability(&make_p("s1", 0, Some(2), 8, b"z1", b"U1A1FU2"))
            .expect("t2 after turn seal");
        // Compaction epoch advances 0 -> 1 cleanly.
        adapter
            .enforce_prefix_immutability(&make_p("s1", 1, Some(3), 5, b"z1", b"C1U3"))
            .expect("compaction rollover");
        // Backward compaction epoch fails closed.
        assert!(matches!(
            adapter.enforce_prefix_immutability(&make_p("s1", 0, Some(3), 5, b"z1", b"C1U3")),
            Err(ModelStreamError::PrefixCacheMutationViolation { zone: "zone2", .. })
        ));
        // Switching to a new session resets baselines cleanly even with a different Zone 1.
        adapter
            .enforce_prefix_immutability(&make_p("s2", 0, Some(1), 2, b"z1-task2", b"U1"))
            .expect("multi-session switch");
    }

    #[test]
    fn deliberative_decision_compression_and_logit_subset_protection_work_over_loopback() {
        use hexcore_ports::compaction::{DynCompressionPort, EventId, TurnId};
        use hexcore_ports::model::{DynDecisionPort, DynDeliberativePort};

        let sse_turn = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":40,\"prompt_tokens_details\":{\"cached_tokens\":30},\"completion_tokens\":10,\"completion_tokens_details\":{\"reasoning_tokens\":4},\"total_tokens\":50}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_owned();
        let dec_body = r#"{"choices":[{"message":{"content":"{\"approved\":true}"}}],"usage":{"prompt_tokens":20,"prompt_tokens_details":{"cached_tokens":15},"completion_tokens":5,"total_tokens":25}}"#;
        let dec_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            dec_body.len(),
            dec_body
        );
        let comp_body = r#"{"choices":[{"message":{"content":"Turn 1 summary"}}],"usage":{"prompt_tokens":30,"completion_tokens":8,"total_tokens":38}}"#;
        let comp_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            comp_body.len(),
            comp_body
        );

        let (url, h) = spawn_seq_server(vec![sse_turn, dec_resp, comp_resp]);
        let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: url,
            model: String::from("Qwen/Qwen3-32B-AWQ"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("adapter");
        assert!(!adapter.descriptor().supports_logit_tool_subset);

        let mut prompt = sample_prompt(b"zone1-tools", b"turn1", b"tail");
        prompt.dialect = adapter.descriptor().dialect;
        prompt.structured = Some(StructuredPromptView {
            tools: vec![
                ToolSpec {
                    name: String::from("patch_apply"),
                    description: String::from("patch"),
                    parameters_json: String::from("{}"),
                },
                ToolSpec {
                    name: String::from("read_slice"),
                    description: String::from("read"),
                    parameters_json: String::from("{}"),
                },
            ],
            tool_choice: ToolChoiceMode::Auto,
            messages: vec![ProjectedMessage::User(String::from("inspect"))],
        });

        let deltas: Vec<_> = {
            let dyn_delib: &mut dyn DynDeliberativePort = &mut adapter;
            dyn_delib
                .stream_turn_dyn(
                    &prompt,
                    ToolGrammarMode::AllowedSubset(&["read_slice"]),
                    SamplingPolicy::deterministic(),
                )
                .expect("stream_turn")
                .collect::<Result<Vec<_>, _>>()
                .expect("deltas")
        };
        assert!(matches!(
            deltas.last(),
            Some(ModelStreamDelta::TurnSealed(r))
                if r.output == StopReason::EndTurn
                    && r.usage.billed_input == 40
                    && r.usage.cached_read == 30
                    && r.cache_hit_bytes == 0
        ));

        let schema = CanonicalJsonSchema::new(
            "approval",
            r#"{"type":"object","properties":{"approved":{"type":"boolean"}}}"#,
            true,
        )
        .expect("schema");
        let decision = {
            let dyn_dec: &mut dyn DynDecisionPort = &mut adapter;
            dyn_dec
                .decide_dyn(&prompt, &schema, SamplingPolicy::deterministic())
                .expect("decide")
        };
        assert_eq!(
            decision
                .output
                .parse_json()
                .expect("json")
                .field("approved")
                .and_then(Json::as_bool),
            Some(true)
        );
        assert!(decision.cache_hit_bytes > 0);

        let comp = {
            let dyn_comp: &mut dyn DynCompressionPort = &mut adapter;
            dyn_comp
                .compress_span_dyn(CompactionRequest {
                    epoch: 1,
                    covered_through_event: EventId(3),
                    covered_through_seq: 3,
                    prior_summary: None,
                    events_to_fold: &[DerivedTurnEntry::UserMessage {
                        turn_id: TurnId(1),
                        text: String::from("inspect"),
                    }],
                    target_max_tokens: 64,
                    sampling: SamplingPolicy::deterministic(),
                })
                .expect("compress")
        };
        assert_eq!(comp.output.summary_utf8, "Turn 1 summary");
        assert_eq!(comp.output.epoch, 1);

        let reqs = h.join().expect("server");
        // Both tools preserved in Zone 1 `tools` even under AllowedSubset when supports_logit_tool_subset is false.
        assert!(reqs[0].contains("\"name\":\"patch_apply\""));
        assert!(reqs[0].contains("\"name\":\"read_slice\""));
        assert!(reqs[0].contains("\"tool_choice\":\"auto\""));
        assert!(reqs[1].contains("\"response_format\":{\"type\":\"json_schema\""));
        assert!(reqs[2].contains("\"stream\":false"));

        // When supports_logit_tool_subset is true, Zone 1 `tools` stays intact AND allowed_tools is emitted.
        let view = prompt.structured.as_ref().expect("view");
        let mut thinking_dialect = ModelDialect::generic();
        thinking_dialect.omit_temperature_when_thinking = true;
        thinking_dialect.reasoning_wire_mode =
            hexcore_ports::model::ReasoningWireMode::SeparateField("reasoning_content");
        let subset_payload = build_structured_payload_with_wire(
            "local-model",
            ServiceTier::Standard.wire_value(),
            ReasoningEffort::Auto,
            None,
            view,
            &thinking_dialect,
            256,
            ToolGrammarMode::AllowedSubset(&["read_slice"]),
            SamplingPolicy::deterministic(),
            true,
        );
        assert!(subset_payload.contains("\"name\":\"patch_apply\""));
        assert!(subset_payload.contains("\"type\":\"allowed_tools\""));
        // DeepSeek dialect omits temperature when thinking.
        assert!(!subset_payload.contains("\"temperature\":"));
    }

    #[test]
    fn recognizes_private_and_local_hosts() {
        for host in [
            "127.0.0.1",
            "localhost",
            "::1",
            "box.local",
            "g15-01.nomos.internal",
            "acumen.mesh.mosoti.dev",
            "fd4e:6f6d:6f73:1::2",
            "[fd4e:6f6d:6f73:1::2]",
            "g15",
            "g15-01",
            "g15-01-wired",
            "10.77.0.2",
            "192.168.1.42",
            "172.16.0.1",
            "172.31.255.254",
        ] {
            assert!(
                is_private_or_local_host(host),
                "expected private/local: {host}"
            );
        }
        for host in [
            "api.fireworks.ai",
            "g15-01.tail123.ts.net",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "100.128.0.1",
            "::ffff:100.64.0.1",
            "10.0.0",
            "10.0.0.1.2",
        ] {
            assert!(
                !is_private_or_local_host(host),
                "expected non-private: {host}"
            );
        }
    }

    #[test]
    fn direct_link_lan_host_without_api_key_resolves_pinned_engine_and_rejects_with_key() {
        let adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
            base_url: String::from("http://10.77.0.2:8080/v1"),
            model: String::from("qwen3-4b-instruct-2507-q4k"),
            api_key: None,
            service_tier: ServiceTier::Standard,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: no_retry_policy(),
            timeout_secs: 5,
        })
        .expect("unauthenticated LAN http:// must be accepted");
        assert_eq!(
            adapter.descriptor().custody,
            hexcore_ports::model::ServingCustody::PinnedEngine {
                non_folding_template: false
            }
        );

        let err = normalize_and_validate_endpoint("http://10.77.0.2:8080/v1", true)
            .expect_err("plaintext http:// with API key on non-loopback LAN host must fail closed");
        assert!(matches!(
            err,
            ModelStreamError::CredentialBoundaryViolation(msg)
                if msg.contains("refusing to transmit bearer credential over plaintext http:// to non-loopback host")
        ));
    }

    #[test]
    fn fireworks_payload_serializes_router_flex_max_reasoning_scale_and_prompt_cache_key() {
        let prompt =
            StratifiedPrompt::flat(b"sys".to_vec(), b"hello".to_vec(), 1, Vec::new(), 512, 1);
        let (flex_model, flex_tier) = resolve_provider_wire_target(
            FIREWORKS_BASE_URL,
            FIREWORKS_DEFAULT_MODEL,
            ServiceTier::Flex,
        );
        let max_json = build_chat_completions_payload_with_wire(
            &flex_model,
            flex_tier,
            ReasoningEffort::Max,
            Some("sess-42"),
            &prompt,
            SamplingPolicy::default(),
        );
        assert!(
            max_json
                .contains("\"model\":\"accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex\"")
        );
        assert!(!max_json.contains("\"service_tier\""));
        assert!(max_json.contains("\"reasoning_effort\":\"max\""));
        assert!(max_json.contains("\"prompt_cache_key\":\"sess-42\""));

        let scale_json = build_chat_completions_payload_with_wire(
            FIREWORKS_DEFAULT_MODEL,
            None,
            ReasoningEffort::Scale(85),
            Some("sess-42"),
            &prompt,
            SamplingPolicy::default(),
        );
        assert!(scale_json.contains("\"reasoning_effort\":85"));
    }
}
