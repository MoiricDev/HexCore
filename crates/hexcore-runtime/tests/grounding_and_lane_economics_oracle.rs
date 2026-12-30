#![forbid(unsafe_code)]

//! Room-1 verifier oracles for whole-word local-canon/arXiv relevance filtering,
//! Hop-1 -> Hop-2 SurfFSM fallback on off-topic hits, per-lane economics in
//! `perf · turn`, sidecar fault fallback, and real backing model IDs on resumed turns.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hexcore_app::CustodyMode;
use hexcore_kernel::aletheia::{ClaimTriple, SourceTier, SpanInclusionProof, WarrantedFact};
use hexcore_kernel::context::{CapabilityMask, ModelDescriptor, ServingCustody, WeightFidelity};
use hexcore_kernel::epistemic::EpistemicStatus;
use hexcore_kernel::json::Json;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::compaction::{CompactionNode, CompactionRequest, SpanCompressionPort};
use hexcore_ports::knowledge::{
    ClaimCandidate, KnowledgeError, UntrustedEvidenceChunk, WebFetchRequest, WebKnowledgePort,
};
use hexcore_ports::model::{
    CanonicalJsonSchema, DecisionOutcome, DeliberativeStreamPort, DynCompressionPort,
    DynDecisionPort, DynDeliberativePort, ModelBackendPort, ModelPortError, ModelStreamDelta,
    SamplingPolicy, StochasticModelPort, StochasticReceipt, StratifiedPrompt,
    StructuredDecisionPort, ToolGrammarMode,
};
use hexcore_ports::provider::{
    FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL, ProviderPreset, ReasoningEffort, ServiceTier,
};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_ports::verification::sha256_bytes;
use hexcore_protocol::EventPayload;
use hexcore_runtime::knowledge_tools::{
    build_web_knowledge_policy_gate, confined_realms_backend, exec_web_verify_fact_with_port,
};
use hexcore_runtime::perf_telemetry::{emit_turn_perf_evidence, emit_v1_resumed_turn_telemetry};
use hexcore_runtime::pre_ground::{filter_relevant_facts, run_local_pre_ground};
use hexcore_runtime::protocol_uds::V1ChannelState;
use hexcore_runtime::{
    PersistentSession, SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SessionConfig, SessionOutcome, SubstrateBackendPool,
    SubstrateEndpointMetrics, resolve_model_dialect,
};
use llm_fake::{FakeLlmAdapter, FakeTurnScript};

const DECISION_FLASH_MODEL: &str = "accounts/fireworks/models/glm-5p3-flash";

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let base = std::path::Path::new("/data/tmp");
    let root = if base.is_dir() {
        base
    } else {
        std::path::Path::new("/tmp")
    };
    let dir = root.join(format!(
        "hx-gnd-econ-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn sample_fact(subject: &str, object: &str, url: &str) -> WarrantedFact {
    WarrantedFact {
        triple: ClaimTriple {
            subject: String::from(subject),
            predicate: String::from("excerpt"),
            object: String::from(object),
        },
        tier: SourceTier::PeerReviewed,
        status: EpistemicStatus::Verified,
        valid_from: 1_700_000_000,
        valid_to: None,
        observed_at: 1_700_000_000,
        source_id: String::from(url),
        verbatim_quote: String::from(object),
        span_proof: SpanInclusionProof {
            doc_sha256: [0x11; 32],
            byte_offset: 0,
            byte_len: object.len() as u32,
        },
        corroborating_count: 1,
        invalidated_witnesses: Vec::new(),
    }
}

#[test]
fn local_canon_uses_whole_word_matching_and_does_not_match_new_inside_news() {
    let root = temp_dir("canon");
    let hx = root.join(".hexcore");
    fs::create_dir_all(&hx).expect("mkdir .hexcore");
    let line = r#"{"subject":"MediaSpin 2412.02271v5","predicate":"summary","object":"MediaSpin is a language resource built from major news outlets headline framing.","source_url":"https://export.arxiv.org/abs/2412.02271v5","tier":"PeerReviewed","doc_sha256":"abc123"}"#;
    fs::write(hx.join("realms_canon.jsonl"), format!("{line}\n")).expect("write canon");
    let mut repos = BTreeMap::new();
    repos.insert(String::from("demo"), root.clone());

    let hit = run_local_pre_ground(&repos, "Whats this new blood programming language about?");
    let _ = fs::remove_dir_all(&root);
    assert!(
        hit.is_none(),
        "MediaSpin news dataset must NOT match 'new blood programming language': {hit:?}"
    );
}

#[test]
fn relevance_filter_drops_off_topic_arxiv_paper() {
    let tokens: Vec<String> = ["blood", "programming", "language"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut facts = vec![sample_fact(
        "1402.0087v1",
        "A hardware description programming language with algebraic datatypes.",
        "https://export.arxiv.org/api/query?search_query=all:blood",
    )];
    filter_relevant_facts(&mut facts, &tokens);
    assert!(
        facts.is_empty(),
        "off-topic arXiv paper with zero 'blood' mentions must be filtered out: {facts:?}"
    );
}

struct HopFallbackPort;

impl WebKnowledgePort for HopFallbackPort {
    fn fetch(&self, req: &WebFetchRequest) -> Result<UntrustedEvidenceChunk, KnowledgeError> {
        let u = req.url.as_str();
        let (ct, body) = if u.contains("export.arxiv.org") {
            (
                "application/atom+xml",
                br#"<feed><entry><id>http://arxiv.org/abs/1402.0087v1</id><published>2014-02-01T00:00:00Z</published><title>Hardware Datatype Language</title><summary>A hardware programming language design for FPGA verification.</summary></entry></feed>"#.to_vec(),
            )
        } else if u.contains("hn.algolia.com/api/v1/search?") {
            (
                "application/json",
                br#"{"hits":[{"title":"Blood programming language released by Anomaly","url":"https://blood-lang.org","story_text":"Blood is a systems programming language with algebraic effects.","created_at":"2026-12-20T00:00:00Z"}]}"#.to_vec(),
            )
        } else if u.contains("search_by_date") {
            ("application/json", br#"{"hits":[]}"#.to_vec())
        } else if u.contains("news.google.com") {
            (
                "application/rss+xml",
                br#"<rss><channel></channel></rss>"#.to_vec(),
            )
        } else {
            ("application/json", br#"{"query":{"search":[]}}"#.to_vec())
        };
        Ok(UntrustedEvidenceChunk {
            source_url: req.url.clone(),
            final_url: req.url.clone(),
            content_type: String::from(ct),
            fetched_at_epoch_s: 1_798_260_000,
            source_tier: req.expected_tier,
            doc_sha256: sha256_bytes(&body),
            sanitized_bytes: body,
        })
    }

    fn extract_claims(
        &self,
        chunk: &UntrustedEvidenceChunk,
    ) -> Result<Vec<ClaimCandidate>, KnowledgeError> {
        hexcore_web_knowledge::extract_claims_from_chunk(chunk)
    }
}

#[test]
fn off_topic_hop1_arxiv_triggers_hop2_fallback_and_returns_blood_fact() {
    let root = temp_dir("hop-fallback");
    let mut bb = EpistemicBlackboard::new();
    let mut gate = build_web_knowledge_policy_gate(
        true,
        false,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    );
    let realms = confined_realms_backend(&root);
    let (res_json, ok, denied) = exec_web_verify_fact_with_port(
        r#"{"query":"Whats this new blood programming language about?"}"#,
        &HopFallbackPort,
        &mut gate,
        &mut bb,
        &realms,
        1_798_260_000,
    );
    let _ = fs::remove_dir_all(&root);
    assert!(ok && !denied, "expected Hop-2 success: {res_json}");
    let j = Json::parse(&res_json).expect("valid JSON");
    let hops = j
        .field("surf_trace")
        .and_then(|t| t.field("hops_used"))
        .and_then(Json::as_u64_lenient)
        .unwrap_or(0);
    assert!(
        hops >= 2,
        "off-topic Hop-1 arXiv must trigger Hop-2 rewrite_query, got hops={hops}: {res_json}"
    );
    assert!(
        res_json.to_ascii_lowercase().contains("blood"),
        "expected Blood programming language claim in output: {res_json}"
    );
}

struct BackendWrap {
    inner: FakeLlmAdapter,
    fail_decide: bool,
}

impl StochasticModelPort for BackendWrap {
    fn descriptor(&self) -> &ModelDescriptor {
        self.inner.descriptor()
    }
    fn model_fingerprint(&self) -> &str {
        self.inner.model_fingerprint()
    }
}

impl DeliberativeStreamPort for BackendWrap {
    type Err = ModelPortError;
    type Stream = std::vec::IntoIter<Result<ModelStreamDelta, ModelPortError>>;

    fn stream_turn(
        &mut self,
        prompt: &StratifiedPrompt,
        tool_grammar: ToolGrammarMode<'_>,
        sampling: SamplingPolicy,
    ) -> Result<Self::Stream, Self::Err> {
        let items: Vec<_> = self
            .inner
            .stream_turn(prompt, tool_grammar, sampling)?
            .collect();
        Ok(items.into_iter())
    }
}

impl StructuredDecisionPort for BackendWrap {
    type Err = ModelPortError;

    fn decide(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: &CanonicalJsonSchema,
        policy: SamplingPolicy,
    ) -> Result<StochasticReceipt<DecisionOutcome>, Self::Err> {
        if self.fail_decide {
            return Err(ModelPortError::ProviderFault {
                status: 0,
                message: String::from("HTTP transport error: timeout"),
            });
        }
        self.inner.decide(prompt, schema, policy)
    }
}

impl SpanCompressionPort for BackendWrap {
    type Err = ModelPortError;

    fn compress_span(
        &mut self,
        req: CompactionRequest<'_>,
    ) -> Result<StochasticReceipt<CompactionNode>, Self::Err> {
        self.inner.compress_span(req)
    }
}

impl ModelBackendPort for BackendWrap {
    fn as_deliberative(&self) -> &dyn DynDeliberativePort {
        self
    }
    fn as_deliberative_mut(&mut self) -> &mut dyn DynDeliberativePort {
        self
    }
    fn as_decider_mut(&mut self) -> Option<&mut dyn DynDecisionPort> {
        Some(self)
    }
    fn as_compressor_mut(&mut self) -> Option<&mut dyn DynCompressionPort> {
        Some(self)
    }
    fn switch_model(&mut self, model_id: &str) -> Result<(), ModelPortError> {
        self.inner.switch_model(model_id)
    }
    fn reasoning_effort(&self) -> ReasoningEffort {
        self.inner.reasoning_effort()
    }
    fn set_reasoning_effort(&mut self, effort: ReasoningEffort) -> Result<(), ModelPortError> {
        self.inner.set_reasoning_effort(effort)
    }
}

fn make_desc(model: &str) -> ModelDescriptor {
    ModelDescriptor {
        custody: ServingCustody::ManagedOpenWeights,
        fidelity: WeightFidelity::CompressedOrDistilled,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect: resolve_model_dialect(FIREWORKS_BASE_URL, model),
    }
}

fn make_session_cfg(base: &std::path::Path) -> SessionConfig {
    let repo = base.join("repo");
    let wal = base.join("wal");
    fs::create_dir_all(&repo).expect("mkdir repo");
    fs::create_dir_all(&wal).expect("mkdir wal");
    let mut repos = BTreeMap::new();
    repos.insert(
        String::from("demo"),
        fs::canonicalize(&repo).expect("canon"),
    );
    let mut cfg = SessionConfig::new(
        "econ-oracle",
        "You are HexCore.",
        "",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        4,
        1_024,
        repos,
        false,
        false,
    );
    cfg.wal_dir = Some(wal);
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    cfg.work_item_id = 77;
    cfg
}

fn latest_perf_json(v1: &V1ChannelState, wi: u128) -> Json {
    let guard = v1.inner.lock().expect("v1 lock");
    let summary = guard
        .sessions
        .get(&wi)
        .expect("session")
        .events
        .iter()
        .rev()
        .find_map(|ev| match &ev.payload {
            EventPayload::EvidencePublished { title, summary, .. } if title == "perf · turn" => {
                Some(summary.clone())
            }
            _ => None,
        })
        .expect("perf · turn event must be emitted");
    Json::parse(&summary).expect("valid perf JSON")
}

#[test]
fn substrate_perf_json_emits_real_models_and_per_endpoint_economics() {
    let base = temp_dir("lane-econ");
    let cfg = make_session_cfg(&base);
    let mut delib = FakeLlmAdapter::new(32)
        .with_descriptor(make_desc(FIREWORKS_DEFAULT_MODEL))
        .with_fingerprint(String::from("deepseek-v4p1-flash-1214"));
    delib.push_script(FakeTurnScript::text("Verified answer."));

    let mut decider = FakeLlmAdapter::new(32)
        .with_descriptor(make_desc(DECISION_FLASH_MODEL))
        .with_fingerprint(String::from("glm-5p3-flash"));
    decider.push_script(FakeTurnScript::text(
        r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
    ));

    let mut pool = SubstrateBackendPool::new(CustodyMode::EgressPermitted)
        .with_endpoint(
            "ep-delib",
            FIREWORKS_DEFAULT_MODEL,
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(BackendWrap {
                inner: delib,
                fail_decide: false,
            }),
        )
        .with_endpoint(
            "ep-decision",
            DECISION_FLASH_MODEL,
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_STRUCTURED_DECISION | SUBSTRATE_CAP_COMPRESSOR,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(BackendWrap {
                inner: decider,
                fail_decide: false,
            }),
        );

    let mut session = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg.clone(), &rr, None).expect("open")
    };
    let spent = AtomicU64::new(0);
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();
    let (outcome, receipt) = pool.run_user_turn_direct(
        &mut session,
        "Inspect lib.rs",
        &spent,
        &NoopTelemetryPort,
        &mut sbx,
    );
    assert!(outcome.error.is_none(), "turn error: {:?}", outcome.error);

    let v1 = V1ChannelState::new(cfg.work_item_id);
    emit_turn_perf_evidence(
        &v1,
        cfg.work_item_id,
        1,
        session.config(),
        Some(&receipt),
        &outcome,
        (200_000, Duration::from_millis(850)),
    );
    let j = latest_perf_json(&v1, cfg.work_item_id);
    let lanes = j.field("lanes").and_then(Json::as_array).expect("lanes");
    assert_eq!(
        lanes.len(),
        2,
        "expected deliberative + decision endpoints: {j:?}"
    );
    let delib_ln = &lanes[0];
    let decision_ln = &lanes[1];
    assert_eq!(
        delib_ln.field("lane").and_then(Json::as_str),
        Some("ep-delib")
    );
    assert_eq!(
        delib_ln.field("model").and_then(Json::as_str),
        Some("deepseek-v4p1-flash-1214")
    );
    assert_eq!(
        decision_ln.field("lane").and_then(Json::as_str),
        Some("ep-decision")
    );
    assert_eq!(
        decision_ln.field("model").and_then(Json::as_str),
        Some("glm-5p3-flash"),
        "decision endpoint model must be clean model slug"
    );
    for ln in [delib_ln, decision_ln] {
        for key in [
            "input",
            "cached_read",
            "output",
            "reasoning",
            "visible_output",
            "kv_hit_pct",
            "cost_uusd",
            "wall_ms",
        ] {
            assert!(
                ln.field(key).is_some(),
                "endpoint missing economics field `{key}`: {ln:?}"
            );
        }
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn substrate_pool_falls_back_cleanly_to_deliberative_when_decision_endpoint_times_out() {
    let base = temp_dir("sidecar-timeout");
    let cfg = make_session_cfg(&base);
    let mut delib = FakeLlmAdapter::new(32)
        .with_descriptor(make_desc(FIREWORKS_DEFAULT_MODEL))
        .with_fingerprint(String::from("deepseek-v4p1-flash-1214"));
    delib.push_script(FakeTurnScript::text("Completed without decision endpoint."));
    let decider = FakeLlmAdapter::new(32).with_descriptor(make_desc(DECISION_FLASH_MODEL));

    let mut pool = SubstrateBackendPool::new(CustodyMode::EgressPermitted)
        .with_endpoint(
            "ep-delib",
            FIREWORKS_DEFAULT_MODEL,
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(BackendWrap {
                inner: delib,
                fail_decide: false,
            }),
        )
        .with_endpoint(
            "ep-decision",
            DECISION_FLASH_MODEL,
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_STRUCTURED_DECISION,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(BackendWrap {
                inner: decider,
                fail_decide: true,
            }),
        );

    let mut session = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg, &rr, None).expect("open")
    };
    let spent = AtomicU64::new(0);
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();
    let (outcome, receipt) = pool.run_user_turn_direct(
        &mut session,
        "Inspect lib.rs",
        &spent,
        &NoopTelemetryPort,
        &mut sbx,
    );
    assert!(outcome.error.is_none());
    assert_eq!(
        outcome.final_visible,
        "Completed without decision endpoint."
    );
    assert!(receipt.decision_endpoint_id.is_none());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn resumed_turn_uses_healthy_live_model_slug_over_unconfigured_session_label() {
    let base = temp_dir("resumed-model");
    let mut cfg = make_session_cfg(&base);
    cfg.model_label = String::from("stale-unconfigured-label");
    let wi = cfg.work_item_id;
    let v1 = V1ChannelState::new(wi);
    v1.model_health.set_probe(
        Arc::new(|| Ok(vec![String::from(FIREWORKS_DEFAULT_MODEL)])),
        Duration::from_secs(60),
    );
    let outcome = SessionOutcome {
        status: "ok",
        custody: "remote-api",
        fidelity: "exact",
        convergence_policy: "strict",
        turns: 1,
        tool_calls: 0,
        tokens: TokenBreakdown::from_provider_usage(1_000, 600, 120, 40),
        verified_citations: 0,
        ungrounded_citations: 0,
        invalid_citations: 0,
        verified_symbols: 0,
        ungrounded_symbols: 0,
        model_inefficiencies: Vec::new(),
        harness_inefficiencies: Vec::new(),
        trajectory: Vec::new(),
        cost_nusd: 500_000,
        wall_ms: 1_200,
        final_visible: String::from("done"),
        verified_read_paths: std::collections::BTreeSet::new(),
        error: None,
    };
    emit_v1_resumed_turn_telemetry(
        &v1,
        wi,
        1,
        &cfg,
        &outcome,
        (200_000, Duration::from_millis(1_200)),
    );
    let j = latest_perf_json(&v1, wi);
    let lanes = j.field("lanes").and_then(Json::as_array).expect("lanes");
    let model = lanes[0].field("model").and_then(Json::as_str).unwrap_or("");
    assert_eq!(model, "deepseek-v4p1-flash-1214");
    assert_eq!(
        lanes[0].field("input").and_then(Json::as_u64_lenient),
        Some(1_000)
    );
    assert_eq!(
        lanes[0].field("cost_uusd").and_then(Json::as_u64_lenient),
        Some(500)
    );
    let _ = fs::remove_dir_all(&base);
}
