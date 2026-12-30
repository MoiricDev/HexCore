#![forbid(unsafe_code)]

//! Frozen-Proof verifier oracles for persona-free [`SubstrateBackendPool`] routing,
//! physical [`CustodyMode`] (`LocalOnly` vs `EgressPermitted`), latest-increment chat lineage
//! pruning, cross-dialect KV preservation across capability-addressed endpoints, and UDS
//! `run_substrate_pool_loop` session/control lifecycle.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hexcore_app::CustodyMode;
use hexcore_kernel::context::{CapabilityMask, ModelDescriptor, ServingCustody, WeightFidelity};
use hexcore_kernel::ledger::WorkItemId;
use hexcore_ports::compaction::{CompactionNode, CompactionRequest, SpanCompressionPort};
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
use hexcore_protocol::{
    ControlCommand as V1ControlCommand, EventPayload, ResponseResult, SequencedEvent,
    Submission as V1Submission, SubmissionKind, TurnDoneStatus, VisibleRecordKind,
};
use hexcore_runtime::{
    PersistentSession, SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SessionConfig, SubstrateBackendPool,
    SubstrateEndpointMetrics, SurfaceChannel, parse_model_increment, prune_healthy_chat_models,
    prune_superseded_increments, resolve_model_dialect, run_substrate_pool_loop,
};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

const DECISION_FLASH_MODEL: &str = "accounts/fireworks/models/glm-5p3-flash";

static ORACLE_SEQ: AtomicU64 = AtomicU64::new(1);

fn isolated_temp_dir(tag: &str) -> PathBuf {
    let base = if Path::new("/data/tmp").is_dir() {
        PathBuf::from("/data/tmp")
    } else {
        std::env::temp_dir()
    };
    let seq = ORACLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("hx-sub-prof-{tag}-{}-{seq}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean old test dir");
    }
    fs::create_dir_all(&dir).expect("create test dir");
    dir
}

fn make_cfg(
    base: &Path,
    label: &str,
    provider: &str,
    model: &str,
    llm_fake: bool,
) -> (PathBuf, SessionConfig) {
    let repo_dir = base.join("repo");
    let wal_dir = base.join("wal");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&wal_dir).expect("mkdir wal");
    let mut repos = BTreeMap::new();
    repos.insert(
        String::from("demo"),
        fs::canonicalize(&repo_dir).expect("canon repo"),
    );
    let mut cfg = SessionConfig::new(
        label,
        "Follow instructions precisely and verify against workspace tools.",
        "",
        provider,
        model,
        8,
        1024,
        repos,
        false,
        llm_fake,
    );
    cfg.wal_dir = Some(wal_dir);
    cfg.work_item_id = 1;
    cfg.interactive_confirm = false;
    (repo_dir, cfg)
}

fn wait_for_worker_ready(channel: &SurfaceChannel, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if channel.v1_is_ready() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for worker startup");
}

fn poll_until(
    channel: &SurfaceChannel,
    ep: &str,
    cursor: &mut u64,
    timeout: Duration,
    mut pred: impl FnMut(&[SequencedEvent]) -> bool,
) -> Vec<SequencedEvent> {
    let mut all = Vec::new();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
            channel.v1_poll_deltas(None, 1, *cursor, ep, 128, Some(40))
        {
            for ev in events {
                *cursor = ev.seq;
                all.push(ev);
            }
            if pred(&all) {
                return all;
            }
        }
    }
    panic!("timed out polling v1 events; collected={all:?}");
}

#[derive(Clone, Default)]
struct EndpointTelemetry {
    stream_calls: u64,
    decide_calls: u64,
    compress_calls: u64,
    cache_hit_calls: u64,
    cache_mutation_failures: u64,
}

struct InstrumentedFakeBackend {
    inner: FakeLlmAdapter,
    log: Arc<Mutex<EndpointTelemetry>>,
}

impl InstrumentedFakeBackend {
    fn new(inner: FakeLlmAdapter, log: Arc<Mutex<EndpointTelemetry>>) -> Self {
        Self { inner, log }
    }

    fn sync_stats(&self) {
        let stats = self.inner.stats();
        let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
        g.cache_hit_calls = stats.cache_hit_calls;
        g.cache_mutation_failures = stats.cache_mutation_failures;
    }
}

impl StochasticModelPort for InstrumentedFakeBackend {
    fn descriptor(&self) -> &ModelDescriptor {
        self.inner.descriptor()
    }
    fn model_fingerprint(&self) -> &str {
        self.inner.model_fingerprint()
    }
}

impl DeliberativeStreamPort for InstrumentedFakeBackend {
    type Err = ModelPortError;
    type Stream = std::vec::IntoIter<Result<ModelStreamDelta, ModelPortError>>;

    fn stream_turn(
        &mut self,
        prompt: &StratifiedPrompt,
        tool_grammar: ToolGrammarMode<'_>,
        sampling: SamplingPolicy,
    ) -> Result<Self::Stream, Self::Err> {
        {
            let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
            g.stream_calls += 1;
        }
        let stream = self.inner.stream_turn(prompt, tool_grammar, sampling)?;
        let items: Vec<Result<ModelStreamDelta, ModelPortError>> = stream.collect();
        self.sync_stats();
        Ok(items.into_iter())
    }
}

impl StructuredDecisionPort for InstrumentedFakeBackend {
    type Err = ModelPortError;

    fn decide(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: &CanonicalJsonSchema,
        sampling: SamplingPolicy,
    ) -> Result<StochasticReceipt<DecisionOutcome>, Self::Err> {
        {
            let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
            g.decide_calls += 1;
        }
        let res = self.inner.decide(prompt, schema, sampling);
        self.sync_stats();
        res
    }
}

impl SpanCompressionPort for InstrumentedFakeBackend {
    type Err = ModelPortError;

    fn compress_span(
        &mut self,
        req: CompactionRequest<'_>,
    ) -> Result<StochasticReceipt<CompactionNode>, Self::Err> {
        {
            let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
            g.compress_calls += 1;
        }
        let res = self.inner.compress_span(req);
        self.sync_stats();
        res
    }
}

impl ModelBackendPort for InstrumentedFakeBackend {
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

fn fireworks_69_model_corpus() -> Vec<String> {
    let raw: &[&str] = &[
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-spot",
        "accounts/fireworks/models/deepseek-v4p1-flash-1017",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1017-us-spot",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-us",
        "accounts/fireworks/models/deepseek-v4p1-flash",
        "accounts/fireworks/models/glm-5p3-flash",
        "accounts/fireworks/routers/glm-5p3-flash-flex",
        "accounts/fireworks/models/glm-5p3",
        "accounts/fireworks/routers/glm-5p3-flex",
        "accounts/fireworks/models/glm-5p2-flash",
        "accounts/fireworks/models/glm-5p2",
        "accounts/fireworks/models/minimax-m4-1209",
        "accounts/fireworks/routers/minimax-m4-1209-flex",
        "accounts/fireworks/models/minimax-m4",
        "accounts/fireworks/models/kimi-k3p1-pro",
        "accounts/fireworks/routers/kimi-k3p1-pro-flex",
        "accounts/fireworks/models/kimi-k3",
        "accounts/fireworks/models/nomic-embed-text-v1.5",
        "accounts/fireworks/models/bge-large-en-v1.5",
        "accounts/fireworks/models/whisper-v3-turbo",
        "accounts/fireworks/models/flux-1-dev-fp8",
        "accounts/fireworks/models/accounts-router-health-probe",
    ];
    raw.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn lineage_parser_and_pruner_select_latest_chat_increments_and_custody_rejects_persona_slugs() {
    let k1214 = parse_model_increment("accounts/fireworks/models/deepseek-v4p1-flash-1214");
    let k1017 = parse_model_increment("accounts/fireworks/models/deepseek-v4p1-flash-1017");
    let kbare = parse_model_increment("accounts/fireworks/models/deepseek-v4p1-flash");
    assert_eq!(k1214.family_stem, "deepseek");
    assert_eq!(k1214.tier_tag, "flash");
    assert_eq!(k1214.version, (4, 1, 0));
    assert_eq!(k1214.snapshot_date, 1214);
    assert!(k1214 > k1017 && k1017 > kbare);

    let corpus = fireworks_69_model_corpus();
    let pruned = prune_superseded_increments(&corpus);
    let chat_only = prune_healthy_chat_models(&corpus);

    for must_keep in [
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        "accounts/fireworks/models/glm-5p3-flash",
        "accounts/fireworks/models/glm-5p3",
        "accounts/fireworks/models/minimax-m4-1209",
        "accounts/fireworks/models/kimi-k3p1-pro",
    ] {
        assert!(pruned.iter().any(|id| id == must_keep));
        assert!(chat_only.iter().any(|id| id == must_keep));
    }

    for superseded in [
        "accounts/fireworks/models/deepseek-v4p1-flash-1017",
        "accounts/fireworks/models/glm-5p2-flash",
        "accounts/fireworks/models/minimax-m4",
        "accounts/fireworks/models/kimi-k3",
    ] {
        assert!(!pruned.iter().any(|id| id == superseded));
    }

    for non_chat in [
        "accounts/fireworks/models/nomic-embed-text-v1.5",
        "accounts/fireworks/models/bge-large-en-v1.5",
        "accounts/fireworks/models/whisper-v3-turbo",
        "accounts/fireworks/models/flux-1-dev-fp8",
        "accounts/fireworks/models/accounts-router-health-probe",
    ] {
        assert!(!chat_only.iter().any(|id| id == non_chat));
    }

    assert_eq!(
        CustodyMode::parse("local-only"),
        Some(CustodyMode::LocalOnly)
    );
    assert_eq!(
        CustodyMode::parse("egress-permitted"),
        Some(CustodyMode::EgressPermitted)
    );
    for removed_persona in ["sovereign", "runner", "tandem", "arbiter"] {
        assert_eq!(CustodyMode::parse(removed_persona), None);
    }
}

#[test]
fn capability_addressed_pool_preserves_cross_dialect_kv_prefix_and_offloads_decision_and_compaction()
 {
    let base = isolated_temp_dir("substrate-kv");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "substrate-kv",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

    let primary_dialect = resolve_model_dialect(FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL);
    let flash_dialect = resolve_model_dialect(FIREWORKS_BASE_URL, DECISION_FLASH_MODEL);
    assert!(!primary_dialect.user_msg_folds_prior_reasoning);
    assert!(flash_dialect.user_msg_folds_prior_reasoning);

    let primary_desc = ModelDescriptor {
        custody: ServingCustody::ManagedOpenWeights,
        fidelity: WeightFidelity::CompressedOrDistilled,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect: primary_dialect,
    };
    let flash_desc = ModelDescriptor {
        custody: ServingCustody::ManagedOpenWeights,
        fidelity: WeightFidelity::CompressedOrDistilled,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect: flash_dialect,
    };

    let delib_log = Arc::new(Mutex::new(EndpointTelemetry::default()));
    let decider_log = Arc::new(Mutex::new(EndpointTelemetry::default()));
    let comp_log = Arc::new(Mutex::new(EndpointTelemetry::default()));

    let mut delib_fake = FakeLlmAdapter::new(32)
        .with_descriptor(primary_desc)
        .with_fingerprint(format!("fake@{FIREWORKS_DEFAULT_MODEL}"));
    for step_idx in 1..=3 {
        delib_fake.push_script(FakeTurnScript::reasoning_with_tools(
            format!("Step {step_idx} inspect lib.rs"),
            None,
            vec![FakeToolCall {
                call_id: format!("c-{step_idx}"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"lib.rs","start_line":1,"end_line":10}]}"#,
                ),
            }],
        ));
        delib_fake.push_script(FakeTurnScript::text(format!(
            "Step {step_idx} verified demo:lib.rs returns 42."
        )));
    }

    let mut decider_fake = FakeLlmAdapter::new(32)
        .with_descriptor(flash_desc)
        .with_fingerprint(format!("decider@{DECISION_FLASH_MODEL}"));
    for _ in 0..3 {
        decider_fake.push_script(FakeTurnScript::text(
            r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
        ));
    }
    let mut comp_fake = FakeLlmAdapter::new(32)
        .with_descriptor(flash_desc)
        .with_fingerprint(format!("compressor@{DECISION_FLASH_MODEL}"));
    comp_fake.push_script(FakeTurnScript::text(
        "Compacted summary: demo:lib.rs defines answer() -> 42.",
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
            Box::new(InstrumentedFakeBackend::new(
                delib_fake,
                Arc::clone(&delib_log),
            )),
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
            Box::new(InstrumentedFakeBackend::new(
                decider_fake,
                Arc::clone(&decider_log),
            )),
        )
        .with_endpoint(
            "ep-comp",
            DECISION_FLASH_MODEL,
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_COMPRESSOR,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(InstrumentedFakeBackend::new(
                comp_fake,
                Arc::clone(&comp_log),
            )),
        );

    let mut session = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg, &rr, None).expect("open persistent session")
    };

    let spent = AtomicU64::new(0);
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    for turn_idx in 1..=3 {
        let (out, receipt) = pool.run_user_turn_direct(
            &mut session,
            &format!("Inspect demo:lib.rs step {turn_idx}"),
            &spent,
            &tel,
            &mut sbx,
        );
        assert_eq!(out.error, None, "turn {turn_idx} failed: {:?}", out.error);
        assert_eq!(receipt.custody_mode, CustodyMode::EgressPermitted);
        assert_eq!(receipt.selected_endpoint_id, "ep-delib");
        assert_eq!(receipt.decision_endpoint_id.as_deref(), Some("ep-decision"));
    }

    let comp_res = pool.compact_zone2(&mut session, 50, &spent);
    assert!(comp_res.is_ok(), "CompactZone2 failed: {comp_res:?}");

    let r_stats = delib_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let d_stats = decider_log
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let c_stats = comp_log.lock().unwrap_or_else(|e| e.into_inner()).clone();

    assert_eq!(r_stats.stream_calls, 6);
    assert_eq!(r_stats.cache_mutation_failures, 0);
    assert!(r_stats.cache_hit_calls >= 5);
    assert_eq!(d_stats.decide_calls, 3);
    assert_eq!(d_stats.cache_mutation_failures, 0);
    assert!(c_stats.compress_calls >= 1);

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn custody_mode_local_only_enforces_physical_egress_boundary_and_fails_closed() {
    let base = isolated_temp_dir("custody-boundary");
    let (_, cfg) = make_cfg(&base, "custody-boundary", "fake", "local-4b", true);
    let spent = AtomicU64::new(0);
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    let mut remote_fake = FakeLlmAdapter::new(16);
    remote_fake.push_script(FakeTurnScript::text("Remote response."));
    let mut local_fake = FakeLlmAdapter::new(16);
    local_fake.push_script(FakeTurnScript::text("Local response."));

    let mut pool = SubstrateBackendPool::new(CustodyMode::LocalOnly)
        .with_endpoint(
            "ep-remote",
            "remote-70b",
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 10,
                cost_nusd: 1,
                is_local: false,
            },
            Box::new(remote_fake),
        )
        .with_endpoint(
            "ep-local",
            "local-4b",
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 4_096,
                latency_us: 500,
                cost_nusd: 0,
                is_local: true,
            },
            Box::new(local_fake),
        );

    assert_eq!(pool.active_endpoint_id(), Some("ep-local"));
    let mut session = {
        let rr = pool.primary_router().expect("local router");
        PersistentSession::open(cfg.clone(), &rr, None).expect("open")
    };
    let (out, receipt) = pool.run_user_turn_direct(&mut session, "hi", &spent, &tel, &mut sbx);
    assert_eq!(out.error, None);
    assert_eq!(out.final_visible, "Local response.");
    assert_eq!(receipt.selected_endpoint_id, "ep-local");
    assert_eq!(receipt.custody_mode, CustodyMode::LocalOnly);

    // Remote-only pool under `CustodyMode::LocalOnly` MUST fail closed.
    let mut remote_only = SubstrateBackendPool::single(
        "ep-remote",
        "remote-70b",
        false,
        Box::new(FakeLlmAdapter::new(8)),
    )
    .with_custody_mode(CustodyMode::LocalOnly);
    let (denied_out, denied_rcpt) =
        remote_only.run_user_turn_direct(&mut session, "hi", &spent, &tel, &mut sbx);
    assert_eq!(denied_out.status, "error");
    assert!(
        denied_out
            .error
            .as_deref()
            .is_some_and(|e| e.contains("custody_or_capability_denied")),
        "expected custody_or_capability_denied, got {:?}",
        denied_out.error
    );
    assert_eq!(denied_rcpt.selected_endpoint_id, "none");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn uds_substrate_pool_loop_supports_endpoint_switching_reasoning_sync_and_wal_reload() {
    let base = isolated_temp_dir("uds-substrate-loop");
    let (_, mut cfg) = make_cfg(
        &base,
        "uds-substrate-loop",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    channel.set_model_health_probe(Arc::new(move || Ok(fireworks_69_model_corpus())));
    let _ = channel.refresh_model_health();

    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let worker_chan = channel.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let handle = s.spawn(move || {
            let mut primary = FakeLlmAdapter::new(16);
            primary.push_script(FakeTurnScript::text("Ignored on primary."));
            let mut secondary = FakeLlmAdapter::new(16);
            secondary.push_script(FakeTurnScript::text(
                "Answered on pinned glm-5p3-flash endpoint.",
            ));
            let mut pool = SubstrateBackendPool::new(CustodyMode::EgressPermitted)
                .with_endpoint(
                    "ep-primary",
                    FIREWORKS_DEFAULT_MODEL,
                    SubstrateEndpointMetrics {
                        capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                        wealth_q16: 65_536,
                        loop_shift_q16: 0,
                        latency_us: 100,
                        cost_nusd: 100,
                        is_local: false,
                    },
                    Box::new(primary),
                )
                .with_endpoint(
                    "ep-flash",
                    DECISION_FLASH_MODEL,
                    SubstrateEndpointMetrics {
                        capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                        wealth_q16: 65_536,
                        loop_shift_q16: 0,
                        latency_us: 200,
                        cost_nusd: 200,
                        is_local: false,
                    },
                    Box::new(secondary),
                );
            run_substrate_pool_loop(&worker_chan, &mut pool, cfg_ref, spent_ref, tel_ref);
        });

        wait_for_worker_ready(&channel, Duration::from_secs(5));
        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = channel.v1_hello(&[])
        else {
            panic!("expected hello");
        };

        let mut cursor = 0u64;
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 1,
                    work_item_id: 1,
                    kind: SubmissionKind::Control {
                        command: V1ControlCommand::SwitchModel {
                            model_id: String::from(DECISION_FLASH_MODEL),
                        },
                    },
                },
            )
            .expect("switch model");
        poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::ControlApplied { ok: true, .. }))
        });

        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 2,
                    work_item_id: 1,
                    kind: SubmissionKind::Control {
                        command: V1ControlCommand::SetReasoning {
                            effort: String::from("high"),
                        },
                    },
                },
            )
            .expect("set reasoning");
        poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter().any(|e| {
                matches!(
                    e.payload,
                    EventPayload::ControlApplied {
                        ok: true,
                        command: V1ControlCommand::SetReasoning { .. },
                        ..
                    }
                )
            })
        });

        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 3,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("Hello pinned endpoint."),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn");
        poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter().any(|e| {
                matches!(
                    e.payload,
                    EventPayload::TurnDone {
                        status: TurnDoneStatus::Sealed,
                        ..
                    }
                )
            })
        });

        drop(_shutdown);
        handle.join().expect("phase 1 join");
    });

    // Cold reload from disk WAL and verify visible record persisted.
    let reload_chan = SurfaceChannel::new(WorkItemId(1), 32, 256);
    std::thread::scope(|s| {
        let _shutdown = reload_chan.shutdown_guard();
        let worker_chan = reload_chan.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let handle = s.spawn(move || {
            let mut pool = SubstrateBackendPool::single(
                "ep-primary",
                FIREWORKS_DEFAULT_MODEL,
                false,
                Box::new(FakeLlmAdapter::new(8)),
            );
            run_substrate_pool_loop(&worker_chan, &mut pool, cfg_ref, spent_ref, tel_ref);
        });
        wait_for_worker_ready(&reload_chan, Duration::from_secs(5));
        let ResponseResult::Snapshot {
            visible_records, ..
        } = reload_chan.v1_snapshot(1).expect("reload snapshot")
        else {
            panic!("expected Snapshot");
        };
        assert!(visible_records.iter().any(|r| matches!(
            &r.payload,
            VisibleRecordKind::AssistantMessage { visible_text, .. }
                if visible_text.contains("Answered on pinned glm-5p3-flash endpoint.")
        )));
        drop(_shutdown);
        handle.join().expect("phase 2 join");
    });

    fs::remove_dir_all(&base).expect("cleanup");
}
