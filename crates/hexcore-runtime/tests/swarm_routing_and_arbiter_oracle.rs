#![forbid(unsafe_code)]

//! Room-1 Frozen-Proof verifier oracles for:
//! - Algorithmic Gate-0 fast-path bypass (`/help`, unanchored conversational queries) vs structural code
//!   anchors (`demo:lib.rs`) and positive Net VoC (`Gate0Input`),
//! - `transduce_query_plan` `max_output_tokens == 256` and failed/timed-out decision endpoint `wall_ms` in `LaneEconomics`,
//! - `ResolvePark` `note` forwarding via `ParkNoteDeliberative` into the resumed prompt over UDS,
//! - Zone-2 `ToolCallSettled` elision of `"visual_json"` while UDS `ToolCallCard`/`EvidencePublished` retain it,
//! - `EditPosture::ReadOnly` permitting `web_verify_fact` (offline canon when `!allow_net`, live HTTPS on `allow_net`),
//! - `"minimax"` model dialect resolution in `hexcore_app::catalog`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hexcore_app::CustodyMode;
use hexcore_app::catalog::{
    default_usable_input_tokens, resolve_model_dialect as app_resolve_model_dialect,
};
use hexcore_kernel::context::{
    CapabilityMask, DerivedTurnEntry, ModelDescriptor, ModelDialect, ProjectionConfig,
    RuleOverflowPolicy, ServingCustody, SessionPrefix, ToolOutputView, VolatileTail,
    project_context,
};
use hexcore_kernel::lease::LeaseState;
use hexcore_kernel::ledger::{
    CompositeEntryId, EventVisibility, SessionEvent, SessionEventRecord, SessionLedger, StepId,
    ToolCallId, TurnId, TurnStatus, WorkItemId, WorkerId,
};
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::compaction::{CompactionNode, CompactionRequest, SpanCompressionPort};
use hexcore_ports::containment::{EditPosture, GateDecision, ResolvedArgs};
use hexcore_ports::model::{
    CanonicalJsonSchema, DecisionOutcome, DeliberativeStreamPort, DynCompressionPort,
    DynDecisionPort, DynDeliberativePort, ModelBackendPort, ModelPortError, ModelStreamDelta,
    ProjectedMessage, SamplingPolicy, StochasticModelPort, StochasticReceipt, StratifiedPrompt,
    StructuredDecisionPort, ToolGrammarMode,
};
use hexcore_ports::provider::{
    FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL, ProviderPreset, ReasoningEffort,
};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_protocol::{
    ApprovalScope, EventPayload, EvidenceAdmission, ResponseResult, SequencedEvent,
    Submission as V1Submission, SubmissionKind, TurnDoneStatus,
};
use hexcore_runtime::knowledge_tools::{
    RealmsCanonRecord, confined_realms_backend, exec_web_verify_fact_with_port,
};
use hexcore_runtime::profile_gate::{Gate0Decision, Gate0Input};
use hexcore_runtime::transducer::transduce_query_plan;
use hexcore_runtime::{
    PersistentSession, SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SessionConfig, SubstrateBackendPool,
    SubstrateEndpointMetrics, SurfaceChannel, ToolbeltProfile, build_workspace_policy_gate_session,
    exec_emit_visual, resolve_model_dialect, run_substrate_pool_loop,
};
use hexcore_web_knowledge::{FakeResponse, FakeWebKnowledgeAdapter};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

const DECISION_FLASH_MODEL: &str = "accounts/fireworks/models/glm-5p3-flash";

static SWARM_ORACLE_SEQ: AtomicU64 = AtomicU64::new(1);

fn isolated_temp_dir(tag: &str) -> PathBuf {
    let base = if Path::new("/data/tmp").is_dir() {
        PathBuf::from("/data/tmp")
    } else {
        std::env::temp_dir()
    };
    let seq = SWARM_ORACLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("hx-sub-orc-{tag}-{}-{seq}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean stale temp dir");
    }
    fs::create_dir_all(&dir).expect("create temp dir");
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
    cache_hit_calls: u64,
    cache_mutation_failures: u64,
    last_decide_max_output_tokens: Option<u32>,
    seen_prompts: Vec<String>,
    seen_zone2: Vec<String>,
    seen_tool_messages: Vec<String>,
}

struct InstrumentedFakeBackend {
    inner: FakeLlmAdapter,
    log: Arc<Mutex<EndpointTelemetry>>,
    decide_delay_fault: Option<(Duration, String)>,
}

impl InstrumentedFakeBackend {
    fn new(inner: FakeLlmAdapter, log: Arc<Mutex<EndpointTelemetry>>) -> Self {
        Self {
            inner,
            log,
            decide_delay_fault: None,
        }
    }

    fn with_decide_timeout_fault(mut self, delay: Duration, msg: impl Into<String>) -> Self {
        self.decide_delay_fault = Some((delay, msg.into()));
        self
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
        let z2 = String::from_utf8_lossy(&prompt.zone2_event_surface).into_owned();
        let mut full = format!(
            "{}\n{}\n{}",
            String::from_utf8_lossy(&prompt.zone1_immutable_prefix),
            z2,
            String::from_utf8_lossy(&prompt.zone3_volatile_tail)
        );
        let mut tool_msgs = Vec::new();
        if let Some(view) = &prompt.structured {
            for m in &view.messages {
                match m {
                    ProjectedMessage::System(s) | ProjectedMessage::User(s) => {
                        full.push('\n');
                        full.push_str(s);
                    }
                    ProjectedMessage::Assistant { content, .. } => {
                        full.push('\n');
                        full.push_str(content);
                    }
                    ProjectedMessage::Tool { content, .. } => {
                        full.push('\n');
                        full.push_str(content);
                        tool_msgs.push(content.clone());
                    }
                }
            }
        }
        {
            let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
            g.stream_calls += 1;
            g.seen_prompts.push(full);
            g.seen_zone2.push(z2);
            g.seen_tool_messages.extend(tool_msgs);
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
            g.last_decide_max_output_tokens = Some(prompt.max_output_tokens);
        }
        if let Some((delay, ref msg)) = self.decide_delay_fault {
            std::thread::sleep(delay);
            return Err(ModelPortError::ProviderFault {
                status: 0,
                message: msg.clone(),
            });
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

fn descriptor_for(model: &str) -> ModelDescriptor {
    let dialect = resolve_model_dialect(FIREWORKS_BASE_URL, model);
    ModelDescriptor {
        custody: dialect.custody,
        fidelity: dialect.fidelity,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect,
    }
}

#[test]
fn gate0_bypasses_decision_endpoint_on_slash_and_unanchored_prompts_while_escalating_code_anchors_and_voc()
 {
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    let base = isolated_temp_dir("gate0-algorithmic");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "gate0-algorithmic",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

    let dec_log = Arc::new(Mutex::new(EndpointTelemetry::default()));
    let mut delib_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_DEFAULT_MODEL));
    delib_fake.push_script(FakeTurnScript::text("Slash help response."));
    delib_fake.push_script(FakeTurnScript::text("Hello! Ready to assist."));
    delib_fake.push_script(FakeTurnScript::text(
        "KV prefix reuse skips quadratic prefill over shared prefix tokens.",
    ));
    delib_fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Inspect lib.rs",
        None,
        vec![FakeToolCall {
            call_id: String::from("c-1"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"lib.rs","start_line":1,"end_line":10}]}"#,
            ),
        }],
    ));
    delib_fake.push_script(FakeTurnScript::text("Verified demo:lib.rs returns 42."));
    delib_fake.push_script(FakeTurnScript::text("Positive VoC turn completed."));

    let mut dec_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(DECISION_FLASH_MODEL));
    for _ in 0..3 {
        dec_fake.push_script(FakeTurnScript::text(
            r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
        ));
    }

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
            Box::new(delib_fake),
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
            Box::new(InstrumentedFakeBackend::new(dec_fake, Arc::clone(&dec_log))),
        );

    let mut sess = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg, &rr, None).expect("open sess")
    };
    let spent = AtomicU64::new(0);

    let (out_slash, rec_slash) =
        pool.run_user_turn_direct(&mut sess, "/help", &spent, &tel, &mut sbx);
    assert_eq!(out_slash.error, None);
    assert_eq!(rec_slash.gate0_decision, Gate0Decision::FastPathDirect);
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        0
    );

    let (out_hi, rec_hi) = pool.run_user_turn_direct(&mut sess, "hi", &spent, &tel, &mut sbx);
    assert_eq!(out_hi.error, None);
    assert_eq!(rec_hi.decision_endpoint_id, None);
    assert_eq!(rec_hi.stage_timings_us.deterministic_shortcircuits, 1);

    let (out_warm, rec_warm) = pool.run_user_turn_direct(
        &mut sess,
        "Why does KV prefix reuse lower prefill latency?",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out_warm.error, None);
    assert_eq!(rec_warm.decision_endpoint_id, None);
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        0
    );

    // Structural code anchor (`lib.rs`) escalates algorithmically without any keyword heuristics.
    let (out_insp, rec_insp) = pool.run_user_turn_direct(
        &mut sess,
        "Inspect demo:lib.rs step 1",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out_insp.error, None);
    assert_eq!(
        rec_insp.decision_endpoint_id.as_deref(),
        Some("ep-decision")
    );
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        1
    );

    // Unanchored prompt with positive Net VoC also escalates algorithmically via `run_user_turn_with_input`.
    let (out_voc, rec_voc) = pool.run_user_turn_with_input(
        &mut sess,
        Gate0Input {
            user_text: "Synthesize counterfactual architecture tradeoff",
            slot_specs: &[],
            declared_side_effect: false,
            delta_risk_q16: 65_536,
            lambda_q16: 65_536,
            cost_q16: 16_384,
        },
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out_voc.error, None);
    assert_eq!(rec_voc.decision_endpoint_id.as_deref(), Some("ep-decision"));
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        2
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn transduce_query_plan_sets_256_max_output_tokens_and_failed_decision_endpoint_records_wall_ms() {
    let dec_log = Arc::new(Mutex::new(EndpointTelemetry::default()));
    let mut dec_fake = FakeLlmAdapter::new(32);
    dec_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
    ));
    let mut dec_backend = InstrumentedFakeBackend::new(dec_fake, Arc::clone(&dec_log));
    let (plan, _) = transduce_query_plan(
        &mut dec_backend,
        "Inspect demo:lib.rs step 1",
        &[],
        ModelDialect::generic(),
        1,
    )
    .expect("transduce_query_plan");
    assert_eq!(plan.target_files, vec![String::from("lib.rs")]);
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_decide_max_output_tokens,
        Some(256)
    );

    let base = isolated_temp_dir("decision-timeout-econ");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "decision-timeout-econ",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

    let mut delib_fake = FakeLlmAdapter::new(32);
    delib_fake.push_script(FakeTurnScript::text(
        "Fallback deliberative completed cleanly.",
    ));

    let timeout_log = Arc::new(Mutex::new(EndpointTelemetry::default()));
    let timeout_decider = InstrumentedFakeBackend::new(FakeLlmAdapter::new(16), timeout_log)
        .with_decide_timeout_fault(
            Duration::from_millis(5),
            "HTTP transport error: read timed out",
        );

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
            Box::new(delib_fake),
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
            Box::new(timeout_decider),
        );

    let mut sess = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg, &rr, None).expect("open")
    };
    let spent = AtomicU64::new(0);
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();
    let (out, receipt) = pool.run_user_turn_direct(
        &mut sess,
        "Inspect demo:lib.rs step 1",
        &spent,
        &NoopTelemetryPort,
        &mut sbx,
    );
    assert_eq!(out.error, None);
    assert_eq!(receipt.selected_endpoint_id, "ep-delib");
    let decision_econ = receipt
        .endpoint_economics
        .iter()
        .find(|le| le.lane == "ep-decision");
    assert!(
        decision_econ.is_some_and(|le| le.wall_ms >= 1),
        "failed/timed-out decision endpoint must record `ep-decision` LaneEconomics with wall_ms >= 1; got {:?}",
        receipt.endpoint_economics
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn resolve_park_forwards_user_note_into_resumed_substrate_prompt() {
    let base = isolated_temp_dir("resolve-park-note");
    let (_, mut cfg) = make_cfg(
        &base,
        "resolve-park-note",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.allow_write = false;
    cfg.interactive_confirm = true;
    cfg.edit_posture = Some(EditPosture::AskEdits);

    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    let delib_log = Arc::new(Mutex::new(EndpointTelemetry::default()));
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let worker_chan = channel.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let r_log_w = Arc::clone(&delib_log);
        let handle = s.spawn(move || {
            let mut delib_fake = FakeLlmAdapter::new(32);
            delib_fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Propose write_file to trigger park confirmation",
                None,
                vec![FakeToolCall {
                    call_id: String::from("park-w1"),
                    tool_name: String::from("write_file"),
                    args_json: String::from(
                        r#"{"repo":"demo","rel_path":"out.txt","content":"hello\n"}"#,
                    ),
                }],
            ));
            delib_fake.push_script(FakeTurnScript::text("Wrote demo:out.txt cleanly."));

            let mut pool = SubstrateBackendPool::single(
                "ep-primary",
                FIREWORKS_DEFAULT_MODEL,
                false,
                Box::new(InstrumentedFakeBackend::new(delib_fake, r_log_w)),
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
                    kind: SubmissionKind::NewTurn {
                        text: String::from("Write demo:out.txt"),
                        workflow: None,
                    },
                },
            )
            .expect("submit parked turn");

        let parked_evs = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
        });
        let (park_seq, parked_tid, parked_digest) = parked_evs
            .iter()
            .find_map(|e| match &e.payload {
                EventPayload::TurnParked {
                    turn_id, approval, ..
                } => Some((e.seq, *turn_id, approval.digest.clone())),
                _ => None,
            })
            .expect("TurnParked event");

        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 2,
                    work_item_id: 1,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: parked_tid,
                        expected_seq: park_seq,
                        approved: true,
                        approved_digest: Some(parked_digest),
                        scope: Some(ApprovalScope::Once),
                        note: Some(String::from("OPERATOR_PARK_NOTE_KEEP_STRICT")),
                    },
                },
            )
            .expect("submit ResolvePark with note");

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
        handle.join().expect("worker join");
    });

    let r_stats = delib_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        r_stats
            .seen_prompts
            .iter()
            .any(|p| p.contains("OPERATOR_PARK_NOTE_KEEP_STRICT")),
        "ResolvePark must forward `note` into the resumed prompt; seen_prompts={:?}",
        r_stats.seen_prompts
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn zone2_tool_call_settled_elides_visual_json_while_uds_cards_retain_it() {
    let base = isolated_temp_dir("zone2-visual-elide");
    let (_, mut cfg) = make_cfg(
        &base,
        "zone2-visual-elide",
        "local-fake",
        "fake-model",
        true,
    );
    cfg.toolbelt_profile = ToolbeltProfile::coding();

    let visual_args = r#"{"title":"Paradigm Matrix","caption":"Architecture comparison","spec":{"kind":"matrix","rows":["AR","Diffusion"],"cols":["Signal","Strength"],"cells":[{"row":0,"col":0,"text":"Next-token"},{"row":0,"col":1,"text":"Prefix KV"},{"row":1,"col":0,"text":"Denoising"},{"row":1,"col":1,"text":"Bidirectional"}]}}"#;
    let delib_log = Arc::new(Mutex::new(EndpointTelemetry::default()));
    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let worker_chan = channel.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let r_log_w = Arc::clone(&delib_log);
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(32);
            fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Emit matrix visual",
                None,
                vec![FakeToolCall {
                    call_id: String::from("vis-1"),
                    tool_name: String::from("emit_visual"),
                    args_json: String::from(visual_args),
                }],
            ));
            fake.push_script(FakeTurnScript::text("Rendered the paradigm matrix."));
            fake.push_script(FakeTurnScript::text("Follow-up turn over sealed Zone-2."));
            let mut pool = SubstrateBackendPool::single(
                "ep-primary",
                "fake-model",
                true,
                Box::new(InstrumentedFakeBackend::new(fake, r_log_w)),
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
                    kind: SubmissionKind::NewTurn {
                        text: String::from("Compare AR and Diffusion visually."),
                        workflow: None,
                    },
                },
            )
            .expect("submit visual turn");
        let turn1_evs = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnDone { turn_id: 1, .. }))
        });

        assert!(
            turn1_evs.iter().any(|e| matches!(
                &e.payload,
                EventPayload::ToolCallCard {
                    tool_name,
                    output_preview,
                    truncated: None,
                    ..
                } if tool_name == "emit_visual" && output_preview.contains("\"visual_json\":")
            )),
            "UDS ToolCallCard for emit_visual must retain full `visual_json`"
        );
        assert!(
            turn1_evs.iter().any(|e| matches!(
                &e.payload,
                EventPayload::EvidencePublished {
                    title,
                    summary,
                    admission: EvidenceAdmission::Checked,
                    ..
                } if title == "visual · matrix" && summary.contains("Paradigm Matrix")
            )),
            "UDS EvidencePublished must retain full visual document JSON"
        );

        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 2,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("Summarize the visual concisely."),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn 2");
        poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnDone { turn_id: 2, .. }))
        });

        drop(_shutdown);
        handle.join().expect("worker join");
    });

    let r_stats = delib_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        r_stats
            .seen_zone2
            .iter()
            .all(|z2| !z2.contains("visual_json"))
            && r_stats
                .seen_tool_messages
                .iter()
                .all(|tm| !tm.contains("visual_json")),
        "Zone-2 LLM projection must elide `visual_json`"
    );

    let (settled_json, ok, _) = exec_emit_visual(visual_args);
    assert!(ok && settled_json.contains("\"visual_json\":"));

    let mut ledger = SessionLedger::new(WorkItemId(9));
    let mut lease = LeaseState::new(WorkItemId(9));
    let guard = lease.claim_lease(WorkerId(1), 0).expect("claim lease");
    let id0 = ledger.next_event_id();
    ledger
        .append_with_proof(
            SessionEventRecord {
                id: id0,
                parent_id: None,
                seq: 0,
                turn_id: None,
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::AuditOnly,
                kind: SessionEvent::SessionHeader {
                    work_item_id: WorkItemId(9),
                    schema_version: 1,
                },
            },
            guard.proof(),
        )
        .expect("append header");
    let id1 = ledger.next_event_id();
    ledger
        .append_with_proof(
            SessionEventRecord {
                id: id1,
                parent_id: Some(id0),
                seq: 1,
                turn_id: Some(TurnId(1)),
                step_id: Some(StepId(1)),
                composite_id: Some(CompositeEntryId {
                    turn_seq: 1,
                    step_seq: 1,
                    attempt_seq: 0,
                    slot: 0,
                }),
                visibility: EventVisibility::Surface,
                kind: SessionEvent::ToolCallProposed {
                    tool_call_id: ToolCallId(1),
                    tool_name: String::from("emit_visual"),
                    concrete_args_json: String::from("{}"),
                },
            },
            guard.proof(),
        )
        .expect("append proposed");
    let id2 = ledger.next_event_id();
    ledger
        .append_with_proof(
            SessionEventRecord {
                id: id2,
                parent_id: Some(id1),
                seq: 2,
                turn_id: Some(TurnId(1)),
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::Surface,
                kind: SessionEvent::CompactionSummary {
                    summary_text: String::from("Compacted prior proposal."),
                    covered_through_event: id1,
                },
            },
            guard.proof(),
        )
        .expect("append compaction");
    let id3 = ledger.next_event_id();
    ledger
        .append_with_proof(
            SessionEventRecord {
                id: id3,
                parent_id: Some(id2),
                seq: 3,
                turn_id: Some(TurnId(1)),
                step_id: Some(StepId(1)),
                composite_id: Some(CompositeEntryId {
                    turn_seq: 1,
                    step_seq: 1,
                    attempt_seq: 0,
                    slot: 1,
                }),
                visibility: EventVisibility::Surface,
                kind: SessionEvent::ToolCallSettled {
                    tool_call_id: ToolCallId(1),
                    inline_preview: settled_json,
                    handle_ref: None,
                    is_error: false,
                },
            },
            guard.proof(),
        )
        .expect("append settled");

    let z1 = SessionPrefix::new(
        String::from("sys"),
        String::from("ro"),
        &[],
        RuleOverflowPolicy::ClampUtf8Boundary,
        Vec::new(),
        Vec::new(),
    )
    .expect("z1");
    let projected = project_context(
        &ledger,
        &z1,
        Some(TurnId(1)),
        TurnStatus::Active,
        VolatileTail::default(),
        &ProjectionConfig::default(),
    )
    .expect("project context");
    for entry in &projected.zone2_entries {
        if let DerivedTurnEntry::ToolResult {
            view: ToolOutputView::Inline { utf8 },
            ..
        } = entry
        {
            assert!(!utf8.contains("visual_json"));
        }
    }

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn readonly_posture_permits_web_verify_fact_offline_canon_and_gates_live_https_on_allow_net() {
    let base = isolated_temp_dir("readonly-web-verify");
    let (repo_dir, mut cfg) = make_cfg(&base, "readonly-web-verify", "local-fake", "fake", true);
    cfg.edit_posture = Some(EditPosture::ReadOnly);
    cfg.allow_write = false;
    cfg.allow_net = false;
    cfg.interactive_confirm = false;

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let hexcore_dir = repo_dir.join(".hexcore");
    fs::create_dir_all(&hexcore_dir).expect("mkdir .hexcore");
    let canon_rec = RealmsCanonRecord {
        id: String::from("aletheia:hexcore:architecture:abc123def456"),
        subject: String::from("HexCore"),
        predicate: String::from("architecture"),
        object: String::from("Sans-I/O hexagonal microkernel"),
        tier: String::from("primary_authority"),
        source_url: String::from("https://docs.example.org/hexcore"),
        verbatim_quote: String::from("HexCore is a Sans-I/O hexagonal microkernel."),
        doc_sha256_hex: "a".repeat(64),
        byte_offset: 0,
        byte_len: 44,
        observed_at: now_s,
        valid_from: now_s,
    };
    fs::write(
        hexcore_dir.join("realms_canon.jsonl"),
        format!("{}\n", canon_rec.to_json_line()),
    )
    .expect("seed realms_canon.jsonl");

    let mut delib = FakeLlmAdapter::new(32);
    delib.push_script(FakeTurnScript::reasoning_with_tools(
        "Verify HexCore architecture from local canon",
        None,
        vec![FakeToolCall {
            call_id: String::from("wv-1"),
            tool_name: String::from("web_verify_fact"),
            args_json: String::from(
                r#"{"query":"HexCore Sans-I/O hexagonal","subject":"HexCore","predicate":"architecture"}"#,
            ),
        }],
    ));
    delib.push_script(FakeTurnScript::text("Verified HexCore from offline canon."));

    let mut pool = SubstrateBackendPool::single("ep-primary", "fake", true, Box::new(delib));
    let mut sess = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg.clone(), &rr, None).expect("open")
    };
    let spent = AtomicU64::new(0);
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();
    let (out, _) = pool.run_user_turn_direct(
        &mut sess,
        "Verify HexCore architecture.",
        &spent,
        &NoopTelemetryPort,
        &mut sbx,
    );
    assert_eq!(out.error, None);
    let tc = &out.trajectory[0].tool_executions[0];
    assert!(!tc.policy_denied && tc.ok);
    assert!(tc.result_json.contains("Sans-I/O hexagonal microkernel"));

    let mut fake_web = FakeWebKnowledgeAdapter::new();
    let hf_url = "https://huggingface.co/api/models/deepseek-ai/DeepSeek-V4";
    let hf_body = br#"{"id":"deepseek-ai/DeepSeek-V4","author":"deepseek-ai","lastModified":"2026-12-14T00:00:00Z"}"#;
    fake_web.insert(
        hf_url,
        FakeResponse::ok("application/json", hf_body.to_vec(), now_s),
    );
    let miss_args = format!(
        r#"{{"query":"DeepSeek-V4","subject":"deepseek-ai/DeepSeek-V4","predicate":"author","url":"{hf_url}"}}"#
    );
    let realms = confined_realms_backend(&repo_dir);

    let mut ro_offline_gate = build_workspace_policy_gate_session(
        &cfg.repos,
        false,
        false,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        None,
        None,
        None,
        Some(EditPosture::ReadOnly),
        None,
    );
    let mut bb_off = EpistemicBlackboard::new();
    let (_, off_ok, _) = exec_web_verify_fact_with_port(
        &miss_args,
        &fake_web,
        &mut ro_offline_gate,
        &mut bb_off,
        &realms,
        now_s,
    );
    assert!(!off_ok);
    assert_eq!(fake_web.fetch_calls(), 0);

    let mut ro_online_gate = build_workspace_policy_gate_session(
        &cfg.repos,
        false,
        false,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(true)),
        None,
        None,
        None,
        Some(EditPosture::ReadOnly),
        None,
    );
    let write_verdict = ro_online_gate.evaluate(ResolvedArgs {
        tool_name: String::from("write_file"),
        call_id: String::from("ro-write"),
        canonical_json: String::from(r#"{"repo":"demo","rel_path":"x.txt","content":"no"}"#),
    });
    assert!(matches!(write_verdict, GateDecision::Denied { .. }));

    let mut bb_on = EpistemicBlackboard::new();
    let (_, on_ok, on_denied) = exec_web_verify_fact_with_port(
        &miss_args,
        &fake_web,
        &mut ro_online_gate,
        &mut bb_on,
        &realms,
        now_s,
    );
    assert!(on_ok && !on_denied);
    assert!(fake_web.fetch_calls() >= 1);

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn catalog_resolves_minimax_model_dialect_with_distinct_family_id() {
    for slug in [
        "accounts/fireworks/models/minimax-m4-1209",
        "accounts/fireworks/routers/minimax-m4-1209-flex",
        "accounts/fireworks/models/minimax-m4",
        "minimax/minimax-m2.7",
    ] {
        let app_d = app_resolve_model_dialect(FIREWORKS_BASE_URL, slug);
        let rt_d = resolve_model_dialect(FIREWORKS_BASE_URL, slug);
        assert_eq!(app_d, rt_d);
        assert_eq!(app_d.family_id, "minimax");
        assert_eq!(app_d.custody, ServingCustody::ManagedOpenWeights);
    }
    assert_eq!(
        default_usable_input_tokens("accounts/fireworks/models/minimax-m4-1209"),
        983_040
    );
}
