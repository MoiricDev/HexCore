#![forbid(unsafe_code)]

//! Room-1 Frozen-Proof verifier oracles for:
//! - Gate-0 sidecar bypass (`/help`, `"hi"`, warm toolless synthesis follow-ups) vs `"Inspect demo:lib.rs step 1"`,
//! - `transduce_query_plan` `max_output_tokens == 256` and failed/timed-out sidecar `wall_ms` in `LaneEconomics`,
//! - Sticky toolless `Tandem` Turn-2 retention on `synthesis_lane` (`glm-5p3-flash`),
//! - Structured `Arbiter` JSON verdicts (`approved | disagreed | contested`), `ToolGrammarMode::Auto` repair,
//!   strictly `contested`-gated `tie_breaker` (`minimax-m4`), trailing-failure / ungrounded-claim / toolless-`Verify`
//!   `should_run_arbiter`, and `ResolvePark` `note` forwarding + `Arbiter` execution,
//! - Zone-2 `ToolCallSettled` elision of `"visual_json"` while UDS `ToolCallCard`/`EvidencePublished` retain it,
//! - `EditPosture::ReadOnly` permitting `web_verify_fact` (offline canon when `!allow_net`, live HTTPS on `allow_net`),
//! - `"minimax"` model dialect resolution in `hexcore_app::catalog`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL, ProviderPreset, ReasoningEffort, ServiceTier,
};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_protocol::{
    ApprovalScope, ControlCommand as V1ControlCommand, EventPayload, EvidenceAdmission,
    ResponseResult, SequencedEvent, Submission as V1Submission, SubmissionKind, TurnDoneStatus,
};
use hexcore_runtime::knowledge_tools::{
    RealmsCanonRecord, confined_realms_backend, exec_web_verify_fact_with_port,
};
use hexcore_runtime::transducer::transduce_query_plan;
use hexcore_runtime::{
    FIREWORKS_GLM_ARBITER_MODEL, FIREWORKS_GLM_FLASH_MODEL, FIREWORKS_MINIMAX_MODEL,
    NeurosymbolicArm, PersistentSession, ProfilePoolRouter, SessionConfig, SurfaceChannel,
    SystemProfileId, ToolbeltProfile, build_workspace_policy_gate_session, exec_emit_visual,
    resolve_model_dialect, run_profile_pool_loop,
};
use hexcore_web_knowledge::{FakeResponse, FakeWebKnowledgeAdapter};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

static SWARM_ORACLE_SEQ: AtomicU64 = AtomicU64::new(1);

fn isolated_temp_dir(tag: &str) -> PathBuf {
    let base = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let seq = SWARM_ORACLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("hx-swarm-orc-{tag}-{}-{seq}", std::process::id()));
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

fn live_fireworks_models() -> Vec<String> {
    vec![
        String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"),
        String::from("accounts/fireworks/models/glm-5p3-flash"),
        String::from("accounts/fireworks/routers/glm-5p3-flash-flex"),
        String::from("accounts/fireworks/models/glm-5p4"),
        String::from("accounts/fireworks/models/glm-5p3"),
        String::from("accounts/fireworks/routers/glm-5p3-flex"),
        String::from("accounts/fireworks/models/minimax-m4-1209"),
        String::from("accounts/fireworks/routers/minimax-m4-1209-flex"),
    ]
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
struct LaneTelemetry {
    stream_calls: u64,
    decide_calls: u64,
    cache_hit_calls: u64,
    cache_mutation_failures: u64,
    last_decide_max_output_tokens: Option<u32>,
    tool_grammars: Vec<String>,
    zone1_tool_counts: Vec<usize>,
    seen_prompts: Vec<String>,
    seen_zone2: Vec<String>,
    seen_tool_messages: Vec<String>,
}

impl LaneTelemetry {
    const fn total_calls(&self) -> u64 {
        self.stream_calls + self.decide_calls
    }
}

struct InstrumentedFakeBackend {
    inner: FakeLlmAdapter,
    log: Arc<Mutex<LaneTelemetry>>,
    decide_delay_fault: Option<(Duration, String)>,
}

impl InstrumentedFakeBackend {
    fn new(inner: FakeLlmAdapter, log: Arc<Mutex<LaneTelemetry>>) -> Self {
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
        let mut z1_tools = 0usize;
        if let Some(view) = &prompt.structured {
            z1_tools = view.tools.len();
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
        let grammar = match tool_grammar {
            ToolGrammarMode::Auto => String::from("auto"),
            ToolGrammarMode::None => String::from("none"),
            ToolGrammarMode::Required => String::from("required"),
            ToolGrammarMode::AllowedSubset(_) => String::from("subset"),
        };
        {
            let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
            g.stream_calls += 1;
            g.tool_grammars.push(grammar);
            g.zone1_tool_counts.push(z1_tools);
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
fn gate0_bypasses_sidecar_on_slash_greetings_and_warm_synthesis_while_keeping_code_inspect() {
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    // 1. Slash command (`/help`) must bypass `decider_lane` completely.
    let base_slash = isolated_temp_dir("gate0-slash");
    let (_, mut cfg_slash) = make_cfg(
        &base_slash,
        "gate0-slash",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg_slash.provider_preset = Some(ProviderPreset::Fireworks);

    let dec_slash_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let mut runner_slash =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_DEFAULT_MODEL));
    runner_slash.push_script(FakeTurnScript::text("Slash help response."));
    let mut synth_slash =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_GLM_FLASH_MODEL));
    synth_slash.push_script(FakeTurnScript::text("Slash help response."));
    let mut dec_slash =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_GLM_FLASH_MODEL));
    dec_slash.push_script(FakeTurnScript::text(
        r#"{"intent":"chat","target_files":[],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
    ));

    let mut pool_slash = ProfilePoolRouter::single(Box::new(runner_slash), FIREWORKS_DEFAULT_MODEL)
        .with_synthesis_lanes(
            Box::new(synth_slash),
            Box::new(InstrumentedFakeBackend::new(
                dec_slash,
                Arc::clone(&dec_slash_log),
            )),
            Box::new(FakeLlmAdapter::new(16)),
            FIREWORKS_GLM_FLASH_MODEL,
        );
    pool_slash
        .set_active_profile(SystemProfileId::Tandem)
        .expect("tandem");
    let mut sess_slash =
        PersistentSession::open(cfg_slash, &pool_slash.runner_router(), None).expect("open slash");
    sess_slash.apply_profile_selection(SystemProfileId::Tandem, FIREWORKS_DEFAULT_MODEL);
    let spent_slash = AtomicU64::new(0);
    let (out_slash, _) =
        pool_slash.run_user_turn_direct(&mut sess_slash, "/help", &spent_slash, &tel, &mut sbx);
    assert_eq!(out_slash.error, None);
    assert_eq!(
        dec_slash_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        0,
        "Gate-0 must bypass decider_lane on slash commands (`/help`)"
    );
    fs::remove_dir_all(&base_slash).expect("cleanup slash");

    // 2. Short greeting (`"hi"`), warm toolless synthesis follow-up, then `"Inspect demo:lib.rs step 1"`.
    let base = isolated_temp_dir("gate0-warm-inspect");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "gate0-warm-inspect",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

    let dec_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let mut runner_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_DEFAULT_MODEL));
    runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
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
    runner_fake.push_script(FakeTurnScript::text("Verified demo:lib.rs returns 42."));

    let mut synth_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_GLM_FLASH_MODEL));
    synth_fake.push_script(FakeTurnScript::text("Hello! Ready to assist."));
    synth_fake.push_script(FakeTurnScript::text(
        "KV prefix reuse skips quadratic prefill over shared prefix tokens.",
    ));

    let mut dec_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_GLM_FLASH_MODEL));
    // Pre-populate scripts so buggy un-bypassed calls fail on assertion rather than script exhaustion.
    dec_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
    ));
    dec_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"chat","target_files":[],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
    ));
    dec_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
    ));

    let mut pool = ProfilePoolRouter::single(Box::new(runner_fake), FIREWORKS_DEFAULT_MODEL)
        .with_synthesis_lanes(
            Box::new(synth_fake),
            Box::new(InstrumentedFakeBackend::new(dec_fake, Arc::clone(&dec_log))),
            Box::new(FakeLlmAdapter::new(16)),
            FIREWORKS_GLM_FLASH_MODEL,
        );
    pool.set_active_profile(SystemProfileId::Tandem)
        .expect("tandem");
    let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open sess");
    sess.apply_profile_selection(SystemProfileId::Tandem, FIREWORKS_DEFAULT_MODEL);
    let spent = AtomicU64::new(0);

    let (out_hi, rec_hi) = pool.run_user_turn_direct(&mut sess, "hi", &spent, &tel, &mut sbx);
    assert_eq!(out_hi.error, None);
    assert_eq!(
        rec_hi.primary_lane, "synthesis",
        "short greeting under Tandem must route to synthesis_lane"
    );
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        0,
        "Gate-0 must bypass decider_lane on short greeting (`\"hi\"`)"
    );

    // Warm toolless synthesis follow-up (no code/file/verify/web anchors): bypass decider_lane!
    let (out_warm, rec_warm) = pool.run_user_turn_direct(
        &mut sess,
        "Why does KV prefix reuse lower prefill latency?",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out_warm.error, None);
    assert_eq!(
        rec_warm.primary_lane, "synthesis",
        "warm toolless follow-up must stay on synthesis_lane"
    );
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        0,
        "Gate-0 must bypass decider_lane on warm toolless synthesis follow-up"
    );

    // Concrete workspace inspection MUST still run decider_lane (preserving profile_routing_and_lineage_oracle.rs:610-657)!
    let (out_insp, rec_insp) = pool.run_user_turn_direct(
        &mut sess,
        "Inspect demo:lib.rs step 1",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out_insp.error, None);
    assert_eq!(rec_insp.primary_lane, "runner");
    assert!(
        rec_insp.sidecar_summary.is_some(),
        "`Inspect demo:lib.rs step 1` must record QueryPlan sidecar attribution"
    );
    assert_eq!(
        dec_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decide_calls,
        1,
        "`Inspect demo:lib.rs step 1` must invoke decider_lane once"
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn transduce_query_plan_sets_256_max_output_tokens_and_failed_sidecar_records_wall_ms() {
    // 1. Direct `transduce_query_plan` contract: `max_output_tokens == 256` (never 0).
    let dec_log = Arc::new(Mutex::new(LaneTelemetry::default()));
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
        Some(256),
        "transduce_query_plan must pass max_output_tokens == 256 (not 0)"
    );

    // 2. Failed / timed-out sidecar call must still record non-zero `wall_ms` in `LaneEconomics`.
    let base = isolated_temp_dir("sidecar-timeout-econ");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "sidecar-timeout-econ",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

    let mut runner_fake = FakeLlmAdapter::new(32);
    runner_fake.push_script(FakeTurnScript::text("Fallback runner completed cleanly."));

    let timeout_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let timeout_decider = InstrumentedFakeBackend::new(FakeLlmAdapter::new(16), timeout_log)
        .with_decide_timeout_fault(
            Duration::from_millis(5),
            "HTTP transport error: read timed out",
        );

    let mut pool = ProfilePoolRouter::single(Box::new(runner_fake), FIREWORKS_DEFAULT_MODEL)
        .with_synthesis_lanes(
            Box::new(FakeLlmAdapter::new(16)),
            Box::new(timeout_decider),
            Box::new(FakeLlmAdapter::new(16)),
            FIREWORKS_GLM_FLASH_MODEL,
        );
    pool.set_active_profile(SystemProfileId::Tandem)
        .expect("tandem");
    let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
    sess.apply_profile_selection(SystemProfileId::Tandem, FIREWORKS_DEFAULT_MODEL);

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
    assert_eq!(receipt.primary_lane, "runner");
    let sidecar_econ = receipt
        .lane_economics
        .iter()
        .find(|le| le.lane == "sidecar");
    assert!(
        sidecar_econ.is_some_and(|le| le.wall_ms >= 1),
        "failed/timed-out sidecar call must record `sidecar` LaneEconomics with wall_ms >= 1; got {:?}",
        receipt.lane_economics
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn sticky_toolless_tandem_keeps_turn2_qa_on_warm_synthesis_lane() {
    let base = isolated_temp_dir("sticky-tandem-synth");
    let (_, mut cfg) = make_cfg(
        &base,
        "sticky-tandem-synth",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);

    let runner_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let synth_log = Arc::new(Mutex::new(LaneTelemetry::default()));

    let mut runner_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_DEFAULT_MODEL));
    runner_fake.push_script(FakeTurnScript::text(
        "COLD RUNNER SWITCH — SHOULD HAVE STAYED ON SYNTHESIS LANE",
    ));

    let mut synth_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_GLM_FLASH_MODEL));
    synth_fake.push_script(FakeTurnScript::text(
        "Turn 1 synthesis: prefix KV caching amortizes prefill across turns.",
    ));
    synth_fake.push_script(FakeTurnScript::text(
        "Turn 2 synthesis: speculative draft tokens append directly after the cached KV prefix.",
    ));

    let mut decider_fake =
        FakeLlmAdapter::new(32).with_descriptor(descriptor_for(FIREWORKS_GLM_FLASH_MODEL));
    for _ in 0..2 {
        decider_fake.push_script(FakeTurnScript::text(
            r#"{"intent":"chat","target_files":[],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
        ));
    }

    let mut pool = ProfilePoolRouter::single(
        Box::new(InstrumentedFakeBackend::new(
            runner_fake,
            Arc::clone(&runner_log),
        )),
        FIREWORKS_DEFAULT_MODEL,
    )
    .with_synthesis_lanes(
        Box::new(InstrumentedFakeBackend::new(
            synth_fake,
            Arc::clone(&synth_log),
        )),
        Box::new(decider_fake),
        Box::new(FakeLlmAdapter::new(16)),
        FIREWORKS_GLM_FLASH_MODEL,
    );
    pool.set_active_profile(SystemProfileId::Tandem)
        .expect("tandem");

    let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
    sess.apply_profile_selection(SystemProfileId::Tandem, FIREWORKS_DEFAULT_MODEL);

    let spent = AtomicU64::new(0);
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    let (out1, rec1) = pool.run_user_turn_direct(
        &mut sess,
        "Explain how prefix KV caching reduces prefill compute across turns.",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out1.error, None);
    assert_eq!(rec1.primary_lane, "synthesis");
    assert_eq!(rec1.primary_model, FIREWORKS_GLM_FLASH_MODEL);
    assert!(sess.sealed_zone2_bytes_len() > 0);

    let (out2, rec2) = pool.run_user_turn_direct(
        &mut sess,
        "How does speculative decoding interact with that cached KV prefix?",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out2.error, None);
    assert_eq!(
        rec2.primary_lane, "synthesis",
        "Turn 2 toolless Q&A must stay sticky on warm synthesis_lane (glm-5p3-flash), not cold-switch to runner_lane"
    );
    assert_eq!(rec2.primary_model, FIREWORKS_GLM_FLASH_MODEL);

    let r_stats = runner_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let s_stats = synth_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(
        r_stats.stream_calls, 0,
        "runner_lane must remain untouched during sticky toolless Tandem Q&A"
    );
    assert_eq!(s_stats.stream_calls, 2);
    assert_eq!(s_stats.cache_mutation_failures, 0);
    assert!(
        s_stats.cache_hit_calls >= 1,
        "Turn 2 on sticky synthesis_lane must hit Turn 1's warm KV prefix; got {}",
        s_stats.cache_hit_calls
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn arbiter_structured_verdict_drives_auto_tool_grammar_repair_and_gates_tie_breaker_to_contested() {
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    let mut run_verdict_case = |tag: &str, arb_json: &str, tb_json: &str| {
        let base = isolated_temp_dir(tag);
        let (repo_dir, mut cfg) = make_cfg(
            &base,
            tag,
            FIREWORKS_BASE_URL,
            FIREWORKS_DEFAULT_MODEL,
            false,
        );
        cfg.provider_preset = Some(ProviderPreset::Fireworks);
        cfg.set_service_tier(ServiceTier::Flex, false);
        fs::write(repo_dir.join("main.rs"), "pub fn entry() -> u32 { 7 }\n").expect("write main");

        let runner_log = Arc::new(Mutex::new(LaneTelemetry::default()));
        let arb_log = Arc::new(Mutex::new(LaneTelemetry::default()));
        let tb_log = Arc::new(Mutex::new(LaneTelemetry::default()));

        let mut runner_fake = FakeLlmAdapter::new(32);
        runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
            "Read demo:main.rs",
            None,
            vec![FakeToolCall {
                call_id: String::from("r1"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"main.rs","start_line":1,"end_line":5}]}"#,
                ),
            }],
        ));
        runner_fake.push_script(FakeTurnScript::text("Initial draft for demo:main.rs."));
        runner_fake.push_script(FakeTurnScript::text(
            "Repaired draft: demo:main.rs defines entry() -> 7.",
        ));

        let mut dec_fake = FakeLlmAdapter::new(32);
        dec_fake.push_script(FakeTurnScript::text(
            r#"{"intent":"verify","target_files":["main.rs"],"target_symbols":["entry"],"questions":[],"needs_clarification":false}"#,
        ));

        let mut arb_fake = FakeLlmAdapter::new(32);
        arb_fake.push_script(FakeTurnScript::text(arb_json));

        let mut tb_fake = FakeLlmAdapter::new(32);
        tb_fake.push_script(FakeTurnScript::text(tb_json));

        let mut pool = ProfilePoolRouter::single(
            Box::new(InstrumentedFakeBackend::new(
                runner_fake,
                Arc::clone(&runner_log),
            )),
            FIREWORKS_DEFAULT_MODEL,
        )
        .with_synthesis_lanes(
            Box::new(FakeLlmAdapter::new(16)),
            Box::new(dec_fake),
            Box::new(FakeLlmAdapter::new(16)),
            FIREWORKS_GLM_FLASH_MODEL,
        )
        .with_arbiter_lane(
            Box::new(InstrumentedFakeBackend::new(arb_fake, Arc::clone(&arb_log))),
            FIREWORKS_GLM_ARBITER_MODEL,
        )
        .with_tie_breaker_lane(
            Box::new(InstrumentedFakeBackend::new(tb_fake, Arc::clone(&tb_log))),
            FIREWORKS_MINIMAX_MODEL,
        );
        pool.set_active_profile(SystemProfileId::Arbiter)
            .expect("arbiter");

        let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
        sess.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
        let spent = AtomicU64::new(0);
        let (out, rec) = pool.run_user_turn_direct(
            &mut sess,
            "Verify demo:main.rs return value.",
            &spent,
            &tel,
            &mut sbx,
        );
        let r = runner_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let a = arb_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let t = tb_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
        fs::remove_dir_all(&base).expect("cleanup");
        (out, rec, r, a, t)
    };

    // 1. `approved` -> no repair, no tie_breaker.
    let (out_ok, rec_ok, r_ok, a_ok, t_ok) = run_verdict_case(
        "verdict-approved",
        r#"{"verdict":"approved","directive":"","reason":"Verified clean.","issues":[]}"#,
        r#"{"verdict":"approved","directive":"","reason":"Unused.","issues":[]}"#,
    );
    assert_eq!(out_ok.error, None);
    assert_eq!(a_ok.total_calls(), 1);
    assert!(!rec_ok.council_disagreement);
    assert_eq!(r_ok.stream_calls, 2, "approved verdict must not run repair");
    assert_eq!(
        t_ok.total_calls(),
        0,
        "approved verdict must not invoke tie_breaker"
    );

    // 2. `disagreed` -> drives `ToolGrammarMode::Auto` repair WITHOUT invoking `tie_breaker`!
    let (out_dis, rec_dis, r_dis, a_dis, t_dis) = run_verdict_case(
        "verdict-disagreed",
        r#"{"verdict":"disagreed","directive":"[ARBITER_DIRECTIVE] State explicitly that entry() returns 7 in demo:main.rs.","reason":"Omitted return value 7.","issues":["incomplete_verification"]}"#,
        r#"{"verdict":"disagreed","directive":"[TIE_BREAKER] Unused on direct disagreed.","reason":"Unused.","issues":[]}"#,
    );
    assert_eq!(out_dis.error, None);
    assert_eq!(a_dis.total_calls(), 1);
    assert!(
        rec_dis.council_disagreement,
        "structured `disagreed` verdict must mark council_disagreement=true even when runner had 0 tool errors"
    );
    assert_eq!(
        t_dis.total_calls(),
        0,
        "`tie_breaker` (minimax-m4) must NOT run on `disagreed`; it runs strictly on `contested`"
    );
    assert_eq!(
        r_dis.stream_calls, 3,
        "`disagreed` verdict must execute warm-KV repair pass on runner_lane"
    );
    assert_eq!(
        r_dis.tool_grammars.last().map(String::as_str),
        Some("auto"),
        "`disagreed` repair pass must use ToolGrammarMode::Auto (not ToolGrammarMode::None); grammars={:?}",
        r_dis.tool_grammars
    );
    assert!(
        out_dis.final_visible.contains("Repaired draft"),
        "repair pass must update final_visible; got `{}`",
        out_dis.final_visible
    );

    // 3. `contested` -> invokes 3rd-family `tie_breaker` (`minimax-m4`).
    let (out_con, rec_con, _r_con, a_con, t_con) = run_verdict_case(
        "verdict-contested",
        r#"{"verdict":"contested","directive":"[ARBITER_DIRECTIVE] Cross-family ambiguity on entry() contract.","reason":"Contested interpretation.","issues":["contested_claim"]}"#,
        r#"{"verdict":"disagreed","directive":"[TIE_BREAKER] Confirm entry() -> 7 in demo:main.rs.","reason":"Tie-breaker resolves dispute.","issues":["contested_claim"]}"#,
    );
    assert_eq!(out_con.error, None);
    assert_eq!(a_con.total_calls(), 1);
    assert_eq!(
        t_con.total_calls(),
        1,
        "`contested` verdict must invoke 3rd-family tie_breaker (`minimax-m4`) once"
    );
    assert!(
        rec_con
            .lane_economics
            .iter()
            .any(|le| le.lane == "tie_breaker"),
        "`contested` turn receipt must record `tie_breaker` LaneEconomics; got {:?}",
        rec_con.lane_economics
    );
}

#[test]
fn should_run_arbiter_checks_trailing_failures_ungrounded_claims_and_toolless_verify() {
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    // A. Resolved early streak (2 early failures followed by 1 succeeding read -> trailing failures == 0)
    // on an `inspect` turn with valid grounded citation MUST NOT run Arbiter!
    {
        let base = isolated_temp_dir("arb-resolved-streak");
        let (repo_dir, mut cfg) = make_cfg(
            &base,
            "arb-resolved-streak",
            FIREWORKS_BASE_URL,
            FIREWORKS_DEFAULT_MODEL,
            false,
        );
        cfg.provider_preset = Some(ProviderPreset::Fireworks);
        fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib");

        let arb_log = Arc::new(Mutex::new(LaneTelemetry::default()));
        let mut runner = FakeLlmAdapter::new(32);
        runner.push_script(FakeTurnScript::reasoning_with_tools(
            "Miss 1",
            None,
            vec![FakeToolCall {
                call_id: String::from("e1"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"missing_1.rs","start_line":1,"end_line":5}]}"#,
                ),
            }],
        ));
        runner.push_script(FakeTurnScript::reasoning_with_tools(
            "Miss 2",
            None,
            vec![FakeToolCall {
                call_id: String::from("e2"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"missing_2.rs","start_line":1,"end_line":5}]}"#,
                ),
            }],
        ));
        runner.push_script(FakeTurnScript::reasoning_with_tools(
            "Recover by reading real lib.rs",
            None,
            vec![FakeToolCall {
                call_id: String::from("ok3"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"lib.rs","start_line":1,"end_line":5}]}"#,
                ),
            }],
        ));
        runner.push_script(FakeTurnScript::text("Verified demo:lib.rs returns 42."));

        let mut dec = FakeLlmAdapter::new(32);
        dec.push_script(FakeTurnScript::text(
            r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
        ));
        let mut arb = FakeLlmAdapter::new(32);
        arb.push_script(FakeTurnScript::text(
            r#"{"verdict":"approved","directive":"","reason":"Unused","issues":[]}"#,
        ));

        let mut pool = ProfilePoolRouter::single(Box::new(runner), FIREWORKS_DEFAULT_MODEL)
            .with_synthesis_lanes(
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(dec),
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(
                Box::new(InstrumentedFakeBackend::new(arb, Arc::clone(&arb_log))),
                FIREWORKS_GLM_ARBITER_MODEL,
            );
        pool.set_active_profile(SystemProfileId::Arbiter)
            .expect("arbiter");
        let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
        sess.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
        let spent = AtomicU64::new(0);
        let (out, _) = pool.run_user_turn_direct(
            &mut sess,
            "Inspect demo:lib.rs step 1",
            &spent,
            &tel,
            &mut sbx,
        );
        assert_eq!(out.error, None);
        assert_eq!(
            arb_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .total_calls(),
            0,
            "should_run_arbiter must check trailing failures, not resolved early failure streaks"
        );
        fs::remove_dir_all(&base).expect("cleanup");
    }

    // B. `ungrounded_citations > 0` (unread existing file `demo:unread.rs`, `invalid_citations == 0`) MUST run Arbiter!
    {
        let base = isolated_temp_dir("arb-ungrounded-cit");
        let (repo_dir, mut cfg) = make_cfg(
            &base,
            "arb-ungrounded-cit",
            FIREWORKS_BASE_URL,
            FIREWORKS_DEFAULT_MODEL,
            false,
        );
        cfg.provider_preset = Some(ProviderPreset::Fireworks);
        fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib");
        fs::write(repo_dir.join("unread.rs"), "pub fn secret() -> u32 { 9 }\n")
            .expect("write unread");

        let arb_log = Arc::new(Mutex::new(LaneTelemetry::default()));
        let mut runner = FakeLlmAdapter::new(32);
        runner.push_script(FakeTurnScript::text(
            "Inspected demo:unread.rs without ever calling read_file.",
        ));
        let mut dec = FakeLlmAdapter::new(32);
        dec.push_script(FakeTurnScript::text(
            r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
        ));
        let mut arb = FakeLlmAdapter::new(32);
        arb.push_script(FakeTurnScript::text(
            r#"{"verdict":"approved","directive":"","reason":"Audited ungrounded citation.","issues":[]}"#,
        ));

        let mut pool = ProfilePoolRouter::single(Box::new(runner), FIREWORKS_DEFAULT_MODEL)
            .with_synthesis_lanes(
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(dec),
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(
                Box::new(InstrumentedFakeBackend::new(arb, Arc::clone(&arb_log))),
                FIREWORKS_GLM_ARBITER_MODEL,
            );
        pool.set_active_profile(SystemProfileId::Arbiter)
            .expect("arbiter");
        let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
        sess.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
        let spent = AtomicU64::new(0);
        let (out, _) = pool.run_user_turn_direct(
            &mut sess,
            "Inspect demo:lib.rs step 1",
            &spent,
            &tel,
            &mut sbx,
        );
        assert!(out.ungrounded_citations > 0 && out.invalid_citations == 0);
        assert_eq!(
            arb_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .total_calls(),
            1,
            "should_run_arbiter must trigger when outcome.ungrounded_citations > 0"
        );
        fs::remove_dir_all(&base).expect("cleanup");
    }

    // C. `ungrounded_symbols > 0` (fabricated backticked symbol after reading `demo:lib.rs`) MUST run Arbiter!
    {
        let base = isolated_temp_dir("arb-ungrounded-sym");
        let (repo_dir, mut cfg) = make_cfg(
            &base,
            "arb-ungrounded-sym",
            FIREWORKS_BASE_URL,
            FIREWORKS_DEFAULT_MODEL,
            false,
        );
        cfg.provider_preset = Some(ProviderPreset::Fireworks);
        cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        fs::write(
            repo_dir.join("lib.rs"),
            "pub fn real_answer() -> u32 { 42 }\n",
        )
        .expect("write lib");

        let arb_log = Arc::new(Mutex::new(LaneTelemetry::default()));
        let mut runner = FakeLlmAdapter::new(32);
        runner.push_script(FakeTurnScript::reasoning_with_tools(
            "Read lib.rs",
            None,
            vec![FakeToolCall {
                call_id: String::from("s1"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"lib.rs","start_line":1,"end_line":5}]}"#,
                ),
            }],
        ));
        runner.push_script(FakeTurnScript::text(
            "In demo:lib.rs, `phantom_hallucinated_symbol()` returns 42.",
        ));
        let mut dec = FakeLlmAdapter::new(32);
        dec.push_script(FakeTurnScript::text(
            r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["real_answer"],"questions":[],"needs_clarification":false}"#,
        ));
        let mut arb = FakeLlmAdapter::new(32);
        arb.push_script(FakeTurnScript::text(
            r#"{"verdict":"approved","directive":"","reason":"Audited ungrounded symbol.","issues":[]}"#,
        ));

        let mut pool = ProfilePoolRouter::single(Box::new(runner), FIREWORKS_DEFAULT_MODEL)
            .with_synthesis_lanes(
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(dec),
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(
                Box::new(InstrumentedFakeBackend::new(arb, Arc::clone(&arb_log))),
                FIREWORKS_GLM_ARBITER_MODEL,
            );
        pool.set_active_profile(SystemProfileId::Arbiter)
            .expect("arbiter");
        let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
        sess.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
        let spent = AtomicU64::new(0);
        let (out, _) = pool.run_user_turn_direct(
            &mut sess,
            "Inspect demo:lib.rs step 1",
            &spent,
            &tel,
            &mut sbx,
        );
        assert!(
            out.ungrounded_symbols > 0
                && out.ungrounded_citations == 0
                && out.invalid_citations == 0
        );
        assert_eq!(
            arb_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .total_calls(),
            1,
            "should_run_arbiter must trigger when outcome.ungrounded_symbols > 0"
        );
        fs::remove_dir_all(&base).expect("cleanup");
    }

    // D. Toolless `Verify` turn (`plan_intent == Some(Verify)` with `tool_calls == 0`) MUST run Arbiter!
    {
        let base = isolated_temp_dir("arb-toolless-verify");
        let (repo_dir, mut cfg) = make_cfg(
            &base,
            "arb-toolless-verify",
            FIREWORKS_BASE_URL,
            FIREWORKS_DEFAULT_MODEL,
            false,
        );
        cfg.provider_preset = Some(ProviderPreset::Fireworks);
        fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib");

        let arb_log = Arc::new(Mutex::new(LaneTelemetry::default()));
        let mut runner = FakeLlmAdapter::new(32);
        runner.push_script(FakeTurnScript::text(
            "Everything passes verification without running any tools.",
        ));
        let mut dec = FakeLlmAdapter::new(32);
        dec.push_script(FakeTurnScript::text(
            r#"{"intent":"verify","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
        ));
        let mut arb = FakeLlmAdapter::new(32);
        arb.push_script(FakeTurnScript::text(
            r#"{"verdict":"approved","directive":"","reason":"Audited toolless verify.","issues":[]}"#,
        ));

        let mut pool = ProfilePoolRouter::single(Box::new(runner), FIREWORKS_DEFAULT_MODEL)
            .with_synthesis_lanes(
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(dec),
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(
                Box::new(InstrumentedFakeBackend::new(arb, Arc::clone(&arb_log))),
                FIREWORKS_GLM_ARBITER_MODEL,
            );
        pool.set_active_profile(SystemProfileId::Arbiter)
            .expect("arbiter");
        let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
        sess.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
        let spent = AtomicU64::new(0);
        let (out, _) = pool.run_user_turn_direct(
            &mut sess,
            "Verify demo:lib.rs compiles and passes checks.",
            &spent,
            &tel,
            &mut sbx,
        );
        assert_eq!(out.tool_calls, 0);
        assert_eq!(
            arb_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .total_calls(),
            1,
            "should_run_arbiter must run on toolless Verify turns (tool_calls == 0)"
        );
        fs::remove_dir_all(&base).expect("cleanup");
    }
}

#[test]
fn resolve_park_forwards_user_note_into_resumed_prompt_and_runs_arbiter() {
    let base = isolated_temp_dir("resolve-park-note-arbiter");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "resolve-park-note-arbiter",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    cfg.allow_write = false;
    cfg.interactive_confirm = true;
    cfg.edit_posture = Some(EditPosture::AskEdits);
    fs::write(repo_dir.join("unread.rs"), "pub fn extra() -> u32 { 1 }\n").expect("write unread");

    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    channel.set_model_health_probe(Arc::new(|| Ok(live_fireworks_models())));
    assert!(matches!(channel.refresh_model_health(), Some(Ok(_))));

    let runner_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let arb_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let worker_chan = channel.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let r_log_w = Arc::clone(&runner_log);
        let a_log_w = Arc::clone(&arb_log);
        let handle = s.spawn(move || {
            let mut runner_fake = FakeLlmAdapter::new(32);
            runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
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
            // Resumed step cites unread `demo:unread.rs` so Arbiter MUST trigger after ResolvePark!
            runner_fake.push_script(FakeTurnScript::text(
                "Wrote demo:out.txt and verified demo:unread.rs.",
            ));
            runner_fake.push_script(FakeTurnScript::text(
                "Repaired post-park output: wrote demo:out.txt.",
            ));

            let mut dec_fake = FakeLlmAdapter::new(32);
            dec_fake.push_script(FakeTurnScript::text(
                r#"{"intent":"verify","target_files":["out.txt"],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
            ));

            let mut arb_fake = FakeLlmAdapter::new(32);
            arb_fake.push_script(FakeTurnScript::text(
                r#"{"verdict":"disagreed","directive":"[ARBITER_DIRECTIVE] Remove ungrounded demo:unread.rs citation.","reason":"Unread citation.","issues":["ungrounded_citation"]}"#,
            ));

            let mut pool = ProfilePoolRouter::single(
                Box::new(InstrumentedFakeBackend::new(runner_fake, r_log_w)),
                FIREWORKS_DEFAULT_MODEL,
            )
            .with_synthesis_lanes(
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(dec_fake),
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(
                Box::new(InstrumentedFakeBackend::new(arb_fake, a_log_w)),
                FIREWORKS_GLM_ARBITER_MODEL,
            );
            run_profile_pool_loop(&worker_chan, &mut pool, cfg_ref, spent_ref, tel_ref);
        });

        wait_for_worker_ready(&channel, Duration::from_secs(5));
        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = channel.v1_hello(&[])
        else {
            panic!("expected hello");
        };

        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 1,
                    work_item_id: 1,
                    kind: SubmissionKind::Control {
                        command: V1ControlCommand::SwitchModel {
                            model_id: String::from("arbiter"),
                        },
                    },
                },
            )
            .expect("switch to arbiter");

        let mut cursor = 0u64;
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
                    kind: SubmissionKind::NewTurn {
                        text: String::from("Verify and write demo:out.txt"),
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
                    request_id: 3,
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

    let r_stats = runner_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let a_stats = arb_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        r_stats
            .seen_prompts
            .iter()
            .any(|p| p.contains("OPERATOR_PARK_NOTE_KEEP_STRICT")),
        "ResolvePark must forward `note` into the resumed runner prompt; seen_prompts={:?}",
        r_stats.seen_prompts
    );
    assert!(
        a_stats.total_calls() >= 1,
        "ResolvePark under `arbiter` profile must execute Arbiter on the resumed turn; calls={}",
        a_stats.total_calls()
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn zone2_tool_call_settled_elides_visual_json_while_uds_cards_retain_it() {
    // Part 1: Live UDS turn + follow-up turn keeps `visual_json` in UDS ToolCallCard/EvidencePublished
    // while eliding `visual_json` from Zone-2 LLM context.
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
    let runner_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let worker_chan = channel.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let r_log_w = Arc::clone(&runner_log);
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
            let mut pool = ProfilePoolRouter::single(
                Box::new(InstrumentedFakeBackend::new(fake, r_log_w)),
                "fake-model",
            );
            run_profile_pool_loop(&worker_chan, &mut pool, cfg_ref, spent_ref, tel_ref);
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
            "UDS ToolCallCard for emit_visual must retain full `visual_json`; events={turn1_evs:?}"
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
            "UDS EvidencePublished must retain full visual document JSON; events={turn1_evs:?}"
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

    let r_stats = runner_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        r_stats
            .seen_zone2
            .iter()
            .all(|z2| !z2.contains("visual_json"))
            && r_stats
                .seen_tool_messages
                .iter()
                .all(|tm| !tm.contains("visual_json")),
        "Zone-2 LLM projection must elide `visual_json`; zone2={:?}, tool_msgs={:?}",
        r_stats.seen_zone2,
        r_stats.seen_tool_messages
    );

    // Part 2: Direct `project_context` on `ToolCallSettled` carrying `"visual_json"` must elide it
    // even when `ToolCallProposed` was folded behind a `CompactionSummary` boundary!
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
            assert!(
                !utf8.contains("visual_json"),
                "Zone-2 ToolCallSettled projection must always elide `visual_json` even across compaction boundaries: {utf8}"
            );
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

    // 1. `EditPosture::ReadOnly` + `!allow_net` MUST permit `web_verify_fact` for offline canon hits!
    let mut runner = FakeLlmAdapter::new(32);
    runner.push_script(FakeTurnScript::reasoning_with_tools(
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
    runner.push_script(FakeTurnScript::text("Verified HexCore from offline canon."));

    let mut pool = ProfilePoolRouter::single(Box::new(runner), "fake");
    let mut sess = PersistentSession::open(cfg.clone(), &pool.runner_router(), None).expect("open");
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
    assert!(
        !tc.policy_denied && tc.ok,
        "EditPosture::ReadOnly with !allow_net must permit web_verify_fact offline canon lookup; got {tc:?}"
    );
    assert!(
        tc.result_json.contains("Sans-I/O hexagonal microkernel"),
        "expected offline canon payload; got {}",
        tc.result_json
    );

    // 2. Under `EditPosture::ReadOnly`: live HTTPS miss is denied when `!allow_net`,
    // and permitted when `allow_net == true` (while `write_file` stays strictly denied!).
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
    let (off_json, off_ok, _) = exec_web_verify_fact_with_port(
        &miss_args,
        &fake_web,
        &mut ro_offline_gate,
        &mut bb_off,
        &realms,
        now_s,
    );
    assert!(
        !off_ok,
        "ReadOnly with !allow_net must still block live HTTPS fetch on cache miss: {off_json}"
    );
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
    assert!(
        matches!(write_verdict, GateDecision::Denied { .. }),
        "ReadOnly + allow_net must continue denying workspace writes: {write_verdict:?}"
    );

    let mut bb_on = EpistemicBlackboard::new();
    let (on_json, on_ok, on_denied) = exec_web_verify_fact_with_port(
        &miss_args,
        &fake_web,
        &mut ro_online_gate,
        &mut bb_on,
        &realms,
        now_s,
    );
    assert!(
        on_ok && !on_denied,
        "EditPosture::ReadOnly with allow_net=true must permit quarantined HTTPS web_verify_fact; got ok={on_ok} denied={on_denied} json={on_json}"
    );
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
        assert_eq!(
            app_d.family_id, "minimax",
            "`hexcore_app::catalog::resolve_model_dialect` must resolve `{slug}` to family_id == \"minimax\", not `{}`",
            app_d.family_id
        );
        assert_eq!(app_d.custody, ServingCustody::ManagedOpenWeights);
    }
    assert_eq!(
        default_usable_input_tokens("accounts/fireworks/models/minimax-m4-1209"),
        983_040
    );
}
