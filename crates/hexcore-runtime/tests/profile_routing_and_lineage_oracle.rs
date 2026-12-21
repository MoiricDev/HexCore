#![forbid(unsafe_code)]

//! Frozen-Proof verifier oracles for System Profiles (`runner`, `tandem`, `arbiter`),
//! latest-increment lineage pruning, zero-switch-tax cross-dialect KV preservation,
//! bounded-Blackboard `arbiter` escalation, and UDS catalog / legacy WAL migration.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hexcore_kernel::context::{CapabilityMask, ModelDescriptor, ServingCustody, WeightFidelity};
use hexcore_kernel::ledger::{
    EventId, EventVisibility, SessionEvent, SessionEventRecord, TurnId, WorkItemId,
};
use hexcore_memory::ledger_wal::WalLedgerStore;
use hexcore_ports::compaction::{CompactionNode, CompactionRequest, SpanCompressionPort};
use hexcore_ports::ledger_store::LedgerStorePort;
use hexcore_ports::model::{
    CanonicalJsonSchema, DecisionOutcome, DeliberativeStreamPort, DynCompressionPort,
    DynDecisionPort, DynDeliberativePort, ModelBackendPort, ModelPortError, ModelStreamDelta,
    SamplingPolicy, StochasticModelPort, StochasticReceipt, StratifiedPrompt,
    StructuredDecisionPort, ToolGrammarMode,
};
use hexcore_ports::provider::{
    ACUMEN_DEFAULT_MODEL, FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL, ProviderPreset,
    ReasoningEffort, ServiceTier,
};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_protocol::{
    ControlCommand as V1ControlCommand, EventPayload, ResponseResult, SequencedEvent,
    Submission as V1Submission, SubmissionKind, TurnDoneStatus,
};
use hexcore_runtime::{
    FIREWORKS_GLM_FLASH_MODEL, MAX_ARBITER_BLACKBOARD_BYTES, MAX_ARBITER_BLACKBOARD_TOKENS,
    ModelRouter, PersistentSession, ProfilePoolRouter, SessionConfig, SessionSupervisor,
    SpecialistRole, SurfaceChannel, SystemProfileId, TransducerIntent, parse_model_increment,
    prune_superseded_increments, resolve_latest_for_role, resolve_model_dialect,
    run_profile_pool_loop, turn_is_clean_synthesis_seam,
};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

static ORACLE_SEQ: AtomicU64 = AtomicU64::new(1);

fn isolated_temp_dir(tag: &str) -> PathBuf {
    let base = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            Path::new("/data/tmp")
                .is_dir()
                .then(|| PathBuf::from("/data/tmp"))
        })
        .unwrap_or_else(std::env::temp_dir);
    let seq = ORACLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("hx-prof-{tag}-{}-{seq}", std::process::id()));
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

/// Instrumented wrapper around [`FakeLlmAdapter`] that records every received prompt size,
/// call count, and prefix-cache hit/mutation counters for strict adversarial verification.
#[derive(Clone, Default)]
struct LaneTelemetry {
    stream_calls: u64,
    decide_calls: u64,
    compress_calls: u64,
    max_prompt_bytes: usize,
    cache_hit_calls: u64,
    cache_mutation_failures: u64,
    last_zone2_bytes: usize,
    last_prompt_text: String,
}

struct InstrumentedFakeBackend {
    inner: FakeLlmAdapter,
    log: Arc<Mutex<LaneTelemetry>>,
}

impl InstrumentedFakeBackend {
    fn new(inner: FakeLlmAdapter, log: Arc<Mutex<LaneTelemetry>>) -> Self {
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
        let total = prompt.zone1_immutable_prefix.len()
            + prompt.zone2_event_surface.len()
            + prompt.zone3_volatile_tail.len();
        let text = format!(
            "{}\n{}\n{}",
            String::from_utf8_lossy(&prompt.zone1_immutable_prefix),
            String::from_utf8_lossy(&prompt.zone2_event_surface),
            String::from_utf8_lossy(&prompt.zone3_volatile_tail)
        );
        {
            let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
            g.stream_calls += 1;
            g.max_prompt_bytes = g.max_prompt_bytes.max(total);
            g.last_zone2_bytes = prompt.zone2_event_surface.len();
            g.last_prompt_text = text;
        }
        let stream = self
            .inner
            .stream_turn(prompt, tool_grammar, sampling)
            .map_err(ModelPortError::from)?;
        let items: Vec<Result<ModelStreamDelta, ModelPortError>> =
            stream.map(|r| r.map_err(ModelPortError::from)).collect();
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
        let total = prompt.zone1_immutable_prefix.len()
            + prompt.zone2_event_surface.len()
            + prompt.zone3_volatile_tail.len();
        {
            let mut g = self.log.lock().unwrap_or_else(|e| e.into_inner());
            g.decide_calls += 1;
            g.max_prompt_bytes = g.max_prompt_bytes.max(total);
        }
        let res = self
            .inner
            .decide(prompt, schema, sampling)
            .map_err(ModelPortError::from);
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
        let res = self.inner.compress_span(req).map_err(ModelPortError::from);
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

fn fireworks_67_model_corpus() -> Vec<String> {
    let raw: &[&str] = &[
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-spot",
        "accounts/fireworks/models/deepseek-v4p1-flash-1017",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1017-us-spot",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-us",
        "accounts/fireworks/models/deepseek-v4p1-flash",
        "accounts/fireworks/models/deepseek-v3p2",
        "accounts/fireworks/models/deepseek-v3p1",
        "accounts/fireworks/models/deepseek-v3-0324",
        "accounts/fireworks/models/deepseek-r1-0528",
        "accounts/fireworks/models/deepseek-r1",
        "accounts/fireworks/models/glm-5p3-flash",
        "accounts/fireworks/routers/glm-5p3-flash-flex",
        "accounts/fireworks/models/glm-5p3",
        "accounts/fireworks/routers/glm-5p3-flex",
        "accounts/fireworks/models/glm-5p2-flash",
        "accounts/fireworks/models/glm-5p2",
        "accounts/fireworks/models/glm-5-flash",
        "accounts/fireworks/models/glm-5",
        "accounts/fireworks/models/glm-4p6",
        "accounts/fireworks/models/glm-4p5",
        "accounts/fireworks/models/minimax-m4-1209",
        "accounts/fireworks/routers/minimax-m4-1209-flex",
        "accounts/fireworks/models/minimax-m4",
        "accounts/fireworks/models/minimax-m3p1",
        "accounts/fireworks/models/minimax-m3",
        "accounts/fireworks/models/kimi-k3p1-pro",
        "accounts/fireworks/routers/kimi-k3p1-pro-flex",
        "accounts/fireworks/models/kimi-k3",
        "accounts/fireworks/models/kimi-k2p5",
        "accounts/fireworks/models/kimi-k2-instruct-0905",
        "accounts/fireworks/models/kimi-k2-instruct",
        "accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b",
        "accounts/fireworks/models/nemotron-3-ultra-253b",
        "accounts/fireworks/models/gpt-oss-120b",
        "accounts/fireworks/models/gpt-oss-20b",
        "accounts/fireworks/models/qwen3-235b-a22b-instruct-2507",
        "accounts/fireworks/models/qwen3-235b-a22b-thinking-2507",
        "accounts/fireworks/models/qwen3-coder-480b-a35b-instruct",
        "accounts/fireworks/models/qwen3-30b-a3b-instruct-2507",
        "accounts/fireworks/models/qwen3-30b-a3b",
        "accounts/fireworks/models/qwen3-vl-235b-a22b-instruct",
        "accounts/fireworks/models/qwen2p5-72b-instruct",
        "accounts/fireworks/models/qwen2p5-coder-32b-instruct",
        "accounts/fireworks/models/llama-v3p3-70b-instruct",
        "accounts/fireworks/models/llama-v3p1-405b-instruct",
        "accounts/fireworks/models/llama-v3p1-70b-instruct",
        "accounts/fireworks/models/llama-v3p1-8b-instruct",
        "accounts/fireworks/models/llama4-maverick-instruct-basic",
        "accounts/fireworks/models/llama4-scout-instruct-basic",
        "accounts/fireworks/models/mixtral-8x22b-instruct",
        "accounts/fireworks/models/mixtral-8x7b-instruct",
        "accounts/fireworks/models/mistral-small-24b-instruct-2501",
        "accounts/fireworks/models/firefunction-v2",
        "accounts/fireworks/models/firefunction-v1",
        "accounts/fireworks/models/ember-1-128k",
        "accounts/fireworks/models/inkling-v1",
        "accounts/fireworks/models/hy4-70b",
        "accounts/fireworks/models/nomic-embed-text-v1.5",
        "accounts/fireworks/models/nomic-embed-text-v1",
        "accounts/fireworks/models/bge-large-en-v1.5",
        "accounts/fireworks/models/whisper-v3-turbo",
        "accounts/fireworks/models/whisper-v3",
        "accounts/fireworks/models/flux-1-dev-fp8",
        "accounts/fireworks/models/flux-1-schnell-fp8",
        "accounts/fireworks/models/accounts-router-health-probe",
        "accounts/fireworks/models/gemma-3-27b-it",
    ];
    assert_eq!(
        raw.len(),
        69,
        "expected 69-model Fireworks corpus including regional routers"
    );
    raw.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn lineage_parser_and_pruner_select_latest_increments_across_67_fireworks_models() {
    // 1. Direct lineage key ordering assertions.
    let k1214 = parse_model_increment("accounts/fireworks/models/deepseek-v4p1-flash-1214");
    let k1017 = parse_model_increment("accounts/fireworks/models/deepseek-v4p1-flash-1017");
    let kbare = parse_model_increment("accounts/fireworks/models/deepseek-v4p1-flash");
    assert_eq!(k1214.family_stem, "deepseek");
    assert_eq!(k1214.tier_tag, "flash");
    assert_eq!(k1214.version, (4, 1, 0));
    assert_eq!(k1214.snapshot_date, 1214);
    assert!(k1214 > k1017 && k1017 > kbare);

    let g53f = parse_model_increment("accounts/fireworks/models/glm-5p3-flash");
    let g52f = parse_model_increment("accounts/fireworks/models/glm-5p2-flash");
    assert_eq!(g53f.family_stem, "glm");
    assert_eq!(g53f.tier_tag, "flash");
    assert_eq!(g53f.version, (5, 3, 0));
    assert!(g53f > g52f);

    let mm1209 = parse_model_increment("accounts/fireworks/models/minimax-m4-1209");
    let mm4 = parse_model_increment("accounts/fireworks/models/minimax-m4");
    assert_eq!(mm1209.family_stem, "minimax-m");
    assert_eq!(mm1209.version, (4, 0, 0));
    assert_eq!(mm1209.snapshot_date, 1209);
    assert!(mm1209 > mm4);

    let kk31 = parse_model_increment("accounts/fireworks/models/kimi-k3p1-pro");
    let kk3 = parse_model_increment("accounts/fireworks/models/kimi-k3");
    assert_eq!(kk31.family_stem, "kimi-k");
    assert_eq!(kk31.version, (3, 1, 0));
    assert_eq!(kk31.tier_tag, "pro");
    assert!(kk31.version > kk3.version);

    // 2. Full 67-model corpus pruning.
    let corpus = fireworks_67_model_corpus();
    let pruned = prune_superseded_increments(&corpus);

    for must_keep in [
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        "accounts/fireworks/models/glm-5p3-flash",
        "accounts/fireworks/models/glm-5p3",
        "accounts/fireworks/models/minimax-m4-1209",
        "accounts/fireworks/models/kimi-k3p1-pro",
    ] {
        assert!(
            pruned.iter().any(|id| id == must_keep),
            "pruned catalog must keep latest increment `{must_keep}`; got {pruned:?}"
        );
    }

    for must_prune in [
        "accounts/fireworks/models/deepseek-v4p1-flash-1017",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1017-us-spot",
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-us",
        "accounts/fireworks/models/deepseek-v4p1-flash",
        "accounts/fireworks/models/glm-5p2-flash",
        "accounts/fireworks/models/glm-5p2",
        "accounts/fireworks/models/minimax-m4",
        "accounts/fireworks/models/minimax-m3",
        "accounts/fireworks/models/kimi-k3",
    ] {
        assert!(
            !pruned.iter().any(|id| id == must_prune),
            "superseded increment `{must_prune}` must be pruned; got {pruned:?}"
        );
    }

    // 3. Deterministic role resolution.
    assert_eq!(
        resolve_latest_for_role(&corpus, SpecialistRole::Runner, "fireworks").as_deref(),
        Some("accounts/fireworks/models/deepseek-v4p1-flash-1214")
    );
    assert_eq!(
        resolve_latest_for_role(&corpus, SpecialistRole::Synthesis, "fireworks").as_deref(),
        Some("accounts/fireworks/models/glm-5p3-flash")
    );
    assert_eq!(
        resolve_latest_for_role(&corpus, SpecialistRole::Arbiter, "fireworks").as_deref(),
        Some("accounts/fireworks/models/glm-5p3")
    );
    assert_eq!(
        resolve_latest_for_role(&corpus, SpecialistRole::TieBreaker, "fireworks").as_deref(),
        Some("accounts/fireworks/models/minimax-m4-1209")
    );

    // 4. SystemProfileId defaults, parsing, and legacy normalization.
    assert_eq!(SystemProfileId::default(), SystemProfileId::Runner);
    assert_eq!(
        SystemProfileId::parse("runner"),
        Some(SystemProfileId::Runner)
    );
    assert_eq!(
        SystemProfileId::parse("tandem"),
        Some(SystemProfileId::Tandem)
    );
    assert_eq!(
        SystemProfileId::parse("arbiter"),
        Some(SystemProfileId::Arbiter)
    );
    assert_eq!(
        SystemProfileId::parse("accounts/fireworks/models/deepseek-v4p1-flash-1017"),
        None
    );
    assert_eq!(
        SystemProfileId::normalize_requested_profile_or_legacy(
            "accounts/fireworks/models/deepseek-v4p1-flash-1017"
        ),
        SystemProfileId::Runner
    );
    assert!(turn_is_clean_synthesis_seam(
        TransducerIntent::Chat,
        0,
        false
    ));
    assert!(!turn_is_clean_synthesis_seam(
        TransducerIntent::Chat,
        128,
        false
    ));
    assert!(!turn_is_clean_synthesis_seam(
        TransducerIntent::CodeEdit,
        0,
        false
    ));
    assert!(!turn_is_clean_synthesis_seam(
        TransducerIntent::Chat,
        0,
        true
    ));
}

#[test]
fn tandem_dual_lane_preserves_cross_dialect_kv_prefix_and_offloads_sidecars() {
    let base = isolated_temp_dir("tandem-kv");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "tandem-kv",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("write lib.rs");

    // Distinct dialects: DeepSeek V4.1 (`user_msg_folds_prior_reasoning = false`)
    // vs GLM-5.3-Flash (`user_msg_folds_prior_reasoning = true`).
    let runner_dialect = resolve_model_dialect(FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL);
    let synth_dialect = resolve_model_dialect(FIREWORKS_BASE_URL, FIREWORKS_GLM_FLASH_MODEL);
    assert!(!runner_dialect.user_msg_folds_prior_reasoning);
    assert!(synth_dialect.user_msg_folds_prior_reasoning);

    let runner_desc = ModelDescriptor {
        custody: ServingCustody::ManagedOpenWeights,
        fidelity: WeightFidelity::CompressedOrDistilled,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect: runner_dialect,
    };
    let synth_desc = ModelDescriptor {
        custody: ServingCustody::ManagedOpenWeights,
        fidelity: WeightFidelity::CompressedOrDistilled,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect: synth_dialect,
    };

    let runner_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let synth_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let decider_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let comp_log = Arc::new(Mutex::new(LaneTelemetry::default()));

    // 6-step tool trajectory on runner_lane (3 turns x 2 steps = 6 deliberative calls).
    let mut runner_fake = FakeLlmAdapter::new(32)
        .with_descriptor(runner_desc)
        .with_fingerprint(format!("fake@{FIREWORKS_DEFAULT_MODEL}"));
    for step_idx in 1..=3 {
        runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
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
        runner_fake.push_script(FakeTurnScript::text(format!(
            "Step {step_idx} verified demo:lib.rs returns 42."
        )));
    }

    let synth_fake = FakeLlmAdapter::new(32)
        .with_descriptor(synth_desc)
        .with_fingerprint(format!("fake@{FIREWORKS_GLM_FLASH_MODEL}"));
    let mut decider_fake = FakeLlmAdapter::new(32)
        .with_descriptor(synth_desc)
        .with_fingerprint(format!("decider@{FIREWORKS_GLM_FLASH_MODEL}"));
    for _ in 0..3 {
        decider_fake.push_script(FakeTurnScript::text(
            r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["answer"],"questions":[],"needs_clarification":false}"#,
        ));
    }
    let mut comp_fake = FakeLlmAdapter::new(32)
        .with_descriptor(synth_desc)
        .with_fingerprint(format!("compressor@{FIREWORKS_GLM_FLASH_MODEL}"));
    comp_fake.push_script(FakeTurnScript::text(
        "Compacted summary: demo:lib.rs defines answer() -> 42.",
    ));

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
        Box::new(InstrumentedFakeBackend::new(
            decider_fake,
            Arc::clone(&decider_log),
        )),
        Box::new(InstrumentedFakeBackend::new(
            comp_fake,
            Arc::clone(&comp_log),
        )),
        FIREWORKS_GLM_FLASH_MODEL,
    );
    pool.set_active_profile(SystemProfileId::Tandem)
        .expect("switch pool to tandem");

    let mut session =
        PersistentSession::open(cfg, &pool.runner_router(), None).expect("open persistent session");
    session.apply_profile_selection(SystemProfileId::Tandem, FIREWORKS_DEFAULT_MODEL);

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
        assert_eq!(receipt.profile, SystemProfileId::Tandem);
        assert_eq!(receipt.primary_lane, "runner");
        assert!(
            receipt.sidecar_summary.is_some(),
            "tandem turn {turn_idx} must record QueryPlan sidecar attribution"
        );
    }

    // Trigger CompactZone2 under Tandem — must execute on compressor_lane, NOT runner_lane!
    let comp_res = pool.compact_zone2_routed(&mut session, 50, &spent);
    assert!(
        comp_res.is_ok(),
        "tandem CompactZone2 should succeed: {comp_res:?}"
    );

    let r_stats = runner_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let d_stats = decider_log
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let c_stats = comp_log.lock().unwrap_or_else(|e| e.into_inner()).clone();

    assert_eq!(
        r_stats.stream_calls, 6,
        "runner_lane must execute all 6 tool-loop steps sticky"
    );
    assert_eq!(
        r_stats.cache_mutation_failures, 0,
        "cross-dialect tandem must suffer ZERO PrefixCacheMutationViolation errors"
    );
    assert!(
        r_stats.cache_hit_calls >= 5,
        "runner_lane must maintain monotonic prefix cache hits across all subsequent steps; got {}",
        r_stats.cache_hit_calls
    );
    assert_eq!(
        d_stats.decide_calls, 3,
        "decider_lane must run O(1) QueryPlan sidecar once per turn"
    );
    assert_eq!(
        d_stats.cache_mutation_failures, 0,
        "decider_lane must keep constant DECIDER_ZONE1_PREFIX with zero mutations"
    );
    assert!(
        c_stats.compress_calls >= 1,
        "compressor_lane must handle CompactZone2 under tandem"
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn arbiter_escalates_on_bounded_blackboard_packet_never_50k_raw_history() {
    let base = isolated_temp_dir("arbiter-bb");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "arbiter-bb",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_dir.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    // Seed a 50k+ byte synthetic Zone-2 history into the WAL so raw history far exceeds 8,192 tokens!
    let wal_dir = cfg.wal_dir.as_ref().expect("wal_dir");
    let huge_blob = "historical_log_line_padding_0123456789abcdef\n".repeat(1_200);
    assert!(huge_blob.len() > 50_000);
    {
        let mut wal = WalLedgerStore::open(wal_dir.join("default.wal")).expect("open wal");
        let wi = WorkItemId(1);
        let records = vec![
            SessionEventRecord {
                id: EventId(1),
                seq: 0,
                parent_id: None,
                turn_id: None,
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::AuditOnly,
                kind: SessionEvent::SessionHeader {
                    work_item_id: wi,
                    schema_version: 1,
                },
            },
            SessionEventRecord {
                id: EventId(2),
                seq: 1,
                parent_id: Some(EventId(1)),
                turn_id: Some(TurnId(1)),
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::Surface,
                kind: SessionEvent::UserMessage {
                    content: huge_blob.clone(),
                },
            },
            SessionEventRecord {
                id: EventId(3),
                seq: 2,
                parent_id: Some(EventId(2)),
                turn_id: Some(TurnId(1)),
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::Surface,
                kind: SessionEvent::AssistantMessage {
                    visible_text: String::from("Acknowledged 50k prior trace."),
                    reasoning_content: None,
                    interrupted: false,
                },
            },
            SessionEventRecord {
                id: EventId(4),
                seq: 3,
                parent_id: Some(EventId(3)),
                turn_id: Some(TurnId(1)),
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::AuditOnly,
                kind: SessionEvent::TurnSealed { turn_id: TurnId(1) },
            },
        ];
        wal.append_events(wi, &records).expect("seed 50k wal");
    }

    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    channel.set_model_health_probe(Arc::new(|| Ok(fireworks_67_model_corpus())));
    let _ = channel.refresh_model_health();

    let arbiter_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let arbiter_log_worker = Arc::clone(&arbiter_log);
    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            // Runner fails twice consecutively on missing file reads (simulating CEGIS deadlock).
            let mut runner_fake = FakeLlmAdapter::new(32);
            runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Attempt 1 read missing file",
                None,
                vec![FakeToolCall {
                    call_id: String::from("fail-1"),
                    tool_name: String::from("read_batch"),
                    args_json: String::from(
                        r#"{"requests":[{"repo":"demo","rel_path":"nonexistent_a.rs","start_line":1,"end_line":5}]}"#,
                    ),
                }],
            ));
            runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Attempt 2 read missing file again",
                None,
                vec![FakeToolCall {
                    call_id: String::from("fail-2"),
                    tool_name: String::from("read_batch"),
                    args_json: String::from(
                        r#"{"requests":[{"repo":"demo","rel_path":"nonexistent_b.rs","start_line":1,"end_line":5}]}"#,
                    ),
                }],
            ));
            runner_fake.push_script(FakeTurnScript::text(
                "Draft answer after two failed reads.",
            ));

            let synth_fake = FakeLlmAdapter::new(32);
            let mut decider_fake = FakeLlmAdapter::new(32);
            decider_fake.push_script(FakeTurnScript::text(
                r#"{"intent":"code_edit","target_files":["main.rs"],"target_symbols":["main"],"questions":[],"needs_clarification":false}"#,
            ));
            let comp_fake = FakeLlmAdapter::new(32);
            let mut arbiter_fake = FakeLlmAdapter::new(32);
            arbiter_fake.push_script(FakeTurnScript::text(
                "[ARBITER_DIRECTIVE] Read demo:main.rs instead of missing files; avoid repeating failed reads.",
            ));

            let mut pool = ProfilePoolRouter::single(
                Box::new(runner_fake),
                FIREWORKS_DEFAULT_MODEL,
            )
            .with_synthesis_lanes(
                Box::new(synth_fake),
                Box::new(decider_fake),
                Box::new(comp_fake),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(
                Box::new(InstrumentedFakeBackend::new(
                    arbiter_fake,
                    arbiter_log_worker,
                )),
                "accounts/fireworks/models/glm-5p3",
            );

            run_profile_pool_loop(&worker_chan, &mut pool, &cfg, &spent, &telemetry);
        });

        wait_for_worker_ready(&channel, Duration::from_secs(5));
        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = channel.v1_hello(&[])
        else {
            panic!("expected hello");
        };

        // Switch session to `arbiter` profile.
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

        // Submit prompt that triggers 2 consecutive tool failures on the 50k-byte session.
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 2,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("Fix main.rs and verify compile"),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn");

        let evs = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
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

        let route_ev = evs.iter().find_map(|e| match &e.payload {
            EventPayload::EvidencePublished { title, summary, .. }
                if title == "profile · arbiter" =>
            {
                Some(summary.clone())
            }
            _ => None,
        });
        assert!(
            route_ev.is_some(),
            "arbiter turn must publish `profile · arbiter` EvidencePublished receipt; got {evs:?}"
        );
        let summary = route_ev.expect("arbiter receipt");
        assert!(
            summary.contains("arbiter="),
            "arbiter receipt must attribute cross-family arbiter packet: {summary}"
        );

        let a_stats = arbiter_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(
            a_stats.stream_calls, 1,
            "arbiter_lane must be invoked once on 2-step failure deadlock"
        );
        assert!(
            a_stats.max_prompt_bytes <= MAX_ARBITER_BLACKBOARD_BYTES + 1024,
            "arbiter packet must stay bounded <= {MAX_ARBITER_BLACKBOARD_TOKENS} tokens (~{MAX_ARBITER_BLACKBOARD_BYTES}B), never 50k raw history; got {}B",
            a_stats.max_prompt_bytes
        );
        assert!(
            !a_stats.last_prompt_text.contains("historical_log_line_padding_0123456789abcdef\nhistorical_log_line_padding_0123456789abcdef\nhistorical_log_line_padding_0123456789abcdef"),
            "arbiter prompt must NOT contain raw 50k Zone-2 transcript"
        );

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn uds_catalog_exposes_only_system_profiles_hides_unavailable_and_migrates_legacy_wal() {
    // 1. Multi-family Fireworks catalog exposes strictly ["runner", "tandem", "arbiter"], default "runner".
    let base = isolated_temp_dir("uds-profiles");
    let (_, mut cfg) = make_cfg(
        &base,
        "uds-profiles",
        FIREWORKS_BASE_URL,
        // Simulate legacy raw -1017 model ID stored from older config/WAL!
        "accounts/fireworks/models/deepseek-v4p1-flash-1017",
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);

    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    channel.set_model_health_probe(Arc::new(|| Ok(fireworks_67_model_corpus())));
    let _ = channel.refresh_model_health();

    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);
    let spent_ref = &spent;
    let telemetry_ref = &telemetry;

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut pool = ProfilePoolRouter::single(
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_DEFAULT_MODEL,
            )
            .with_synthesis_lanes(
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(
                Box::new(FakeLlmAdapter::new(16)),
                "accounts/fireworks/models/glm-5p3",
            );
            run_profile_pool_loop(&worker_chan, &mut pool, &cfg, spent_ref, telemetry_ref);
        });

        wait_for_worker_ready(&channel, Duration::from_secs(5));
        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = channel.v1_hello(&[])
        else {
            panic!("expected hello");
        };

        let ResponseResult::ListModels {
            models,
            active_model_id,
        } = channel.v1_list_models()
        else {
            panic!("expected ListModels");
        };
        assert_eq!(
            active_model_id, "runner",
            "legacy -1017 session must migrate cleanly to default profile `runner`"
        );
        let ids: Vec<&str> = models.iter().map(|m| m.model_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["runner", "tandem", "arbiter"],
            "Fireworks multi-family catalog must expose strictly system profiles"
        );
        for m in &models {
            assert!(
                !m.display_name.contains("accounts/fireworks/"),
                "display_name must never leak raw vendor paths: {:?}",
                m.display_name
            );
            assert_eq!(m.context_window, 983_040);
        }

        // Reject unknown / raw vendor profile name without poisoning active state!
        let mut cursor = 0u64;
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 1,
                    work_item_id: 1,
                    kind: SubmissionKind::Control {
                        command: V1ControlCommand::SwitchModel {
                            model_id: String::from(
                                "accounts/fireworks/models/deepseek-v4p1-flash-1017",
                            ),
                        },
                    },
                },
            )
            .expect("submit rejected switch");
        let rej_evs = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::ControlApplied { ok: false, .. }))
        });
        assert!(!rej_evs.is_empty());

        let ResponseResult::ListModels {
            active_model_id: after_rej,
            ..
        } = channel.v1_list_models()
        else {
            panic!("expected ListModels after reject");
        };
        assert_eq!(
            after_rej, "runner",
            "rejected raw model switch must never poison active profile"
        );

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    // 2. Single-model local Acumen edge daemon hides `tandem` and `arbiter`!
    let ac_base = isolated_temp_dir("uds-acumen-single");
    let (_, mut ac_cfg) = make_cfg(
        &ac_base,
        "uds-acumen-single",
        "http://100.78.218.56:8090/v1",
        ACUMEN_DEFAULT_MODEL,
        false,
    );
    ac_cfg.provider_preset = Some(ProviderPreset::Acumen);

    let ac_chan = SurfaceChannel::new(WorkItemId(1), 16, 128);
    ac_chan.set_model_health_probe(Arc::new(|| Ok(vec![String::from(ACUMEN_DEFAULT_MODEL)])));
    let _ = ac_chan.refresh_model_health();
    let ac_worker = ac_chan.clone();

    std::thread::scope(|s| {
        let _shutdown = ac_chan.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(16);
            let mut router = ModelRouter::from_backend(&mut fake);
            hexcore_runtime::InteractiveSurfaceDriver::run_loop(
                &ac_worker,
                &mut router,
                &ac_cfg,
                spent_ref,
                telemetry_ref,
            );
        });
        wait_for_worker_ready(&ac_chan, Duration::from_secs(5));
        let ResponseResult::ListModels {
            models,
            active_model_id,
        } = ac_chan.v1_list_models()
        else {
            panic!("expected Acumen ListModels");
        };
        assert_eq!(active_model_id, "runner");
        let ids: Vec<&str> = models.iter().map(|m| m.model_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["runner"],
            "single-model Acumen daemon must hide tandem and arbiter"
        );
        drop(_shutdown);
        handle.join().expect("acumen join");
    });

    // 3. Legacy WAL session carrying raw `-1017` recovers cleanly to `"runner"`.
    let mut fake_mig = FakeLlmAdapter::new(16);
    let router_mig = ModelRouter::from_backend(&mut fake_mig);
    let (_, mut mig_cfg) = make_cfg(
        &base,
        "legacy-mig",
        FIREWORKS_BASE_URL,
        "accounts/fireworks/models/deepseek-v4p1-flash-1017",
        false,
    );
    mig_cfg.provider_preset = Some(ProviderPreset::Fireworks);
    let sup = SessionSupervisor::open(mig_cfg, &router_mig).expect("open migrated supervisor");
    assert_eq!(sup.active().config().model_label, "runner");
    let _ = router_mig.is_unified();

    fs::remove_dir_all(&base).expect("cleanup");
    fs::remove_dir_all(&ac_base).expect("cleanup");
}
