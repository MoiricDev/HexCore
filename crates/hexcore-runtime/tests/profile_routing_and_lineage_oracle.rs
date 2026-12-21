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
    EventId, EventVisibility, SessionEvent, SessionEventRecord, TurnId, TurnStatus, WorkItemId,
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
    Submission as V1Submission, SubmissionKind, TurnDoneStatus, VisibleRecordKind,
};
use hexcore_runtime::{
    FIREWORKS_GLM_ARBITER_MODEL, FIREWORKS_GLM_FLASH_MODEL, FIREWORKS_MINIMAX_MODEL,
    MAX_ARBITER_BLACKBOARD_BYTES, MAX_ARBITER_BLACKBOARD_TOKENS, ModelRouter, PersistentSession,
    ProfilePoolRouter, SessionConfig, SessionSupervisor, SpecialistRole, SurfaceChannel,
    SystemProfileId, TransducerIntent, parse_model_increment, prune_superseded_increments,
    resolve_latest_for_role, resolve_model_dialect, run_profile_pool_loop,
    turn_is_clean_synthesis_seam,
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
    last_dialect_folds_reasoning: Option<bool>,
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
            g.last_dialect_folds_reasoning = Some(prompt.dialect.user_msg_folds_prior_reasoning);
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
            a_stats.max_prompt_bytes <= MAX_ARBITER_BLACKBOARD_BYTES,
            "arbiter packet must stay strictly bounded <= {MAX_ARBITER_BLACKBOARD_TOKENS} tokens ({MAX_ARBITER_BLACKBOARD_BYTES}B), never 50k raw history; got {}B",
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

#[test]
fn lineage_enforces_cross_family_arbiter_and_prunes_short_spot_prefix_aliases() {
    // 1. Single-model non-DeepSeek catalog (e.g. glm-5p3 only) MUST NOT expose Arbiter or TieBreaker!
    let single_glm = vec![String::from("accounts/fireworks/models/glm-5p3")];
    assert_eq!(
        resolve_latest_for_role(&single_glm, SpecialistRole::Runner, "fireworks").as_deref(),
        Some("accounts/fireworks/models/glm-5p3")
    );
    assert_eq!(
        resolve_latest_for_role(&single_glm, SpecialistRole::Synthesis, "fireworks"),
        None,
        "single-model glm-5p3 daemon must not resolve a distinct synthesis lane"
    );
    assert_eq!(
        resolve_latest_for_role(&single_glm, SpecialistRole::Arbiter, "fireworks"),
        None,
        "single-model glm-5p3 daemon must NOT self-arbitrate with the same family"
    );
    assert_eq!(
        resolve_latest_for_role(&single_glm, SpecialistRole::TieBreaker, "fireworks"),
        None,
        "single-model glm-5p3 daemon must not resolve tie-breaker"
    );

    // 2. When Arbiter falls back to minimax (glm/kimi unavailable), TieBreaker must NOT duplicate Arbiter!
    let ds_and_mm = vec![
        String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        String::from("accounts/fireworks/models/minimax-m4-1209"),
    ];
    assert_eq!(
        resolve_latest_for_role(&ds_and_mm, SpecialistRole::Arbiter, "fireworks").as_deref(),
        Some("accounts/fireworks/models/minimax-m4-1209")
    );
    assert_eq!(
        resolve_latest_for_role(&ds_and_mm, SpecialistRole::TieBreaker, "fireworks"),
        None,
        "tie-breaker must be strictly distinct from both runner and arbiter families"
    );

    // 3. Short leading `spot-` alias must lose to canonical `accounts/fireworks/models/...` even though shorter!
    let spot_race = vec![
        String::from("spot-deepseek-v4p1-flash-1214"),
        String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
    ];
    let pruned = prune_superseded_increments(&spot_race);
    assert_eq!(
        pruned,
        vec![String::from(
            "accounts/fireworks/models/deepseek-v4p1-flash-1214"
        )],
        "canonical model path must win over shorter `spot-` router alias; got {pruned:?}"
    );
}

#[test]
fn tandem_synthesis_applies_glm_dialect_and_pricing_and_bills_sidecar_once() {
    let base = isolated_temp_dir("tandem-synth-billing");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "tandem-synth-billing",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    // Enable GROUNDED_TRANSDUCER to verify decider_lane is NOT called twice per turn!
    cfg.neurosymbolic_arm = hexcore_runtime::NeurosymbolicArm::GROUNDED_TRANSDUCER;
    fs::write(repo_dir.join("lib.rs"), "pub fn k() -> u32 { 7 }\n").expect("write lib.rs");

    let runner_dialect = resolve_model_dialect(FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL);
    let synth_dialect = resolve_model_dialect(FIREWORKS_BASE_URL, FIREWORKS_GLM_FLASH_MODEL);
    assert!(!runner_dialect.user_msg_folds_prior_reasoning);
    assert!(synth_dialect.user_msg_folds_prior_reasoning);

    let mk_desc = |dialect| ModelDescriptor {
        custody: ServingCustody::ManagedOpenWeights,
        fidelity: WeightFidelity::CompressedOrDistilled,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect,
    };

    let runner_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let synth_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let decider_log = Arc::new(Mutex::new(LaneTelemetry::default()));

    // Turn 1: clean-seam Chat -> synthesis_lane (GLM-5.3-Flash) with large output to discriminate $0.25 vs $0.60/1M!
    let long_prose = "kv cache reuse avoids redundant prefill compute. ".repeat(200);
    let mut synth_fake = FakeLlmAdapter::new(32).with_descriptor(mk_desc(synth_dialect));
    synth_fake.push_script(FakeTurnScript::text(long_prose));

    let mut runner_fake = FakeLlmAdapter::new(32).with_descriptor(mk_desc(runner_dialect));
    runner_fake.push_script(FakeTurnScript::text("Verified demo:lib.rs returns 7."));

    let mut decider_fake = FakeLlmAdapter::new(32).with_descriptor(mk_desc(synth_dialect));
    // Turn 1: Chat (clean seam)
    decider_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"chat","target_files":[],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
    ));
    // Turn 2: Inspect (runner_lane) — only ONE decider script queued; duplicate call would fail!
    decider_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"inspect","target_files":["lib.rs"],"target_symbols":["k"],"questions":[],"needs_clarification":false}"#,
    ));
    // Grounded report synthesis script (Pass 3) when GROUNDED_TRANSDUCER pre-grounds lib.rs:
    decider_fake.push_script(FakeTurnScript::text(
        r#"{"findings":[{"citation":"demo:lib.rs:1","symbol":"k","claim":"returns 7"}],"summary":"Verified demo:lib.rs."}"#,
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
        Box::new(FakeLlmAdapter::new(16)),
        FIREWORKS_GLM_FLASH_MODEL,
    );
    pool.set_active_profile(SystemProfileId::Tandem)
        .expect("tandem");

    let mut session =
        PersistentSession::open(cfg, &pool.runner_router(), None).expect("open session");
    session.apply_profile_selection(SystemProfileId::Tandem, FIREWORKS_DEFAULT_MODEL);

    let spent = AtomicU64::new(0);
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    // Turn 1: Clean-seam Chat on synthesis_lane
    let (out1, rec1) = pool.run_user_turn_direct(
        &mut session,
        "Explain KV prefix caching briefly.",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out1.error, None);
    assert_eq!(rec1.primary_lane, "synthesis");
    let s_stats = synth_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(
        s_stats.last_dialect_folds_reasoning,
        Some(true),
        "synthesis_lane must receive GLM-5.3-Flash dialect (user_msg_folds_prior_reasoning=true), not DeepSeek's false"
    );
    // Verify GLM-5.3-Flash pricing ($0.25/1M out) rather than DeepSeek pricing ($0.60/1M out),
    // AND verify sidecar tokens were billed into spent_nusd!
    let glm_pricing = hexcore_runtime::catalog::default_pricing_for_model_and_tier(
        FIREWORKS_GLM_FLASH_MODEL,
        ServiceTier::Flex,
    );
    let ds_pricing = hexcore_runtime::catalog::default_pricing_for_model_and_tier(
        FIREWORKS_DEFAULT_MODEL,
        ServiceTier::Flex,
    );
    let expected_glm_cost = glm_pricing.cost_nusd(
        out1.tokens.billed_input,
        out1.tokens.cached_read,
        out1.tokens.billed_output,
    );
    let wrong_ds_cost = ds_pricing.cost_nusd(
        out1.tokens.billed_input,
        out1.tokens.cached_read,
        out1.tokens.billed_output,
    );
    assert!(
        wrong_ds_cost > expected_glm_cost,
        "test output must be large enough to distinguish GLM ($0.25) vs DeepSeek ($0.60)"
    );
    assert_eq!(
        out1.cost_nusd, expected_glm_cost,
        "clean-seam synthesis turn must be billed at GLM-5.3-Flash rate ({expected_glm_cost}), not DeepSeek ({wrong_ds_cost})"
    );
    assert_eq!(
        spent.load(Ordering::SeqCst),
        out1.cost_nusd,
        "spent_nusd must reconcile sidecar + synthesis costs accurately"
    );
    // After synthesis turn returns, session dialect must be restored to runner's DeepSeek dialect!
    assert!(
        !session.config().dialect.user_msg_folds_prior_reasoning,
        "session dialect must be restored to runner_lane after clean-seam synthesis turn"
    );

    // Turn 2: Inspect turn under GROUNDED_TRANSDUCER -> decider_lane QueryPlan must run ONCE, not twice!
    let dec_before = decider_log
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .decide_calls;
    let (out2, rec2) = pool.run_user_turn_direct(
        &mut session,
        "Inspect demo:lib.rs and check k().",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out2.error, None, "turn 2 failed: {:?}", out2.error);
    assert_eq!(rec2.primary_lane, "runner");
    let dec_after = decider_log
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .decide_calls;
    // Expect at most 2 decider calls for Turn 2: 1 for QueryPlan + 1 for Pass-3 GroundedReport (NOT 2 for QueryPlan + 1 for Report = 3!).
    assert!(
        dec_after - dec_before <= 2,
        "decider_lane must NOT run QueryPlan twice under GROUNDED_TRANSDUCER; delta={}",
        dec_after - dec_before
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn arbiter_council_agrees_on_clean_verify_and_bills_arbiter_tokens_with_sgntcoun_digest() {
    let base = isolated_temp_dir("arbiter-clean-verify");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "arbiter-clean-verify",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_dir.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    let mut runner_fake = FakeLlmAdapter::new(32);
    runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Read main.rs",
        None,
        vec![FakeToolCall {
            call_id: String::from("ok-1"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"main.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    runner_fake.push_script(FakeTurnScript::text("Verified demo:main.rs cleanly."));

    let mut decider_fake = FakeLlmAdapter::new(32);
    decider_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"verify","target_files":["main.rs"],"target_symbols":["main"],"questions":[],"needs_clarification":false}"#,
    ));

    let mut arbiter_fake = FakeLlmAdapter::new(32);
    arbiter_fake.push_script(FakeTurnScript::text(
        "[ARBITER_DIRECTIVE] Confirmed clean: demo:main.rs verified with zero defects.",
    ));

    let mut pool = ProfilePoolRouter::single(Box::new(runner_fake), FIREWORKS_DEFAULT_MODEL)
        .with_synthesis_lanes(
            Box::new(FakeLlmAdapter::new(16)),
            Box::new(decider_fake),
            Box::new(FakeLlmAdapter::new(16)),
            FIREWORKS_GLM_FLASH_MODEL,
        )
        .with_arbiter_lane(Box::new(arbiter_fake), "accounts/fireworks/models/glm-5p3");
    pool.set_active_profile(SystemProfileId::Arbiter)
        .expect("arbiter");

    let mut session =
        PersistentSession::open(cfg, &pool.runner_router(), None).expect("open session");
    session.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);

    let spent = AtomicU64::new(0);
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();
    let (out, receipt) = pool.run_user_turn_direct(
        &mut session,
        "Verify demo:main.rs compiles cleanly.",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out.error, None);
    assert!(
        !receipt.council_disagreement,
        "clean Verify turn with zero tool failures must NOT mark council_disagreement=true"
    );
    let arb_sum = receipt.arbiter_summary.as_deref().unwrap_or("");
    assert!(
        arb_sum.contains("sgntcoun="),
        "arbiter receipt must surface audited SGNTCOUN digest; got `{arb_sum}`"
    );
    assert!(
        spent.load(Ordering::SeqCst) > 0 && spent.load(Ordering::SeqCst) == out.cost_nusd,
        "arbiter + sidecar + runner token costs must all reconcile into spent_nusd and out.cost_nusd (spent={}, out={})",
        spent.load(Ordering::SeqCst),
        out.cost_nusd
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn arbiter_deadlock_steers_runner_with_directive_and_records_sgntcoun() {
    let base = isolated_temp_dir("arbiter-steer-repair");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "arbiter-steer-repair",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_dir.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    let runner_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let mut runner_fake = FakeLlmAdapter::new(32);
    runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Try missing a.rs",
        None,
        vec![FakeToolCall {
            call_id: String::from("f1"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"missing_a.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Try missing b.rs",
        None,
        vec![FakeToolCall {
            call_id: String::from("f2"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"missing_b.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    runner_fake.push_script(FakeTurnScript::text("Broken draft after two failed reads."));
    // 4th script: runner_lane repair pass after receiving surgical [ARBITER_DIRECTIVE]!
    runner_fake.push_script(FakeTurnScript::text(
        "Repaired answer: demo:main.rs is the real entry point.",
    ));

    let mut decider_fake = FakeLlmAdapter::new(32);
    decider_fake.push_script(FakeTurnScript::text(
        r#"{"intent":"code_edit","target_files":["main.rs"],"target_symbols":["main"],"questions":[],"needs_clarification":false}"#,
    ));

    let mut arbiter_fake = FakeLlmAdapter::new(32);
    arbiter_fake.push_script(FakeTurnScript::text(
        "[ARBITER_DIRECTIVE] Inspect demo:main.rs instead of missing_a.rs/missing_b.rs.",
    ));

    let mut pool = ProfilePoolRouter::single(
        Box::new(InstrumentedFakeBackend::new(
            runner_fake,
            Arc::clone(&runner_log),
        )),
        FIREWORKS_DEFAULT_MODEL,
    )
    .with_synthesis_lanes(
        Box::new(FakeLlmAdapter::new(16)),
        Box::new(decider_fake),
        Box::new(FakeLlmAdapter::new(16)),
        FIREWORKS_GLM_FLASH_MODEL,
    )
    .with_arbiter_lane(Box::new(arbiter_fake), "accounts/fireworks/models/glm-5p3");
    pool.set_active_profile(SystemProfileId::Arbiter)
        .expect("arbiter");

    let mut session =
        PersistentSession::open(cfg, &pool.runner_router(), None).expect("open session");
    session.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);

    let spent = AtomicU64::new(0);
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();
    let (out, receipt) = pool.run_user_turn_direct(
        &mut session,
        "Fix main.rs entry point.",
        &spent,
        &tel,
        &mut sbx,
    );
    assert_eq!(out.error, None);
    assert!(
        receipt.council_disagreement,
        "2-failure deadlock must register council_disagreement=true"
    );
    assert!(
        receipt
            .arbiter_summary
            .as_deref()
            .is_some_and(|s| s.contains("sgntcoun=")),
        "arbiter summary must record SGNTCOUN digest: {:?}",
        receipt.arbiter_summary
    );
    let r_stats = runner_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(
        r_stats.stream_calls, 4,
        "runner_lane must execute 1 bounded repair pass after [ARBITER_DIRECTIVE]"
    );
    assert!(
        r_stats.last_prompt_text.contains("[ARBITER_DIRECTIVE]"),
        "runner_lane repair prompt must contain injected [ARBITER_DIRECTIVE]"
    );
    assert_eq!(
        r_stats.cache_mutation_failures, 0,
        "arbiter repair steer must preserve runner_lane KV prefix with zero mutations"
    );
    assert!(
        out.final_visible.contains("Repaired answer"),
        "turn outcome must return repaired runner output; got `{}`",
        out.final_visible
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn arbiter_repair_streams_uds_retract_replace_and_persists_across_cold_reload() {
    let base = isolated_temp_dir("arbiter-uds-wal");
    let (repo_dir, mut cfg) = make_cfg(
        &base,
        "arbiter-uds-wal",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_dir.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    channel.set_model_health_probe(Arc::new(|| Ok(fireworks_67_model_corpus())));
    let _ = channel.refresh_model_health();

    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);
    let broken_draft = "Broken draft after two failed reads.";
    let repaired_text = "Repaired answer: demo:main.rs is the real entry point.";

    // Phase 1: Live UDS turn with arbiter deadlock repair -> Retract + repaired TextDelta + live snapshot.
    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let worker_chan = channel.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let handle = s.spawn(move || {
            let mut runner_fake = FakeLlmAdapter::new(32);
            runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Try missing a.rs",
                None,
                vec![FakeToolCall {
                    call_id: String::from("f1"),
                    tool_name: String::from("read_batch"),
                    args_json: String::from(
                        r#"{"requests":[{"repo":"demo","rel_path":"missing_a.rs","start_line":1,"end_line":5}]}"#,
                    ),
                }],
            ));
            runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Try missing b.rs",
                None,
                vec![FakeToolCall {
                    call_id: String::from("f2"),
                    tool_name: String::from("read_batch"),
                    args_json: String::from(
                        r#"{"requests":[{"repo":"demo","rel_path":"missing_b.rs","start_line":1,"end_line":5}]}"#,
                    ),
                }],
            ));
            runner_fake.push_script(FakeTurnScript::text(broken_draft));
            runner_fake.push_script(FakeTurnScript::text(repaired_text));

            let mut decider_fake = FakeLlmAdapter::new(32);
            decider_fake.push_script(FakeTurnScript::text(
                r#"{"intent":"code_edit","target_files":["main.rs"],"target_symbols":["main"],"questions":[],"needs_clarification":false}"#,
            ));

            let mut arbiter_fake = FakeLlmAdapter::new(32);
            arbiter_fake.push_script(FakeTurnScript::text(
                "[ARBITER_DIRECTIVE] Inspect demo:main.rs instead of missing_a.rs/missing_b.rs.",
            ));

            let mut pool = ProfilePoolRouter::single(Box::new(runner_fake), FIREWORKS_DEFAULT_MODEL)
                .with_synthesis_lanes(
                    Box::new(FakeLlmAdapter::new(16)),
                    Box::new(decider_fake),
                    Box::new(FakeLlmAdapter::new(16)),
                    FIREWORKS_GLM_FLASH_MODEL,
                )
                .with_arbiter_lane(Box::new(arbiter_fake), FIREWORKS_GLM_ARBITER_MODEL);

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
                        text: String::from("Fix main.rs entry point."),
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

        let broken_seq = evs.iter().find_map(|e| match &e.payload {
            EventPayload::TextDelta { delta, .. } if delta.contains("Broken draft") => Some(e.seq),
            _ => None,
        });
        let retract_ev = evs.iter().find_map(|e| match &e.payload {
            EventPayload::Retract { turn_id, to_seq } => Some((e.seq, *turn_id, *to_seq)),
            _ => None,
        });
        let repaired_seq = evs.iter().find_map(|e| match &e.payload {
            EventPayload::TextDelta { delta, .. } if delta.contains("Repaired answer") => {
                Some(e.seq)
            }
            _ => None,
        });

        let broken_seq = broken_seq.expect("live stream should emit initial broken draft delta");
        let (retract_seq, retract_tid, retract_to_seq) =
            retract_ev.expect("arbiter repair must emit live EventPayload::Retract to UDS clients");
        let repaired_seq =
            repaired_seq.expect("arbiter repair must emit live repaired TextDelta after Retract");

        assert_eq!(retract_tid, 1);
        assert!(
            retract_to_seq < broken_seq,
            "Retract to_seq ({retract_to_seq}) must rewind before broken draft seq ({broken_seq})"
        );
        assert!(
            retract_seq > broken_seq && repaired_seq > retract_seq,
            "event order must be broken_draft ({broken_seq}) -> Retract ({retract_seq}) -> repaired ({repaired_seq})"
        );

        let ResponseResult::Snapshot {
            visible_records, ..
        } = channel.v1_snapshot(1).expect("live snapshot")
        else {
            panic!("expected live Snapshot");
        };
        let live_assistant_texts: Vec<&str> = visible_records
            .iter()
            .filter_map(|r| match &r.payload {
                VisibleRecordKind::AssistantMessage { visible_text, .. } => {
                    Some(visible_text.as_str())
                }
                _ => None,
            })
            .collect();
        assert!(
            live_assistant_texts
                .iter()
                .any(|t| t.contains("Repaired answer: demo:main.rs is the real entry point.")),
            "live snapshot must show repaired assistant message; got {live_assistant_texts:?}"
        );
        assert!(
            !live_assistant_texts
                .iter()
                .any(|t| t.contains("Broken draft")),
            "live snapshot must NOT retain superseded pre-repair draft; got {live_assistant_texts:?}"
        );

        drop(_shutdown);
        handle.join().expect("phase 1 worker join");
    });

    // Phase 2: Cold-reload fresh daemon from persisted disk WAL and verify snapshot + follow-up turn.
    let reload_chan = SurfaceChannel::new(WorkItemId(1), 32, 256);
    reload_chan.set_model_health_probe(Arc::new(|| Ok(fireworks_67_model_corpus())));
    let _ = reload_chan.refresh_model_health();

    std::thread::scope(|s| {
        let _shutdown = reload_chan.shutdown_guard();
        let worker_chan = reload_chan.clone();
        let cfg_ref = &cfg;
        let spent_ref = &spent;
        let tel_ref = &telemetry;
        let handle = s.spawn(move || {
            let mut runner_fake = FakeLlmAdapter::new(32);
            runner_fake.push_script(FakeTurnScript::text("Follow-up turn after reload ok."));
            let mut pool =
                ProfilePoolRouter::single(Box::new(runner_fake), FIREWORKS_DEFAULT_MODEL)
                    .with_synthesis_lanes(
                        Box::new(FakeLlmAdapter::new(16)),
                        Box::new(FakeLlmAdapter::new(16)),
                        Box::new(FakeLlmAdapter::new(16)),
                        FIREWORKS_GLM_FLASH_MODEL,
                    )
                    .with_arbiter_lane(
                        Box::new(FakeLlmAdapter::new(16)),
                        FIREWORKS_GLM_ARBITER_MODEL,
                    );
            run_profile_pool_loop(&worker_chan, &mut pool, cfg_ref, spent_ref, tel_ref);
        });

        wait_for_worker_ready(&reload_chan, Duration::from_secs(5));
        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = reload_chan.v1_hello(&[])
        else {
            panic!("expected reload hello");
        };
        let ResponseResult::Snapshot {
            visible_records, ..
        } = reload_chan.v1_snapshot(1).expect("cold reload snapshot")
        else {
            panic!("expected cold reload Snapshot");
        };
        let reloaded_assistant_texts: Vec<&str> = visible_records
            .iter()
            .filter_map(|r| match &r.payload {
                VisibleRecordKind::AssistantMessage { visible_text, .. } => {
                    Some(visible_text.as_str())
                }
                _ => None,
            })
            .collect();
        assert!(
            reloaded_assistant_texts
                .iter()
                .any(|t| t.contains("Repaired answer: demo:main.rs is the real entry point.")),
            "cold-reload WAL snapshot must persist repaired assistant message; got {reloaded_assistant_texts:?}"
        );
        assert!(
            !reloaded_assistant_texts
                .iter()
                .any(|t| t.contains("Broken draft")),
            "cold-reload WAL snapshot must NOT show superseded pre-repair draft; got {reloaded_assistant_texts:?}"
        );

        // Verify a follow-up turn seals cleanly on the repaired WAL branch.
        let mut cursor = 0u64;
        reload_chan
            .v1_submit(
                None,
                V1Submission {
                    request_id: 99,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("Confirm main.rs status."),
                        workflow: None,
                    },
                },
            )
            .expect("submit follow-up turn");
        let follow_evs = poll_until(
            &reload_chan,
            &ep,
            &mut cursor,
            Duration::from_secs(5),
            |evs| {
                evs.iter().any(|e| {
                    matches!(
                        e.payload,
                        EventPayload::TurnDone {
                            status: TurnDoneStatus::Sealed,
                            ..
                        }
                    )
                })
            },
        );
        assert!(
            follow_evs.iter().any(|e| matches!(
                &e.payload,
                EventPayload::TextDelta { delta, .. } if delta.contains("Follow-up turn after reload ok.")
            )),
            "follow-up turn on repaired WAL branch must complete cleanly; got {follow_evs:?}"
        );

        drop(_shutdown);
        handle.join().expect("phase 2 worker join");
    });

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn tie_breaker_lane_stays_silent_on_clean_turns_and_votes_and_bills_on_disagreement() {
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    // 1. Clean Verify turn -> arbiter agrees -> tie_breaker_lane MUST stay completely silent!
    let base_clean = isolated_temp_dir("tb-clean");
    let (repo_clean, mut cfg_clean) = make_cfg(
        &base_clean,
        "tb-clean",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg_clean.provider_preset = Some(ProviderPreset::Fireworks);
    cfg_clean.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_clean.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    let tb_clean_log = Arc::new(Mutex::new(LaneTelemetry::default()));
    let mut runner_clean = FakeLlmAdapter::new(32);
    runner_clean.push_script(FakeTurnScript::reasoning_with_tools(
        "Read main.rs",
        None,
        vec![FakeToolCall {
            call_id: String::from("ok-1"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"main.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    runner_clean.push_script(FakeTurnScript::text("Verified demo:main.rs cleanly."));

    let mut dec_clean = FakeLlmAdapter::new(32);
    dec_clean.push_script(FakeTurnScript::text(
        r#"{"intent":"verify","target_files":["main.rs"],"target_symbols":["main"],"questions":[],"needs_clarification":false}"#,
    ));
    let mut arb_clean = FakeLlmAdapter::new(32);
    arb_clean.push_script(FakeTurnScript::text(
        "[ARBITER_DIRECTIVE] Confirmed clean: demo:main.rs verified.",
    ));
    let mut tb_clean_fake = FakeLlmAdapter::new(32);
    tb_clean_fake.push_script(FakeTurnScript::text("SHOULD NEVER BE CALLED ON CLEAN TURN"));

    let mut pool_clean = ProfilePoolRouter::single(Box::new(runner_clean), FIREWORKS_DEFAULT_MODEL)
        .with_synthesis_lanes(
            Box::new(FakeLlmAdapter::new(16)),
            Box::new(dec_clean),
            Box::new(FakeLlmAdapter::new(16)),
            FIREWORKS_GLM_FLASH_MODEL,
        )
        .with_arbiter_lane(Box::new(arb_clean), FIREWORKS_GLM_ARBITER_MODEL)
        .with_tie_breaker_lane(
            Box::new(InstrumentedFakeBackend::new(
                tb_clean_fake,
                Arc::clone(&tb_clean_log),
            )),
            FIREWORKS_MINIMAX_MODEL,
        );
    assert!(pool_clean.has_tie_breaker());
    pool_clean
        .set_active_profile(SystemProfileId::Arbiter)
        .expect("arbiter");

    let mut sess_clean =
        PersistentSession::open(cfg_clean, &pool_clean.runner_router(), None).expect("open clean");
    sess_clean.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
    let spent_clean = AtomicU64::new(0);
    let (out_clean, rec_clean) = pool_clean.run_user_turn_direct(
        &mut sess_clean,
        "Verify demo:main.rs compiles cleanly.",
        &spent_clean,
        &tel,
        &mut sbx,
    );
    assert_eq!(out_clean.error, None);
    assert!(!rec_clean.council_disagreement);
    assert_eq!(
        tb_clean_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stream_calls,
        0,
        "tie_breaker_lane must stay completely silent on clean turns with no disagreement"
    );
    assert!(
        !rec_clean
            .arbiter_summary
            .as_deref()
            .unwrap_or("")
            .contains("tie_breaker="),
        "clean arbiter receipt must not attribute tie_breaker: {:?}",
        rec_clean.arbiter_summary
    );
    fs::remove_dir_all(&base_clean).expect("cleanup clean");

    // Helper running identical council-disagreement deadlock with optional tie_breaker model.
    let mut run_disagreement = |tag: &str, tb_model: Option<&str>, tb_reply: &str| {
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
        fs::write(repo_dir.join("main.rs"), "fn main() {}\n").expect("write main.rs");

        let mut runner_fake = FakeLlmAdapter::new(32);
        runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
            "Fail 1",
            None,
            vec![FakeToolCall {
                call_id: String::from("f1"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"missing_a.rs","start_line":1,"end_line":5}]}"#,
                ),
            }],
        ));
        runner_fake.push_script(FakeTurnScript::reasoning_with_tools(
            "Fail 2",
            None,
            vec![FakeToolCall {
                call_id: String::from("f2"),
                tool_name: String::from("read_batch"),
                args_json: String::from(
                    r#"{"requests":[{"repo":"demo","rel_path":"missing_b.rs","start_line":1,"end_line":5}]}"#,
                ),
            }],
        ));
        runner_fake.push_script(FakeTurnScript::text("Broken draft after two failed reads."));
        runner_fake.push_script(FakeTurnScript::text("Repaired answer citing demo:main.rs."));

        let mut decider_fake = FakeLlmAdapter::new(32);
        decider_fake.push_script(FakeTurnScript::text(
            r#"{"intent":"code_edit","target_files":["main.rs"],"target_symbols":["main"],"questions":[],"needs_clarification":false}"#,
        ));
        let mut arbiter_fake = FakeLlmAdapter::new(32);
        arbiter_fake.push_script(FakeTurnScript::text(
            "[ARBITER_DIRECTIVE] Read demo:main.rs instead of missing files.",
        ));

        let tb_log = Arc::new(Mutex::new(LaneTelemetry::default()));
        let mut pool = ProfilePoolRouter::single(Box::new(runner_fake), FIREWORKS_DEFAULT_MODEL)
            .with_synthesis_lanes(
                Box::new(FakeLlmAdapter::new(16)),
                Box::new(decider_fake),
                Box::new(FakeLlmAdapter::new(16)),
                FIREWORKS_GLM_FLASH_MODEL,
            )
            .with_arbiter_lane(Box::new(arbiter_fake), FIREWORKS_GLM_ARBITER_MODEL);
        if let Some(model) = tb_model {
            let mut tb_fake = FakeLlmAdapter::new(32);
            tb_fake.push_script(FakeTurnScript::text(tb_reply));
            pool = pool.with_tie_breaker_lane(
                Box::new(InstrumentedFakeBackend::new(tb_fake, Arc::clone(&tb_log))),
                model,
            );
        }
        pool.set_active_profile(SystemProfileId::Arbiter)
            .expect("arbiter");

        let mut sess = PersistentSession::open(cfg, &pool.runner_router(), None).expect("open");
        sess.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
        let spent = AtomicU64::new(0);
        let (out, rec) = pool.run_user_turn_direct(
            &mut sess,
            "Fix main.rs entry point.",
            &spent,
            &tel,
            &mut sbx,
        );
        let stats = tb_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let spent_val = spent.load(Ordering::SeqCst);
        fs::remove_dir_all(&base).expect("cleanup");
        (out, rec, stats, spent_val)
    };

    let tb_prose =
        "Independent tie-breaker audit confirms demo:main.rs is the valid entry point. ".repeat(20);

    // 2. Baseline 2-vote disagreement (no tie_breaker).
    let (out_2v, rec_2v, _, spent_2v) = run_disagreement("tb-2vote", None, &tb_prose);
    assert_eq!(out_2v.error, None);
    assert!(rec_2v.council_disagreement);

    // 3. 3-vote disagreement with default FIREWORKS_MINIMAX_MODEL (`minimax-m4-1209`).
    let (out_mm, rec_mm, stats_mm, spent_mm) =
        run_disagreement("tb-minimax", Some(FIREWORKS_MINIMAX_MODEL), &tb_prose);
    assert_eq!(out_mm.error, None);
    assert!(rec_mm.council_disagreement);
    assert_eq!(
        stats_mm.stream_calls, 1,
        "tie_breaker_lane (minimax-m4-1209) must execute once on council disagreement"
    );
    assert!(
        stats_mm.max_prompt_bytes <= MAX_ARBITER_BLACKBOARD_BYTES,
        "tie_breaker total prompt must stay strictly bounded <= {MAX_ARBITER_BLACKBOARD_TOKENS} tokens ({MAX_ARBITER_BLACKBOARD_BYTES}B); got {}B",
        stats_mm.max_prompt_bytes
    );
    assert!(
        out_mm.tokens.billed_output > out_2v.tokens.billed_output
            && out_mm.tokens.billed_input > out_2v.tokens.billed_input,
        "tie_breaker UsageTelemetry must accumulate into outcome.tokens (3v={:?}, 2v={:?})",
        out_mm.tokens,
        out_2v.tokens
    );
    let glm_arb_price = hexcore_runtime::catalog::default_pricing_for_model_and_tier(
        FIREWORKS_GLM_ARBITER_MODEL,
        ServiceTier::Flex,
    );
    assert!(
        glm_arb_price.is_known
            && glm_arb_price.input_nusd_per_token == 700
            && glm_arb_price.cached_input_nusd_per_token == 130
            && glm_arb_price.output_nusd_per_token == 2_200,
        "glm-5p3 Flex pricing must match verified Fireworks schedule ($0.70/$0.13/$2.20); got {glm_arb_price:?}"
    );
    let mm_price = hexcore_runtime::catalog::default_pricing_for_model_and_tier(
        FIREWORKS_MINIMAX_MODEL,
        ServiceTier::Flex,
    );
    assert!(
        mm_price.is_known
            && mm_price.input_nusd_per_token == 800
            && mm_price.cached_input_nusd_per_token == 50
            && mm_price.output_nusd_per_token == 3_100,
        "minimax-m4-1209 Flex pricing must match verified Fireworks schedule ($0.80/$0.05/$3.10); got {mm_price:?}"
    );

    assert!(
        spent_mm > spent_2v.saturating_add(1_000_000),
        "default minimax-m4-1209 tie_breaker must reconcile its own non-zero nUSD cost into spent_nusd (with_tb={spent_mm}, without={spent_2v})"
    );
    assert_eq!(spent_mm, out_mm.cost_nusd);
    let sum_mm = rec_mm.arbiter_summary.as_deref().unwrap_or("");
    let sum_2v = rec_2v.arbiter_summary.as_deref().unwrap_or("");
    assert!(
        sum_mm.contains("tie_breaker=minimax-m4-1209") && sum_mm.contains("sgntcoun="),
        "3-vote arbiter summary must attribute tie_breaker and SGNTCOUN digest: `{sum_mm}`"
    );
    assert_ne!(
        sum_mm.rsplit("sgntcoun=").next(),
        sum_2v.rsplit("sgntcoun=").next(),
        "3-vote SGNTCOUN digest must differ from 2-vote digest when tie_breaker participates"
    );

    // 4. Non-zero nUSD billing reconciliation using a known-priced 3rd-family tie-breaker (Nemotron).
    let (out_priced, rec_priced, stats_priced, spent_priced) = run_disagreement(
        "tb-priced",
        Some("accounts/fireworks/models/nemotron-3-ultra-253b"),
        &tb_prose,
    );
    assert_eq!(out_priced.error, None);
    assert!(rec_priced.council_disagreement);
    assert_eq!(stats_priced.stream_calls, 1);
    assert!(
        spent_priced > spent_2v,
        "priced 3rd-family tie_breaker must strictly increase spent_nusd (with_tb={spent_priced}, without={spent_2v})"
    );
    assert_eq!(
        spent_priced, out_priced.cost_nusd,
        "tie_breaker cost must reconcile identically into spent_nusd and outcome.cost_nusd"
    );

    // 5. Same-family guard: tie_breaker matching arbiter family (`glm-5p3`) must NOT duplicate-vote!
    let (out_dup, _, stats_dup, _) = run_disagreement(
        "tb-same-family",
        Some(FIREWORKS_GLM_ARBITER_MODEL),
        &tb_prose,
    );
    assert_eq!(out_dup.error, None);
    assert_eq!(
        stats_dup.stream_calls, 0,
        "tie_breaker must be strictly distinct from both runner and arbiter families"
    );
}

#[test]
fn arbiter_repairs_max_turns_exhausted_deadlock_without_tandem_and_survives_undo_and_reload() {
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();

    // Part A: Arbiter-only pool (NO synthesis lanes) + max_turns=2 deadlock with empty final_visible.
    let base_a = isolated_temp_dir("arbiter-max-turns");
    let (repo_a, mut cfg_a) = make_cfg(
        &base_a,
        "arbiter-max-turns",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg_a.provider_preset = Some(ProviderPreset::Fireworks);
    cfg_a.set_service_tier(ServiceTier::Flex, false);
    cfg_a.max_turns = 2;
    fs::write(repo_a.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    let mut runner_a = FakeLlmAdapter::new(32);
    runner_a.push_script(FakeTurnScript::reasoning_with_tools(
        "Read missing_a",
        None,
        vec![FakeToolCall {
            call_id: String::from("m1"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"missing_a.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    runner_a.push_script(FakeTurnScript::reasoning_with_tools(
        "Read missing_b",
        None,
        vec![FakeToolCall {
            call_id: String::from("m2"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"missing_b.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    // 3rd script: bounded warm-KV repair after max_turns exhaustion + council disagreement.
    let repaired_a = "Repaired after max_turns deadlock: demo:main.rs is the entry point.";
    runner_a.push_script(FakeTurnScript::text(repaired_a));

    let arb_log_a = Arc::new(Mutex::new(LaneTelemetry::default()));
    let mut arb_fake_a = FakeLlmAdapter::new(32);
    arb_fake_a.push_script(FakeTurnScript::text(
        "[ARBITER_DIRECTIVE] Stop probing missing files; synthesize from demo:main.rs.",
    ));
    let tb_log_a = Arc::new(Mutex::new(LaneTelemetry::default()));
    let mut tb_fake_a = FakeLlmAdapter::new(32);
    tb_fake_a.push_script(FakeTurnScript::text(
        "Tie-breaker concurs: runner deadlocked on max_turns; cite demo:main.rs.",
    ));

    // Deliberately omit `.with_synthesis_lanes(...)` to verify Arbiter works without Tandem!
    let mut pool_a = ProfilePoolRouter::single(Box::new(runner_a), FIREWORKS_DEFAULT_MODEL)
        .with_arbiter_lane(
            Box::new(InstrumentedFakeBackend::new(
                arb_fake_a,
                Arc::clone(&arb_log_a),
            )),
            FIREWORKS_GLM_ARBITER_MODEL,
        )
        .with_tie_breaker_lane(
            Box::new(InstrumentedFakeBackend::new(
                tb_fake_a,
                Arc::clone(&tb_log_a),
            )),
            FIREWORKS_MINIMAX_MODEL,
        );
    assert!(!pool_a.has_tandem());
    assert!(pool_a.has_arbiter());
    assert!(pool_a.has_tie_breaker());
    pool_a
        .set_active_profile(SystemProfileId::Arbiter)
        .expect("arbiter profile enabled without tandem");

    let wal_path_a = base_a.join("max_turns.wal");
    let store_a = WalLedgerStore::open(&wal_path_a).expect("open wal a");
    let mut sess_a = PersistentSession::open_with_store(
        cfg_a.clone(),
        &pool_a.runner_router(),
        None,
        Box::new(store_a),
    )
    .expect("open sess a");
    sess_a.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);

    let spent_a = AtomicU64::new(0);
    let huge_prompt = format!(
        "Fix main.rs entry point.\n{}",
        "padding_blackboard_overflow_0123456789abcdef\n".repeat(700)
    );
    let (out_a, rec_a) =
        pool_a.run_user_turn_direct(&mut sess_a, &huge_prompt, &spent_a, &tel, &mut sbx);
    assert_eq!(out_a.error, None);
    assert_eq!(
        out_a.status, "ok",
        "repaired max_turns deadlock must settle to status=`ok`, got `{}`",
        out_a.status
    );
    assert!(
        rec_a.council_disagreement,
        "max_turns deadlock with empty visible text must still register council_disagreement=true"
    );
    assert_eq!(
        arb_log_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stream_calls,
        1,
        "arbiter_lane must run even when has_tandem()==false"
    );
    let tb_stats_a = tb_log_a.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(
        tb_stats_a.stream_calls, 1,
        "tie_breaker_lane must vote on max_turns deadlock disagreement"
    );
    assert!(
        tb_stats_a.max_prompt_bytes <= MAX_ARBITER_BLACKBOARD_BYTES,
        "tie_breaker total prompt must stay strictly <= {MAX_ARBITER_BLACKBOARD_BYTES}B even on huge prompts; got {}B",
        tb_stats_a.max_prompt_bytes
    );
    assert_eq!(
        out_a.final_visible, repaired_a,
        "repaired text must replace empty max_turns output"
    );
    assert_eq!(
        sess_a.core_state().turn_status,
        TurnStatus::Sealed,
        "arbiter repair on max_turns-exhausted turn must seal the turn in CoreState"
    );
    drop(sess_a);

    // Cold-reload WAL and assert repaired message persisted as Sealed!
    let reload_store_a = WalLedgerStore::open(&wal_path_a).expect("reopen wal a");
    let mut reload_fake_a = FakeLlmAdapter::new(8);
    let reload_router_a = ModelRouter::from_backend(&mut reload_fake_a);
    let reloaded_a =
        PersistentSession::open_with_store(cfg_a, &reload_router_a, None, Box::new(reload_store_a))
            .expect("cold reload a");
    assert_eq!(
        reloaded_a.core_state().turn_status,
        TurnStatus::Sealed,
        "cold-reloaded WAL after max_turns arbiter repair must be Sealed"
    );
    let reloaded_msgs_a: Vec<&str> = reloaded_a
        .core_state()
        .ledger
        .surface_branch()
        .into_iter()
        .filter_map(|r| match &r.kind {
            SessionEvent::AssistantMessage { visible_text, .. } if !visible_text.is_empty() => {
                Some(visible_text.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        reloaded_msgs_a,
        vec![repaired_a],
        "cold-reloaded WAL must contain repaired assistant message"
    );
    fs::remove_dir_all(&base_a).expect("cleanup a");

    // Part B: Multi-turn `/undo` immediately after an arbiter-repaired Turn 2 must rewind
    // cleanly to Turn 1 without exposing the superseded broken draft branch (live + cold reload).
    let base_b = isolated_temp_dir("arbiter-undo");
    let (repo_b, mut cfg_b) = make_cfg(
        &base_b,
        "arbiter-undo",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg_b.provider_preset = Some(ProviderPreset::Fireworks);
    cfg_b.set_service_tier(ServiceTier::Flex, false);
    fs::write(repo_b.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    let mut runner_b = FakeLlmAdapter::new(32);
    // Turn 1: clean answer.
    runner_b.push_script(FakeTurnScript::text("Turn 1 baseline ok."));
    // Turn 2: 2 failed reads -> broken draft -> arbiter repair.
    runner_b.push_script(FakeTurnScript::reasoning_with_tools(
        "Fail 1",
        None,
        vec![FakeToolCall {
            call_id: String::from("u1"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"missing_a.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    runner_b.push_script(FakeTurnScript::reasoning_with_tools(
        "Fail 2",
        None,
        vec![FakeToolCall {
            call_id: String::from("u2"),
            tool_name: String::from("read_batch"),
            args_json: String::from(
                r#"{"requests":[{"repo":"demo","rel_path":"missing_b.rs","start_line":1,"end_line":5}]}"#,
            ),
        }],
    ));
    runner_b.push_script(FakeTurnScript::text("Broken Turn 2 draft."));
    runner_b.push_script(FakeTurnScript::text("Turn 2 repaired ok."));

    let mut arb_fake_b = FakeLlmAdapter::new(32);
    arb_fake_b.push_script(FakeTurnScript::text(
        "[ARBITER_DIRECTIVE] Use demo:main.rs for Turn 2.",
    ));
    let mut pool_b = ProfilePoolRouter::single(Box::new(runner_b), FIREWORKS_DEFAULT_MODEL)
        .with_arbiter_lane(Box::new(arb_fake_b), FIREWORKS_GLM_ARBITER_MODEL);
    pool_b
        .set_active_profile(SystemProfileId::Arbiter)
        .expect("arbiter");

    let wal_path_b = base_b.join("undo.wal");
    let store_b = WalLedgerStore::open(&wal_path_b).expect("open wal b");
    let mut sess_b = PersistentSession::open_with_store(
        cfg_b.clone(),
        &pool_b.runner_router(),
        None,
        Box::new(store_b),
    )
    .expect("open sess b");
    sess_b.apply_profile_selection(SystemProfileId::Arbiter, FIREWORKS_DEFAULT_MODEL);
    let spent_b = AtomicU64::new(0);

    let (out1, _) =
        pool_b.run_user_turn_direct(&mut sess_b, "Turn 1 hello.", &spent_b, &tel, &mut sbx);
    assert_eq!(out1.error, None);
    let (out2, rec2) =
        pool_b.run_user_turn_direct(&mut sess_b, "Turn 2 fix.", &spent_b, &tel, &mut sbx);
    assert_eq!(out2.error, None);
    assert!(rec2.council_disagreement);
    assert_eq!(out2.final_visible, "Turn 2 repaired ok.");

    let undo_msg = sess_b.undo_last_turn().expect("undo repaired turn 2");
    assert!(undo_msg.contains("Rewound turn #2"), "got `{undo_msg}`");
    let live_after_undo: Vec<&str> = sess_b
        .core_state()
        .ledger
        .surface_branch()
        .into_iter()
        .filter_map(|r| match &r.kind {
            SessionEvent::AssistantMessage { visible_text, .. } if !visible_text.is_empty() => {
                Some(visible_text.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        live_after_undo,
        vec!["Turn 1 baseline ok."],
        "live branch after /undo must retain only Turn 1, never broken or repaired Turn 2"
    );
    drop(sess_b);

    let reload_store_b = WalLedgerStore::open(&wal_path_b).expect("reopen wal b");
    let mut reload_fake_b = FakeLlmAdapter::new(8);
    let reload_router_b = ModelRouter::from_backend(&mut reload_fake_b);
    let reloaded_b =
        PersistentSession::open_with_store(cfg_b, &reload_router_b, None, Box::new(reload_store_b))
            .expect("cold reload b");
    let reloaded_after_undo: Vec<&str> = reloaded_b
        .core_state()
        .ledger
        .surface_branch()
        .into_iter()
        .filter_map(|r| match &r.kind {
            SessionEvent::AssistantMessage { visible_text, .. } if !visible_text.is_empty() => {
                Some(visible_text.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        reloaded_after_undo,
        vec!["Turn 1 baseline ok."],
        "cold WAL reload after /undo must retain only Turn 1"
    );
    fs::remove_dir_all(&base_b).expect("cleanup b");
}
