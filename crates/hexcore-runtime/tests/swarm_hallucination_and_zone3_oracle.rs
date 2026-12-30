#![forbid(unsafe_code)]

//! Room-1 Frozen-Proof verifier oracles for inline tool-output spilling (`1,500` tokens),
//! Zone-1 synthesis tool preservation, specialist-lane session affinity isolation,
//! pre-edit `warrant_gate`, canonical `epistemic.rs` tool tracking, always-on `O(B)`
//! pre-seal warm-KV Zone-3 repair, volatile Zone-3 pre-grounding + `Realms` word-boundary
//! matching, and `EditPosture::NoBars` guard ordering.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hexcore_app::CustodyMode;
use hexcore_kernel::context::{
    CapabilityMask, ConvergencePolicy, DEFAULT_INLINE_TOOL_TOKEN_CAP, ModelDescriptor,
    ModelDialect, ProjectionConfig, ServingCustody, WeightFidelity,
};
use hexcore_kernel::ledger::SessionEvent;
use hexcore_ports::blackboard::FactBlackboardPort;
use hexcore_ports::compaction::{CompactionNode, CompactionRequest, SpanCompressionPort};
use hexcore_ports::containment::{EditPosture, GateDecision, PolicyGate, ResolvedArgs};
use hexcore_ports::model::{
    CanonicalJsonSchema, DecisionOutcome, DeliberativeStreamPort, DynCompressionPort,
    DynDecisionPort, DynDeliberativePort, ModelBackendPort, ModelPortError, ModelStreamDelta,
    ProjectedMessage, SamplingPolicy, StochasticModelPort, StochasticReceipt, StopReason,
    StratifiedPrompt, StructuredDecisionPort, ToolGrammarMode, ToolSpec,
};
use hexcore_ports::provider::{FIREWORKS_BASE_URL, ReasoningEffort};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::knowledge_tools::{
    RealmsCanonRecord, confined_realms_backend, search_local_realms,
};
use hexcore_runtime::pre_ground::run_local_pre_ground;
use hexcore_runtime::workspace_tools::{
    EngineeringPhase, ToolbeltProfile, build_workspace_policy_gate_session,
};
use hexcore_runtime::{
    ExtraToolHandler, ExtraToolOutput, ModelRouter, NeurosymbolicArm, PersistentSession,
    SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE, SUBSTRATE_CAP_STRUCTURED_DECISION,
    SessionConfig, SessionDriver, SubstrateBackendPool, SubstrateEndpointMetrics,
    detect_output_integrity_fault, lane_session_affinity_key, resolve_model_dialect,
};
use hexcore_sandbox::LinuxOsSandbox;
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);
impl ScratchDir {
    fn new(tag: &str) -> Self {
        let data_tmp = Path::new("/data/tmp");
        let base = if data_tmp.is_dir() {
            data_tmp.to_path_buf()
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!(
            "hx-swarm-z3-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if path.exists() {
            fs::remove_dir_all(&path).ok();
        }
        fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }
}
impl Drop for ScratchDir {
    fn drop(&mut self) {
        if self.0.exists() {
            fs::remove_dir_all(&self.0).ok();
        }
    }
}

struct ProbeBackend {
    inner: FakeLlmAdapter,
    prompts: Arc<Mutex<Vec<StratifiedPrompt>>>,
}
impl ProbeBackend {
    fn new(inner: FakeLlmAdapter, prompts: Arc<Mutex<Vec<StratifiedPrompt>>>) -> Self {
        Self { inner, prompts }
    }
}
impl StochasticModelPort for ProbeBackend {
    fn descriptor(&self) -> &ModelDescriptor {
        self.inner.descriptor()
    }
    fn model_fingerprint(&self) -> &str {
        self.inner.model_fingerprint()
    }
}
impl DeliberativeStreamPort for ProbeBackend {
    type Err = ModelPortError;
    type Stream = std::vec::IntoIter<Result<ModelStreamDelta, ModelPortError>>;
    fn stream_turn(
        &mut self,
        prompt: &StratifiedPrompt,
        tool_grammar: ToolGrammarMode<'_>,
        sampling: SamplingPolicy,
    ) -> Result<Self::Stream, Self::Err> {
        self.prompts
            .lock()
            .expect("lock prompts")
            .push(prompt.clone());
        let items: Vec<_> = self
            .inner
            .stream_turn(prompt, tool_grammar, sampling)?
            .collect();
        Ok(items.into_iter())
    }
}
impl StructuredDecisionPort for ProbeBackend {
    type Err = ModelPortError;
    fn decide(
        &mut self,
        prompt: &StratifiedPrompt,
        schema: &CanonicalJsonSchema,
        policy: SamplingPolicy,
    ) -> Result<StochasticReceipt<DecisionOutcome>, Self::Err> {
        self.prompts
            .lock()
            .expect("lock prompts")
            .push(prompt.clone());
        self.inner.decide(prompt, schema, policy)
    }
}
impl SpanCompressionPort for ProbeBackend {
    type Err = ModelPortError;
    fn compress_span(
        &mut self,
        req: CompactionRequest<'_>,
    ) -> Result<StochasticReceipt<CompactionNode>, Self::Err> {
        self.inner.compress_span(req)
    }
}
impl ModelBackendPort for ProbeBackend {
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
    fn switch_model(&mut self, id: &str) -> Result<(), ModelPortError> {
        self.inner.switch_model(id)
    }
    fn reasoning_effort(&self) -> ReasoningEffort {
        self.inner.reasoning_effort()
    }
    fn set_reasoning_effort(&mut self, e: ReasoningEffort) -> Result<(), ModelPortError> {
        self.inner.set_reasoning_effort(e)
    }
}

fn lane_adapter(model: &str) -> FakeLlmAdapter {
    FakeLlmAdapter::new(256).with_descriptor(ModelDescriptor {
        custody: ServingCustody::ManagedOpenWeights,
        fidelity: WeightFidelity::CompressedOrDistilled,
        capabilities: CapabilityMask::ALL_LANGUAGE,
        supports_logit_tool_subset: false,
        dialect: resolve_model_dialect(FIREWORKS_BASE_URL, model),
    })
}

fn single_repo(alias: &str, dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut repos = BTreeMap::new();
    repos.insert(
        String::from(alias),
        fs::canonicalize(dir).expect("canon repo"),
    );
    repos
}

fn tool_call(id: &str, name: &str, args: impl Into<String>) -> FakeToolCall {
    FakeToolCall {
        call_id: String::from(id),
        tool_name: String::from(name),
        args_json: args.into(),
    }
}

fn make_canon_record(id: &str, subject: &str, object: &str, now_s: u64) -> RealmsCanonRecord {
    RealmsCanonRecord {
        id: String::from(id),
        subject: String::from(subject),
        predicate: String::from("summary"),
        object: String::from(object),
        tier: String::from("PrimaryAuthority"),
        source_url: String::from("https://doc.rust-lang.org/reference"),
        verbatim_quote: String::from(object),
        doc_sha256_hex: "ab".repeat(32),
        byte_offset: 0,
        byte_len: object.len() as u32,
        observed_at: now_s,
        valid_from: now_s,
    }
}

#[test]
fn inline_tool_token_cap_1500_spills_oversized_tool_with_head_tail_digest_preview() {
    assert_eq!(DEFAULT_INLINE_TOOL_TOKEN_CAP, 1_500);
    assert_eq!(ProjectionConfig::default().inline_tool_token_cap, 1_500);

    let tmp = ScratchDir::new("spill-cap");
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    let pad = "x".repeat(56);
    let mut body = String::from("// HEAD_ANCHOR_LINE_001\n");
    for idx in 2..120 {
        if idx == 60 {
            body.push_str(
                "// MIDDLE_BULK_BLOCK_060_PAYLOAD_MARKER_MUST_SPILL_OUT_OF_INLINE_ZONE2\n",
            );
        } else {
            body.push_str(&format!("pub const LINE_PAD_{idx:03}: &str = \"{pad}\";\n"));
        }
    }
    body.push_str("// TAIL_ANCHOR_LINE_120\n");
    assert!(body.len() > 8_500, "fixture must exceed 1,500 tokens");
    fs::write(tmp.0.join("src/oversized.rs"), &body).expect("write oversized");

    let mut fake = FakeLlmAdapter::new(256);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "read oversized file",
        None,
        vec![tool_call(
            "c1",
            "read_file",
            r#"{"rel_path":"src/oversized.rs"}"#,
        )],
    ));
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "page spilled middle slice",
        None,
        vec![tool_call(
            "c2",
            "arena_slice",
            r#"{"handle":1,"start_line":1,"end_line":160,"regex":"MIDDLE_BULK_BLOCK_060"}"#,
        )],
    ));
    fake.push_script(FakeTurnScript::text("Verified spilled slice."));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut probe = ProbeBackend::new(fake, Arc::clone(&seen));
    let mut cfg = SessionConfig::new(
        "spill-1500",
        "test",
        "inspect oversized.rs",
        "fake",
        "llm-fake",
        4,
        256,
        single_repo("app", &tmp.0),
        false,
        true,
    );
    cfg.toolbelt_profile = ToolbeltProfile::full();
    let spent = AtomicU64::new(0);
    let mut router = ModelRouter::from_backend(&mut probe);
    let outcome = SessionDriver::run(&mut router, &cfg, &spent, &NoopTelemetryPort, None, None);
    assert!(
        outcome.error.is_none(),
        "session error: {:?}",
        outcome.error
    );

    let prompts = seen.lock().expect("lock prompts");
    let step2_tool_msg = prompts[1]
        .structured
        .as_ref()
        .and_then(|s| {
            s.messages.iter().find_map(|m| match m {
                ProjectedMessage::Tool { content, .. } => Some(content.as_str()),
                _ => None,
            })
        })
        .expect("step 2 tool message");
    assert!(
        step2_tool_msg.len() <= 5_000,
        "inline tool projection exceeded 1,500-token cap ({} bytes): {step2_tool_msg}",
        step2_tool_msg.len()
    );
    assert!(
        step2_tool_msg.contains("HEAD_ANCHOR_LINE_001"),
        "missing head preview: {step2_tool_msg}"
    );
    assert!(
        step2_tool_msg.contains("TAIL_ANCHOR_LINE_120"),
        "missing tail preview: {step2_tool_msg}"
    );
    assert!(
        !step2_tool_msg.contains("MIDDLE_BULK_BLOCK_060"),
        "middle bulk must spill instead of staying inline"
    );

    let slice_trace = &outcome.trajectory[1].tool_executions[0];
    assert!(
        slice_trace.ok,
        "arena_slice must read spilled handle 1 from SessionSpillStore: {}",
        slice_trace.result_json
    );
    assert!(slice_trace.result_json.contains("MIDDLE_BULK_BLOCK_060"));
}

#[test]
fn terminal_synthesis_turn_keeps_zone1_tools_attached() {
    let tmp = ScratchDir::new("keep-tools");
    fs::write(tmp.0.join("lib.rs"), "pub fn item() -> u32 { 1 }\n").expect("write lib.rs");

    let dialect = ModelDialect {
        convergence_policy: ConvergencePolicy::TwoStageEscalation,
        honors_tool_choice_none: false,
        tool_choice_mutates_prefix: true,
        supports_toolless_synthesis_turn: true,
        ..ModelDialect::generic()
    };

    let mut fake = FakeLlmAdapter::new(128);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "read lib.rs",
        None,
        vec![tool_call("c1", "read_file", r#"{"rel_path":"lib.rs"}"#)],
    ));
    fake.push_script(FakeTurnScript::text(
        "Verified `app:lib.rs` defines `item`.",
    ));

    let mut cfg = SessionConfig::new(
        "synth-tools",
        "test",
        "summarize lib.rs",
        "fake",
        "llm-fake",
        2,
        256,
        single_repo("app", &tmp.0),
        false,
        true,
    );
    cfg.dialect = dialect;
    let spent = AtomicU64::new(0);
    let mut router = ModelRouter::new(&mut fake);
    let outcome = SessionDriver::run(&mut router, &cfg, &spent, &NoopTelemetryPort, None, None);
    assert!(
        outcome.error.is_none(),
        "unexpected error: {:?}",
        outcome.error
    );
    let terminal_tools = fake.last_zone1_tools_count().expect("recorded tools count");
    assert!(
        terminal_tools > 0,
        "terminal synthesis step detached Zone-1 tools (got 0)"
    );
}

#[test]
fn distinct_substrate_endpoints_emit_distinct_session_affinity_keys_for_same_run_id() {
    let k_a = lane_session_affinity_key("run-77", "ep-alpha");
    let k_b = lane_session_affinity_key("run-77", "ep-beta");
    let k_c = lane_session_affinity_key("run-77", "ep-gamma");
    assert_ne!(k_a, k_b);
    assert_ne!(k_a, k_c);
    assert_ne!(k_b, k_c);

    let tmp = ScratchDir::new("affinity");
    fs::write(tmp.0.join("lib.rs"), "pub fn ping() {}\n").expect("write");
    let model_a = "accounts/fireworks/models/deepseek-v4p1-flash-1214";
    let model_b = "accounts/fireworks/models/glm-5p3-flash";

    let mut a_fake = lane_adapter(model_a);
    a_fake.push_script(FakeTurnScript::text("Inspected the requested module."));
    let mut b_fake = lane_adapter(model_b);
    b_fake.push_script(FakeTurnScript::text("Hello from endpoint B."));

    let a_seen = Arc::new(Mutex::new(Vec::new()));
    let b_seen = Arc::new(Mutex::new(Vec::new()));
    let mut pool = SubstrateBackendPool::new(CustodyMode::EgressPermitted)
        .with_endpoint(
            "ep-a",
            model_a,
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 200,
                cost_nusd: 500,
                is_local: false,
            },
            Box::new(ProbeBackend::new(a_fake, Arc::clone(&a_seen))),
        )
        .with_endpoint(
            "ep-b",
            model_b,
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 100,
                cost_nusd: 100,
                is_local: false,
            },
            Box::new(ProbeBackend::new(b_fake, Arc::clone(&b_seen))),
        );

    let mut cfg = SessionConfig::new(
        "aff",
        "test",
        "hello",
        "fireworks",
        model_b,
        3,
        256,
        single_repo("app", &tmp.0),
        false,
        false,
    );
    cfg.run_id = String::from("run-shared-77");
    let mut session = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg, &rr, None).expect("open session")
    };
    let spent = AtomicU64::new(0);
    let mut sandbox = LinuxOsSandbox::default();
    let (out1, _) =
        pool.run_user_turn_direct(&mut session, "hi", &spent, &NoopTelemetryPort, &mut sandbox);
    assert!(out1.error.is_none(), "turn 1 err: {:?}", out1.error);
    pool.pin_endpoint(Some("ep-a")).expect("pin ep-a");
    let (out2, _) = pool.run_user_turn_direct(
        &mut session,
        "inspect lib.rs",
        &spent,
        &NoopTelemetryPort,
        &mut sandbox,
    );
    assert!(out2.error.is_none(), "turn 2 err: {:?}", out2.error);

    let b_key = b_seen.lock().expect("b")[0].session_affinity_key.clone();
    let a_key = a_seen.lock().expect("a")[0].session_affinity_key.clone();
    assert!(
        b_key.is_some() && a_key.is_some(),
        "expected model-isolated affinity keys: b={b_key:?}, a={a_key:?}"
    );
    assert_ne!(
        b_key, a_key,
        "distinct models collided on identical session_affinity_key"
    );
}

#[test]
fn pre_edit_warrant_gate_blocks_unread_edit_file_before_disk_mutation() {
    let tmp = ScratchDir::new("warrant-edit");
    let target = tmp.0.join("unread.rs");
    fs::write(&target, "pub fn val() -> u32 { 10 }\n").expect("seed unread.rs");

    let mut fake = FakeLlmAdapter::new(128);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "blind edit on unread file",
        None,
        vec![tool_call(
            "e_blind",
            "edit_file",
            r#"{"rel_path":"unread.rs","hunks":[{"search":"pub fn val() -> u32 { 10 }","replace":"pub fn val() -> u32 { 99 }"}]}"#,
        )],
    ));
    fake.push_script(FakeTurnScript::text("Blocked unread edit."));
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "read first then edit",
        None,
        vec![
            tool_call("r_first", "read_file", r#"{"rel_path":"unread.rs"}"#),
            tool_call(
                "e_ok",
                "edit_file",
                r#"{"rel_path":"unread.rs","hunks":[{"search":"pub fn val() -> u32 { 10 }","replace":"pub fn val() -> u32 { 99 }"}]}"#,
            ),
        ],
    ));
    fake.push_script(FakeTurnScript::text("Updated `app:unread.rs` `val`."));

    let mut cfg = SessionConfig::new(
        "warrant-gate",
        "test",
        "update val",
        "fake",
        "llm-fake",
        4,
        256,
        single_repo("app", &tmp.0),
        true,
        true,
    );
    cfg.edit_posture = Some(EditPosture::AutoWorkspace);
    let spent = AtomicU64::new(0);
    let mut sandbox = LinuxOsSandbox::default();
    let mut router = ModelRouter::new(&mut fake);
    let mut session = PersistentSession::open(cfg, &router, None).expect("open");

    let out1 = session.run_user_turn(
        "blind edit",
        &mut router,
        &spent,
        &NoopTelemetryPort,
        None,
        None,
        &mut sandbox,
    );
    assert!(out1.error.is_none(), "turn 1 err: {:?}", out1.error);
    let blind_trace = &out1.trajectory[0].tool_executions[0];
    assert!(
        !blind_trace.ok,
        "unread edit_file must be rejected/gated: {}",
        blind_trace.result_json
    );
    assert_eq!(
        fs::read_to_string(&target).expect("read after blocked edit"),
        "pub fn val() -> u32 { 10 }\n",
        "unread edit_file modified disk despite lacking read warrant"
    );

    let out2 = session.run_user_turn(
        "read then edit",
        &mut router,
        &spent,
        &NoopTelemetryPort,
        None,
        None,
        &mut sandbox,
    );
    assert!(out2.error.is_none(), "turn 2 err: {:?}", out2.error);
    assert!(out2.trajectory[0].tool_executions[1].ok);
    assert_eq!(
        fs::read_to_string(&target).expect("read after warranted edit"),
        "pub fn val() -> u32 { 99 }\n"
    );
}

struct EpistemicStubHandler;
impl ExtraToolHandler for EpistemicStubHandler {
    fn tool_specs(&self) -> Vec<ToolSpec> {
        Vec::new()
    }
    fn execute(&mut self, tool_name: &str, _args_json: &str) -> Option<ExtraToolOutput> {
        match tool_name {
            "cargo_verify" => Some(ExtraToolOutput {
                result_json: String::from(
                    r#"{"ok":true,"error_count":1,"warning_count":0,"diagnostics":["src/canon.rs:1:1: error[E0425]: missing"],"execution_receipt":{"cmd":"cargo check","exit_code":101,"stdout_sha256":"aa11","trace_id":11,"confined":true}}"#,
                ),
                ok: true,
                schema_error: false,
            }),
            "shell_exec" => Some(ExtraToolOutput {
                result_json: String::from(
                    r#"{"ok":true,"repo":"app","execution_receipt":{"cmd":"false","exit_code":1,"stdout_sha256":"bb22","duration_ms":1,"trace_id":12,"confined":true,"writable":false,"cwd_rel":"."},"output":"failed"}"#,
                ),
                ok: true,
                schema_error: false,
            }),
            "web_verify_fact" => Some(ExtraToolOutput {
                result_json: String::from(
                    r#"{"ok":true,"warranted_facts":[{"subject":"Rust_1_100","predicate":"release_state","object":"stable"}]}"#,
                ),
                ok: true,
                schema_error: false,
            }),
            _ => None,
        }
    }
}

#[test]
fn epistemic_tracks_canonical_read_edit_write_nonzero_receipt_and_query_web_verify() {
    let tmp = ScratchDir::new("epistemic-canon");
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir");
    fs::write(
        tmp.0.join("src/canon.rs"),
        "pub fn old_sym() -> u32 { 1 }\n",
    )
    .expect("seed");

    let mut fake = FakeLlmAdapter::new(256);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "exercise canonical epistemic tool hooks",
        None,
        vec![
            tool_call("t1", "read_file", r#"{"rel_path":"src/canon.rs"}"#),
            tool_call("t2", "read_file", r#"{"rel_path":"src/canon.rs"}"#),
            tool_call(
                "t3",
                "edit_file",
                r#"{"rel_path":"src/canon.rs","hunks":[{"search":"pub fn old_sym() -> u32 { 1 }","replace":"pub fn edited_sym() -> u32 { 1 }"}]}"#,
            ),
            tool_call("t4", "read_file", r#"{"rel_path":"src/canon.rs"}"#),
            tool_call(
                "t5",
                "write_file",
                r#"{"rel_path":"src/canon.rs","content":"pub fn written_sym() -> u32 { 3 }\n"}"#,
            ),
            tool_call("t6", "read_file", r#"{"rel_path":"src/canon.rs"}"#),
            tool_call("t7", "cargo_verify", r#"{"mode":"check"}"#),
            tool_call("t8", "shell_exec", r#"{"cmd":"echo probe"}"#),
            tool_call("t9", "web_verify_fact", r#"{"query":"Rust 1.100 release"}"#),
        ],
    ));
    fake.push_script(FakeTurnScript::text(
        "Epistemic tracking complete for `app:src/canon.rs` `written_sym`.",
    ));

    let mut cfg = SessionConfig::new(
        "epi-canon",
        "test",
        "verify epistemic tracking",
        "fake",
        "llm-fake",
        3,
        256,
        single_repo("app", &tmp.0),
        true,
        true,
    );
    cfg.edit_posture = Some(EditPosture::AutoWorkspace);
    cfg.allow_net = true;
    cfg.toolbelt_profile = ToolbeltProfile::full();
    cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;

    let spent = AtomicU64::new(0);
    let mut sandbox = LinuxOsSandbox::default();
    let mut stub = EpistemicStubHandler;
    let mut router = ModelRouter::new(&mut fake);
    let mut session = PersistentSession::open(cfg, &router, Some(&stub)).expect("open");
    let out = session.run_user_turn(
        "run canonical tool sequence",
        &mut router,
        &spent,
        &NoopTelemetryPort,
        Some(&mut stub),
        None,
        &mut sandbox,
    );
    assert!(out.error.is_none(), "turn err: {:?}", out.error);

    let execs = &out.trajectory[0].tool_executions;
    assert!(
        execs[1].result_json.contains("\"dedup_unchanged\":true"),
        "unchanged read_file re-read must return compact dedup stub: {}",
        execs[1].result_json
    );
    assert!(
        execs[2].result_json.contains("[INVALIDATED]"),
        "edit_file must invalidate cached read digest: {}",
        execs[2].result_json
    );
    assert!(
        !execs[3].result_json.contains("\"dedup_unchanged\":true")
            && execs[3].result_json.contains("edited_sym"),
        "post-edit read_file must return fresh content: {}",
        execs[3].result_json
    );
    assert!(
        execs[4].result_json.contains("[INVALIDATED]"),
        "write_file must invalidate cached read digest: {}",
        execs[4].result_json
    );
    assert!(
        !execs[5].result_json.contains("\"dedup_unchanged\":true")
            && execs[5].result_json.contains("written_sym"),
        "post-write read_file must return fresh content: {}",
        execs[5].result_json
    );
    assert!(
        execs[6].result_json.contains("[CONTRADICTS]"),
        "cargo_verify with ok:true and non-zero exit_code must emit [CONTRADICTS]: {}",
        execs[6].result_json
    );
    assert!(
        execs[7].result_json.contains("[CONTRADICTS]"),
        "shell_exec with ok:true and non-zero exit_code must emit [CONTRADICTS]: {}",
        execs[7].result_json
    );

    let bb_slice = session.blackboard().project_zone3_slice(4_096);
    assert!(
        bb_slice.contains(" contradicts "),
        "blackboard must record Contradicts edge for non-zero exit receipt: {bb_slice}"
    );
    assert!(
        !bb_slice.contains("exit_code=101") || !bb_slice.contains(" supports cmd=cargo check"),
        "non-zero exit_code receipt must never be recorded as supporting fact: {bb_slice}"
    );
    assert!(
        bb_slice.contains("Rust_1_100") && bb_slice.contains("release_state=stable"),
        "query-only web_verify_fact (empty paths) must populate blackboard: {bb_slice}"
    );
}

struct NullExitReceiptStub;
impl ExtraToolHandler for NullExitReceiptStub {
    fn tool_specs(&self) -> Vec<ToolSpec> {
        Vec::new()
    }
    fn execute(&mut self, tool_name: &str, _args_json: &str) -> Option<ExtraToolOutput> {
        if tool_name == "shell_exec" {
            return Some(ExtraToolOutput {
                result_json: String::from(
                    r#"{"ok":true,"execution_receipt":{"trace_id":77,"cmd":"cargo test","exit_code":null,"stdout_sha256":"deadbeef"}}"#,
                ),
                ok: true,
                schema_error: false,
            });
        }
        None
    }
}

#[test]
fn missing_or_null_execution_receipt_exit_code_records_contradicts_not_supports() {
    let tmp = ScratchDir::new("null-exit-receipt");
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir");
    fs::write(tmp.0.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").expect("seed");

    let mut fake = FakeLlmAdapter::new(128);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "run shell_exec with null exit_code",
        None,
        vec![tool_call("t1", "shell_exec", r#"{"cmd":"cargo test"}"#)],
    ));
    fake.push_script(FakeTurnScript::text("Done."));

    let mut cfg = SessionConfig::new(
        "null-exit",
        "test",
        "verify missing exit code fails closed",
        "fake",
        "llm-fake",
        3,
        128,
        single_repo("app", &tmp.0),
        false,
        true,
    );
    cfg.edit_posture = Some(EditPosture::AutoWorkspace);
    cfg.toolbelt_profile = ToolbeltProfile::full();
    cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;

    let spent = AtomicU64::new(0);
    let mut sandbox = LinuxOsSandbox::default();
    let mut stub = NullExitReceiptStub;
    let mut router = ModelRouter::new(&mut fake);
    let mut session = PersistentSession::open(cfg, &router, Some(&stub)).expect("open");
    let out = session.run_user_turn(
        "run receipt probe",
        &mut router,
        &spent,
        &NoopTelemetryPort,
        Some(&mut stub),
        None,
        &mut sandbox,
    );
    assert!(out.error.is_none(), "turn err: {:?}", out.error);
    let res = &out.trajectory[0].tool_executions[0].result_json;
    assert!(
        res.contains("[CONTRADICTS]"),
        "null execution_receipt exit_code must emit [CONTRADICTS]: {res}"
    );
    let bb_slice = session.blackboard_snapshot_bounded(4_096);
    assert!(
        bb_slice.contains(" contradicts ") && !bb_slice.contains("supports cmd=cargo test"),
        "null exit_code must record Contradicts (never Supports) on blackboard: {bb_slice}"
    );
}

#[test]
fn always_on_pre_seal_check_bounds_warm_kv_zone3_repair_to_one_step() {
    let combined = (NeurosymbolicArm::RELATIONAL_BLACKBOARD | NeurosymbolicArm::CEGIS_ORACLE)
        .union(NeurosymbolicArm::RELATIONAL_BLACKBOARD);
    assert!(combined.contains(NeurosymbolicArm::CEGIS_ORACLE));
    assert!(
        !include_str!("../../hexcore-cli/src/main.rs")
            .contains("cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;"),
        "apply_interactive_extras must preserve CEGIS_ORACLE rather than overwriting neurosymbolic_arm"
    );

    assert!(
        detect_output_integrity_fault(
            "Leak <tool_call>{\"name\":\"read_file\"}</tool_call>",
            &StopReason::EndTurn,
            false,
        )
        .is_some()
    );
    assert!(
        detect_output_integrity_fault(
            "Diagram:\n```visual\n{\"not_a_valid_graph_ir\":true}\n```",
            &StopReason::EndTurn,
            false,
        )
        .is_some(),
        "malformed fenced ```visual block must be flagged by pre-seal output integrity check"
    );

    let tmp = ScratchDir::new("pre-seal");
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn real_verified_anchor() -> u32 { 7 }\n",
    )
    .expect("seed");

    // 1. Always-on pre-seal repair without GROUNDED_TRANSDUCER repairs in 1 warm-KV step.
    let mut fake_ok = FakeLlmAdapter::new(128);
    fake_ok.push_script(FakeTurnScript::reasoning_with_tools(
        "read src/lib.rs",
        None,
        vec![tool_call("r1", "read_file", r#"{"rel_path":"src/lib.rs"}"#)],
    ));
    fake_ok.push_script(FakeTurnScript::text(
        "Found in `app:src/ghost_missing.rs` via `invented_symbol_xyz` <tool_call>{}</tool_call>",
    ));
    fake_ok.push_script(FakeTurnScript::text(
        "Verified in `app:src/lib.rs` via `real_verified_anchor`.",
    ));

    let mut cfg = SessionConfig::new(
        "pre-seal-ok",
        "test",
        "explain src/lib.rs",
        "fake",
        "llm-fake",
        5,
        256,
        single_repo("app", &tmp.0),
        false,
        true,
    );
    cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
    assert!(
        !cfg.neurosymbolic_arm
            .contains(NeurosymbolicArm::GROUNDED_TRANSDUCER)
    );

    let spent = AtomicU64::new(0);
    let mut router_ok = ModelRouter::new(&mut fake_ok);
    let out_ok = SessionDriver::run(&mut router_ok, &cfg, &spent, &NoopTelemetryPort, None, None);
    assert!(out_ok.error.is_none(), "repair err: {:?}", out_ok.error);
    assert_eq!(
        fake_ok.stats().calls_total,
        3,
        "expected 1 tool turn + 1 faulty draft + 1 pre-seal repair call"
    );
    assert_eq!(fake_ok.stats().cache_mutation_failures, 0);
    assert!(
        fake_ok.stats().cache_hit_calls >= 2,
        "pre-seal repair must preserve warm Zone 1/2 KV prefix"
    );
    assert!(!out_ok.final_visible.contains("<tool_call>"));
    assert!(out_ok.final_visible.contains("real_verified_anchor"));

    // 2. Stubborn ungrounded/XML-leaking draft triggers AT MOST 1 repair even when max_turns == 5.
    let mut fake_cap = FakeLlmAdapter::new(128);
    fake_cap.push_script(FakeTurnScript::reasoning_with_tools(
        "read src/lib.rs",
        None,
        vec![tool_call("r1", "read_file", r#"{"rel_path":"src/lib.rs"}"#)],
    ));
    fake_cap.push_script(FakeTurnScript::text(
        "Bad draft 1 <tool_call>{}</tool_call>",
    ));
    fake_cap.push_script(FakeTurnScript::text(
        "Bad draft 2 <tool_call>{}</tool_call>",
    ));
    fake_cap.push_script(FakeTurnScript::text("Unreachable draft 3"));

    let mut router_cap = ModelRouter::new(&mut fake_cap);
    let _out_cap = SessionDriver::run(
        &mut router_cap,
        &cfg,
        &spent,
        &NoopTelemetryPort,
        None,
        None,
    );
    assert_eq!(
        fake_cap.stats().calls_total,
        3,
        "pre-seal check must cap repairs at <= 1 (never loop a 2nd repair)"
    );
    assert_eq!(fake_cap.remaining_scripts(), 1);
}

#[test]
fn zone3_volatile_pregrounding_generic_canon_filter_and_realms_word_boundaries() {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();

    // 7c. RealmsCanonRecord::matches_query must enforce word boundaries ("rust" != "trust"/"frustrate").
    let wb_dir = ScratchDir::new("realms-wb");
    fs::create_dir_all(wb_dir.0.join(".hexcore")).expect("mkdir .hexcore");
    let rec_false = make_canon_record(
        "c_trust",
        "Zero trust policy",
        "Zero trust controls frustrate lateral attackers.",
        now_s,
    );
    let rec_true = make_canon_record(
        "c_rust",
        "Rust ownership",
        "Rust enforces affine ownership without garbage collection.",
        now_s,
    );
    fs::write(
        wb_dir.0.join(".hexcore/realms_canon.jsonl"),
        format!(
            "{}\n{}\n",
            rec_false.to_json_line(),
            rec_true.to_json_line()
        ),
    )
    .expect("write wb canon");
    let wb_hits = search_local_realms(&confined_realms_backend(&wb_dir.0), "rust", None, None);
    assert_eq!(
        wb_hits.len(),
        1,
        "word-boundary search for `rust` must not match `trust` or `frustrate`: {wb_hits:?}"
    );
    assert_eq!(wb_hits[0].id, "c_rust");
    assert!(
        search_local_realms(
            &confined_realms_backend(&wb_dir.0),
            "rust policy",
            None,
            None
        )
        .is_empty(),
        "token overlap must not match `rust` inside `Zero trust policy`"
    );

    // 7b. GENERIC_DESC_TOKENS local canon filter rejects generic-only unrelated matches.
    let gen_dir = ScratchDir::new("canon-generic");
    fs::create_dir_all(gen_dir.0.join(".hexcore")).expect("mkdir .hexcore");
    let generic_java = make_canon_record(
        "c_java",
        "Java 21",
        "Java is a general programming language system model release for enterprise software.",
        now_s,
    );
    fs::write(
        gen_dir.0.join(".hexcore/realms_canon.jsonl"),
        format!("{}\n", generic_java.to_json_line()),
    )
    .expect("write generic canon");
    let gen_repos = single_repo("demo", &gen_dir.0);
    let generic_hit = run_local_pre_ground(
        &gen_repos,
        "Explain the Mojo programming language system model release",
    );
    assert!(
        generic_hit.is_none(),
        "local canon matching only GENERIC_DESC_TOKENS without `mojo` must be rejected: {generic_hit:?}"
    );

    // 7a. [PRE_GROUNDED_LOCAL_CANON], [PRE_GROUNDED_EVIDENCE], and [SUGGESTED_WEB_QUERIES]
    //     stay in volatile Zone 3 rather than polluting persisted Zone-2 UserMessage / UDS titles.
    for allow_net in [false, true] {
        let z3_dir = ScratchDir::new(if allow_net { "z3-net" } else { "z3-off" });
        fs::create_dir_all(z3_dir.0.join(".hexcore")).expect("mkdir .hexcore");
        let canon = make_canon_record(
            "c_strat",
            "HexCore Stratified Cache",
            "HexCore stratified volatile cache routing keeps Zone 2 user messages clean.",
            now_s,
        );
        fs::write(
            z3_dir.0.join(".hexcore/realms_canon.jsonl"),
            format!("{}\n", canon.to_json_line()),
        )
        .expect("write strat canon");

        let primary_model = "accounts/fireworks/models/deepseek-v4p1-flash-1214";
        let decision_model = "accounts/fireworks/models/glm-5p3-flash";
        let mut r_fake = lane_adapter(primary_model);
        r_fake.push_script(FakeTurnScript::text("Answered from Zone-3 pre-grounding."));
        let mut d_fake = lane_adapter(decision_model);
        d_fake.push_script(FakeTurnScript::text(
            r#"{"intent":"inspect","target_files":[],"target_symbols":[],"questions":["cache"],"needs_clarification":false,"web_queries":["HexCore Stratified Cache"]}"#,
        ));

        let r_seen = Arc::new(Mutex::new(Vec::new()));
        let mut pool = SubstrateBackendPool::new(CustodyMode::EgressPermitted)
            .with_endpoint(
                "ep-delib",
                primary_model,
                SubstrateEndpointMetrics {
                    capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                    wealth_q16: 65_536,
                    loop_shift_q16: 0,
                    latency_us: 0,
                    cost_nusd: 0,
                    is_local: false,
                },
                Box::new(ProbeBackend::new(r_fake, Arc::clone(&r_seen))),
            )
            .with_endpoint(
                "ep-decision",
                decision_model,
                SubstrateEndpointMetrics {
                    capability_bits: SUBSTRATE_CAP_STRUCTURED_DECISION | SUBSTRATE_CAP_COMPRESSOR,
                    wealth_q16: 65_536,
                    loop_shift_q16: 0,
                    latency_us: 0,
                    cost_nusd: 0,
                    is_local: false,
                },
                Box::new(ProbeBackend::new(d_fake, Arc::new(Mutex::new(Vec::new())))),
            );

        let raw_prompt = "Explain HexCore::StratifiedCache volatile cache routing";
        let mut cfg = SessionConfig::new(
            "z3-pre",
            "test",
            raw_prompt,
            "fireworks",
            primary_model,
            2,
            256,
            single_repo("app", &z3_dir.0),
            false,
            false,
        );
        cfg.allow_net = allow_net;
        let mut session = {
            let rr = pool.primary_router().expect("primary router");
            PersistentSession::open(cfg, &rr, None).expect("open")
        };
        let spent = AtomicU64::new(0);
        let mut sandbox = LinuxOsSandbox::default();
        let (out, _) = pool.run_user_turn_direct(
            &mut session,
            raw_prompt,
            &spent,
            &NoopTelemetryPort,
            &mut sandbox,
        );
        assert!(out.error.is_none(), "turn err: {:?}", out.error);

        let user_msgs: Vec<&str> = session
            .core_state()
            .ledger
            .surface_branch()
            .into_iter()
            .filter_map(|rec| match &rec.kind {
                SessionEvent::UserMessage { content } => Some(content.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            user_msgs,
            vec![raw_prompt],
            "persisted Zone-2 UserMessage / UDS title polluted with volatile pre-grounding (allow_net={allow_net})"
        );

        let wire_p0 = &r_seen.lock().expect("r_seen")[0];
        let mut wire_view = String::from_utf8_lossy(&wire_p0.zone3_volatile_tail).into_owned();
        if let Some(st) = &wire_p0.structured {
            for m in &st.messages {
                if let ProjectedMessage::User(t) | ProjectedMessage::System(t) = m {
                    wire_view.push('\n');
                    wire_view.push_str(t);
                }
            }
        }
        assert!(
            wire_view.contains("[PRE_GROUNDED_LOCAL_CANON]"),
            "live Zone-3 prompt must still deliver [PRE_GROUNDED_LOCAL_CANON]: {wire_view}"
        );
        let expected_web_tag = if allow_net {
            "[PRE_GROUNDED_EVIDENCE]"
        } else {
            "[SUGGESTED_WEB_QUERIES]"
        };
        assert!(
            wire_view.contains(expected_web_tag),
            "live Zone-3 prompt must still deliver {expected_web_tag}: {wire_view}"
        );
    }
}

fn eval_nobars_gate(gate: &mut PolicyGate, tool: &str, args: &str) -> GateDecision {
    gate.evaluate(ResolvedArgs {
        tool_name: String::from(tool),
        call_id: String::from("nb_call"),
        canonical_json: String::from(args),
    })
}

#[test]
fn nobars_preserves_outside_host_fs_while_enforcing_json_vcs_phase_pr_ssrf_and_no_hardcoded_ssh() {
    let personal_ssh = ["", "home", "kmosoti", ".ssh"].join("/");
    assert!(
        !include_str!("../src/workspace_tools.rs").contains(&personal_ssh),
        "workspace_tools.rs must not contain hardcoded personal operator path"
    );

    let tmp = ScratchDir::new("nobars-guards");
    let repo_dir = tmp.0.join("repo");
    let host_dir = tmp.0.join("outside_host");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&host_dir).expect("mkdir host");
    let repos = single_repo("app", &repo_dir);

    let make_gate = |phase: EngineeringPhase| {
        build_workspace_policy_gate_session(
            &repos,
            true,
            false,
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            None,
            None,
            None,
            Some(EditPosture::NoBars),
            Some(phase),
        )
    };

    let mut open_gate = make_gate(EngineeringPhase::Open);
    let host_file = host_dir.join("note.txt");
    let host_str = host_file.to_string_lossy().into_owned();

    // 8a. Preserve outside-repo absolute host path access for write_file / edit_file / read_file.
    for (tool, json) in [
        (
            "write_file",
            format!(r#"{{"rel_path":"{host_str}","content":"a\nold\n"}}"#),
        ),
        (
            "edit_file",
            format!(r#"{{"rel_path":"{host_str}","hunks":[{{"search":"old","replace":"new"}}]}}"#),
        ),
        ("read_file", format!(r#"{{"rel_path":"{host_str}"}}"#)),
    ] {
        assert!(
            matches!(
                eval_nobars_gate(&mut open_gate, tool, &json),
                GateDecision::Cleared { .. }
            ),
            "NoBars must clear outside-repo absolute host `{tool}` on `{host_str}`"
        );
    }

    // Verify end-to-end absolute host write -> edit -> read under NoBars (compatible with edit_posture_nobars.rs).
    let mut fake = FakeLlmAdapter::new(128);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "outside host write/edit/read",
        None,
        vec![
            tool_call(
                "w1",
                "write_file",
                format!(r#"{{"rel_path":"{host_str}","content":"line1\nold_v\n"}}"#),
            ),
            tool_call(
                "e1",
                "edit_file",
                format!(
                    r#"{{"rel_path":"{host_str}","hunks":[{{"search":"old_v","replace":"new_v"}}]}}"#
                ),
            ),
            tool_call(
                "r1",
                "read_file",
                format!(r#"{{"rel_path":"{host_str}"}}"#),
            ),
        ],
    ));
    fake.push_script(FakeTurnScript::text("Host file updated."));
    let mut nb_cfg = SessionConfig::new(
        "nb-host",
        "test",
        "host access",
        "fake",
        "llm-fake",
        3,
        256,
        repos.clone(),
        true,
        true,
    );
    nb_cfg.edit_posture = Some(EditPosture::NoBars);
    let spent = AtomicU64::new(0);
    let mut router = ModelRouter::new(&mut fake);
    let nb_out = SessionDriver::run(&mut router, &nb_cfg, &spent, &NoopTelemetryPort, None, None);
    assert!(
        nb_out.error.is_none(),
        "nobars host err: {:?}",
        nb_out.error
    );
    assert!(
        nb_out.trajectory[0].tool_executions.iter().all(|t| t.ok),
        "all outside-repo write_file/edit_file/read_file calls must succeed under NoBars"
    );
    assert_eq!(
        fs::read_to_string(&host_file).expect("read host_file"),
        "line1\nnew_v\n"
    );

    // 8b. Malformed JSON, .git/.jj metadata edits, invalid gh_pr_create branch, and non-HTTPS/SSRF URLs denied under NoBars.
    for (label, tool, bad_args) in [
        ("malformed_json", "edit_file", "{unterminated_json"),
        (
            "git_metadata",
            "write_file",
            r#"{"rel_path":".git/config","content":"x"}"#,
        ),
        (
            "jj_metadata",
            "edit_file",
            r#"{"rel_path":".jj/repo/store","hunks":[]}"#,
        ),
        (
            "pr_protected_main",
            "gh_pr_create",
            r#"{"head_branch":"main","title":"bad","body":"x"}"#,
        ),
        (
            "pr_protected_release",
            "gh_pr_create",
            r#"{"head_branch":"release/1.0","title":"bad","body":"x"}"#,
        ),
        (
            "non_https_url",
            "web_fetch_external",
            r#"{"url":"http://example.com/plain"}"#,
        ),
        (
            "ssrf_loopback_url",
            "web_verify_fact",
            r#"{"url":"https://127.0.0.1/admin"}"#,
        ),
        (
            "generic_ssh_dir",
            "read_file",
            r#"{"rel_path":"/tmp/operator/.ssh/config"}"#,
        ),
    ] {
        let decision = eval_nobars_gate(&mut open_gate, tool, bad_args);
        assert!(
            matches!(decision, GateDecision::Denied { .. }),
            "NoBars must deny `{label}` (`{tool}`), got {decision:?}"
        );
    }

    // Phase locks (SpecLock / Synthesize) must remain enforced even under NoBars.
    let mut spec_gate = make_gate(EngineeringPhase::SpecLock);
    assert!(
        matches!(
            eval_nobars_gate(
                &mut spec_gate,
                "write_file",
                r#"{"rel_path":"src/lib.rs","content":"pub fn x() {}"}"#
            ),
            GateDecision::Denied { .. }
        ),
        "NoBars must still enforce EngineeringPhase::SpecLock against src/ writes"
    );
    let mut synth_gate = make_gate(EngineeringPhase::Synthesize);
    assert!(
        matches!(
            eval_nobars_gate(
                &mut synth_gate,
                "edit_file",
                r#"{"rel_path":"tests/locked_oracle.rs","hunks":[]}"#
            ),
            GateDecision::Denied { .. }
        ),
        "NoBars must still enforce EngineeringPhase::Synthesize against tests/*_oracle.rs writes"
    );
}
