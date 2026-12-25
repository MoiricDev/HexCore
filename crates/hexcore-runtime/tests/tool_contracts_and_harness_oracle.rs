#![forbid(unsafe_code)]

//! Room-1 Frozen-Proof oracles for tool contracts, persistent `cargo_verify` cache &
//! `rustc` JSON diagnostics, `shell_exec` `RLIMIT_AS` + rollback, `emit_visual` clamping
//! & Zone-2 stripping, capability packs, `Arbiter` witnesses, and `tier_policy` dedup.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use hexcore_kernel::context::{
    DerivedTurnEntry, ProjectionConfig, RuleOverflowPolicy, SessionPrefix, ToolOutputView,
    VolatileTail, project_context,
};
use hexcore_kernel::json::Json;
use hexcore_kernel::lease::{ActiveLeaseProof, LeaseState};
use hexcore_kernel::ledger::{
    CompositeEntryId, EventVisibility, SessionEvent, SessionEventRecord, SessionLedger, StepId,
    TurnId, TurnStatus, WorkItemId, WorkerId,
};
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedOutput, ConfinedShellSpec, ConfinementAttestation, EditPosture,
    GateDecision, OsSandboxPort, ResolvedArgs, RuntimeGatedProof, SandboxConfinedProof,
    SandboxError, SandboxPlatform,
};
use hexcore_ports::provider::ServiceTier;
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::ops_tools::exec_ops_tool;
use hexcore_runtime::plane_tools::{exec_plane_tool, exec_realms_query_with_bin};
use hexcore_runtime::profile_router::format_failed_tool_witness;
use hexcore_runtime::protocol_uds::{LaneTierFallback, filter_new_lane_tier_warnings};
use hexcore_runtime::workspace_tools::{
    ToolbeltProfile, build_workspace_policy_gate, plane_tool_specs,
    workspace_tool_specs_with_profile,
};
use hexcore_runtime::{
    ModelRouter, PersistentSession, SessionConfig, ToolExecTrace, exec_emit_visual,
};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

fn temp_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("hexcore-tool-oracle-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn tc(id: &str, name: &str, args: &str) -> FakeToolCall {
    FakeToolCall {
        call_id: id.to_owned(),
        tool_name: name.to_owned(),
        args_json: args.to_owned(),
    }
}

struct ScriptedSandbox {
    specs: Vec<ConfinedShellSpec>,
    next_exit: i32,
    next_stdout: String,
    next_stderr: String,
}

impl ScriptedSandbox {
    fn new(exit_code: i32, stdout: &str, stderr: &str) -> Self {
        Self {
            specs: Vec::new(),
            next_exit: exit_code,
            next_stdout: stdout.to_owned(),
            next_stderr: stderr.to_owned(),
        }
    }
}

impl OsSandboxPort for ScriptedSandbox {
    fn verify_confinement(&self) -> Result<ConfinementAttestation, SandboxError> {
        Ok(ConfinementAttestation {
            platform: SandboxPlatform::LinuxBwrapLandlockSeccomp,
            filesystem_restricted: true,
            network_isolated: true,
            syscall_filtered: true,
            ptrace_disabled: true,
            core_dumps_disabled: true,
            env_secrets_scrubbed: true,
        })
    }

    fn spawn_confined(
        &mut self,
        cmd: ConfinedCommand,
        _lease: &ActiveLeaseProof,
        _gate: RuntimeGatedProof,
        _confined: &SandboxConfinedProof,
    ) -> Result<ConfinedOutput, SandboxError> {
        Ok(ConfinedOutput {
            exit_code: 0,
            stdout_preview: format!("ok:{}", cmd.program),
            stderr_preview: String::new(),
            spilled_handle_id: None,
        })
    }

    fn spawn_confined_shell(
        &mut self,
        spec: ConfinedShellSpec,
        _lease: &ActiveLeaseProof,
        _gate: RuntimeGatedProof,
        _confined: &SandboxConfinedProof,
    ) -> Result<ConfinedOutput, SandboxError> {
        self.specs.push(spec);
        Ok(ConfinedOutput {
            exit_code: self.next_exit,
            stdout_preview: self.next_stdout.clone(),
            stderr_preview: self.next_stderr.clone(),
            spilled_handle_id: None,
        })
    }
}

fn base_session_cfg(id: &str, repos: BTreeMap<String, PathBuf>) -> SessionConfig {
    let mut cfg = SessionConfig::new(
        id,
        "Verify tool contracts.",
        "Run tool checks.",
        "fake",
        "llm-fake",
        8,
        1024,
        repos,
        true,
        true,
    );
    cfg.edit_posture = Some(EditPosture::AutoWorkspace);
    cfg.toolbelt_profile = ToolbeltProfile::full();
    cfg
}

#[test]
fn moirai_route_schema_and_legacy_aliases_align() {
    let specs = plane_tool_specs();
    let route = specs
        .iter()
        .find(|s| s.name == "moirai_route")
        .expect("moirai_route spec");
    for key in [
        "task_summary",
        "complexity_score",
        "residual_ratio",
        "tau_warrant",
    ] {
        assert!(
            route.parameters_json.contains(key),
            "missing `{key}`: {}",
            route.parameters_json
        );
    }
    let repos = BTreeMap::new();
    let (canon_out, ok1, _) = exec_plane_tool(
        "moirai_route",
        r#"{"task_summary":"check","complexity_score":0.2,"residual_ratio":0.9,"tau_warrant":0.45}"#,
        &repos,
    )
    .expect("moirai_route");
    assert!(
        ok1 && canon_out.contains("\"indeterminate\":true"),
        "{canon_out}"
    );

    let (legacy_out, ok2, _) = exec_plane_tool(
        "moirai_route",
        r#"{"task_kind":"refactor","cosine_sim":0.1,"orthogonal_residual":0.85}"#,
        &repos,
    )
    .expect("moirai_route legacy");
    assert!(
        ok2 && legacy_out.contains("\"indeterminate\":true"),
        "{legacy_out}"
    );
    assert!(
        legacy_out.contains("\"task_summary\":\"refactor\""),
        "{legacy_out}"
    );
}

#[test]
fn acumen_status_and_fabric_signals_report_honest_liveness() {
    let repos = BTreeMap::new();
    let (acumen_json, ok, _) = exec_plane_tool(
        "acumen_status",
        r#"{"endpoint":"http://127.0.0.1:1"}"#,
        &repos,
    )
    .expect("acumen_status");
    assert!(
        !ok,
        "unreachable endpoint must return ok=false: {acumen_json}"
    );
    let p = Json::parse(&acumen_json).expect("valid json");
    assert_eq!(p.field("reachable").and_then(Json::as_bool), Some(false));

    let (fab_json, fab_ok, _) =
        exec_plane_tool("fabric_signals", r#"{"signal":"progress"}"#, &repos)
            .expect("fabric_signals");
    assert!(fab_ok, "{fab_json}");
    let fp = Json::parse(&fab_json).expect("valid json");
    assert_eq!(fp.field("signal").and_then(Json::as_str), Some("progress"));
    assert!(
        fp.field("spindle_socket_live")
            .and_then(Json::as_bool)
            .is_some()
    );
}

#[test]
fn realms_query_bridges_local_canon_and_enforces_limit() {
    let dir = temp_dir("realms-canon");
    fs::create_dir_all(dir.join(".hexcore")).expect("mkdir .hexcore");
    let lines = (0..5)
        .map(|i| {
            format!(
                r#"{{"subject":"gemini-{i}","predicate":"excerpt","object":"Google Gemini update {i}","source_url":"https://blog.google/{i}","tier":"SecondaryWeb","doc_sha256":"abc{i}","recorded_at":100{i}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(
        dir.join(".hexcore/realms_canon.jsonl"),
        format!("{lines}\n"),
    )
    .expect("write canon");
    let mut repos = BTreeMap::new();
    repos.insert(String::from("demo"), dir.clone());

    let (out_json, ok, denied) =
        exec_realms_query_with_bin(None, r#"{"query":"Google Gemini","limit":2}"#, &repos);
    assert!(ok && !denied, "{out_json}");
    let parsed = Json::parse(&out_json).expect("json");
    let hits = parsed
        .field("local_canon_hits")
        .and_then(Json::as_array)
        .expect("local_canon_hits array");
    assert_eq!(hits.len(), 2, "limit=2 must cap canon hits: {out_json}");
    assert_eq!(
        hits[0].field("tier").and_then(Json::as_str),
        Some("SecondaryWeb")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ops_tools_allowlist_and_policy_gate_enforce_fail_closed() {
    let mut repos = BTreeMap::new();
    repos.insert(String::from("repo"), PathBuf::from("."));
    let mut gate = build_workspace_policy_gate(&repos, false);
    for tool in ["service_status", "journal_tail"] {
        let dec = gate.evaluate(ResolvedArgs {
            tool_name: String::from(tool),
            call_id: format!("ops-{tool}"),
            canonical_json: String::from(r#"{"unit":"hexcore-daemon","lines":5}"#),
        });
        assert!(
            matches!(dec, GateDecision::Cleared { .. }),
            "{tool} got {dec:?}"
        );
    }
    for bad in ["sshd", "NetworkManager", "../hexcore-daemon", "--version"] {
        let args = format!(r#"{{"unit":"{bad}"}}"#);
        let (s_json, s_ok, _) = exec_ops_tool("service_status", &args).expect("service_status");
        assert!(!s_ok, "must reject `{bad}`: {s_json}");
        let (j_json, j_ok, _) = exec_ops_tool("journal_tail", &args).expect("journal_tail");
        assert!(!j_ok, "must reject `{bad}`: {j_json}");
    }
}

#[test]
fn find_files_forwards_max_hits_and_shell_exec_rolls_back_on_failure() {
    let dir = temp_dir("find-and-shell");
    fs::create_dir_all(dir.join("sub")).expect("mkdir sub");
    fs::write(dir.join("a.rs"), "pub fn a() {}\n").expect("a.rs");
    fs::write(dir.join("b.rs"), "pub fn b() {}\n").expect("b.rs");
    let mut repos = BTreeMap::new();
    repos.insert(String::from("r"), dir.clone());

    let mut fake = FakeLlmAdapter::new(8);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Testing find_files and shell rollback.",
        None,
        vec![
            tc(
                "f1",
                "find_files",
                r#"{"repo":"r","pattern":"*.rs","max_hits":1}"#,
            ),
            tc(
                "s1",
                "shell_exec",
                r#"{"repo":"r","cmd":"cd sub && export BAD=1 && false"}"#,
            ),
        ],
    ));
    fake.push_script(FakeTurnScript::text("Done."));

    let mut router = ModelRouter::new(&mut fake);
    let mut session =
        PersistentSession::open(base_session_cfg("oracle-ff-sh", repos), &router, None)
            .expect("open");
    let mut sbx = ScriptedSandbox::new(1, "", "boom");
    let spent = AtomicU64::new(0);
    let out = session.run_user_turn(
        "Go",
        &mut router,
        &spent,
        &NoopTelemetryPort,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(out.status, "ok");

    let ff_res = Json::parse(&out.trajectory[0].tool_executions[0].result_json).expect("ff json");
    let files = ff_res
        .field("files")
        .or_else(|| ff_res.field("hits"))
        .and_then(Json::as_array)
        .expect("files/hits");
    assert_eq!(
        files.len(),
        1,
        "max_hits=1 dropped: {}",
        out.trajectory[0].tool_executions[0].result_json
    );

    assert_eq!(sbx.specs[0].max_memory_bytes, 8 * 1024 * 1024 * 1024);
    assert_eq!(
        session.shell_state().cwd_rel,
        "",
        "failed shell must roll back cwd_rel"
    );
    assert!(
        !session.shell_state().env.contains_key("BAD"),
        "failed shell must roll back env"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cargo_verify_uses_persistent_cache_parses_rustc_json_and_filters_tests() {
    let dir = temp_dir("cargo-verify-cache");
    let mut repos = BTreeMap::new();
    repos.insert(String::from("demo"), dir.clone());
    let rustc_line = r#"{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0308"},"message":"mismatched types","spans":[{"file_name":"src/lib.rs","line_start":12,"line_end":12,"is_primary":true}]}}"#;

    let mut fake = FakeLlmAdapter::new(8);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Check and test.",
        None,
        vec![
            tc("cv1", "cargo_verify", r#"{"repo":"demo","mode":"check"}"#),
            tc(
                "cv2",
                "cargo_verify",
                r#"{"repo":"demo","mode":"test","test":"my_test_name"}"#,
            ),
        ],
    ));
    fake.push_script(FakeTurnScript::text("Checked."));

    let mut router = ModelRouter::new(&mut fake);
    let mut session =
        PersistentSession::open(base_session_cfg("oracle-cv", repos), &router, None).expect("open");
    let mut sbx = ScriptedSandbox::new(101, rustc_line, "");
    let spent = AtomicU64::new(0);
    let out = session.run_user_turn(
        "Go",
        &mut router,
        &spent,
        &NoopTelemetryPort,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(out.status, "ok");

    let check_spec = &sbx.specs[0];
    assert!(
        check_spec
            .command
            .args
            .iter()
            .any(|a| a == "--message-format=json")
    );
    assert!(
        check_spec
            .extra_rw_binds
            .iter()
            .any(|(_, dst)| dst == "/var/cache/cargo-target")
    );
    assert!(
        check_spec
            .env_overrides
            .iter()
            .any(|(k, v)| k == "CARGO_TARGET_DIR" && v == "/var/cache/cargo-target")
    );
    assert!(
        check_spec
            .env_overrides
            .iter()
            .any(|(k, v)| k == "CARGO_BUILD_JOBS" && v == "2")
    );
    assert!(
        sbx.specs[1]
            .command
            .args
            .iter()
            .any(|a| a == "my_test_name")
    );

    let cv_json = &out.trajectory[0].tool_executions[0].result_json;
    assert!(
        cv_json.contains("\"error_count\":1") && cv_json.contains("E0308"),
        "{cv_json}"
    );

    let witness = format_failed_tool_witness(&ToolExecTrace {
        tool_name: String::from("cargo_verify"),
        arguments_json: String::from("{}"),
        result_json: cv_json.clone(),
        ok: false,
        policy_denied: false,
        duration_ns: 0,
    });
    assert!(
        witness.contains("E0308") && witness.contains("src/lib.rs:12"),
        "{witness}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn emit_visual_clamps_caption_and_strips_visual_json_in_zone2_only() {
    let long_cap = "é".repeat(240);
    let payload = format!(
        r#"{{"title":"Flow","caption":"{long_cap}","spec":{{"kind":"pipeline","steps":[{{"id":"a","label":"Plan"}},{{"id":"b","label":"Run"}}]}}}}"#
    );
    let (res_json, ok, denied) = exec_emit_visual(&payload);
    assert!(ok && !denied, "{res_json}");
    assert!(res_json.contains("\"caption_clamped\":true"), "{res_json}");
    assert!(
        res_json.contains("\"visual_json\":"),
        "WAL/UDS must retain visual_json: {res_json}"
    );

    let mut ledger = SessionLedger::new(WorkItemId(77));
    let mut lease = LeaseState::new(WorkItemId(77));
    let guard = lease.claim_lease(WorkerId(1), 0).expect("lease");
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
                    work_item_id: WorkItemId(77),
                    schema_version: 1,
                },
            },
            guard.proof(),
        )
        .expect("header");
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
                    tool_call_id: hexcore_kernel::ledger::ToolCallId(1),
                    tool_name: String::from("emit_visual"),
                    concrete_args_json: String::from("{}"),
                },
            },
            guard.proof(),
        )
        .expect("propose");
    let id2 = ledger.next_event_id();
    ledger
        .append_with_proof(
            SessionEventRecord {
                id: id2,
                parent_id: Some(id1),
                seq: 2,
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
                    tool_call_id: hexcore_kernel::ledger::ToolCallId(1),
                    inline_preview: res_json,
                    handle_ref: None,
                    is_error: false,
                },
            },
            guard.proof(),
        )
        .expect("settle");
    let z1 = SessionPrefix::new(
        String::from("sys"),
        String::from("ro"),
        &[],
        RuleOverflowPolicy::ClampUtf8Boundary,
        Vec::new(),
        Vec::new(),
    )
    .expect("z1");
    let ctx = project_context(
        &ledger,
        &z1,
        Some(TurnId(1)),
        TurnStatus::Active,
        VolatileTail::default(),
        &ProjectionConfig::default(),
    )
    .expect("project");
    let Some(DerivedTurnEntry::ToolResult {
        view: ToolOutputView::Inline { utf8 },
        ..
    }) = ctx.zone2_entries.first()
    else {
        panic!("expected inline ToolResult: {:?}", ctx.zone2_entries);
    };
    assert!(
        !utf8.contains("visual_json"),
        "Zone 2 must strip visual_json: {utf8}"
    );
    assert!(
        utf8.contains("\"rendered\":true"),
        "Zone 2 must mark rendered:true: {utf8}"
    );
}

#[test]
fn capability_packs_and_tier_warning_dedup_hold_invariants() {
    let names = |p: ToolbeltProfile| -> BTreeSet<String> {
        workspace_tool_specs_with_profile(false, p)
            .into_iter()
            .map(|s| s.name)
            .collect()
    };
    assert_eq!(names(ToolbeltProfile::default()).len(), 13);
    let coding = names(ToolbeltProfile::coding());
    assert_eq!(coding.len(), 15, "{coding:?}");
    assert!(coding.contains("emit_visual") && coding.contains("realms_query"));
    assert!(
        !coding.contains("gh_issue_list")
            && !coding.contains("cloud_budget_status")
            && !coding.contains("service_status")
    );
    let ops = names(ToolbeltProfile::ops());
    assert_eq!(ops.len(), 24, "{ops:?}");
    assert!(
        ops.contains("service_status")
            && ops.contains("journal_tail")
            && ops.contains("acumen_status")
    );
    assert_eq!(names(ToolbeltProfile::full()).len(), 30);

    let mut seen = BTreeSet::new();
    let warn = vec![LaneTierFallback {
        lane: "arbiter",
        model_id: String::from("accounts/fireworks/models/glm-5p4"),
        requested_tier: ServiceTier::Flex,
        effective_tier: ServiceTier::Standard,
        warning: String::from("warn: test"),
    }];
    assert_eq!(filter_new_lane_tier_warnings(&mut seen, &warn).len(), 1);
    assert_eq!(filter_new_lane_tier_warnings(&mut seen, &warn).len(), 0);
}
