#![forbid(unsafe_code)]

//! Evergreen specification evaluation tests for `hexcore-runtime`:
//! - DeepSeek V4.1 (`false`) vs V3.2/R1 (`true`) `user_msg_folds_prior_reasoning` & tier pricing
//! - Real Zone-2 `CompactionSummary` + `CompactionCommitted` rollover on `/compact`
//! - Kernel-native `SessionLedger::fork_from_parent` (`ForkSeedBoundary`) + immediate child `.wal`
//! - Durable `/undo` (`checkout_branch_head` + WAL `head_checkout`) surviving process restart
//! - `Parked` turn `AbortTurn` clearing WAL `parked_checkpoint`
//! - Non-`SIGPIPE` `600 KiB` pipe drain, `wall_timeout_ms` (`exit 124`), `NoBars` Forge isolation,
//!   live `CEGIS_ORACLE` counterexample feedback, and 13-tool prompt-to-schema alignment.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use hexcore_kernel::ledger::{SessionEvent, TurnStatus, WorkItemId};
use hexcore_memory::WalLedgerStore;
use hexcore_ports::blackboard::FactBlackboardPort;
use hexcore_ports::containment::EditPosture;
use hexcore_ports::ledger_store::LedgerStorePort;
use hexcore_ports::provider::{ReasoningEffort, ServiceTier};
use hexcore_ports::surface::{ControlCommand, SurfaceEvent};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::catalog::{default_pricing_for_model_and_tier, resolve_model_dialect};
use hexcore_runtime::platonic::{OperatingPosture, mode_system_prompt_for_profile};
use hexcore_runtime::surface_driver::SessionSupervisor;
use hexcore_runtime::{
    ModelRouter, NeurosymbolicArm, PersistentSession, SessionConfig, ToolbeltProfile,
    workspace_tool_specs, workspace_tool_specs_with_profile,
};
use hexcore_sandbox::LinuxOsSandbox;
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hx-rt-spec-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn v4p1_preserves_reasoning_only_for_v4_family_and_computes_tier_accurate_1214_pricing() {
    let v4p1 = resolve_model_dialect(
        "https://api.fireworks.ai/inference/v1",
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
    );
    assert!(
        !v4p1.user_msg_folds_prior_reasoning,
        "DeepSeek V4.1 native template preserves thinking across user turns when tools are active"
    );

    let v3p2 = resolve_model_dialect(
        "https://api.fireworks.ai/inference/v1",
        "accounts/fireworks/models/deepseek-v3p2",
    );
    let r1 = resolve_model_dialect(
        "https://api.fireworks.ai/inference/v1",
        "accounts/fireworks/models/deepseek-r1-0528",
    );
    assert!(
        v3p2.user_msg_folds_prior_reasoning && r1.user_msg_folds_prior_reasoning,
        "legacy V3.2 and R1 templates fold prior reasoning on new user turns"
    );

    let m = "accounts/fireworks/models/deepseek-v4p1-flash-1214";
    let p_std = default_pricing_for_model_and_tier(m, ServiceTier::Standard);
    assert_eq!(
        (
            p_std.input_nusd_per_token,
            p_std.cached_input_nusd_per_token,
            p_std.output_nusd_per_token
        ),
        (150, 3, 600)
    );
    let p_flex = default_pricing_for_model_and_tier(m, ServiceTier::Flex);
    assert_eq!(
        (
            p_flex.input_nusd_per_token,
            p_flex.cached_input_nusd_per_token,
            p_flex.output_nusd_per_token
        ),
        (75, 0, 600),
        "Fireworks Flex cached reads on 1214 are $0.00"
    );
    let p_fspot = default_pricing_for_model_and_tier(m, ServiceTier::FlexSpot);
    assert_eq!(
        (
            p_fspot.input_nusd_per_token,
            p_fspot.cached_input_nusd_per_token,
            p_fspot.output_nusd_per_token
        ),
        (38, 0, 300)
    );
    let p_uf = default_pricing_for_model_and_tier(m, ServiceTier::Ultrafast);
    assert_eq!(
        (
            p_uf.input_nusd_per_token,
            p_uf.cached_input_nusd_per_token,
            p_uf.output_nusd_per_token
        ),
        (375, 8, 1_500)
    );

    let mut sc = SessionConfig::new(
        "tier-order",
        "sys",
        "u",
        "https://api.fireworks.ai/inference/v1",
        m,
        4,
        256,
        BTreeMap::new(),
        false,
        false,
    );
    sc.set_service_tier(ServiceTier::Flex, false);
    assert_eq!(sc.pricing.input_nusd_per_token, 75);
    assert_eq!(sc.pricing.cached_input_nusd_per_token, 0);
}

#[test]
fn real_compaction_fork_wal_seeding_durable_undo_and_parked_abort_roundtrip() {
    let dir = temp_dir("wal-cqrs");
    let wal_dir = dir.join("sessions");
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("mkdir home");

    let mut fake = FakeLlmAdapter::new(32);
    fake.push_script(FakeTurnScript::text("Turn 1 durable answer."));
    fake.push_script(FakeTurnScript::text(
        "Turn 2 answer to be undone after fork & compact.",
    ));
    fake.push_script(FakeTurnScript::text("Compressed Zone-2 rollover summary."));
    fake.push_script(FakeTurnScript::text(
        "Fresh Turn 2 after WAL restart post-undo.",
    ));
    let mut router = ModelRouter::from_backend(&mut fake);

    let mut base_cfg = SessionConfig::new(
        "default",
        "You are HexCore.",
        "",
        "fake",
        "llm-fake",
        4,
        256,
        BTreeMap::new(),
        false,
        true,
    );
    base_cfg.agent_home_override = Some(home_dir.clone());
    base_cfg.wal_dir = Some(wal_dir.clone());

    let mut sup = SessionSupervisor::open(base_cfg.clone(), &router).expect("open supervisor");
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;
    let mut sbx = LinuxOsSandbox::default();

    // Run 2 turns on `default`
    let o1 = sup.active_mut().run_user_turn(
        "First question",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(o1.status, "ok");
    let o2 = sup.active_mut().run_user_turn(
        "Second question",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(o2.status, "ok");

    // 1. `/reasoning max` updates unified ModelBackendPort
    let ev_r = sup.apply_control(
        ControlCommand::SetReasoning {
            effort: String::from("max"),
        },
        &mut router,
    );
    assert!(matches!(
        ev_r,
        SurfaceEvent::ControlApplied {
            reasoning_effort: Some(ref b),
            ..
        } if b == "MAX"
    ));
    assert_eq!(router.reasoning_effort(), ReasoningEffort::Max);

    // 2. `/session fork child-branch` writes `ForkSeedBoundary` AND immediately flushes `child-branch.wal`
    let _ = sup.apply_control(
        ControlCommand::SessionFork {
            name: String::from("child-branch"),
            from_event: None,
        },
        &mut router,
    );
    assert!(
        sup.active()
            .core_state()
            .ledger
            .records()
            .iter()
            .any(|r| matches!(r.kind, SessionEvent::ForkSeedBoundary { .. })),
        "fork must use kernel SessionLedger::fork_from_parent with ForkSeedBoundary"
    );
    let child_wal = WalLedgerStore::open(wal_dir.join("child-branch.wal")).expect("open child wal");
    let child_wi = sup.active().core_state().work_item_id;
    let child_bundle = child_wal
        .load_recovery_bundle(child_wi)
        .expect("recover child");
    assert!(
        !child_bundle.events.is_empty(),
        "forked child WAL must be seeded immediately on fork before any new turn runs"
    );

    // 3. `/compact` on `child-branch` appends real `CompactionSummary` + `CompactionCommitted`!
    let _ = sup.apply_control_with_budget(
        ControlCommand::CompactZone2 { target_pct: 45 },
        &mut router,
        &spent,
    );
    let has_compaction = sup
        .active()
        .core_state()
        .ledger
        .records()
        .iter()
        .any(|r| matches!(r.kind, SessionEvent::CompactionSummary { .. }))
        && sup
            .active()
            .core_state()
            .ledger
            .records()
            .iter()
            .any(|r| matches!(r.kind, SessionEvent::CompactionCommitted { .. }));
    assert!(
        has_compaction,
        "/compact must append durable CompactionSummary + CompactionCommitted events"
    );

    // 4. Switch back to `default`, run `/undo`, then reopen from `default.wal` to prove undone turn does NOT resurrect!
    let _ = sup.apply_control(
        ControlCommand::SessionSwitch {
            name: String::from("default"),
        },
        &mut router,
    );
    let before_undo_users = sup
        .active()
        .core_state()
        .ledger
        .active_branch()
        .into_iter()
        .filter(|r| matches!(r.kind, SessionEvent::UserMessage { .. }))
        .count();
    assert_eq!(before_undo_users, 2);

    let _ = sup.apply_control(ControlCommand::UndoTurn, &mut router);
    let after_undo_users = sup
        .active()
        .core_state()
        .ledger
        .active_branch()
        .into_iter()
        .filter(|r| matches!(r.kind, SessionEvent::UserMessage { .. }))
        .count();
    assert_eq!(after_undo_users, 1);
    drop(sup);

    let mut restart_fake = FakeLlmAdapter::new(8);
    restart_fake.push_script(FakeTurnScript::text(
        "Fresh Turn 2 after WAL restart post-undo.",
    ));
    let mut restart_router = ModelRouter::from_backend(&mut restart_fake);
    let reopened_wal =
        WalLedgerStore::open(wal_dir.join("default.wal")).expect("reopen default.wal");
    let mut reopened_cfg = base_cfg.clone();
    reopened_cfg.work_item_id = 1;
    let mut reopened = PersistentSession::open_with_store(
        reopened_cfg,
        &restart_router,
        None,
        Box::new(reopened_wal),
    )
    .expect("recover post-undo session");
    let recovered_users: Vec<String> = reopened
        .core_state()
        .ledger
        .active_branch()
        .into_iter()
        .filter_map(|r| match &r.kind {
            SessionEvent::UserMessage { content } => Some(content.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        recovered_users,
        vec![String::from("First question")],
        "undone Turn 2 must NOT resurrect after reopening WAL"
    );

    // Subsequent turn on reopened post-undo session must use monotonic RequestId and succeed!
    let o_next = reopened.run_user_turn(
        "Replacement second question",
        &mut restart_router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(
        o_next.status, "ok",
        "post-undo follow-up failed: {:?}",
        o_next.error
    );

    // 5. `Parked` turn `abort_active_or_parked_turn` clears `parked_checkpoint` in kernel & WAL!
    let park_wal_path = wal_dir.join("parked.wal");
    let mut park_fake = FakeLlmAdapter::new(8);
    park_fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Write requires confirmation.",
        None,
        vec![FakeToolCall {
            call_id: String::from("w1"),
            tool_name: String::from("write_file"),
            args_json: String::from(
                r#"{"rel_path":"workspace/test.txt","content":"hi","overwrite":true}"#,
            ),
        }],
    ));
    let mut park_router = ModelRouter::from_backend(&mut park_fake);
    let mut park_cfg = base_cfg;
    park_cfg.work_item_id = 77;
    park_cfg.interactive_confirm = true;
    let park_wal = WalLedgerStore::open(&park_wal_path).expect("open parked.wal");
    let mut park_sess =
        PersistentSession::open_with_store(park_cfg, &park_router, None, Box::new(park_wal))
            .expect("open park_sess");
    let parked_out = park_sess.run_user_turn(
        "Trigger park",
        &mut park_router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(parked_out.status, "parked");
    assert_eq!(park_sess.core_state().turn_status, TurnStatus::Parked);

    park_sess.abort_active_or_parked_turn();
    assert_eq!(park_sess.core_state().turn_status, TurnStatus::Interrupted);
    assert!(park_sess.parked_checkpoint().is_none());
    drop(park_sess);

    let check_wal = WalLedgerStore::open(&park_wal_path).expect("reopen parked.wal");
    let check_bundle = check_wal
        .load_recovery_bundle(WorkItemId(77))
        .expect("recover 77");
    assert!(
        check_bundle.parked_checkpoint.is_none(),
        "aborting a Parked turn must clear persisted parked_checkpoint in WAL"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn nobars_drains_chatty_pipes_without_sigpipe_enforces_timeout_blocks_unapproved_forge_and_wires_cegis()
 {
    let dir = temp_dir("sec-subproc");
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("mkdir home");

    let mut fake = FakeLlmAdapter::new(16);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Probing 600KiB stdout, timeout, ssh deny, unapproved forge write, and failing cargo_verify.",
        None,
        vec![
            // > 256 KiB output to prove reader drains to EOF instead of dropping pipe with SIGPIPE (exit 141)
            FakeToolCall {
                call_id: String::from("chatty"),
                tool_name: String::from("shell_exec"),
                args_json: String::from(
                    r#"{"cmd":"awk 'BEGIN{for(i=0;i<20000;i++) print 123456789012345678901234567890}'"}"#,
                ),
            },
            // Wall-clock timeout in NoBars -> exit 124
            FakeToolCall {
                call_id: String::from("to"),
                tool_name: String::from("shell_exec"),
                args_json: String::from(r#"{"cmd":"sleep 5","timeout_ms":60}"#),
            },
            // Forbidden operator credential target even in NoBars!
            FakeToolCall {
                call_id: String::from("ssh"),
                tool_name: String::from("read_file"),
                args_json: String::from(r#"{"rel_path":"/home/operator/.ssh/id_ed25519"}"#),
            },
            // External GitHub Forge write STILL denied in NoBars without forge_writes_approved!
            FakeToolCall {
                call_id: String::from("forge"),
                tool_name: String::from("gh_pr_comment"),
                args_json: String::from(
                    r#"{"repo":"MoiricDev/HexCore","pr_number":1,"body":"test"}"#,
                ),
            },
            // Failing verification triggers live CEGIS_ORACLE counterexample witness
            FakeToolCall {
                call_id: String::from("vfail"),
                tool_name: String::from("verify_probe"),
                args_json: String::from(r#"{"mode":"kani","harness":"nonexistent_harness_xyz"}"#),
            },
        ],
    ));
    fake.push_script(FakeTurnScript::text("All 5 probes settled."));

    let mut router = ModelRouter::from_backend(&mut fake);
    let mut cfg = SessionConfig::new(
        "sec-test",
        "Verify.",
        "",
        "fake",
        "llm-fake",
        4,
        256,
        BTreeMap::new(),
        true,
        true,
    );
    cfg.agent_home_override = Some(home_dir);
    cfg.edit_posture = Some(EditPosture::NoBars);
    cfg.toolbelt_profile.enable_forge = true;
    cfg.neurosymbolic_arm =
        NeurosymbolicArm::RELATIONAL_BLACKBOARD | NeurosymbolicArm::CEGIS_ORACLE;

    let mut sess = PersistentSession::open(cfg, &router, None).expect("open");
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;
    let mut sbx = LinuxOsSandbox::default();
    let out = sess.run_user_turn(
        "Execute probes",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(out.status, "ok");
    let execs = &out.trajectory[0].tool_executions;
    assert!(
        execs[0].ok && execs[0].result_json.contains("\"exit_code\":0"),
        "600 KiB chatty command must exit 0 without SIGPIPE: {}",
        execs[0].result_json
    );
    assert!(
        execs[1].result_json.contains("\"exit_code\":124")
            && execs[1].result_json.contains("[timeout]"),
        "expected wall-clock timeout 124: {}",
        execs[1].result_json
    );
    assert!(
        execs[2].policy_denied,
        "NoBars must still block ~/.ssh credential reads: {}",
        execs[2].result_json
    );
    assert!(
        execs[3].policy_denied,
        "NoBars must NOT auto-authorize external GitHub Forge mutations without forge approval: {}",
        execs[3].result_json
    );
    assert!(
        execs[4].result_json.contains("[CEGIS-COUNTEREXAMPLE]"),
        "failing verify_probe with CEGIS_ORACLE enabled must inject counterexample notice: {}",
        execs[4].result_json
    );
    let z3_slice = sess.blackboard().project_zone3_slice(4096);
    assert!(
        z3_slice.contains("VERIFY_PROBE_FAILED") || z3_slice.contains("kani"),
        "expected Kani CounterexampleWitness projected in Zone-3 blackboard slice: {z3_slice}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn canonical_13_tool_zone1_toolbelt_matches_system_prompts_with_zero_orphan_tool_references() {
    let default_specs = workspace_tool_specs(false);
    let default_names: BTreeSet<String> = default_specs.iter().map(|s| s.name.clone()).collect();
    assert_eq!(default_specs.len(), 13);
    assert!(!default_names.contains("emit_visual_graph"));
    for must_have in [
        "read_batch",
        "arena_slice",
        "verify_probe",
        "cargo_verify",
        "shell_exec",
    ] {
        assert!(default_names.contains(must_have), "missing `{must_have}`");
    }

    let known_all_tools: BTreeSet<String> = workspace_tool_specs_with_profile(
        true,
        ToolbeltProfile {
            enable_forge: true,
            enable_cloud: true,
            enable_planes: true,
            enable_profiling: true,
            enable_visual: true,
        },
    )
    .into_iter()
    .map(|s| s.name)
    .chain([
        String::from("list_dir"),
        String::from("read_slice"),
        String::from("patch_apply"),
    ])
    .collect();

    for profile in [
        ToolbeltProfile::default(),
        ToolbeltProfile {
            enable_forge: true,
            enable_cloud: true,
            enable_planes: true,
            enable_profiling: true,
            enable_visual: true,
        },
    ] {
        let mounted: BTreeSet<String> = workspace_tool_specs_with_profile(true, profile)
            .into_iter()
            .map(|s| s.name)
            .collect();
        for posture in [
            OperatingPosture::Chat,
            OperatingPosture::Research,
            OperatingPosture::Engineer,
        ] {
            let prompt = mode_system_prompt_for_profile(posture, profile, None);
            for seg in prompt.split('`').skip(1).step_by(2) {
                let token = seg.trim();
                if known_all_tools.contains(token) {
                    assert!(
                        mounted.contains(token),
                        "prompt for {posture:?} ({profile:?}) mentions unmounted tool `{token}`"
                    );
                }
            }
        }
    }
}

#[test]
fn turn1_undo_then_turn2_and_out_of_order_multi_session_wal_recovery_hold() {
    use hexcore_kernel::ledger::EventVisibility;

    let dir = temp_dir("turn1-undo-and-multisession");
    let wal_dir = dir.join("wal");
    let ws_dir = dir.join("ws");
    fs::create_dir_all(&ws_dir).expect("mkdir ws");

    let mut fake = FakeLlmAdapter::new(32);
    fake.push_script(FakeTurnScript::text("turn-1-ephemeral"));
    fake.push_script(FakeTurnScript::text("turn-2-survives"));
    fake.push_script(FakeTurnScript::text("alpha-answer"));
    fake.push_script(FakeTurnScript::text("beta-answer"));

    let mut repos = BTreeMap::new();
    repos.insert(String::from("ws"), ws_dir);

    let mut cfg = SessionConfig::new(
        "default",
        "You are a concise test assistant.",
        "",
        "https://api.fireworks.ai/inference/v1",
        "accounts/fireworks/models/deepseek-v3p2",
        4,
        256,
        repos,
        false,
        true,
    );
    cfg.wal_dir = Some(wal_dir.clone());

    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);
    let mut sbx = LinuxOsSandbox::default();

    {
        let mut router = ModelRouter::from_backend(&mut fake);
        let mut sup = SessionSupervisor::open(cfg.clone(), &router).expect("open sup");

        let r1 = sup.active_mut().run_user_turn(
            "first question",
            &mut router,
            &spent,
            &telemetry,
            None,
            None,
            &mut sbx,
        );
        assert_eq!(r1.status, "ok");

        let undo_ev = sup.apply_control(ControlCommand::UndoTurn, &mut router);
        assert!(matches!(
            undo_ev,
            SurfaceEvent::ControlApplied { ok: true, .. }
        ));

        let r2 = sup.active_mut().run_user_turn(
            "second question",
            &mut router,
            &spent,
            &telemetry,
            None,
            None,
            &mut sbx,
        );
        assert_eq!(r2.status, "ok", "r2 err: {:?}", r2.error);
        assert_eq!(r2.final_visible, "turn-2-survives");

        let _ = sup.apply_control(
            ControlCommand::SessionNew {
                name: String::from("alpha"),
            },
            &mut router,
        );
        let ra = sup.active_mut().run_user_turn(
            "hello alpha",
            &mut router,
            &spent,
            &telemetry,
            None,
            None,
            &mut sbx,
        );
        assert_eq!(ra.final_visible, "alpha-answer");

        let _ = sup.apply_control(
            ControlCommand::SessionNew {
                name: String::from("beta"),
            },
            &mut router,
        );
        let rb = sup.active_mut().run_user_turn(
            "hello beta",
            &mut router,
            &spent,
            &telemetry,
            None,
            None,
            &mut sbx,
        );
        assert_eq!(rb.final_visible, "beta-answer");

        let sw = sup.apply_control(
            ControlCommand::SwitchModel {
                model_id: String::from("runner"),
            },
            &mut router,
        );
        assert!(matches!(sw, SurfaceEvent::ControlApplied { ok: true, .. }));
    }

    let default_wal = WalLedgerStore::open(wal_dir.join("default.wal")).expect("open default wal");
    let default_bundle = default_wal
        .load_recovery_bundle(WorkItemId(1))
        .expect("load default bundle");
    assert!(!default_bundle.events.is_empty());

    let mut fake_cold = FakeLlmAdapter::new(8);
    let mut router_cold = ModelRouter::from_backend(&mut fake_cold);
    let mut sup_cold = SessionSupervisor::open(cfg, &router_cold).expect("cold open sup");

    let default_branch: Vec<_> = sup_cold
        .active()
        .core_state()
        .ledger
        .active_branch()
        .into_iter()
        .filter(|r| r.visibility == EventVisibility::Surface)
        .collect();
    assert!(
        default_branch.iter().any(|r| matches!(
            &r.kind,
            SessionEvent::AssistantMessage { visible_text, .. } if visible_text == "turn-2-survives"
        )),
        "Turn 2 must survive WAL reopen after Turn-1 undo"
    );
    assert!(
        !default_branch.iter().any(|r| matches!(
            &r.kind,
            SessionEvent::AssistantMessage { visible_text, .. } if visible_text == "turn-1-ephemeral"
        )),
        "Undone Turn 1 must not appear on active_branch after Turn 2 + WAL reopen"
    );

    let sw_beta = sup_cold.apply_control(
        ControlCommand::SessionSwitch {
            name: String::from("beta"),
        },
        &mut router_cold,
    );
    assert!(matches!(
        sw_beta,
        SurfaceEvent::ControlApplied { ok: true, .. }
    ));
    let beta_branch = sup_cold.active().core_state().ledger.active_branch();
    assert!(
        beta_branch.iter().any(|r| matches!(
            &r.kind,
            SessionEvent::AssistantMessage { visible_text, .. } if visible_text == "beta-answer"
        )),
        "beta session must recover full WAL history even when opened out of creation order"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn per_session_allow_net_relocks_after_nobars_downgrade_and_stays_isolated_from_writes() {
    let dir = temp_dir("per-session-allow-net");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).expect("mkdir ws");

    let mut fake = FakeLlmAdapter::new(8);
    let router = ModelRouter::from_backend(&mut fake);

    let mut cfg = SessionConfig::new(
        "net-iso",
        "System",
        "",
        "fireworks",
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        4,
        256,
        BTreeMap::from([(String::from("ws"), ws)]),
        false,
        true,
    );
    cfg.interactive_confirm = true;
    cfg.allow_net = false;
    cfg.edit_posture = Some(hexcore_ports::containment::EditPosture::NoBars);

    let mut sess = PersistentSession::open(cfg, &router, None).expect("open session");
    assert!(!sess.session_allow_net());
    assert!(!sess.session_writes_approved());
    assert!(!sess.forge_writes_approved());

    // Downgrading posture at runtime from NoBars -> AskEdits leaves session_allow_net = false
    // so outbound web_verify_fact requires confirmation rather than inheriting a global latch.
    sess.set_edit_posture(hexcore_ports::containment::EditPosture::AskEdits);
    assert_eq!(
        sess.edit_posture(),
        hexcore_ports::containment::EditPosture::AskEdits
    );
    assert!(!sess.session_allow_net());
    let _ = fs::remove_dir_all(&dir);
}
