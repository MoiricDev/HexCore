//! Room-1 verifier oracles for `emit_visual` policy gating, validation, and UDS evidence emission.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use hexcore_ports::containment::{EditPosture, GateDecision, ResolvedArgs};
use hexcore_ports::surface::WorkItemId;
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_protocol::{EventPayload, EvidenceAdmission};
use hexcore_runtime::workspace_tools::{
    ToolbeltProfile, build_workspace_policy_gate, workspace_tool_specs_with_profile,
};
use hexcore_runtime::{
    ModelRouter, PersistentSession, SessionConfig, SubstrateBackendPool, SurfaceChannel,
    exec_emit_visual, extract_visual_evidence, run_substrate_pool_loop,
};
use hexcore_sandbox::LinuxOsSandbox;
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

#[test]
fn emit_visual_is_auto_allowed_under_ask_edits_and_never_parks() {
    let mut repos = BTreeMap::new();
    repos.insert(String::from("repo"), PathBuf::from("."));
    let mut gate = build_workspace_policy_gate(&repos, false);
    let args = r#"{"title":"Flow","spec":{"kind":"pipeline","steps":[{"id":"a","label":"Plan"},{"id":"b","label":"Run"}]}}"#;
    let decision = gate.evaluate(ResolvedArgs {
        tool_name: String::from("emit_visual"),
        call_id: String::from("ev_gate_1"),
        canonical_json: String::from(args),
    });
    assert!(
        matches!(decision, GateDecision::Cleared { .. }),
        "emit_visual must be read-only Cleared under AskEdits, got {decision:?}"
    );
}

#[test]
fn emit_visual_rejects_dangling_edge_and_validates_pipeline() {
    let bad = r#"{"title":"Bad","spec":{"kind":"graph","nodes":[{"id":"a","label":"A"}],"edges":[{"from":"a","to":"missing"}]}}"#;
    let (bad_json, bad_ok, bad_denied) = exec_emit_visual(bad);
    assert!(!bad_ok);
    assert!(!bad_denied);
    assert!(bad_json.contains("dangling_edge"), "{bad_json}");

    let good = r#"{"title":"Turn Flow","spec":{"kind":"pipeline","steps":[{"id":"p","label":"Plan","status":"ok"},{"id":"e","label":"Exec","status":"active"}]}}"#;
    let (good_json, good_ok, good_denied) = exec_emit_visual(good);
    assert!(good_ok);
    assert!(!good_denied);
    assert!(good_json.contains("\"kind\":\"pipeline\""), "{good_json}");
    assert!(good_json.contains("visual_json"), "{good_json}");
}

#[test]
fn emit_visual_turn_publishes_checked_visual_evidence_card() {
    let specs = workspace_tool_specs_with_profile(false, ToolbeltProfile::full());
    assert!(specs.iter().any(|s| s.name == "emit_visual"));

    let mut fake = FakeLlmAdapter::new(8);
    let valid_args = r#"{"title":"Dual Lane","spec":{"kind":"pipeline","steps":[{"id":"plan","label":"Plan"},{"id":"exec","label":"Execute"}]}}"#;
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Emitting visual pipeline.",
        None,
        vec![FakeToolCall {
            call_id: String::from("ev_1"),
            tool_name: String::from("emit_visual"),
            args_json: String::from(valid_args),
        }],
    ));
    fake.push_script(FakeTurnScript::text("Rendered the dual-lane pipeline."));

    let mut cfg = SessionConfig::new(
        "emit-visual-oracle",
        "You are a helpful assistant.",
        "Illustrate the dual-lane pipeline.",
        "local-fake",
        "fake-model",
        4,
        1024,
        BTreeMap::new(),
        false,
        true,
    );
    cfg.edit_posture = Some(EditPosture::AskEdits);
    cfg.interactive_confirm = true;
    cfg.toolbelt_profile = ToolbeltProfile::full();

    let mut router = ModelRouter::new(&mut fake);
    let mut sess = PersistentSession::open(cfg, &router, None).expect("open session");
    let spent = AtomicU64::new(0);
    let mut sandbox = LinuxOsSandbox::default();
    let outcome = sess.run_user_turn(
        "Illustrate the dual-lane pipeline.",
        &mut router,
        &spent,
        &NoopTelemetryPort,
        None,
        None,
        &mut sandbox,
    );
    assert!(outcome.error.is_none(), "err={:?}", outcome.error);
    assert!(sess.parked_checkpoint().is_none(), "must not park");

    let cards = extract_visual_evidence(&outcome);
    assert_eq!(cards.len(), 1, "cards={cards:?}");
    assert_eq!(cards[0].0, "visual · pipeline");
    assert!(
        cards[0].1.contains("\"title\":\"Dual Lane\""),
        "{}",
        cards[0].1
    );

    // Also verify end-to-end UDS EvidencePublished emission through run_substrate_pool_loop.
    let mut fake_uds = FakeLlmAdapter::new(8);
    fake_uds.push_script(FakeTurnScript::reasoning_with_tools(
        "Emitting visual pipeline over UDS.",
        None,
        vec![FakeToolCall {
            call_id: String::from("ev_uds_1"),
            tool_name: String::from("emit_visual"),
            args_json: String::from(valid_args),
        }],
    ));
    fake_uds.push_script(FakeTurnScript::text("Done."));
    let mut pool_cfg = SessionConfig::new(
        "emit-visual-uds",
        "You are a helpful assistant.",
        "Illustrate.",
        "local-fake",
        "fake-model",
        4,
        1024,
        BTreeMap::new(),
        false,
        true,
    );
    pool_cfg.edit_posture = Some(EditPosture::AskEdits);
    pool_cfg.toolbelt_profile = ToolbeltProfile::full();
    let channel = SurfaceChannel::new(WorkItemId(1), 64, 64);
    let epoch = channel.v1_stream_epoch();
    let spent_uds = AtomicU64::new(0);
    std::thread::scope(|s| {
        let h = s.spawn(|| {
            let mut pool =
                SubstrateBackendPool::single("ep-primary", "fake-model", true, Box::new(fake_uds));
            run_substrate_pool_loop(
                &channel,
                &mut pool,
                &pool_cfg,
                &spent_uds,
                &NoopTelemetryPort,
            );
        });
        channel
            .v1_submit(
                None,
                hexcore_protocol::Submission {
                    request_id: 1,
                    work_item_id: 1,
                    kind: hexcore_protocol::SubmissionKind::NewTurn {
                        text: String::from("Illustrate."),
                        workflow: None,
                    },
                },
            )
            .expect("submit");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut cursor = 0u64;
        let mut all_evs = Vec::new();
        while std::time::Instant::now() < deadline {
            if let Ok(hexcore_protocol::ResponseResult::PollDeltasEvents { events, .. }) =
                channel.v1_poll_deltas(None, 1, cursor, &epoch, 128, Some(40))
            {
                for ev in events {
                    cursor = ev.seq;
                    all_evs.push(ev);
                }
                if all_evs
                    .iter()
                    .any(|e| matches!(e.payload, EventPayload::TurnDone { .. }))
                {
                    break;
                }
            }
        }
        channel.request_shutdown();
        let _ = h.join();
        assert!(
            all_evs.iter().any(|ev| matches!(
                &ev.payload,
                EventPayload::EvidencePublished {
                    title,
                    summary,
                    admission: EvidenceAdmission::Checked,
                    ..
                } if title == "visual · pipeline" && summary.contains("\"title\":\"Dual Lane\"")
            )),
            "expected checked `visual · pipeline` EvidencePublished on UDS stream, got {all_evs:?}"
        );
    });
}
