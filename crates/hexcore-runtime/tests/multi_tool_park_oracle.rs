#![forbid(unsafe_code)]

//! Verifier oracle for multi-tool confirmation parking via protocol v1:
//! when a step proposes two confirmation-gated tools (`tc: 1`, `tc: 2`),
//! approving `tc: 1` must drain `state.queued_tools` and cleanly park `tc: 2`
//! instead of entering `run_turn_loop` from `Phase6GateConcreteArgs` and
//! poisoning the session.

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use hexcore_kernel::ledger::WorkItemId;
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_protocol::{
    ApprovalScope, EventPayload, RequestOp, ResponseResult, SequencedEvent,
    Submission as V1Submission, TurnLifecycleStatus, VisibleRecord,
};
use hexcore_runtime::{InteractiveSurfaceDriver, ModelRouter, SessionConfig, SurfaceChannel};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

struct SnapView {
    visible_records: Vec<VisibleRecord>,
    parked: Option<SequencedEvent>,
}

fn park_info(ev: &SequencedEvent) -> (u64, u64, String) {
    match &ev.payload {
        EventPayload::TurnParked {
            turn_id, approval, ..
        } => (*turn_id, ev.seq, approval.digest.clone()),
        other => panic!("expected TurnParked, got {other:?}"),
    }
}

fn wait_for_status(
    channel: &SurfaceChannel,
    wi: u128,
    want: TurnLifecycleStatus,
    timeout: Duration,
) -> SnapView {
    let deadline = Instant::now() + timeout;
    let mut last_seen = String::from("none");
    loop {
        if let Some(Ok(ResponseResult::Snapshot {
            turn_status,
            visible_records,
            parked,
            ..
        })) = channel.v1_dispatch(None, &RequestOp::Snapshot { work_item_id: wi })
        {
            if turn_status == want {
                return SnapView {
                    visible_records,
                    parked,
                };
            }
            last_seen = format!(
                "status={turn_status:?} parked={} records={visible_records:?}",
                parked.is_some()
            );
            if let Ok(hexcore_ports::surface::DeltaBatch::Events { events, .. }) =
                channel.wait_deltas(WorkItemId(wi), 0, 128, Duration::from_millis(5))
            {
                let errs: Vec<String> = events
                    .into_iter()
                    .filter_map(|e| match e.payload {
                        hexcore_ports::surface::SurfaceEvent::TextDelta { delta, .. }
                            if delta.contains("[error]") =>
                        {
                            Some(delta)
                        }
                        _ => None,
                    })
                    .collect();
                if !errs.is_empty() {
                    last_seen.push_str(&format!(" errors={errs:?}"));
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for status {want:?}; last seen: {last_seen}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn multi_tool_park_drains_queued_tools_without_poisoning_session() {
    let base =
        std::env::temp_dir().join(format!("hexcore-park-v1-multi-tool-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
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
        "park-v1-multi-tool",
        "Write requested files.",
        "",
        "fake",
        "llm-fake",
        8,
        1024,
        repos,
        false,
        true,
    );
    cfg.wal_dir = Some(wal_dir);
    cfg.work_item_id = 1;
    cfg.interactive_confirm = true;

    let channel = SurfaceChannel::new(WorkItemId(1), 16, 128);
    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(32);
            fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Writing two files.",
                None,
                vec![
                    FakeToolCall {
                        call_id: String::from("c1"),
                        tool_name: String::from("write_file"),
                        args_json: String::from(
                            r#"{"repo":"demo","rel_path":"one.txt","content":"first"}"#,
                        ),
                    },
                    FakeToolCall {
                        call_id: String::from("c2"),
                        tool_name: String::from("write_file"),
                        args_json: String::from(
                            r#"{"repo":"demo","rel_path":"two.txt","content":"second"}"#,
                        ),
                    },
                ],
            ));
            fake.push_script(FakeTurnScript::text("Wrote both files cleanly."));
            fake.push_script(FakeTurnScript::text("Follow-up succeeded."));
            let mut router = ModelRouter::new(&mut fake);
            InteractiveSurfaceDriver::run_loop(&worker_chan, &mut router, &cfg, &spent, &telemetry);
        });

        let sub1 = channel.v1_submit(
            None,
            V1Submission {
                request_id: 1,
                work_item_id: 1,
                kind: hexcore_protocol::SubmissionKind::NewTurn {
                    text: String::from("write one and two"),
                    workflow: None,
                },
            },
        );
        assert!(sub1.is_ok(), "turn 1 submit failed: {sub1:?}");

        let snap1 = wait_for_status(
            &channel,
            1,
            TurnLifecycleStatus::Parked,
            Duration::from_secs(5),
        );
        let p1 = snap1.parked.expect("first parked tool");
        let (tid1, seq1, d1) = park_info(&p1);

        let r1 = channel.v1_submit(
            None,
            V1Submission {
                request_id: 2,
                work_item_id: 1,
                kind: hexcore_protocol::SubmissionKind::ResolvePark {
                    turn_id: tid1,
                    expected_seq: seq1,
                    approved: true,
                    approved_digest: Some(d1),
                    scope: Some(ApprovalScope::Once),
                    note: None,
                },
            },
        );
        assert!(r1.is_ok(), "resolve park 1 failed: {r1:?}");

        let snap2 = wait_for_status(
            &channel,
            1,
            TurnLifecycleStatus::Parked,
            Duration::from_secs(5),
        );
        let p2 = snap2.parked.expect("second parked tool");
        let (tid2, seq2, d2) = park_info(&p2);
        assert_ne!(seq2, seq1, "second park must advance seq");
        assert!(
            repo_dir.join("one.txt").exists(),
            "first file must be written"
        );

        let r2 = channel.v1_submit(
            None,
            V1Submission {
                request_id: 3,
                work_item_id: 1,
                kind: hexcore_protocol::SubmissionKind::ResolvePark {
                    turn_id: tid2,
                    expected_seq: seq2,
                    approved: true,
                    approved_digest: Some(d2),
                    scope: Some(ApprovalScope::Once),
                    note: None,
                },
            },
        );
        assert!(r2.is_ok(), "resolve park 2 failed: {r2:?}");

        let sealed1 = wait_for_status(
            &channel,
            1,
            TurnLifecycleStatus::Sealed,
            Duration::from_secs(5),
        );
        assert!(sealed1.parked.is_none());
        assert!(
            repo_dir.join("two.txt").exists(),
            "second file must be written"
        );
        let joined1: String = sealed1
            .visible_records
            .iter()
            .filter_map(|r| match &r.payload {
                hexcore_protocol::VisibleRecordKind::AssistantMessage { visible_text, .. } => {
                    Some(visible_text.as_str())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined1.contains("Wrote both files cleanly.") && !joined1.contains("[error]"),
            "turn 1 must synthesize cleanly without error: {joined1}"
        );

        let prev_len = sealed1.visible_records.len();
        let sub2 = channel.v1_submit(
            None,
            V1Submission {
                request_id: 4,
                work_item_id: 1,
                kind: hexcore_protocol::SubmissionKind::NewTurn {
                    text: String::from("follow up"),
                    workflow: None,
                },
            },
        );
        assert!(sub2.is_ok(), "turn 2 must not be poisoned: {sub2:?}");
        let deadline = Instant::now() + Duration::from_secs(5);
        let sealed2 = loop {
            let snap = wait_for_status(
                &channel,
                1,
                TurnLifecycleStatus::Sealed,
                Duration::from_secs(5),
            );
            if snap.visible_records.len() > prev_len {
                break snap;
            }
            assert!(Instant::now() < deadline, "timed out waiting for turn 2");
            std::thread::sleep(Duration::from_millis(15));
        };
        assert!(sealed2.visible_records.iter().any(|r| matches!(
            &r.payload,
            hexcore_protocol::VisibleRecordKind::AssistantMessage { visible_text, .. }
                if visible_text.contains("Follow-up succeeded.")
        )));

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    let _ = fs::remove_dir_all(&base);
}
