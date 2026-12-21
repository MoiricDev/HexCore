#![forbid(unsafe_code)]

//! Verifier oracles for HexCore release hardening:
//! 1. Turn and park-resume errors emit a visible v1 `TextDelta` carrying `[error]`
//!    and the concrete error text BEFORE `TurnStopped { reason: Error }`.
//! 2. Multi-tool park resume preserves executed sibling `ToolCallCard` events without
//!    emitting bogus `"0 verified workspace citations"`, preserves the original
//!    `WorkflowKind` across park/resume, and drains queued `Steer` + `Followup`.
//! 3. `web_verify_fact` pins warranted facts into `PersistentSession`'s cross-turn
//!    `EpistemicBlackboard` instead of dropping a local throwaway blackboard.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hexcore_kernel::epistemic::{EpistemicStatus, FactId};
use hexcore_kernel::json::Json;
use hexcore_kernel::ledger::WorkItemId;
use hexcore_ports::blackboard::FactBlackboardPort;
use hexcore_ports::model::StopReason as ModelStopReason;
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_protocol::{
    ApprovalScope, EventPayload, RequestOp, ResponseResult, SequencedEvent, StopReason,
    Submission as V1Submission, SubmissionKind, TurnLifecycleStatus, TurnStopReason, WorkflowKind,
};
use hexcore_runtime::{
    InteractiveSurfaceDriver, ModelRouter, PersistentSession, SessionConfig, SurfaceChannel,
};
use hexcore_sandbox::LinuxOsSandbox;
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript, FaultSchedule};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("hx-rh-{tag}-{}-{seq}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean old test dir");
    }
    fs::create_dir_all(&dir).expect("create test dir");
    dir
}

fn make_cfg(base: &Path, label: &str) -> (PathBuf, SessionConfig) {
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
        "Follow instructions precisely.",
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
    (repo_dir, cfg)
}

fn wait_for_worker_ready(channel: &SurfaceChannel, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let ResponseResult::ListModels {
            active_model_id, ..
        } = channel.v1_list_models()
            && active_model_id != "unconfigured"
        {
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

fn park_info(ev: &SequencedEvent) -> (u64, u64, String) {
    match &ev.payload {
        EventPayload::TurnParked {
            turn_id, approval, ..
        } => (*turn_id, ev.seq, approval.digest.clone()),
        other => panic!("expected TurnParked, got {other:?}"),
    }
}

fn fault_script(status: u16, message: &str) -> FakeTurnScript {
    FakeTurnScript {
        reasoning: None,
        visible: None,
        tool_calls: Vec::new(),
        pressure_tokens_override: None,
        stop_reason: ModelStopReason::EndTurn,
        fault: Some(FaultSchedule::ProviderHttpFault {
            status,
            message: String::from(message),
        }),
    }
}

#[test]
fn v1_turn_error_emits_visible_error_delta_before_turn_stopped() {
    let base = isolated_temp_dir("turn-err");
    let (_, cfg) = make_cfg(&base, "turn-err");
    let channel = SurfaceChannel::new(WorkItemId(1), 16, 128);
    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(32);
            fake.push_script(fault_script(503, "acumen unreachable: connection refused"));
            let mut router = ModelRouter::new(&mut fake);
            InteractiveSurfaceDriver::run_loop(&worker_chan, &mut router, &cfg, &spent, &telemetry);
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
                    kind: SubmissionKind::NewTurn {
                        text: String::from("ping acumen"),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn 1");

        let mut cursor = 0u64;
        let events = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnDone { .. }))
        });

        let stopped_idx = events
            .iter()
            .position(|e| {
                matches!(
                    e.payload,
                    EventPayload::TurnStopped {
                        reason: StopReason::Error,
                        ..
                    }
                )
            })
            .expect("expected TurnStopped{Error}");

        let err_idx = events
            .iter()
            .position(|e| match &e.payload {
                EventPayload::TextDelta { delta, .. } => {
                    delta.contains("[error]") && delta.contains("acumen unreachable")
                }
                _ => false,
            })
            .expect("expected visible v1 TextDelta carrying [error] and exact provider error");

        assert!(
            err_idx < stopped_idx,
            "error TextDelta (idx={err_idx}) must precede TurnStopped (idx={stopped_idx}); events={events:?}"
        );
        assert!(events.iter().any(|e| matches!(
            e.payload,
            EventPayload::TurnDone {
                success: false,
                stop_reason: TurnStopReason::Error,
                ..
            }
        )));

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    fs::remove_dir_all(&base).expect("cleanup temp dir");
}

#[test]
fn v1_park_resume_error_emits_visible_error_delta_before_turn_stopped() {
    let base = isolated_temp_dir("park-err");
    let (_, cfg) = make_cfg(&base, "park-err");
    let channel = SurfaceChannel::new(WorkItemId(1), 16, 128);
    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(32);
            fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Proposing write before upstream fault.",
                None,
                vec![FakeToolCall {
                    call_id: String::from("c1"),
                    tool_name: String::from("write_file"),
                    args_json: String::from(
                        r#"{"repo":"demo","rel_path":"err.txt","content":"hello"}"#,
                    ),
                }],
            ));
            fake.push_script(fault_script(502, "provider gateway timeout after resume"));
            let mut router = ModelRouter::new(&mut fake);
            InteractiveSurfaceDriver::run_loop(&worker_chan, &mut router, &cfg, &spent, &telemetry);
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
                    kind: SubmissionKind::NewTurn {
                        text: String::from("write file"),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn 1");

        let mut cursor = 0u64;
        let parked_evs = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
        });
        let parked = parked_evs
            .iter()
            .rev()
            .find(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
            .expect("parked event");
        let (tid, seq, digest) = park_info(parked);

        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 2,
                    work_item_id: 1,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: tid,
                        expected_seq: seq,
                        approved: true,
                        approved_digest: Some(digest),
                        scope: Some(ApprovalScope::Once),
                        note: None,
                    },
                },
            )
            .expect("resolve park");

        let resumed_evs = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnDone { .. }))
        });

        let stopped_idx = resumed_evs
            .iter()
            .position(|e| {
                matches!(
                    e.payload,
                    EventPayload::TurnStopped {
                        reason: StopReason::Error,
                        ..
                    }
                )
            })
            .expect("expected TurnStopped{Error} after park resume");

        let err_idx = resumed_evs
            .iter()
            .position(|e| match &e.payload {
                EventPayload::TextDelta { delta, .. } => {
                    delta.contains("[error]")
                        && delta.contains("provider gateway timeout after resume")
                }
                _ => false,
            })
            .expect("expected visible v1 error TextDelta on park resume before TurnStopped");

        assert!(
            err_idx < stopped_idx,
            "park-resume error TextDelta (idx={err_idx}) must precede TurnStopped (idx={stopped_idx})"
        );

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    fs::remove_dir_all(&base).expect("cleanup temp dir");
}

#[test]
fn multi_tool_park_preserves_tool_cards_workflow_and_drains_steer_and_followup() {
    let base = isolated_temp_dir("multi-park-full");
    let (repo_dir, cfg) = make_cfg(&base, "multi-park-full");
    let channel = SurfaceChannel::new(WorkItemId(1), 16, 256);
    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(32);
            fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Writing two files in engineering workflow.",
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
            fake.push_script(FakeTurnScript::text("Both engineering files written."));
            fake.push_script(FakeTurnScript::text("Queued steer handled cleanly."));
            fake.push_script(FakeTurnScript::text("Queued followup handled cleanly."));
            let mut router = ModelRouter::new(&mut fake);
            InteractiveSurfaceDriver::run_loop(&worker_chan, &mut router, &cfg, &spent, &telemetry);
        });

        wait_for_worker_ready(&channel, Duration::from_secs(5));
        let ResponseResult::Hello {
            client_id: cid,
            stream_epoch: ep,
            ..
        } = channel.v1_hello(&[String::from("soft_interrupt")])
        else {
            panic!("expected hello");
        };

        channel
            .v1_submit(
                Some(&cid),
                V1Submission {
                    request_id: 1,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("write one.txt and two.txt"),
                        workflow: Some(WorkflowKind::Engineering),
                    },
                },
            )
            .expect("submit engineering turn");

        let mut cursor = 0u64;
        let evs_p1 = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
        });
        let p1 = evs_p1
            .iter()
            .rev()
            .find(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
            .expect("first park");
        let (tid1, seq1, dig1) = park_info(p1);

        // Queue both a Steer and a Followup while the turn is parked.
        channel
            .v1_submit(
                Some(&cid),
                V1Submission {
                    request_id: 2,
                    work_item_id: 1,
                    kind: SubmissionKind::Steer {
                        text: String::from("after writing, confirm both files"),
                    },
                },
            )
            .expect("queue steer while parked");
        channel
            .v1_submit(
                Some(&cid),
                V1Submission {
                    request_id: 3,
                    work_item_id: 1,
                    kind: SubmissionKind::Followup {
                        text: String::from("now run final check"),
                    },
                },
            )
            .expect("queue followup while parked");

        // Approve tool 1; tool 2 must re-park while emitting ToolCallCard for tool 1
        // and NEVER emitting bogus "0 verified workspace citations".
        channel
            .v1_submit(
                Some(&cid),
                V1Submission {
                    request_id: 4,
                    work_item_id: 1,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: tid1,
                        expected_seq: seq1,
                        approved: true,
                        approved_digest: Some(dig1),
                        scope: Some(ApprovalScope::Once),
                        note: None,
                    },
                },
            )
            .expect("approve tool 1");

        let evs_p2 = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
        });
        assert!(
            repo_dir.join("one.txt").exists(),
            "first sibling write must execute"
        );
        assert!(
            evs_p2.iter().any(|e| matches!(
                &e.payload,
                EventPayload::ToolCallCard {
                    tool_name,
                    args_preview,
                    ..
                } if tool_name == "write_file" && args_preview.contains("one.txt")
            )),
            "re-park after executing sibling tool 1 must emit ToolCallCard for one.txt; events={evs_p2:?}"
        );
        assert!(
            !evs_p2.iter().any(|e| matches!(
                &e.payload,
                EventPayload::EvidencePublished { summary, .. }
                    if summary.contains("0 verified workspace citations")
            )),
            "re-park must not emit bogus '0 verified workspace citations'; events={evs_p2:?}"
        );

        let p2 = evs_p2
            .iter()
            .rev()
            .find(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
            .expect("second park");
        let (tid2, seq2, dig2) = park_info(p2);

        // Approve tool 2; turn 1 finishes with preserved Engineering workflow,
        // then queued Steer and Followup both drain and complete cleanly.
        channel
            .v1_submit(
                Some(&cid),
                V1Submission {
                    request_id: 5,
                    work_item_id: 1,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: tid2,
                        expected_seq: seq2,
                        approved: true,
                        approved_digest: Some(dig2),
                        scope: Some(ApprovalScope::Once),
                        note: None,
                    },
                },
            )
            .expect("approve tool 2");

        let evs_done = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .filter(|e| matches!(e.payload, EventPayload::TurnDone { .. }))
                .count()
                >= 3
        });

        assert!(
            repo_dir.join("two.txt").exists(),
            "second sibling write must execute"
        );
        assert!(
            evs_done.iter().any(|e| matches!(
                &e.payload,
                EventPayload::WorkflowProgress {
                    turn_id,
                    workflow,
                    completed_steps,
                    total_steps,
                    ..
                } if *turn_id == tid1 && workflow == "engineering" && completed_steps == total_steps && *total_steps > 1
            )),
            "original Engineering workflow must survive park/resume and emit completed progress for turn {tid1}; events={evs_done:?}"
        );

        let Some(Ok(ResponseResult::Snapshot {
            turn_status,
            visible_records,
            ..
        })) = channel.v1_dispatch(None, &RequestOp::Snapshot { work_item_id: 1 })
        else {
            panic!("expected snapshot");
        };
        assert_eq!(turn_status, TurnLifecycleStatus::Sealed);
        let assistant_texts: Vec<&str> = visible_records
            .iter()
            .filter_map(|r| match &r.payload {
                hexcore_protocol::VisibleRecordKind::AssistantMessage { visible_text, .. } => {
                    Some(visible_text.as_str())
                }
                _ => None,
            })
            .collect();
        let joined = assistant_texts.join("\n");
        assert!(
            joined.contains("Both engineering files written."),
            "resumed turn response missing: {joined}"
        );
        assert!(
            joined.contains("Queued steer handled cleanly."),
            "queued steer was not drained on park resume: {joined}"
        );
        assert!(
            joined.contains("Queued followup handled cleanly."),
            "queued followup was not drained after park resume: {joined}"
        );

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    fs::remove_dir_all(&base).expect("cleanup temp dir");
}

#[test]
fn web_verify_fact_pins_warranted_facts_into_session_blackboard() {
    let base = isolated_temp_dir("bb-persist");
    let (repo_dir, mut cfg) = make_cfg(&base, "bb-persist");
    cfg.interactive_confirm = false;
    cfg.allow_net = true;

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock")
        .as_secs();
    let realms_dir = repo_dir.join(".hexcore");
    fs::create_dir_all(&realms_dir).expect("mkdir .hexcore");
    let canon_line = format!(
        r#"{{"id":"canon-1","subject":"deepseek-v4p1-flash-1214","predicate":"context_window","object":"1048576","tier":"primary_authority","source_url":"https://huggingface.co/deepseek-ai/deepseek-v4p1-flash-1214","verbatim_quote":"context_window=1048576","doc_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","byte_offset":0,"byte_len":22,"observed_at":{now_s},"valid_from":{now_s}}}"#
    );
    fs::write(
        realms_dir.join("realms_canon.jsonl"),
        format!("{canon_line}\n"),
    )
    .expect("write realms canon");

    let mut fake = FakeLlmAdapter::new(32);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Verifying context window from Realms canon.",
        None,
        vec![FakeToolCall {
            call_id: String::from("wv-1"),
            tool_name: String::from("web_verify_fact"),
            args_json: String::from(
                r#"{"query":"deepseek-v4p1-flash-1214 context_window","subject":"deepseek-v4p1-flash-1214","predicate":"context_window"}"#,
            ),
        }],
    ));
    fake.push_script(FakeTurnScript::text(
        "Verified deepseek-v4p1-flash-1214 context_window=1048576.",
    ));

    let mut router = ModelRouter::new(&mut fake);
    let mut session = PersistentSession::open(cfg, &router, None).expect("open session");
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;

    let mut sandbox = LinuxOsSandbox::default();
    let outcome = session.run_user_turn(
        "What is deepseek-v4p1-flash-1214 context_window?",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sandbox,
    );
    assert_eq!(outcome.error, None, "turn failed: {:?}", outcome.error);

    let tool_res = outcome
        .trajectory
        .iter()
        .flat_map(|t| t.tool_executions.iter())
        .find(|tc| tc.tool_name == "web_verify_fact")
        .expect("expected web_verify_fact tool execution");
    assert!(
        tool_res.ok,
        "web_verify_fact failed: {}",
        tool_res.result_json
    );

    let parsed = Json::parse(&tool_res.result_json).expect("parse web_verify_fact json");
    let fact_ids = parsed
        .field("blackboard_fact_ids")
        .and_then(Json::as_array)
        .expect("web_verify_fact result must include blackboard_fact_ids");
    assert!(
        !fact_ids.is_empty(),
        "expected non-empty blackboard_fact_ids in {}",
        tool_res.result_json
    );
    for id_val in fact_ids {
        let fid = id_val.as_u64().expect("u64 fact id");
        assert_eq!(
            session.blackboard().status_of(FactId(fid)),
            Some(EpistemicStatus::Verified),
            "FactId({fid}) reported by web_verify_fact must be pinned as Verified in PersistentSession.blackboard()"
        );
    }

    let zone3 = session.blackboard().project_zone3_slice(4096);
    assert!(
        zone3.contains("[VERIFIED]")
            && zone3.contains("deepseek-v4p1-flash-1214")
            && zone3.contains("context_window=1048576"),
        "PersistentSession blackboard Zone 3 projection must contain pinned web_verify_fact claim; got:\n{zone3}"
    );

    fs::remove_dir_all(&base).expect("cleanup temp dir");
}

#[test]
fn v1_disconnect_prunes_clients_and_revokes_soft_interrupt_capability() {
    let ch = SurfaceChannel::new(WorkItemId(99), 16, 64);
    let ResponseResult::Hello { client_id: c1, .. } =
        ch.v1_hello(&[String::from("soft_interrupt")])
    else {
        panic!("expected hello c1");
    };
    let ResponseResult::Hello { client_id: c2, .. } = ch.v1_hello(&[]) else {
        panic!("expected hello c2");
    };
    assert_eq!(ch.v1_connected_client_count(), 2);
    assert!(ch.v1_client_allows_soft_interrupt(Some(&c1)));

    assert!(ch.v1_disconnect(&c1));
    assert!(!ch.v1_disconnect(&c1));
    assert_eq!(ch.v1_connected_client_count(), 1);
    assert!(!ch.v1_client_allows_soft_interrupt(Some(&c1)));

    assert!(ch.v1_disconnect(&c2));
    assert_eq!(ch.v1_connected_client_count(), 0);
}
