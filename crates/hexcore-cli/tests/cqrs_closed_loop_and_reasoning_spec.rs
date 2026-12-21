#![forbid(unsafe_code)]

//! Closed-loop CQRS `SurfaceChannel` <-> `InteractiveSurfaceDriver` <-> `SessionSupervisor` specification tests:
//! - Verifies `/reasoning max` (`ControlCommand::SetReasoning`) & initial `SessionConfig::reasoning_effort` round-trip
//! - Verifies `EventStreamPort::snapshot` visible record resync on `SessionNew`, `SessionSwitch`, and `UndoTurn`
//! - Verifies `SetPosture { posture: "no-bars", confirmed_nobars: true }`
//! - Verifies CLI `--reasoning max`, `--service-tier flex`, and `--confined-home` flags
//! - Verifies cold WAL restart under `ReasoningEffort::Auto` preserves parked `write_file` approval,
//!   `unified_diff`, and digest-bound `SubmissionKind::ResolvePark`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicU64;
use std::thread;
use std::time::{Duration, Instant};

use hexcore_ports::containment::EditPosture;
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::{
    ControlCommand, DeltaBatch, EventStreamPort, RequestId, SequencedEvent, Submission,
    SubmissionKind, SubmissionPort, SurfaceEvent, TurnId, TurnStatus, WorkItemId,
};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::{InteractiveSurfaceDriver, ModelRouter, SessionConfig, SurfaceChannel};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hx-cli-cqrs-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct HeadlessSurfaceObserver {
    cursor: u64,
    active_session: String,
    reasoning_badge: String,
    turn_status: TurnStatus,
    parked_turn: Option<TurnId>,
    parked_digest: Option<[u8; 32]>,
    parked_diff: Option<String>,
    no_bars: bool,
    events: Vec<SurfaceEvent>,
}

impl HeadlessSurfaceObserver {
    fn new() -> Self {
        Self {
            cursor: 0,
            active_session: String::from("default"),
            reasoning_badge: String::new(),
            turn_status: TurnStatus::Idle,
            parked_turn: None,
            parked_digest: None,
            parked_diff: None,
            no_bars: false,
            events: Vec::new(),
        }
    }

    fn poll(&mut self, evt: &mut SurfaceChannel, wi: WorkItemId) {
        if let Ok(DeltaBatch::Events { events, head_seq }) = evt.poll_deltas(wi, self.cursor, 64) {
            self.cursor = head_seq;
            for SequencedEvent { payload, .. } in events {
                match &payload {
                    SurfaceEvent::TurnStarted { .. } => self.turn_status = TurnStatus::Active,
                    SurfaceEvent::TurnFinished { status, .. } => self.turn_status = *status,
                    SurfaceEvent::TurnParked {
                        turn_id,
                        prompt_digest,
                        approval,
                        ..
                    } => {
                        self.turn_status = TurnStatus::Parked;
                        self.parked_turn = Some(*turn_id);
                        self.parked_digest = *prompt_digest;
                        self.parked_diff = approval.as_ref().and_then(|a| a.unified_diff.clone());
                    }
                    SurfaceEvent::ControlApplied {
                        command,
                        ok,
                        active_session,
                        reasoning_effort,
                        ..
                    } if *ok => {
                        self.active_session = active_session.clone();
                        if let Some(eff) = reasoning_effort {
                            self.reasoning_badge = eff.to_ascii_uppercase();
                        }
                        match command {
                            ControlCommand::SessionNew { .. } => {
                                self.turn_status = TurnStatus::Idle;
                                self.parked_turn = None;
                                self.parked_digest = None;
                                self.parked_diff = None;
                            }
                            ControlCommand::SetPosture {
                                posture,
                                confirmed_nobars,
                            } if posture == "no-bars" && *confirmed_nobars => {
                                self.no_bars = true;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
                self.events.push(payload);
            }
        }
    }
}

fn wait_until<F>(
    obs: &mut HeadlessSurfaceObserver,
    evt: &mut SurfaceChannel,
    wi: WorkItemId,
    timeout: Duration,
    mut pred: F,
) where
    F: FnMut(&HeadlessSurfaceObserver, &SurfaceChannel) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        obs.poll(evt, wi);
        if pred(obs, evt) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for CQRS state"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn submit_kind(sub: &mut SurfaceChannel, wi: WorkItemId, req_id: u128, kind: SubmissionKind) {
    sub.submit(Submission {
        request_id: RequestId(req_id),
        work_item_id: wi,
        kind,
    })
    .expect("submit CQRS command");
}

fn snapshot_bodies(evt: &SurfaceChannel, wi: WorkItemId) -> Vec<String> {
    evt.snapshot(wi)
        .expect("snapshot")
        .visible_records
        .into_iter()
        .map(|rec| format!("{:?}", rec.kind))
        .collect()
}

#[test]
fn closed_loop_cqrs_resyncs_snapshot_on_session_switch_and_undo_and_routes_reasoning_max() {
    let dir = temp_dir("closed-loop");
    let wal_dir = dir.join("wal");
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("mkdir home");

    let wi = WorkItemId(1);
    let channel = SurfaceChannel::new(wi, 64, 256);
    let mut sub_port = channel.clone();
    let mut evt_port = channel.clone();

    let mut base_cfg = SessionConfig::new(
        "default",
        "You are HexCore.",
        "",
        "fireworks",
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        4,
        256,
        BTreeMap::new(),
        false,
        true,
    );
    base_cfg.agent_home_override = Some(home_dir);
    base_cfg.wal_dir = Some(wal_dir);
    base_cfg.reasoning_effort = ReasoningEffort::High;

    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;

    thread::scope(|scope| {
        let _guard = channel.shutdown_guard();
        let worker_chan = channel.clone();
        scope.spawn(move || {
            let mut fake = FakeLlmAdapter::new(16);
            fake.push_script(FakeTurnScript::text("Alpha response in default session."));
            fake.push_script(FakeTurnScript::text("Beta response to be undone."));
            let mut router = ModelRouter::from_backend(&mut fake);
            InteractiveSurfaceDriver::run_loop(
                &worker_chan,
                &mut router,
                &base_cfg,
                &spent,
                &telemetry,
            );
            assert_eq!(fake.active_reasoning_effort(), ReasoningEffort::Max);
        });

        let mut obs = HeadlessSurfaceObserver::new();
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |o, _| o.reasoning_badge == "HIGH",
        );

        submit_kind(
            &mut sub_port,
            wi,
            1,
            SubmissionKind::Control(ControlCommand::SetReasoning {
                effort: String::from("max"),
            }),
        );
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |o, _| o.reasoning_badge == "MAX",
        );

        submit_kind(
            &mut sub_port,
            wi,
            2,
            SubmissionKind::NewTurn {
                text: String::from("Prompt Alpha"),
                workflow: None,
            },
        );
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |o, e| {
                o.turn_status == TurnStatus::Sealed
                    && snapshot_bodies(e, wi)
                        .iter()
                        .any(|b| b.contains("Alpha response"))
            },
        );

        submit_kind(
            &mut sub_port,
            wi,
            3,
            SubmissionKind::NewTurn {
                text: String::from("Prompt Beta"),
                workflow: None,
            },
        );
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |o, e| {
                o.turn_status == TurnStatus::Sealed
                    && snapshot_bodies(e, wi)
                        .iter()
                        .any(|b| b.contains("Beta response"))
            },
        );

        submit_kind(
            &mut sub_port,
            wi,
            4,
            SubmissionKind::Control(ControlCommand::SessionNew {
                name: String::from("clean"),
            }),
        );
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |o, e| o.active_session == "clean" && snapshot_bodies(e, wi).is_empty(),
        );

        submit_kind(
            &mut sub_port,
            wi,
            5,
            SubmissionKind::Control(ControlCommand::SessionSwitch {
                name: String::from("default"),
            }),
        );
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |o, e| {
                o.active_session == "default"
                    && snapshot_bodies(e, wi)
                        .iter()
                        .any(|b| b.contains("Beta response"))
            },
        );

        submit_kind(
            &mut sub_port,
            wi,
            6,
            SubmissionKind::Control(ControlCommand::UndoTurn),
        );
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |_, e| {
                let bodies = snapshot_bodies(e, wi);
                bodies.iter().any(|b| b.contains("Alpha response"))
                    && !bodies.iter().any(|b| b.contains("Beta response"))
            },
        );

        submit_kind(
            &mut sub_port,
            wi,
            7,
            SubmissionKind::Control(ControlCommand::SetPosture {
                posture: String::from("no-bars"),
                confirmed_nobars: true,
            }),
        );
        wait_until(
            &mut obs,
            &mut evt_port,
            wi,
            Duration::from_secs(10),
            |o, _| o.no_bars,
        );
    });

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_accepts_reasoning_max_service_tier_flex_and_confined_home_flags() {
    let dir = temp_dir("cli-flags");
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_hexcore"));
    let out = Command::new(bin)
        .env("HEXCORE_AGENT_HOME", &dir)
        .args([
            "run",
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "--confined-home",
            "--service-tier",
            "flex",
            "--reasoning",
            "max",
            "--enable-forge",
            "--enable-cloud",
            "Verify CLI flags",
        ])
        .output()
        .expect("run hexcore");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI execution failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cold_wal_restart_under_auto_reasoning_and_session_switch_preserve_parked_approval_and_digest_resolution()
 {
    let dir = temp_dir("parked-cold-restart");
    let wal_dir = dir.join("wal");
    let home_dir = dir.join("home");
    let repo_dir = dir.join("repo");
    fs::create_dir_all(&home_dir).expect("mkdir home");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");

    let mut base_cfg = SessionConfig::new(
        "default",
        "You are HexCore.",
        "",
        "fireworks",
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        4,
        256,
        BTreeMap::from([(String::from("repo"), repo_dir.clone())]),
        false,
        true,
    );
    base_cfg.interactive_confirm = true;
    base_cfg.edit_posture = Some(EditPosture::AskEdits);
    base_cfg.reasoning_effort = ReasoningEffort::Auto;
    base_cfg.agent_home_override = Some(home_dir);
    base_cfg.wal_dir = Some(wal_dir);

    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;
    let cfg_ref = &base_cfg;
    let spent_ref = &spent;
    let tel_ref = &telemetry;
    let wi = WorkItemId(1);

    {
        let channel = SurfaceChannel::new(wi, 64, 256);
        let mut sub_port = channel.clone();
        let mut evt_port = channel.clone();
        thread::scope(|scope| {
            let _guard = channel.shutdown_guard();
            let worker_chan = channel.clone();
            scope.spawn(move || {
                let mut fake = FakeLlmAdapter::new(8);
                fake.push_script(FakeTurnScript::reasoning_with_tools(
                    "Proposing write_file under AskEdits posture.",
                    None,
                    vec![FakeToolCall {
                        call_id: String::from("call_write_1"),
                        tool_name: String::from("write_file"),
                        args_json: String::from(
                            r#"{"repo":"repo","rel_path":"parked.txt","content":"hello parked wal\n"}"#,
                        ),
                    }],
                ));
                let mut router = ModelRouter::from_backend(&mut fake);
                InteractiveSurfaceDriver::run_loop(
                    &worker_chan,
                    &mut router,
                    cfg_ref,
                    spent_ref,
                    tel_ref,
                );
            });

            let mut obs = HeadlessSurfaceObserver::new();
            submit_kind(
                &mut sub_port,
                wi,
                10,
                SubmissionKind::NewTurn {
                    text: String::from("Write parked.txt"),
                    workflow: None,
                },
            );
            wait_until(
                &mut obs,
                &mut evt_port,
                wi,
                Duration::from_secs(10),
                |o, _| o.turn_status == TurnStatus::Parked && o.parked_digest.is_some(),
            );
        });
    }
    assert!(
        !repo_dir.join("parked.txt").exists(),
        "parked write_file must not execute before human approval"
    );

    {
        let channel = SurfaceChannel::new(wi, 64, 256);
        let mut sub_port = channel.clone();
        let mut evt_port = channel.clone();
        thread::scope(|scope| {
            let _guard = channel.shutdown_guard();
            let worker_chan = channel.clone();
            scope.spawn(move || {
                let mut fake = FakeLlmAdapter::new(8);
                fake.push_script(FakeTurnScript::text(
                    "Parked write_file applied and sealed.",
                ));
                let mut router = ModelRouter::from_backend(&mut fake);
                InteractiveSurfaceDriver::run_loop(
                    &worker_chan,
                    &mut router,
                    cfg_ref,
                    spent_ref,
                    tel_ref,
                );
            });

            let mut obs = HeadlessSurfaceObserver::new();
            wait_until(
                &mut obs,
                &mut evt_port,
                wi,
                Duration::from_secs(10),
                |o, _| o.turn_status == TurnStatus::Parked && o.parked_digest.is_some(),
            );
            assert!(
                obs.parked_diff
                    .as_deref()
                    .is_some_and(|d| d.contains("hello parked wal")),
                "cold WAL restart must preserve unified_diff: {:?}",
                obs.parked_diff
            );

            submit_kind(
                &mut sub_port,
                wi,
                20,
                SubmissionKind::Control(ControlCommand::SessionNew {
                    name: String::from("scratch"),
                }),
            );
            wait_until(
                &mut obs,
                &mut evt_port,
                wi,
                Duration::from_secs(10),
                |o, _| {
                    o.active_session == "scratch"
                        && o.turn_status == TurnStatus::Idle
                        && o.parked_digest.is_none()
                },
            );

            submit_kind(
                &mut sub_port,
                wi,
                21,
                SubmissionKind::Control(ControlCommand::SessionSwitch {
                    name: String::from("default"),
                }),
            );
            wait_until(
                &mut obs,
                &mut evt_port,
                wi,
                Duration::from_secs(10),
                |o, _| {
                    o.active_session == "default"
                        && o.turn_status == TurnStatus::Parked
                        && o.parked_digest.is_some()
                },
            );

            let turn_id = obs.parked_turn.expect("parked turn_id");
            let digest = obs.parked_digest.expect("parked digest");
            submit_kind(
                &mut sub_port,
                wi,
                22,
                SubmissionKind::ResolvePark {
                    turn_id,
                    approved: true,
                    approved_digest: Some(digest),
                    note: None,
                },
            );
            wait_until(
                &mut obs,
                &mut evt_port,
                wi,
                Duration::from_secs(10),
                |o, _| o.turn_status == TurnStatus::Sealed,
            );
        });
    }

    assert_eq!(
        fs::read_to_string(repo_dir.join("parked.txt")).expect("parked.txt written after approval"),
        "hello parked wal\n"
    );
    let _ = fs::remove_dir_all(&dir);
}
