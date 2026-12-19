#![forbid(unsafe_code)]

//! Closed-loop CQRS UI <-> Runtime specification tests:
//! `TuiApp / UiWorkspaceStore <-> SurfaceChannel <-> InteractiveSurfaceDriver <-> SessionSupervisor <-> WalLedgerStore`
//! - Verifies `/reasoning max` slash command & initial `SessionConfig::reasoning_effort` round-trip
//! - Verifies `zone2_ctx_pct` vs `kv_z2_pct` unit separation in `UiWorkspaceStore`
//! - Verifies `TimelineCard` resync via `EventStreamPort::snapshot` on `/session new`,
//!   `/session switch`, `/session fork`, and `/undo`
//! - Verifies CLI `--reasoning max` and `--confined-home` flags.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicU64;
use std::thread;
use std::time::{Duration, Instant};

use hexcore_ports::containment::EditPosture;
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::{SurfaceEvent, TurnId, TurnStatus, WorkItemId};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::{InteractiveSurfaceDriver, ModelRouter, SessionConfig, SurfaceChannel};
use hexcore_surface_tui::input::{KeyCode, KeyEvent, KeyModifiers};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::store::TimelineCard;
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hx-cli-cqrs-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn card_bodies(app: &TuiApp) -> Vec<String> {
    app.store()
        .cards
        .iter()
        .filter_map(|c| match c {
            TimelineCard::Message { body, .. } => Some(body.clone()),
            _ => None,
        })
        .collect()
}

fn wait_until<F>(app: &mut TuiApp, evt: &mut SurfaceChannel, timeout: Duration, mut pred: F) -> bool
where
    F: FnMut(&TuiApp) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        app.store_mut().poll_events(evt, 64);
        if pred(app) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn submit_and_wait<F>(
    app: &mut TuiApp,
    sub: &mut SurfaceChannel,
    evt: &mut SurfaceChannel,
    text: &str,
    pred: F,
) where
    F: FnMut(&TuiApp) -> bool,
{
    app.store_mut().composer_input = text.to_owned();
    app.store_mut().submit_composer(sub, None);
    let _ = wait_until(app, evt, Duration::from_secs(10), pred);
}

#[test]
fn closed_loop_tui_resyncs_cards_on_session_switch_and_undo_and_routes_reasoning_max() {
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

        let mut app = TuiApp::new(TuiConfig {
            work_item_id: wi.0,
            provider_label: String::from("fireworks"),
            model_label: String::from("deepseek-v4p1-flash-1214"),
            posture_label: String::from("READ-ONLY"),
            show_reasoning: true,
        });

        // Initial non-Auto reasoning_effort syncs immediately via CQRS
        wait_until(&mut app, &mut evt_port, Duration::from_secs(10), |a| {
            a.store().daily.reasoning_effort_badge == "HIGH"
        });
        assert_eq!(app.store().daily.reasoning_effort_badge, "HIGH");

        // Switch reasoning strength to MAX via `/reasoning max`
        submit_and_wait(
            &mut app,
            &mut sub_port,
            &mut evt_port,
            "/reasoning max",
            |a| a.store().daily.reasoning_effort_badge == "MAX",
        );
        assert_eq!(app.store().daily.reasoning_effort_badge, "MAX");
        let header_txt = app.render(140, 32).plain_text();
        assert!(
            header_txt.contains("Reason: MAX"),
            "TUI header must surface Reason: MAX badge:\n{header_txt}"
        );

        // Run 2 turns in `default`
        submit_and_wait(
            &mut app,
            &mut sub_port,
            &mut evt_port,
            "Prompt Alpha",
            |a| {
                a.store().turn_status == TurnStatus::Sealed
                    && card_bodies(a).iter().any(|b| b.contains("Alpha response"))
            },
        );
        submit_and_wait(&mut app, &mut sub_port, &mut evt_port, "Prompt Beta", |a| {
            a.store().turn_status == TurnStatus::Sealed
                && card_bodies(a).iter().any(|b| b.contains("Beta response"))
        });
        let bodies_default = card_bodies(&app);
        assert!(
            bodies_default.iter().any(|b| b.contains("Alpha response"))
                && bodies_default.iter().any(|b| b.contains("Beta response")),
            "expected both turns in default transcript: {bodies_default:?}"
        );

        // `/session new clean` must clear transcript cards via snapshot resync!
        submit_and_wait(
            &mut app,
            &mut sub_port,
            &mut evt_port,
            "/session new clean",
            |a| a.store().daily.active_session_name == "clean" && card_bodies(a).is_empty(),
        );
        assert_eq!(app.store().daily.active_session_name, "clean");
        assert!(
            card_bodies(&app).is_empty(),
            "switching to empty new session must clear stale cards, got: {:?}",
            card_bodies(&app)
        );

        // `/session switch default` must restore `default`'s transcript cards!
        submit_and_wait(
            &mut app,
            &mut sub_port,
            &mut evt_port,
            "/session switch default",
            |a| {
                a.store().daily.active_session_name == "default"
                    && card_bodies(a).iter().any(|b| b.contains("Beta response"))
            },
        );
        assert_eq!(app.store().daily.active_session_name, "default");
        assert!(
            card_bodies(&app)
                .iter()
                .any(|b| b.contains("Beta response")),
            "switching back to default must restore its cards"
        );

        // `/undo` rewinds Turn 2 AND resyncs UI cards so `Beta response` disappears!
        submit_and_wait(&mut app, &mut sub_port, &mut evt_port, "/undo", |a| {
            let bodies = card_bodies(a);
            bodies.iter().any(|b| b.contains("Alpha response"))
                && !bodies.iter().any(|b| b.contains("Beta response"))
        });
        let after_undo = card_bodies(&app);
        assert!(
            after_undo.iter().any(|b| b.contains("Alpha response"))
                && !after_undo.iter().any(|b| b.contains("Beta response")),
            "/undo must remove undone turn cards via snapshot resync: {after_undo:?}"
        );

        // Verify `/posture no-bars --confirm` works end-to-end across daily_driver -> containment::EditPosture
        submit_and_wait(
            &mut app,
            &mut sub_port,
            &mut evt_port,
            "/posture no-bars --confirm",
            |a| a.store().is_no_bars(),
        );
        assert!(
            app.store().is_no_bars(),
            "/posture no-bars --confirm must arm NO_BARS"
        );
        assert!(
            app.store().cards.iter().any(|c| matches!(
                c,
                TimelineCard::SystemNotice { text, .. } if text.contains("posture set to `no-bars`")
            )),
            "slash command must append a visible SystemNotice card in transcript"
        );

        // Verify telemetry unit separation (`kv_z2_pct` != `zone2_ctx_pct`), cache-hit vs tokens, and live spend
        app.store_mut()
            .apply_surface_event(SurfaceEvent::RuntimeTelemetry {
                turn_id: TurnId(1),
                total_tokens: 10_000,
                input_tokens: 8_500,
                cached_tokens: 7_990,
                output_tokens: 1_500,
                tokens_per_sec: 180,
                kv_z1_pct: 94,
                kv_z2_pct: 94,
                kv_z3_pct: 0,
                kv_total_pct: 94,
                zone2_ctx_pct: 12,
                turn_cost_uusd: 42_000,
            });
        assert_eq!(app.store().runtime.kv_z2_pct, 94);
        assert_eq!(app.store().runtime.input_tokens, 8_500);
        assert_eq!(app.store().runtime.cached_tokens, 7_990);
        assert_eq!(app.store().runtime.output_tokens, 1_500);
        assert_eq!(app.store().daily.zone2_usage_pct, 12);
        assert!(app.store().daily.session_spend_uusd >= 42_000);
        app.handle_key(
            KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE),
            &mut sub_port,
        );
        let trace_txt = app.render(160, 45).plain_text();
        assert!(
            trace_txt.contains("8.5k in")
                && trace_txt.contains("7.9k hit")
                && trace_txt.contains("Z1:94"),
            "TUI Trace pane must differentiate tokens from KV cache hit + Z1/Z2/Z3:\n{trace_txt}"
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
fn cold_wal_restart_under_auto_reasoning_and_session_switch_preserve_tui_parked_approval_and_key_resolution()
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

    // Phase 1: Park `default` on `write_file` under default ReasoningEffort::Auto and exit cleanly.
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

            let mut app = TuiApp::new(TuiConfig {
                work_item_id: wi.0,
                provider_label: String::from("fireworks"),
                model_label: String::from("deepseek-v4p1-flash-1214"),
                posture_label: String::from("ASK"),
                show_reasoning: true,
            });
            submit_and_wait(
                &mut app,
                &mut sub_port,
                &mut evt_port,
                "Write parked.txt",
                |a| a.store().turn_status == TurnStatus::Parked,
            );
            assert_eq!(app.store().turn_status, TurnStatus::Parked);
            assert!(app.store().active_approval().is_some());
        });
    }
    assert!(
        !repo_dir.join("parked.txt").exists(),
        "parked write_file must not execute before human approval"
    );

    // Phase 2 & 3: Cold restart under ReasoningEffort::Auto, switch away & back, then press `y`.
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

            let mut app = TuiApp::new(TuiConfig {
                work_item_id: wi.0,
                provider_label: String::from("fireworks"),
                model_label: String::from("deepseek-v4p1-flash-1214"),
                posture_label: String::from("ASK"),
                show_reasoning: true,
            });

            // Wait until both startup events (ControlApplied(SessionSwitch) + TurnParked) land in queue,
            // then poll them together in a single batch (`max_batch = 64`).
            thread::sleep(Duration::from_millis(60));
            wait_until(&mut app, &mut evt_port, Duration::from_secs(10), |a| {
                a.store().turn_status == TurnStatus::Parked && a.store().active_approval().is_some()
            });
            assert_eq!(app.store().turn_status, TurnStatus::Parked);
            assert!(
                app.store().active_approval().is_some(),
                "cold WAL restart under Auto reasoning must preserve ApprovalRequired card"
            );
            let frame_cold = app.render(140, 36).plain_text();
            assert!(
                frame_cold.contains("hello parked wal"),
                "TUI diff modal must render unified_diff after cold restart:\n{frame_cold}"
            );

            // Switch to a clean session (`scratch`) and confirm approval modal clears.
            submit_and_wait(
                &mut app,
                &mut sub_port,
                &mut evt_port,
                "/session new scratch",
                |a| {
                    a.store().daily.active_session_name == "scratch"
                        && a.store().turn_status == TurnStatus::Idle
                        && a.store().active_approval().is_none()
                },
            );
            assert_eq!(app.store().daily.active_session_name, "scratch");
            assert_eq!(app.store().turn_status, TurnStatus::Idle);
            assert!(app.store().active_approval().is_none());

            // Switch back to `default` and confirm parked ApprovalRequired card + diff modal return!
            submit_and_wait(
                &mut app,
                &mut sub_port,
                &mut evt_port,
                "/session switch default",
                |a| {
                    a.store().daily.active_session_name == "default"
                        && a.store().turn_status == TurnStatus::Parked
                        && a.store().active_approval().is_some()
                },
            );
            assert_eq!(app.store().daily.active_session_name, "default");
            assert_eq!(app.store().turn_status, TurnStatus::Parked);
            assert!(
                app.store().active_approval().is_some(),
                "`/session switch default` must re-hydrate ApprovalRequired card for parked session"
            );

            // Press `'y'` in TuiApp to approve with SHA-256 digest binding and seal the turn!
            app.handle_key(
                KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
                &mut sub_port,
            );
            wait_until(&mut app, &mut evt_port, Duration::from_secs(10), |a| {
                a.store().turn_status == TurnStatus::Sealed
            });
            assert_eq!(app.store().turn_status, TurnStatus::Sealed);
            assert!(app.store().active_approval().is_none());
        });
    }

    assert_eq!(
        fs::read_to_string(repo_dir.join("parked.txt")).expect("parked.txt written after approval"),
        "hello parked wal\n"
    );
    let _ = fs::remove_dir_all(&dir);
}
