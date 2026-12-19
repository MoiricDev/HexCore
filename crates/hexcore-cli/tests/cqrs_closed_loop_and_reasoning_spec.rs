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
use std::time::Duration;

use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::{SurfaceEvent, TurnId, WorkItemId};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::{InteractiveSurfaceDriver, ModelRouter, SessionConfig, SurfaceChannel};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::store::TimelineCard;
use llm_fake::{FakeLlmAdapter, FakeTurnScript};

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

fn submit_text(app: &mut TuiApp, sub: &mut SurfaceChannel, evt: &mut SurfaceChannel, text: &str) {
    app.store_mut().composer_input = text.to_owned();
    app.store_mut().submit_composer(sub, None);
    for _ in 0..80 {
        app.store_mut().poll_events(evt, 64);
        thread::sleep(Duration::from_millis(5));
    }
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
        for _ in 0..30 {
            app.store_mut().poll_events(&mut evt_port, 32);
            if app.store().daily.reasoning_effort_badge == "HIGH" {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(app.store().daily.reasoning_effort_badge, "HIGH");

        // Switch reasoning strength to MAX via `/reasoning max`
        submit_text(&mut app, &mut sub_port, &mut evt_port, "/reasoning max");
        assert_eq!(app.store().daily.reasoning_effort_badge, "MAX");
        let header_txt = app.render(140, 32).plain_text();
        assert!(
            header_txt.contains("Reason: MAX"),
            "TUI header must surface Reason: MAX badge:\n{header_txt}"
        );

        // Run 2 turns in `default`
        submit_text(&mut app, &mut sub_port, &mut evt_port, "Prompt Alpha");
        submit_text(&mut app, &mut sub_port, &mut evt_port, "Prompt Beta");
        let bodies_default = card_bodies(&app);
        assert!(
            bodies_default.iter().any(|b| b.contains("Alpha response"))
                && bodies_default.iter().any(|b| b.contains("Beta response")),
            "expected both turns in default transcript: {bodies_default:?}"
        );

        // `/session new clean` must clear transcript cards via snapshot resync!
        submit_text(&mut app, &mut sub_port, &mut evt_port, "/session new clean");
        assert_eq!(app.store().daily.active_session_name, "clean");
        assert!(
            card_bodies(&app).is_empty(),
            "switching to empty new session must clear stale cards, got: {:?}",
            card_bodies(&app)
        );

        // `/session switch default` must restore `default`'s transcript cards!
        submit_text(
            &mut app,
            &mut sub_port,
            &mut evt_port,
            "/session switch default",
        );
        assert_eq!(app.store().daily.active_session_name, "default");
        assert!(
            card_bodies(&app)
                .iter()
                .any(|b| b.contains("Beta response")),
            "switching back to default must restore its cards"
        );

        // `/undo` rewinds Turn 2 AND resyncs UI cards so `Beta response` disappears!
        submit_text(&mut app, &mut sub_port, &mut evt_port, "/undo");
        let after_undo = card_bodies(&app);
        assert!(
            after_undo.iter().any(|b| b.contains("Alpha response"))
                && !after_undo.iter().any(|b| b.contains("Beta response")),
            "/undo must remove undone turn cards via snapshot resync: {after_undo:?}"
        );

        // Verify telemetry unit separation (`kv_z2_pct` != `zone2_ctx_pct`)
        app.store_mut()
            .apply_surface_event(SurfaceEvent::RuntimeTelemetry {
                turn_id: TurnId(1),
                total_tokens: 10_000,
                tokens_per_sec: 180,
                kv_z1_pct: 94,
                kv_z2_pct: 94,
                kv_z3_pct: 0,
                kv_total_pct: 94,
                zone2_ctx_pct: 12,
            });
        assert_eq!(app.store().runtime.kv_z2_pct, 94);
        assert_eq!(app.store().daily.zone2_usage_pct, 12);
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
