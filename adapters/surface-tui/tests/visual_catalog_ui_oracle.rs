#![forbid(unsafe_code)]

//! Oracle tests verifying declarative Visual Catalog rendering inside `adapters/surface-tui`:
//! - ` ```hexcore-graph ` fenced blocks render inline Unicode box-drawing diagrams with status markers.
//! - `emit_visual_graph` tool output renders inline in the transcript without requiring `show_tools`.
//! - Right Workbench `Trace` tab renders `BudgetGauge` bar and warnings with zero geometry collisions.

use hexcore_surface_tui::layout::{TuiViewState, render_workspace_frame_with_state};
use hexcore_surface_tui::render::FrameBuffer;
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::daily_driver::{BudgetSnapshot, DEFAULT_DAILY_CAP_UUSD, WorkbenchTab};
use hexcore_ui::{OperatingMode, TimelineCard, UiConfig, UiWorkspaceStore};

fn rects_overlap(
    a: hexcore_surface_tui::render::Rect,
    b: hexcore_surface_tui::render::Rect,
) -> bool {
    a.width > 0
        && a.height > 0
        && b.width > 0
        && b.height > 0
        && a.x < b.x + b.width
        && a.x + a.width > b.x
        && a.y < b.y + b.height
        && a.y + a.height > b.y
}

#[test]
fn fenced_hexcore_graph_and_tool_output_render_inline_without_collisions() {
    let mut app = TuiApp::new(TuiConfig {
        work_item_id: 21,
        provider_label: String::from("local"),
        model_label: String::from("acumen-edge"),
        posture_label: String::from("read-only"),
        show_reasoning: false,
    });
    app.set_initial_mode(OperatingMode::Engineer);

    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 1,
        call_id: String::from("tc-vis-1"),
        tool_name: String::from("emit_visual_graph"),
        args_preview: String::from("{\"title\":\"Tool Pipeline\"}"),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(4),
        stdout_sha256: None,
        diff_preview: None,
        output_preview: String::from(
            r#"{"ok":true,"svg_path":"/home/agent/.local/state/hexcore/diagrams/tool-pipeline_0123456789abcdef.svg","unicode_lines":["Tool Pipeline","┌──────────┐ ──▶ ┌──────────┐","│ ● Kernel │     │ ○ Driver │","└──────────┘     └──────────┘"],"node_count":2,"edge_count":1}"#,
        ),
    });

    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        reasoning: None,
        body: String::from(
            "```hexcore-graph\n{\"title\":\"Runtime Gate\",\"direction\":\"left_to_right\",\"nodes\":[{\"id\":\"in\",\"label\":\"Input\",\"status\":\"built\"},{\"id\":\"gate\",\"label\":\"Policy\",\"status\":\"planned\"},{\"id\":\"sbx\",\"label\":\"Sandbox\",\"status\":\"blocked\"}],\"edges\":[{\"from\":\"in\",\"to\":\"gate\"},{\"from\":\"gate\",\"to\":\"sbx\"}]}\n```\nTakeaway: requests flow through Policy before Sandbox.",
        ),
        artifact_count: 1,
        streaming: false,
    });

    for (w, h) in [(140u16, 36u16), (112u16, 28u16)] {
        let rendered = app.render(w, h);
        let txt = rendered.plain_text();
        assert!(
            txt.contains("Runtime Gate"),
            "missing fenced graph title at {w}x{h}:\n{txt}"
        );
        assert!(
            txt.contains("● Input") && txt.contains("○ Policy") && txt.contains("✕ Sandbox"),
            "missing fenced graph status nodes at {w}x{h}:\n{txt}"
        );
        assert!(
            !txt.contains("```hexcore-graph"),
            "raw hexcore-graph fence marker must not leak at {w}x{h}:\n{txt}"
        );
        assert!(
            txt.contains("Tool Pipeline") && txt.contains("● Kernel"),
            "missing inline emit_visual_graph tool preview at {w}x{h}:\n{txt}"
        );
        let hm = app.hit_map();
        if let Some(nav) = hm.nav_rail {
            assert!(!rects_overlap(nav, hm.transcript));
        }
        if let Some(insp) = hm.inspector {
            assert!(!rects_overlap(hm.transcript, insp));
        }
        assert!(!rects_overlap(hm.transcript, hm.composer));
    }
}

#[test]
fn trace_tab_renders_budget_gauge_bar_and_orphan_alert_without_collisions() {
    let mut store = UiWorkspaceStore::new(UiConfig {
        work_item_id: 22,
        provider_label: String::from("local"),
        model_label: String::from("acumen-edge"),
        posture_label: String::from("read-only"),
        vram_label: String::from("3.1/4.0 GiB"),
        ..UiConfig::default()
    });
    store.daily.workbench_tab = WorkbenchTab::Trace;
    store.daily.apply_cloud_budget_snapshot(
        &BudgetSnapshot {
            today_spend_uusd: 400_000,         // $0.40
            month_spot_spend_uusd: 12_000_000, // $12.00
            remaining_headroom_uusd: 19_000_000,
            day_of_month: 18,
            suspect_unreaped_count: 1,
        },
        DEFAULT_DAILY_CAP_UUSD,
    );

    let mut fb = FrameBuffer::new(140, 32);
    let view = TuiViewState {
        right_rail_open: Some(true),
        ..TuiViewState::default()
    };
    let hm = render_workspace_frame_with_state(&store, view, &mut fb);
    let insp = hm.inspector.expect("right workbench must be open");
    assert!(!rects_overlap(hm.transcript, insp));
    assert!(!rects_overlap(hm.transcript, hm.composer));

    let mut screen = String::new();
    for r in 0..fb.area().height {
        for c in 0..fb.area().width {
            if let Some(cell) = fb.cell(c, r) {
                screen.push(cell.ch);
            }
        }
        screen.push('\n');
    }

    assert!(
        screen.contains('█') && screen.contains('░') && screen.contains("Today $0.40/$1.33"),
        "expected BudgetGauge bar + daily ratio in Trace tab:\n{screen}"
    );
    assert!(
        screen.contains("MTD $12.00/$40.00"),
        "expected MTD cloud ratio in Trace tab:\n{screen}"
    );
    assert!(
        screen.contains("ORPHAN GATE"),
        "expected orphan gate alert in Trace tab:\n{screen}"
    );
}
