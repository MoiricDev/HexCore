#![forbid(unsafe_code)]

//! Offline verifier oracle for quiet event-driven Cost & Cloud Availability UI:
//! - Quiet subheader readout (`Spend: $0.00` + `Cloud: $1.33/d OK`)
//! - Right Workbench `Trace` tab Cost & Cloud Availability breakdown
//! - Red (`HxToken::Crit`) warning in both subheader and `Trace` tab when
//!   `cloud_suspect_orphans > 0`.

use hexcore_surface_tui::layout::{TuiViewState, render_workspace_frame_with_state};
use hexcore_surface_tui::render::{Color, FrameBuffer};
use hexcore_ui::daily_driver::{BudgetSnapshot, DEFAULT_DAILY_CAP_UUSD, WorkbenchTab};
use hexcore_ui::tokens::{HxToken, token_rgb};
use hexcore_ui::{UiConfig, UiWorkspaceStore};

fn sample_store() -> UiWorkspaceStore {
    let mut store = UiWorkspaceStore::new(UiConfig {
        work_item_id: 18,
        provider_label: String::from("local"),
        model_label: String::from("acumen-edge"),
        posture_label: String::from("read-only"),
        vram_label: String::from("3.2/4.0 GiB"),
        ..UiConfig::default()
    });
    store.daily.workbench_tab = WorkbenchTab::Trace;
    store
}

fn row_text(fb: &FrameBuffer, row: u16) -> String {
    let mut out = String::new();
    for col in 0..fb.area().width {
        if let Some(cell) = fb.cell(col, row) {
            out.push(cell.ch);
        }
    }
    out
}

fn full_text(fb: &FrameBuffer) -> String {
    (0..fb.area().height)
        .map(|r| row_text(fb, r))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn quiet_subheader_and_trace_tab_show_default_cost_and_cloud_ok() {
    let store = sample_store();
    let mut fb = FrameBuffer::new(140, 32);
    let view = TuiViewState {
        right_rail_open: Some(true),
        ..TuiViewState::default()
    };
    render_workspace_frame_with_state(&store, view, &mut fb);

    let subheader = row_text(&fb, 1);
    assert!(
        subheader.contains("Spend: $0.00"),
        "expected quiet spend readout in subheader, got: {subheader}"
    );
    assert!(
        subheader.contains("Cloud: $1.33/d OK"),
        "expected quiet cloud availability readout in subheader, got: {subheader}"
    );

    let screen = full_text(&fb);
    assert!(
        screen.contains("Cost & Cloud Availability"),
        "expected Cost & Cloud Availability block in Trace tab"
    );
    assert!(
        screen.contains("0 clean"),
        "expected clean orphan status in Trace tab"
    );
}

#[test]
fn suspect_orphans_trigger_red_warning_in_subheader_and_trace_tab() {
    let mut store = sample_store();
    store.daily.record_session_spend_uusd(42_000); // $0.04
    store.daily.apply_cloud_budget_snapshot(
        &BudgetSnapshot {
            today_spend_uusd: 250_000,           // $0.25
            month_spot_spend_uusd: 4_000_000,    // $4.00
            remaining_headroom_uusd: 27_000_000, // $27.00
            day_of_month: 15,
            suspect_unreaped_count: 2,
        },
        DEFAULT_DAILY_CAP_UUSD,
    );

    let mut fb = FrameBuffer::new(140, 32);
    let view = TuiViewState {
        right_rail_open: Some(true),
        ..TuiViewState::default()
    };
    render_workspace_frame_with_state(&store, view, &mut fb);

    let subheader = row_text(&fb, 1);
    assert!(
        subheader.contains("Spend: $0.04"),
        "expected updated session spend in subheader, got: {subheader}"
    );
    assert!(
        subheader.contains("Cloud: ORPHAN(2)"),
        "expected orphan warning in subheader, got: {subheader}"
    );

    let crit_rgb = token_rgb(store.prefs.resolved_theme, HxToken::Crit);
    let crit_color = Color::Rgb(crit_rgb.0, crit_rgb.1, crit_rgb.2);
    let orphan_col = subheader
        .chars()
        .collect::<Vec<_>>()
        .windows("Cloud: ORPHAN(2)".chars().count())
        .position(|w| w.iter().collect::<String>() == "Cloud: ORPHAN(2)")
        .expect("orphan badge column");
    let cell = fb.cell(orphan_col as u16, 1).expect("cell at orphan badge");
    assert_eq!(
        cell.style.fg, crit_color,
        "expected red HxToken::Crit foreground on subheader orphan warning"
    );

    let screen = full_text(&fb);
    assert!(
        screen.contains("$0.25 / $1.33"),
        "expected daily cloud spend breakdown in Trace tab"
    );
    assert!(
        screen.contains("$27.00 left"),
        "expected remaining headroom in Trace tab"
    );
    assert!(
        screen.contains("2 SUSPECT"),
        "expected suspect orphan warning in Trace tab"
    );
}
