#![forbid(unsafe_code)]

//! Oracle tests verifying declarative Visual Catalog rendering inside `adapters/surface-tui`:
//! - ` ```hexcore-graph ` fenced blocks render inline Unicode box-drawing diagrams with status markers.
//! - `emit_visual_graph` tool output renders inline in the transcript without requiring `show_tools`.
//! - Right Workbench `Trace` tab renders `BudgetGauge` bar and warnings with zero geometry collisions.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use hexcore_ports::surface::{
    InboxLane, QueueDepth, Submission, SubmissionError, SubmissionPort, SubmissionReceipt,
};
use hexcore_surface_tui::graphics::{
    KITTY_CLEAR_ALL, TerminalGraphicsCap, compute_aspect_cell_dims, load_confined_diagram_png,
    load_confined_diagram_png_in, read_png_dimensions,
};
use hexcore_surface_tui::input::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use hexcore_surface_tui::layout::{TuiViewState, render_workspace_frame_with_state};
use hexcore_surface_tui::png_raster::{PngRasterConfig, rasterize_framebuffer_png};
use hexcore_surface_tui::render::FrameBuffer;
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::daily_driver::{BudgetSnapshot, DEFAULT_DAILY_CAP_UUSD, WorkbenchTab};
use hexcore_ui::tokens::HxTheme;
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

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn kitty_mode_emits_chunked_png_with_cup_and_clears_on_plain_switch() {
    let base =
        std::env::temp_dir().join(format!("hexcore-tui-kitty-oracle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp diagrams dir");
    let _guard = TempDirGuard(base.clone());

    let png_path = base.join("pipeline_abcdef0123456789.png");
    let svg_path = base.join("pipeline_abcdef0123456789.svg");
    let sample_fb = FrameBuffer::new(4, 2);
    let png_bytes =
        rasterize_framebuffer_png(&sample_fb, &PngRasterConfig::for_theme(HxTheme::Dark));
    fs::write(&png_path, &png_bytes).expect("write valid png");
    fs::write(
        &svg_path,
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
    )
    .expect("write svg");

    let payload = format!(
        "{{\"ok\":true,\"backend\":\"native_svg\",\"fsm_phase\":\"presented\",\"presentation_mode\":\"kitty_png\",\"svg_path\":\"{}\",\"png_path\":\"{}\",\"unicode_lines\":[\"Tool Pipeline\",\"┌──────────┐ ──▶ ┌──────────┐\",\"│ ● Kernel │     │ ○ Driver │\",\"└──────────┘     └──────────┘\"],\"node_count\":2,\"edge_count\":1}}",
        svg_path.display(),
        png_path.display()
    );

    let mut app = TuiApp::new(TuiConfig {
        work_item_id: 23,
        provider_label: String::from("local"),
        model_label: String::from("acumen-edge"),
        posture_label: String::from("read-only"),
        show_reasoning: false,
    });
    app.set_initial_mode(OperatingMode::Engineer);
    app.set_diagrams_dir(base.clone());
    app.set_graphics_cap(TerminalGraphicsCap::Kitty);
    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 1,
        call_id: String::from("tc-kitty-1"),
        tool_name: String::from("emit_visual_graph"),
        args_preview: String::from("{\"title\":\"Tool Pipeline\"}"),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(6),
        stdout_sha256: None,
        diff_preview: None,
        output_preview: payload.clone(),
    });

    let ansi_kitty = app.render_diff_ansi(140, 36);
    assert_eq!(app.hit_map().image_placements.len(), 1);
    let pl = &app.hit_map().image_placements[0];
    let expected_prefix = format!(
        "\x1b[{};{}H\x1b_Ga=T,f=100,t=d,i={},c={},r={},q=2,",
        pl.row_1based, pl.col_1based, pl.image_id, pl.cols, pl.rows
    );
    assert!(
        ansi_kitty.contains(&expected_prefix),
        "expected Kitty APC placement with exact CUP coordinates {expected_prefix}"
    );
    let fb_kitty = app.render(140, 36);
    let kitty_txt = fb_kitty.plain_text();
    assert!(kitty_txt.contains("Tool Pipeline"));
    assert!(
        !kitty_txt.contains("● Kernel"),
        "Kitty mode should reserve blank image rows instead of Unicode box fallback"
    );

    app.set_graphics_cap(TerminalGraphicsCap::Plain);
    let ansi_clear = app.render_diff_ansi(140, 36);
    assert!(
        ansi_clear.contains(KITTY_CLEAR_ALL),
        "switching away from Kitty placement must emit KITTY_CLEAR_ALL"
    );
    assert!(
        !ansi_clear.contains("\x1b_Ga=T"),
        "Plain mode must not emit Kitty image transmit sequences"
    );
    let plain_txt = app.render(140, 36).plain_text();
    assert!(
        plain_txt.contains("Tool Pipeline")
            && plain_txt.contains("● Kernel")
            && plain_txt.contains("[Open PNG]"),
        "Plain mode must render clean [VIS] Unicode diagram + [Open PNG] pill:\n{plain_txt}"
    );
    assert!(
        !app.hit_map().diagram_open_hits.is_empty(),
        "expected clickable [Open PNG] hit target in UiHitMap"
    );

    let mut plain_app = TuiApp::new(TuiConfig {
        work_item_id: 24,
        provider_label: String::from("local"),
        model_label: String::from("acumen-edge"),
        posture_label: String::from("read-only"),
        show_reasoning: false,
    });
    plain_app.set_diagrams_dir(base);
    plain_app.set_graphics_cap(TerminalGraphicsCap::Plain);
    plain_app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 1,
        call_id: String::from("tc-plain-1"),
        tool_name: String::from("emit_visual_graph"),
        args_preview: String::from("{\"title\":\"Tool Pipeline\"}"),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(4),
        stdout_sha256: None,
        diff_preview: None,
        output_preview: payload,
    });
    let pure_plain_ansi = plain_app.render_diff_ansi(140, 36);
    assert!(!pure_plain_ansi.contains("\x1b_G"));
}

#[test]
fn load_confined_diagram_png_rejects_traversal_and_outside_paths() {
    assert!(load_confined_diagram_png("/etc/passwd").is_none());
    assert!(load_confined_diagram_png("../escape.png").is_none());

    let root = std::env::temp_dir().join(format!("hexcore-tui-confinement-{}", std::process::id()));
    let confined = root.join("diagrams");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&confined).expect("create confined dir");
    let _guard = TempDirGuard(root.clone());

    let outside_png = root.join("outside.png");
    let inside_png = confined.join("inside.png");
    fs::write(&outside_png, b"\x89PNG\r\n\x1a\n").expect("write outside png");
    fs::write(&inside_png, b"\x89PNG\r\n\x1a\n").expect("write inside png");

    assert!(load_confined_diagram_png_in(&confined, "/etc/passwd").is_none());
    assert!(load_confined_diagram_png_in(&confined, "../escape.png").is_none());
    assert!(
        load_confined_diagram_png_in(&confined, &outside_png.to_string_lossy()).is_none(),
        "must reject PNG outside confined diagrams dir"
    );
    assert!(
        load_confined_diagram_png_in(&confined, &inside_png.to_string_lossy()).is_some(),
        "must allow regular PNG inside confined diagrams dir"
    );
}

struct NoopSub;
impl SubmissionPort for NoopSub {
    fn submit(&mut self, _submission: Submission) -> Result<SubmissionReceipt, SubmissionError> {
        Err(SubmissionError::QueueFull {
            lane: InboxLane::Steer,
            capacity: 1,
        })
    }
    fn queue_depth(&self, _lane: InboxLane) -> QueueDepth {
        QueueDepth {
            len: 0,
            capacity: 1,
        }
    }
}

static OPENED_COUNT: AtomicUsize = AtomicUsize::new(0);
fn record_open_hook(_path: &Path) {
    OPENED_COUNT.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn live_reflow_2d_spatial_diagram_hover_and_click_open_png_oracle() {
    let base = std::env::temp_dir().join(format!(
        "hexcore-tui-spatial-click-oracle-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create diagrams dir");
    let _guard = TempDirGuard(base.clone());

    let png_path = base.join("visualrenderfsm-lifecycle_761324d4e558d3d7.png");
    let sample_fb = FrameBuffer::new(6, 4);
    let png_bytes =
        rasterize_framebuffer_png(&sample_fb, &PngRasterConfig::for_theme(HxTheme::Light));
    fs::write(&png_path, &png_bytes).expect("write valid png");

    let payload = format!(
        r#"{{"ok":true,"png_path":"{}","spec":{{"title":"VisualRenderFsm lifecycle","direction":"top_down","nodes":[{{"id":"idle","label":"Idle","status":"built"}},{{"id":"valid","label":"SpecValidated","status":"built"}},{{"id":"dot","label":"dot -Tsvg","status":"built"}},{{"id":"rej","label":"Rejected","status":"blocked"}},{{"id":"pres","label":"Present","status":"built"}},{{"id":"kitty","label":"InlineKittyPng","status":"built"}},{{"id":"sixel","label":"InlineSixel","status":"planned"}},{{"id":"plain","label":"Inline2DCanvas","status":"built"}}],"edges":[{{"from":"idle","to":"valid"}},{{"from":"valid","to":"dot","label":"ok"}},{{"from":"valid","to":"rej","label":"bad spec"}},{{"from":"dot","to":"pres"}},{{"from":"pres","to":"kitty","label":"Kitty"}},{{"from":"pres","to":"sixel","label":"Sixel"}},{{"from":"pres","to":"plain","label":"Plain"}}]}},"unicode_lines":["VisualRenderFsm lifecycle"]}}"#,
        png_path.display()
    );

    let mut app = TuiApp::new(TuiConfig {
        work_item_id: 29,
        provider_label: String::from("fireworks"),
        model_label: String::from("deepseek-v4p1-flash-1214"),
        posture_label: String::from("auto-workspace"),
        show_reasoning: false,
    });
    app.set_initial_mode(OperatingMode::Engineer);
    app.set_diagrams_dir(base.clone());
    app.set_graphics_cap(TerminalGraphicsCap::Plain);
    app.set_diagram_open_hook(record_open_hook);
    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 1,
        call_id: String::from("tc-vis-2d"),
        tool_name: String::from("emit_visual_graph"),
        args_preview: String::from(r#"{"title":"VisualRenderFsm lifecycle"}"#),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(120),
        stdout_sha256: None,
        diff_preview: None,
        output_preview: payload,
    });

    let fb = app.render(140, 44);
    let txt = fb.plain_text();
    assert!(
        txt.contains("[VIS]")
            && txt.contains("VisualRenderFsm lifecycle")
            && txt.contains("[Open PNG]")
            && txt.contains('╭')
            && txt.contains('╰')
            && txt.contains('▼'),
        "expected true 2D spatial rounded boxes + [Open PNG] header pill in Plain mode:\n{txt}"
    );
    assert!(
        txt.contains("● Idle") && txt.contains("✕ Rejected") && txt.contains("○ InlineSixel"),
        "expected semantic status markers inside 2D node cards:\n{txt}"
    );

    let (_, btn_rect) = app
        .hit_map()
        .diagram_open_hits
        .first()
        .cloned()
        .expect("expected [Open PNG] hit rect on header row");
    assert_eq!(btn_rect.width, 10, "expected exact 10-col [Open PNG] rect");

    let mut sub = NoopSub;
    // Hover over [Open PNG] -> background cell style must highlight with Primary.
    let pre_style = fb.cell(btn_rect.x, btn_rect.y).expect("btn cell").style;
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Moved,
            column: btn_rect.x + 2,
            row: btn_rect.y,
            modifiers: KeyModifiers::NONE,
        },
        &mut sub,
    );
    let fb_hover = app.render(140, 44);
    let hover_style = fb_hover
        .cell(btn_rect.x, btn_rect.y)
        .expect("hovered cell")
        .style;
    assert_ne!(
        pre_style.bg, hover_style.bg,
        "hovering [Open PNG] must highlight button background"
    );

    // Click [Open PNG] -> must invoke confined open hook and update status_notice.
    let before_clicks = OPENED_COUNT.load(Ordering::SeqCst);
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: btn_rect.x + 2,
            row: btn_rect.y,
            modifiers: KeyModifiers::NONE,
        },
        &mut sub,
    );
    assert_eq!(
        OPENED_COUNT.load(Ordering::SeqCst),
        before_clicks + 1,
        "clicking [Open PNG] must invoke confined diagram opener"
    );
    assert!(
        app.store()
            .status_notice
            .as_deref()
            .is_some_and(|n| n.contains("Opened diagram:")),
        "expected status_notice confirmation after clicking [Open PNG]: {:?}",
        app.store().status_notice
    );
}

#[test]
fn sixel_placement_and_kitty_aspect_ratio_oracle() {
    let base =
        std::env::temp_dir().join(format!("hexcore-tui-sixel-oracle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create sixel dir");
    let _guard = TempDirGuard(base.clone());

    let six_path = base.join("fsm_0123456789abcdef.six");
    let six_payload = b"\x1bPq#0;2;0;0;0#0~~~\x1b\\";
    fs::write(&six_path, six_payload).expect("write confined sixel");

    let sample_fb = FrameBuffer::new(10, 20);
    let png_bytes =
        rasterize_framebuffer_png(&sample_fb, &PngRasterConfig::for_theme(HxTheme::Dark));
    assert_eq!(read_png_dimensions(&png_bytes), Some((80, 320)));
    // Portrait (80x320) inside 80x24 cells must preserve aspect ratio (cols < max_cols).
    let (p_cols, p_rows) = compute_aspect_cell_dims(80, 320, 80, 24);
    assert_eq!(p_rows, 24);
    assert!(
        p_cols < 80,
        "portrait PNG must not stretch to full 80 cols: got {p_cols}"
    );
    // Landscape (1000x400) inside 80x24 cells must use full width and proportional height.
    let (l_cols, l_rows) = compute_aspect_cell_dims(1000, 400, 80, 24);
    assert_eq!(l_cols, 80);
    assert!(
        l_rows < 24,
        "landscape PNG must keep compact height: got {l_rows}"
    );

    let payload = format!(
        r#"{{"ok":true,"sixel_path":"{}","unicode_lines":["Sixel FSM","● Idle"]}}"#,
        six_path.display()
    );
    let mut app = TuiApp::new(TuiConfig {
        work_item_id: 30,
        provider_label: String::from("local"),
        model_label: String::from("acumen-edge"),
        posture_label: String::from("read-only"),
        show_reasoning: false,
    });
    app.set_diagrams_dir(base);
    app.set_graphics_cap(TerminalGraphicsCap::Sixel);
    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 1,
        call_id: String::from("tc-six-1"),
        tool_name: String::from("emit_visual_graph"),
        args_preview: String::from(r#"{"title":"Sixel FSM"}"#),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(12),
        stdout_sha256: None,
        diff_preview: None,
        output_preview: payload,
    });
    let ansi = app.render_diff_ansi(140, 36);
    assert!(
        ansi.contains("\x1bPq#0;2;0;0;0#0~~~\x1b\\"),
        "Sixel mode must emit real CUP + DEC Sixel payload rather than falling back silently"
    );
}
