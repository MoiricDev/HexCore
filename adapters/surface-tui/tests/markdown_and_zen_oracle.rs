#![forbid(unsafe_code)]

//! Wave 17 Frozen-Proof black-box verifier oracles for streaming Markdown
//! rendering, clickable collapsible tool-call groups, and mode-adaptive layout:
//! - GFM Markdown tables render aligned columns with Unicode dividers and zero
//!   raw `|---|---|` pipe-dash clutter.
//! - Inline-first Markdown lexing (`**bold**`, `*italic*`, `` `code` ``) never
//!   leaks styles across wrapped line breaks and strips `*`/`**` markers without
//!   breaking `* ` list bullets; mid-stream `"claims."## Answer` splits cleanly.
//! - Contiguous `ToolCall` bursts collapse into a single clickable `[TOL]` summary
//!   row by default; clicking expands that group (with a clickable collapse header),
//!   clicking again collapses it, and `Ctrl+O` toggles all groups.
//! - Mode-adaptive layout hides the right Telemetry drawer in `Chat` mode, shows
//!   all 3 columns in `Engineer` mode, and keeps zero geometry collisions across
//!   all 5 breakpoints.

use hexcore_ports::surface::{
    InboxLane, QueueDepth, Submission, SubmissionError, SubmissionPort, SubmissionReceipt,
};
use hexcore_surface_tui::input::{
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind, parse_input_events,
};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::daily_driver::WorkbenchTab;
use hexcore_ui::{OperatingMode, TimelineCard};

struct RecordingSubPort;

impl SubmissionPort for RecordingSubPort {
    fn submit(&mut self, submission: Submission) -> Result<SubmissionReceipt, SubmissionError> {
        Ok(SubmissionReceipt {
            request_id: submission.request_id,
            accepted_seq: 1,
            lane: InboxLane::ImmediateTurn,
        })
    }

    fn queue_depth(&self, _lane: InboxLane) -> QueueDepth {
        QueueDepth {
            len: 0,
            capacity: 16,
        }
    }
}

fn sample_cfg() -> TuiConfig {
    TuiConfig {
        work_item_id: 17,
        provider_label: String::from("fireworks"),
        model_label: String::from("deepseek-v4p1-flash-1214"),
        posture_label: String::from("write-enabled"),
        show_reasoning: false,
    }
}

#[test]
fn gfm_markdown_table_renders_aligned_without_raw_pipe_separator() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        reasoning: None,
        body: String::from(
            "## Build Health\n| Check | Result | Duration |\n|---|---|---|\n| `cargo check` | exit 0 | 28.0s |\n| `cargo clippy` | exit 0 | 35.1s |\n",
        ),
        artifact_count: 0,
        streaming: false,
    });

    let txt = app.render(160, 40).plain_text();
    assert!(txt.contains("Build Health"), "missing heading:\n{txt}");
    assert!(txt.contains("cargo check"), "missing table cell:\n{txt}");
    assert!(txt.contains("cargo clippy"), "missing table row 2:\n{txt}");
    assert!(
        !txt.contains("|---|---|---|"),
        "raw markdown table separator must be rendered as Unicode divider:\n{txt}"
    );
}

#[test]
fn inline_bold_italic_code_and_concatenated_headings_render_cleanly() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        reasoning: None,
        body: String::from(
            "Branch `develop` at `b4984a38` with **3 uncommitted modifications**, verifying *every* *diagnosis* step.\n* Bullet item with *italic* text\nVerified \"claims.\"## Answer\nAll clear.",
        ),
        artifact_count: 0,
        streaming: false,
    });

    let txt = app.render(160, 40).plain_text();
    assert!(
        txt.contains("3 uncommitted modifications"),
        "bold text content must remain visible:\n{txt}"
    );
    assert!(
        !txt.contains("**3 uncommitted"),
        "raw `**` markers must not appear in rendered text:\n{txt}"
    );
    assert!(
        txt.contains("every") && txt.contains("diagnosis"),
        "italic text content must remain visible:\n{txt}"
    );
    assert!(
        !txt.contains("*every*") && !txt.contains("*diagnosis*") && !txt.contains("*italic*"),
        "raw single `*` italic markers must be stripped:\n{txt}"
    );
    assert!(
        txt.contains("• Bullet item"),
        "asterisk list bullets must still render as bullets:\n{txt}"
    );
    assert!(
        txt.contains("Answer") && !txt.contains("\"claims.\"## Answer"),
        "mid-stream heading concatenation after quote must split cleanly:\n{txt}"
    );
}

#[test]
fn contiguous_tool_calls_collapse_by_default_and_toggle_via_click_and_ctrl_o() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        reasoning: None,
        body: String::from("Human-facing summary: all checks are green."),
        artifact_count: 0,
        streaming: false,
    });
    let expected_group_start = app.store().cards.len();
    for i in 0..8 {
        app.store_mut().push_card(TimelineCard::ToolCall {
            turn_id: 1,
            call_id: format!("tc-1-{i}"),
            tool_name: String::from(if i % 2 == 0 {
                "cargo_verify"
            } else {
                "shell_exec"
            }),
            args_preview: format!(r#"{{"repo":"fabric","mode":"check","step":"{i}"}}"#),
            running: false,
            exit_code: Some(0),
            duration_ms: Some(150),
            stdout_sha256: Some(String::from("e3b0c44298fc1c14")),
            diff_preview: None,
            output_preview: String::from(r#""exit_code":0,"stdout_sha256":"e3b0c44298fc1c14""#),
        });
    }

    // By default, the 8 tool calls collapse into 1 clickable summary line so human prose stays visible.
    let collapsed = app.render(160, 24).plain_text();
    assert!(
        collapsed.contains("Human-facing summary: all checks are green."),
        "collapsed tools must keep human prose visible on a 24-row terminal:\n{collapsed}"
    );
    assert!(
        collapsed.contains("8 tools") && collapsed.contains("click or Ctrl+O"),
        "expected clickable collapsed summary pill mentioning `8 tools`:\n{collapsed}"
    );
    assert!(
        !collapsed.contains("sha:e3b0c442"),
        "collapsed tool group must hide individual tool details:\n{collapsed}"
    );

    // Click the collapsed [TOL] row to expand just this group.
    let mut sub = RecordingSubPort;
    let &(group_start, rect) = app
        .hit_map()
        .tool_group_hits
        .first()
        .expect("collapsed [TOL] group must register a clickable hit rect");
    assert_eq!(group_start, expected_group_start);
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: rect.x + 2,
            row: rect.y,
            modifiers: KeyModifiers::NONE,
        },
        &mut sub,
    );

    let click_expanded = app.render(160, 48).plain_text();
    assert!(
        click_expanded.contains("▾ 8 tools") && click_expanded.contains("click to collapse"),
        "clicked tool group must render expanded collapse header:\n{click_expanded}"
    );
    assert!(
        click_expanded.contains("sha:e3b0c442"),
        "clicked tool group must expand individual tool cards:\n{click_expanded}"
    );
    assert!(
        !click_expanded.contains("\"exit_code\":0"),
        "JSON fragment output_preview must be summarized cleanly:\n{click_expanded}"
    );

    // Clicking the expanded header row again collapses the group.
    let &(_, hdr_rect) = app
        .hit_map()
        .tool_group_hits
        .first()
        .expect("expanded [TOL] group must register a clickable collapse header rect");
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: hdr_rect.x + 2,
            row: hdr_rect.y,
            modifiers: KeyModifiers::NONE,
        },
        &mut sub,
    );
    let re_collapsed = app.render(160, 48).plain_text();
    assert!(
        re_collapsed.contains("▸ 8 tools"),
        "clicking expanded header must collapse group back to ▸ summary:\n{re_collapsed}"
    );
    assert!(
        !re_collapsed.contains("sha:e3b0c442"),
        "re-collapsed tool group must hide individual tool details:\n{re_collapsed}"
    );

    // Pressing Ctrl+O (0x0f) still toggles expand/collapse all groups.
    for ev in parse_input_events(&[0x0f]) {
        app.handle_terminal_event(ev, &mut sub);
    }
    let ctrl_o_expanded = app.render(160, 48).plain_text();
    assert!(
        ctrl_o_expanded.contains("sha:e3b0c442"),
        "Ctrl+O must expand detailed tool cards:\n{ctrl_o_expanded}"
    );
}

#[test]
fn mode_adaptive_layout_adapts_drawers_per_mode_with_zero_collisions() {
    let mut app = TuiApp::new(sample_cfg());

    // Chat mode (default): clean wide canvas, Left Sessions Rail at 160 cols, Right Workbench collapsed.
    assert_eq!(app.store().operating_mode(), OperatingMode::Chat);
    let chat_wide = app.render(160, 40).plain_text();
    assert!(
        chat_wide.contains("Sessions"),
        "Chat mode at 160 cols should show Left Sessions Rail:\n{chat_wide}"
    );
    assert!(
        !chat_wide.contains("Workbench · ]"),
        "Chat mode must start with Right Workbench collapsed:\n{chat_wide}"
    );
    assert!(
        !chat_wide.contains("Zen"),
        "manual Zen mode button must be removed from footer:\n{chat_wide}"
    );

    let chat_med = app.render(120, 36).plain_text();
    assert!(
        !chat_med.contains("Sessions · ["),
        "Chat mode below 140 cols should hide Left Sessions Rail for wide transcript:\n{chat_med}"
    );
    assert!(
        !chat_med.contains("Workbench · ]"),
        "Chat mode below 140 cols must keep Right Workbench collapsed:\n{chat_med}"
    );

    // Research mode: opens Right Workbench on Realms.
    app.store_mut()
        .upsert_realms_record(hexcore_ui::daily_driver::RealmsRecord {
            id: String::from("RLM-01"),
            title: String::from("Fireworks DeepSeek V4.1 Flash 1214 Cache Physics"),
            visibility: String::from("PRIVATE"),
            summary: String::from("Preserve reasoning_content across multi-turn tool calls."),
        });
    app.store_mut().set_operating_mode(OperatingMode::Research);
    assert_eq!(app.store().daily.workbench_tab, WorkbenchTab::Realms);
    let research_160 = app.render(160, 40).plain_text();
    assert!(research_160.contains("Sessions · ["));
    assert!(research_160.contains("Workbench · ]"));
    assert!(research_160.contains("[+ Pin]"));

    // Engineer mode: opens Right Workbench on Trace.
    app.store_mut().set_operating_mode(OperatingMode::Engineer);
    assert_eq!(app.store().daily.workbench_tab, WorkbenchTab::Trace);
    let eng_wide = app.render(160, 40).plain_text();
    assert!(
        eng_wide.contains("Sessions · ["),
        "Engineer mode must show Left Sessions Rail at 160 cols:\n{eng_wide}"
    );
    assert!(
        eng_wide.contains("Workbench · ]") && eng_wide.contains("Live Tool Receipts"),
        "Engineer mode must show Right Workbench on Trace at 160 cols:\n{eng_wide}"
    );

    // Zero geometry collisions across all 3 modes and all 5 breakpoints.
    for mode in [
        OperatingMode::Chat,
        OperatingMode::Research,
        OperatingMode::Engineer,
    ] {
        app.store_mut().set_operating_mode(mode);
        for (w, h) in [(68, 20), (80, 24), (100, 32), (120, 36), (160, 45)] {
            let fb = app.render(w, h);
            let audit = fb.audit_geometry();
            assert_eq!(audit.cell_collisions, 0, "collision in {mode:?} at {w}x{h}");
            assert_eq!(
                audit.wide_utf8_shifts, 0,
                "utf8 shift in {mode:?} at {w}x{h}"
            );
            assert_eq!(
                audit.orphan_ansi_escapes, 0,
                "orphan ansi in {mode:?} at {w}x{h}"
            );
        }
    }
}
