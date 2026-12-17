#![forbid(unsafe_code)]

//! Wave 17 Frozen-Proof black-box verifier oracles for streaming Markdown
//! rendering, collapsed tool-call summaries, and Zen focus mode:
//! - GFM Markdown tables render aligned columns with Unicode dividers and zero
//!   raw `|---|---|` pipe-dash clutter.
//! - Inline-first Markdown lexing (`**bold**`, `` `code` ``) never leaks styles
//!   across wrapped line breaks and strips `**` markers.
//! - Contiguous `ToolCall` bursts collapse into a single summary pill by default
//!   (keeping human prose visible) and expand via `Ctrl+O`.
//! - `Ctrl+B` toggles Zen focus mode (hiding side panels for a centered reading lane)
//!   with zero geometry collisions across all 5 breakpoints.

use hexcore_ports::surface::{
    InboxLane, QueueDepth, Submission, SubmissionError, SubmissionPort, SubmissionReceipt,
};
use hexcore_surface_tui::input::parse_input_events;
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::TimelineCard;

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
fn inline_bold_and_code_wrap_without_leaking_or_raw_asterisks() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        reasoning: None,
        body: String::from(
            "Branch `develop` at `b4984a38` (feat: safe-Rust raw-mode interactive loop), tracking `origin/develop`, with **3 uncommitted modifications** ready to verify.",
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
}

#[test]
fn contiguous_tool_calls_collapse_by_default_and_expand_with_ctrl_o() {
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
            output_preview: String::from("ok"),
        });
    }

    // By default, the 8 tool calls collapse into 1 summary line so the human prose stays visible!
    let collapsed = app.render(160, 24).plain_text();
    assert!(
        collapsed.contains("Human-facing summary: all checks are green."),
        "collapsed tools must keep human prose visible on a 24-row terminal:\n{collapsed}"
    );
    assert!(
        collapsed.contains("8 tools"),
        "expected collapsed summary pill mentioning `8 tools`:\n{collapsed}"
    );

    // Pressing Ctrl+O (0x0f) expands the individual tool cards.
    let mut sub = RecordingSubPort;
    for ev in parse_input_events(&[0x0f]) {
        app.handle_terminal_event(ev, &mut sub);
    }
    let expanded = app.render(160, 40).plain_text();
    assert!(
        expanded.contains("sha:e3b0c442"),
        "Ctrl+O must expand detailed tool cards:\n{expanded}"
    );
}

#[test]
fn ctrl_b_toggles_zen_focus_mode_hiding_sidebars_cleanly() {
    let mut app = TuiApp::new(sample_cfg());
    let mut sub = RecordingSubPort;

    let normal = app.render(160, 40).plain_text();
    assert!(normal.contains("Moiric Loom"));
    assert!(normal.contains("Telemetry & Custody"));

    // Ctrl+B (0x02) enters Zen focus mode: hides sidebars for a centered reading lane.
    for ev in parse_input_events(&[0x02]) {
        app.handle_terminal_event(ev, &mut sub);
    }
    let zen = app.render(160, 40).plain_text();
    assert!(
        !zen.contains("Moiric Loom"),
        "Zen mode must hide Moiric Loom sidebar"
    );
    assert!(
        !zen.contains("Telemetry & Custody"),
        "Zen mode must hide Telemetry & Custody sidebar"
    );

    for (w, h) in [(68, 20), (80, 24), (100, 32), (120, 36), (160, 45)] {
        let fb = app.render(w, h);
        let audit = fb.audit_geometry();
        assert_eq!(audit.cell_collisions, 0);
        assert_eq!(audit.wide_utf8_shifts, 0);
        assert_eq!(audit.orphan_ansi_escapes, 0);
    }

    // Pressing Ctrl+B again restores sidebars.
    for ev in parse_input_events(&[0x02]) {
        app.handle_terminal_event(ev, &mut sub);
    }
    let restored = app.render(160, 40).plain_text();
    assert!(restored.contains("Moiric Loom"));
}
