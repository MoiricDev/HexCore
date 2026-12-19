#![forbid(unsafe_code)]

//! Wave 16 Track 2 Frozen-Proof black-box verifier oracles for `adapters/surface-tui`:
//! - Collapsible thinking blocks (`Ctrl+R` toggles expanded vs collapsed badge).
//! - Syntax-highlighted Markdown & unified `+`/`-` diffs across all 5 breakpoints
//!   with `0` cell collisions, `0` wide-UTF8 shifts, and `0` orphan ANSI escapes.
//! - Live `TimelineCard::ToolCall` card rendering exit-code badge, duration, and SHA-256.
//! - Inline `[y] allow / [a] session / [n] deny` approval modal (`a` sends `note="session"`).
//! - `@file` autocomplete (`Tab` completes candidate) and `Up`/`Down` composer history.
//! - `/improve <plane|repo>` switches to `Engineer` + `WorkflowKind::BoundedRsi` and submits.

use hexcore_ports::surface::{
    InboxLane, QueueDepth, Submission, SubmissionError, SubmissionKind, SubmissionPort,
    SubmissionReceipt, SurfaceEvent, TurnId, WorkflowKind,
};
use hexcore_surface_tui::input::{KeyCode, KeyEvent, parse_input_events};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::{OperatingMode, TimelineCard};

struct RecordingSubPort {
    submissions: Vec<Submission>,
}

impl RecordingSubPort {
    fn new() -> Self {
        Self {
            submissions: Vec::new(),
        }
    }
}

impl SubmissionPort for RecordingSubPort {
    fn submit(&mut self, submission: Submission) -> Result<SubmissionReceipt, SubmissionError> {
        let req = submission.request_id;
        self.submissions.push(submission);
        Ok(SubmissionReceipt {
            request_id: req,
            accepted_seq: self.submissions.len() as u64,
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
        work_item_id: 16,
        provider_label: String::from("fireworks"),
        model_label: String::from("deepseek-v4p1-flash-1214"),
        posture_label: String::from("read-only"),
        show_reasoning: true,
    }
}

#[test]
fn collapsible_thinking_markdown_diffs_and_tool_cards_render_cleanly_at_all_breakpoints() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        reasoning: Some(String::from(
            "Inspecting workspace layout.\nChecking Platonic invariant core.",
        )),
        body: String::from(
            "## Summary\n- Grounded `crates/hexcore-runtime/src/session/mod.rs`\n```rust\npub fn check() -> bool { true }\n```\n```diff\n- tools = Vec::new()\n+ tools = default_tool_specs(allow_write)\n```",
        ),
        artifact_count: 1,
        streaming: false,
    });
    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 1,
        call_id: String::from("call_1"),
        tool_name: String::from("shell_exec"),
        args_preview: String::from("cargo check --workspace"),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(42),
        stdout_sha256: Some(String::from("a1b2c3d4e5f60708")),
        diff_preview: Some(String::from("+ added confined shell")),
        output_preview: String::from("Finished dev profile"),
    });

    // Expanded thinking shows thinking text + tool-call exit:0 badge.
    let fb_expanded = app.render(160, 45);
    let expanded_txt = fb_expanded.plain_text();
    assert!(expanded_txt.contains("THINK"));
    assert!(expanded_txt.contains("Inspecting workspace layout"));
    assert!(expanded_txt.contains("shell_exec"));
    assert!(expanded_txt.contains("exit:0"));

    // Toggle reasoning collapsed via Ctrl+R.
    let mut sub = RecordingSubPort::new();
    for ev in parse_input_events(&[0x12]) {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert!(!app.store().show_reasoning);
    let fb_collapsed = app.render(160, 45);
    let collapsed_txt = fb_collapsed.plain_text();
    assert!(collapsed_txt.contains("hidden"));
    assert!(!collapsed_txt.contains("Inspecting workspace layout"));

    for (w, h) in [(68, 20), (80, 24), (100, 32), (120, 36), (160, 45)] {
        let fb = app.render(w, h);
        let audit = fb.audit_geometry();
        assert_eq!(audit.cell_collisions, 0, "cell collisions at {w}x{h}");
        assert_eq!(audit.wide_utf8_shifts, 0, "wide UTF-8 shifts at {w}x{h}");
        assert_eq!(audit.orphan_ansi_escapes, 0, "orphan ANSI at {w}x{h}");
    }
}

#[test]
fn inline_approval_modal_supports_allow_session_and_deny() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut()
        .apply_surface_event(SurfaceEvent::TurnParked {
            turn_id: TurnId(7),
            reason_summary: String::from("Allow `shell_exec`: cargo test -p hexcore-ui?"),
            prompt_digest: Some([0xAB; 32]),
            approval: Some(hexcore_ports::surface::ApprovalPayload {
                tool_name: String::from("shell_exec"),
                target_path: None,
                unified_diff: None,
                command_preview: Some(String::from("cargo test -p hexcore-ui")),
            }),
        });

    let fb = app.render(120, 36);
    let text = fb.plain_text();
    assert!(text.contains("[y] allow"));
    assert!(text.contains("[a] session"));
    assert!(text.contains("[n] deny"));

    let mut sub = RecordingSubPort::new();
    app.handle_key(KeyEvent::from(KeyCode::Char('a')), &mut sub);
    assert_eq!(sub.submissions.len(), 1);
    match &sub.submissions[0].kind {
        SubmissionKind::ResolvePark {
            turn_id,
            approved,
            note,
            ..
        } => {
            assert_eq!(*turn_id, TurnId(7));
            assert!(*approved);
            assert_eq!(note.as_deref(), Some("session"));
        }
        other => panic!("expected ResolvePark, got {other:?}"),
    }
}

#[test]
fn at_file_autocomplete_composer_history_and_improve_command_work() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().set_workspace_files(vec![
        String::from("workspace/README.md"),
        String::from("playbooks/platonic_handoff.md"),
        String::from("tools/manifest.toml"),
    ]);

    let mut sub = RecordingSubPort::new();

    // 1. `@file` autocomplete completes on Tab (`0x09`).
    app.store_mut().composer_input = String::from("Read @playbooks/pla");
    let fb = app.render(120, 36);
    assert!(fb.plain_text().contains("playbooks/platonic_handoff.md"));
    for ev in parse_input_events(b"\t") {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert_eq!(app.composer_text(), "Read @playbooks/platonic_handoff.md ");

    // 2. Submit two prompts and verify Up/Down history recall.
    app.store_mut().composer_input = String::from("first prompt");
    app.handle_key(KeyEvent::from(KeyCode::Enter), &mut sub);
    app.store_mut().composer_input = String::from("second prompt");
    app.handle_key(KeyEvent::from(KeyCode::Enter), &mut sub);
    assert_eq!(app.composer_text(), "");

    app.handle_key(KeyEvent::from(KeyCode::Up), &mut sub);
    assert_eq!(app.composer_text(), "second prompt");
    app.handle_key(KeyEvent::from(KeyCode::Up), &mut sub);
    assert_eq!(app.composer_text(), "first prompt");
    app.handle_key(KeyEvent::from(KeyCode::Down), &mut sub);
    assert_eq!(app.composer_text(), "second prompt");
    app.handle_key(KeyEvent::from(KeyCode::Down), &mut sub);
    assert_eq!(app.composer_text(), "");

    // 3. `/improve Acumen` switches to Engineer + BoundedRsi and submits turn.
    app.store_mut().composer_input = String::from("/improve Acumen");
    app.handle_key(KeyEvent::from(KeyCode::Enter), &mut sub);
    assert_eq!(app.store().operating_mode(), OperatingMode::Engineer);
    assert_eq!(app.store().active_workflow, WorkflowKind::BoundedRsi);
    assert_eq!(sub.submissions.len(), 3);
    match &sub.submissions[2].kind {
        SubmissionKind::NewTurn { text, workflow } => {
            assert!(text.contains("Acumen"));
            assert_eq!(*workflow, Some(WorkflowKind::BoundedRsi));
        }
        other => panic!("expected BoundedRsi NewTurn, got {other:?}"),
    }
}
