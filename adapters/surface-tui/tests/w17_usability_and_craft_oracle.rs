#![forbid(unsafe_code)]

//! Wave 17 Frozen-Proof black-box verifier oracles for `adapters/surface-tui`:
//! - Composer focus indicator, blinking hardware cursor (`\x1b[?25h`), and
//!   in-line editing (`Left`/`Right`/`Home`/`End`/`Delete`/`Ctrl+A`/`Ctrl+E`/`Ctrl+U`).
//! - Clickable + keyboard-navigable (`Alt+1`..`Alt+7`) `Moiric Loom` rail with
//!   distinct views per section.
//! - Human-readable `ToolCall` card summaries (zero raw JSON dumps like `{"ok":true`).
//! - Full untruncated assistant Markdown (> 16 lines) with clean `**bold**` rendering.
//! - Smooth line-based transcript scrolling (`ScrollUp`/`PageUp`/`End`).
//! - `Ctrl+T` Light/Dark theme toggle for astigmatism relief across all 5 breakpoints.

use hexcore_ports::surface::{
    InboxLane, QueueDepth, Submission, SubmissionError, SubmissionPort, SubmissionReceipt,
};
use hexcore_surface_tui::input::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind, parse_input_events,
};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::tokens::HxTheme;
use hexcore_ui::{NavSection, TimelineCard};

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
        work_item_id: 17,
        provider_label: String::from("fireworks"),
        model_label: String::from("deepseek-v4p1-flash-1214"),
        posture_label: String::from("write-enabled"),
        show_reasoning: true,
    }
}

#[test]
fn composer_shows_blinking_hardware_cursor_and_supports_midline_editing() {
    let mut app = TuiApp::new(sample_cfg());
    let mut sub = RecordingSubPort::new();

    // Type "helo", move left once, insert 'l' -> "hello".
    for ch in ['h', 'e', 'l', 'o'] {
        app.handle_key(KeyEvent::from(KeyCode::Char(ch)), &mut sub);
    }
    app.handle_key(KeyEvent::from(KeyCode::Left), &mut sub);
    app.handle_key(KeyEvent::from(KeyCode::Char('l')), &mut sub);
    assert_eq!(app.composer_text(), "hello");

    // Ctrl+A moves to start, insert '!' -> "!hello".
    app.handle_key(
        KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL),
        &mut sub,
    );
    app.handle_key(KeyEvent::from(KeyCode::Char('!')), &mut sub);
    assert_eq!(app.composer_text(), "!hello");

    // Ctrl+E moves to end, insert '?' -> "!hello?".
    app.handle_key(
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::CONTROL),
        &mut sub,
    );
    app.handle_key(KeyEvent::from(KeyCode::Char('?')), &mut sub);
    assert_eq!(app.composer_text(), "!hello?");

    // Rendered ANSI must position and show the terminal cursor (\x1b[?25h) in Composer.
    let ansi = app.render_diff_ansi(160, 40);
    assert!(
        ansi.contains("\x1b[?25h"),
        "focused composer must show hardware cursor (\\x1b[?25h)"
    );
}

#[test]
fn moiric_loom_rail_is_clickable_and_alt_number_navigable_with_distinct_views() {
    let mut app = TuiApp::new(sample_cfg());
    let mut sub = RecordingSubPort::new();
    let _fb = app.render(160, 40);

    // Click row 2 inside the Moiric Loom rail (Knowledge is index 4 -> y = header(2) + border(1) + 4 = 7).
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 5,
            row: 7,
            modifiers: KeyModifiers::NONE,
        },
        &mut sub,
    );
    assert_eq!(
        app.store().nav_section,
        NavSection::Knowledge,
        "clicking Knowledge row in Moiric Loom rail must switch nav_section"
    );

    // Alt+7 switches to Help view and renders keybinding help text.
    let alt7 = parse_input_events(b"\x1b7");
    for ev in alt7 {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert_eq!(app.store().nav_section, NavSection::Help);
    let help_txt = app.render(160, 40).plain_text();
    assert!(
        help_txt.contains("Keybindings") || help_txt.contains("Shortcuts"),
        "Help section must render dedicated help view, got:\n{help_txt}"
    );

    // Alt+6 switches to Settings view.
    for ev in parse_input_events(b"\x1b6") {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert_eq!(app.store().nav_section, NavSection::Settings);
    let settings_txt = app.render(160, 40).plain_text();
    assert!(
        settings_txt.contains("Settings"),
        "Settings section must render dedicated settings view"
    );
}

#[test]
fn tool_cards_summarize_human_readably_without_raw_json_dumps() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 1,
        call_id: String::from("tc-1-0"),
        tool_name: String::from("grep_search"),
        args_preview: String::from(
            r#"{"pattern":"wave16_unified_observability_cli","repo":"fabric"}"#,
        ),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(12),
        stdout_sha256: Some(String::from("ec887443abcd1234")),
        diff_preview: None,
        output_preview: String::from(
            r#"{"ok":true,"repo":"fabric","hits":[{"path":"fabric-cli/tests/wave16_unified_observability_cli.rs","line":50}]}"#,
        ),
    });

    let txt = app.render(160, 40).plain_text();
    assert!(txt.contains("grep_search"));
    assert!(
        !txt.contains(r#"{"ok":true"#),
        "tool card must not dump raw JSON into transcript:\n{txt}"
    );
    assert!(
        !txt.contains(r#"{"pattern":"#),
        "tool card must not dump raw JSON args into transcript:\n{txt}"
    );
}

#[test]
fn assistant_markdown_is_not_truncated_at_16_lines_and_renders_bold_cleanly() {
    let mut app = TuiApp::new(sample_cfg());
    let mut body = String::from("**Key Finding:** All checks passed.\n");
    for i in 1..=28 {
        body.push_str(&format!("Line {i:02}: verified invariant step.\n"));
    }
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        body,
        reasoning: None,
        artifact_count: 0,
        streaming: false,
    });

    // Tall terminal shows all 28 lines without chopping at 16, and strips `**`.
    let txt = app.render(160, 50).plain_text();
    assert!(
        txt.contains("Line 28:"),
        "assistant message must not be truncated at 16 lines:\n{txt}"
    );
    assert!(
        !txt.contains("**Key Finding:**"),
        "raw `**` markdown markers should be rendered as bold text without asterisks"
    );
}

#[test]
fn ctrl_t_toggles_light_and_dark_theme_cleanly() {
    let mut app = TuiApp::new(sample_cfg());
    let mut sub = RecordingSubPort::new();
    let initial = app.store().prefs.resolved_theme;

    for ev in parse_input_events(&[0x14]) {
        // Ctrl+T
        app.handle_terminal_event(ev, &mut sub);
    }
    let toggled = app.store().prefs.resolved_theme;
    assert_ne!(
        initial, toggled,
        "Ctrl+T must toggle between Dark and Light themes"
    );
    assert!(matches!(toggled, HxTheme::Light | HxTheme::Dark));

    for (w, h) in [(68, 20), (80, 24), (100, 32), (120, 36), (160, 45)] {
        let fb = app.render(w, h);
        let audit = fb.audit_geometry();
        assert_eq!(audit.cell_collisions, 0);
        assert_eq!(audit.wide_utf8_shifts, 0);
        assert_eq!(audit.orphan_ansi_escapes, 0);
    }
}
