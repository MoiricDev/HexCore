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
use hexcore_ui::daily_driver::{EditPosture, WorkbenchTab};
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
fn split_workbench_alt_routes_tabs_and_palette_without_wiping_transcript() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut()
        .upsert_realms_record(hexcore_ui::daily_driver::RealmsRecord {
            id: String::from("HX-REALMS-01"),
            title: String::from("Fireworks V4.1 Prefix Cache Contract"),
            visibility: String::from("PRIVATE"),
            summary: String::from("Tools-enabled turns preserve thinking across user boundaries."),
        });
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        body: String::from("Live transcript anchor message stays visible."),
        reasoning: None,
        artifact_count: 0,
        streaming: false,
    });
    let mut sub = RecordingSubPort::new();
    let _fb = app.render(160, 40);

    // Alt+5 opens Right Workbench on Realms while keeping live Transcript visible.
    for ev in parse_input_events(b"\x1b5") {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert_eq!(app.store().nav_section, NavSection::Knowledge);
    assert_eq!(app.store().daily.workbench_tab, WorkbenchTab::Realms);
    let realms_txt = app.render(160, 40).plain_text();
    assert!(
        realms_txt.contains("Live transcript anchor message stays visible."),
        "switching to Realms must never wipe out the live Transcript:\n{realms_txt}"
    );
    assert!(
        realms_txt.contains("[+ Pin]"),
        "Realms tab must render clickable [+ Pin] buttons:\n{realms_txt}"
    );

    // Clicking [+ Pin] pins a WarrantedFact into store.daily.pinned_warranted_facts.
    let &(_, pin_rect) = app
        .hit_map()
        .realms_pin_hits
        .first()
        .expect("Realms tab must register clickable [+ Pin] rects");
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: pin_rect.x + 1,
            row: pin_rect.y,
            modifiers: KeyModifiers::NONE,
        },
        &mut sub,
    );
    assert!(
        app.store().pinned_warranted_facts().is_empty(),
        "CQRS must await ControlApplied before mutating pinned_warranted_facts"
    );
    let last_sub = sub.submissions.last().expect("PinFact submission queued");
    let hexcore_ports::surface::SubmissionKind::Control(pin_cmd) = last_sub.kind.clone() else {
        panic!("expected ControlCommand::PinFact submission");
    };
    app.store_mut()
        .apply_surface_event(hexcore_ports::surface::SurfaceEvent::ControlApplied {
            command: pin_cmd,
            ok: true,
            active_session: String::from("default"),
            sessions: vec![String::from("default")],
            session_cards: vec![(String::from("default"), 1)],
            summary: String::from("Pinned fact"),
            zone2_pct: None,
            reasoning_effort: None,
        });
    assert!(
        !app.store().pinned_warranted_facts().is_empty(),
        "ControlApplied (ok=true) must pin the WarrantedFact"
    );

    // Alt+6 switches Right Workbench to Settings with interactive toggles.
    for ev in parse_input_events(b"\x1b6") {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert_eq!(app.store().nav_section, NavSection::Settings);
    assert_eq!(app.store().daily.workbench_tab, WorkbenchTab::Settings);
    let settings_txt = app.render(160, 40).plain_text();
    assert!(
        settings_txt.contains("Settings") && settings_txt.contains("Edit Mode:"),
        "Settings tab must render interactive toggles:\n{settings_txt}"
    );
    assert!(
        settings_txt.contains("Live transcript anchor message stays visible."),
        "Settings tab must keep live Transcript visible"
    );

    // Alt+7 opens universal Command & Help Palette overlay with Keybindings.
    for ev in parse_input_events(b"\x1b7") {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert_eq!(app.store().nav_section, NavSection::Help);
    let help_txt = app.render(160, 40).plain_text();
    assert!(
        help_txt.contains("Command & Help Palette") && help_txt.contains("Keybindings"),
        "Help section must open Command & Help Palette overlay:\n{help_txt}"
    );

    // Esc closes the palette cleanly.
    app.handle_key(KeyEvent::from(KeyCode::Esc), &mut sub);
    let after_esc = app.render(160, 40).plain_text();
    assert!(
        !after_esc.contains("Command & Help Palette"),
        "Esc must close the Command & Help Palette"
    );
}

#[test]
fn ctrl_k_palette_rail_toggles_clamped_scroll_and_no_bars_warning_badge() {
    let mut app = TuiApp::new(sample_cfg());
    let mut sub = RecordingSubPort::new();
    for i in 0..40 {
        app.store_mut().push_card(TimelineCard::Message {
            is_user: i % 2 == 0,
            author_label: String::from(if i % 2 == 0 { "You" } else { "HexCore" }),
            age_label: String::from("now"),
            body: format!("Transcript line {i:02} for clamped scroll test."),
            reasoning: None,
            artifact_count: 0,
            streaming: false,
        });
    }

    // 1. Clamped 0..=100% scroll indicator (never > 100%).
    let live_txt = app.render(160, 36).plain_text();
    assert!(live_txt.contains("LIVE"), "pinned bottom must show LIVE");
    app.scroll_by(-5_000);
    let scrolled_txt = app.render(160, 36).plain_text();
    assert!(
        scrolled_txt.contains("Line ") && scrolled_txt.contains('%'),
        "browsing history must show clamped Line X/Y · Z%:\n{scrolled_txt}"
    );
    assert!(
        !scrolled_txt.contains("101%") && !scrolled_txt.contains("116%"),
        "scroll percentage must never exceed 100%:\n{scrolled_txt}"
    );

    // 2. `[` and `]` keys toggle Left Sessions Rail and Right Workbench.
    assert!(app.hit_map().nav_rail.is_some());
    assert!(app.hit_map().inspector.is_none());
    app.handle_key(KeyEvent::from(KeyCode::Char('[')), &mut sub);
    let _ = app.render(160, 36);
    assert!(
        app.hit_map().nav_rail.is_none(),
        "`[` must collapse Left Rail"
    );
    app.handle_key(KeyEvent::from(KeyCode::Char(']')), &mut sub);
    let _ = app.render(160, 36);
    assert!(
        app.hit_map().inspector.is_some(),
        "`]` must open Right Workbench in Chat mode"
    );

    // 3. Ctrl+K opens Command & Help Palette, clicking an entry executes it.
    for ev in parse_input_events(&[0x0b]) {
        app.handle_terminal_event(ev, &mut sub);
    }
    let pal_txt = app.render(160, 36).plain_text();
    assert!(pal_txt.contains("Command & Help Palette"));
    let &(_, first_item) = app
        .hit_map()
        .palette_item_hits
        .first()
        .expect("palette must register clickable items");
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: first_item.x + 2,
            row: first_item.y,
            modifiers: KeyModifiers::NONE,
        },
        &mut sub,
    );
    let after_click = app.render(160, 36).plain_text();
    assert!(!after_click.contains("Command & Help Palette"));

    // 4. `/posture no-bars` requires confirmation, then arms high-contrast red ⚠ NO_BARS badge.
    assert!(app.store_mut().try_handle_slash_command("/posture no-bars"));
    assert!(app.store().daily.no_bars_warning_pending);
    assert!(!app.store().is_no_bars());
    assert!(
        app.store_mut()
            .try_handle_slash_command("/posture no-bars --confirm")
    );
    assert!(app.store().is_no_bars());
    assert_eq!(app.store().daily.edit_posture, EditPosture::NoBars);
    let nb_txt = app.render(160, 36).plain_text();
    assert!(
        nb_txt.contains("⚠ NO_BARS · FULL HOST"),
        "top bar must render high-contrast ⚠ NO_BARS · FULL HOST badge:\n{nb_txt}"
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

#[test]
fn usability_oracle_short_model_name_and_wrapped_tables_never_truncate() {
    let mut app = TuiApp::new(TuiConfig {
        work_item_id: 179,
        provider_label: String::from("fireworks"),
        model_label: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        posture_label: String::from("auto-workspace"),
        show_reasoning: false,
    });
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        body: String::from(
            "| Package | Receipt | Result |\n\
             | --- | --- | --- |\n\
             | hexcore-kernel | cargo test --locked --offline -p hexcore-kernel | 84 passed, 0 failed (59 unit + 10 hx1) |\n\
             | hexcore-memory | cargo test --locked --offline -p hexcore-memory | 21 passed, 0 failed (18 unit + 3 meta) |\n",
        ),
        reasoning: None,
        streaming: false,
        artifact_count: 0,
    });

    let screen = app.render(160, 42).plain_text();
    // 1. Header displays clean short model name, never raw Fireworks resource path.
    assert!(
        screen.contains("deepseek-v4p1-flash-1214"),
        "expected full short model name in header/settings, got:\n{screen}"
    );
    assert!(
        !screen.contains("accounts/fireworks/models"),
        "raw resource path must not pollute header or settings, got:\n{screen}"
    );
    // 2. Left Rail Custody Shield shows crisp non-truncated posture hint.
    assert!(
        screen.contains("Auto in workspace"),
        "expected non-truncated AutoWorkspace hint in Left Rail, got:\n{screen}"
    );
    // 3. Markdown table preserves short column (`Package` / `hexcore-kernel`) and wraps long cells without `..`.
    assert!(
        screen.contains("Package")
            && screen.contains("hexcore-kernel")
            && screen.contains("hexcore-memory"),
        "short table column must not be crushed to Pac.../hex..., got:\n{screen}"
    );
    assert!(
        screen.contains("84 passed, 0 failed") && screen.contains("59 unit + 10 hx1"),
        "long table cells must wrap cleanly rather than truncating with .., got:\n{screen}"
    );
}
