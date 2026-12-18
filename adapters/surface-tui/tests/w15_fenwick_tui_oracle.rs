#![forbid(unsafe_code)]

//! Wave 15 Frozen-Proof black-box verifier oracles for `adapters/surface-tui`
//! (`W15-H5b`): `hexcore-ui` + `O(log N)` `FenwickViewport` cutover, `< 2.0 ms`
//! dirty-cell ANSI diffing at `2,000` cards, 5-breakpoint geometry/UTF-8/ANSI
//! invariants, multi-line bracketed paste, `/mode`, `/session`, `Zone 2`
//! `80% -> 45%` compaction, `Realms` Knowledge bridge, and pure-Rust PNG raster.

use std::time::Instant;

use hexcore_ports::surface::{
    DeltaBatch, EventStreamPort, InboxLane, QueueDepth, StreamError, Submission, SubmissionError,
    SubmissionPort, SubmissionReceipt, SurfaceEvent, SurfaceSnapshot, TurnId, TurnStatus,
    WorkItemId,
};
use hexcore_surface_tui::input::{
    KeyCode, KeyEvent, KeyModifiers, TerminalEvent, parse_input_events,
};
use hexcore_surface_tui::png_raster::{PngRasterConfig, rasterize_framebuffer_png};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::{
    HxTheme, MoeEscalationBanner, NavSection, OperatingMode, RealmsRecord, TimelineCard,
};

struct RecordingSubmissionPort {
    submissions: Vec<Submission>,
}

impl RecordingSubmissionPort {
    fn new() -> Self {
        Self {
            submissions: Vec::new(),
        }
    }
}

impl SubmissionPort for RecordingSubmissionPort {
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

#[allow(dead_code)]
struct EmptyStream;

impl EventStreamPort for EmptyStream {
    fn poll_deltas(
        &mut self,
        _work_item_id: WorkItemId,
        after_seq: u64,
        _max_batch: usize,
    ) -> Result<DeltaBatch, StreamError> {
        Ok(DeltaBatch::Events {
            events: Vec::new(),
            head_seq: after_seq,
        })
    }

    fn snapshot(&self, work_item_id: WorkItemId) -> Result<SurfaceSnapshot, StreamError> {
        Ok(SurfaceSnapshot {
            snapshot_seq: 0,
            work_item_id,
            turn_status: TurnStatus::Idle,
            active_head: None,
            visible_records: Vec::new(),
        })
    }
}

fn sample_cfg() -> TuiConfig {
    TuiConfig {
        work_item_id: 15,
        provider_label: String::from("acumen-g15"),
        model_label: String::from("qwen4-35b-a3b"),
        posture_label: String::from("auto_escalate"),
        show_reasoning: true,
    }
}

#[test]
fn fenwick_2000_cards_dirty_cell_diff_sync_wrapped_and_under_2ms() {
    let mut app = TuiApp::new(sample_cfg());
    for idx in 0..2_000usize {
        app.store_mut().push_card(TimelineCard::Message {
            is_user: true,
            author_label: String::from("You"),
            age_label: String::from("now"),
            body: format!("Turn {idx}: verify SGNTLES2 L3 residency and Fenwick viewport speed."),
            reasoning: None,
            artifact_count: 0,
            streaming: false,
        });
    }
    assert!(
        app.store().cards.len() >= 2_000,
        "UiWorkspaceStore must retain >= 2,000 cards for W15-H5b, got {}",
        app.store().cards.len()
    );
    assert_eq!(app.store().fenwick.len(), app.store().cards.len());

    // Prime front buffer with full frame.
    let full = app.render_diff_ansi(120, 36);
    assert!(full.starts_with("\x1b[?2026h"));
    assert!(full.ends_with("\x1b[?2026l"));

    // Incremental tick/scroll delta must be dramatically smaller than full redraw.
    let mut samples_us = Vec::with_capacity(64);
    for step in 0..64usize {
        app.tick();
        if step % 4 == 0 {
            app.scroll_by(-1);
        }
        let t0 = Instant::now();
        let diff = app.render_diff_ansi(120, 36);
        let elapsed_us = t0.elapsed().as_micros() as u64;
        assert!(diff.starts_with("\x1b[?2026h"));
        assert!(diff.ends_with("\x1b[?2026l"));
        if step % 4 != 0 {
            assert!(
                diff.len() < full.len() / 2,
                "dirty-cell diff ({} B) must beat full frame ({} B)",
                diff.len(),
                full.len()
            );
        }
        samples_us.push(elapsed_us);
    }
    samples_us.sort_unstable();
    let p99_us = samples_us[(samples_us.len() * 99) / 100];
    // With 64 samples, `(len * 99) / 100 == 63` is the worst-case max sample; allow generous
    // headroom under unoptimized debug builds on shared CI runners while keeping release < 2,000 us.
    let budget_us = if cfg!(debug_assertions) {
        250_000
    } else {
        2_000
    };
    assert!(
        p99_us < budget_us,
        "2,000-card dirty-cell render p99={p99_us} us exceeded budget {budget_us} us"
    );
}

#[test]
fn five_breakpoints_zero_overlap_zero_clipping_and_zero_orphan_ansi() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        body: String::from("Confirmed: 日本語 wide-UTF8 check + clean box borders."),
        reasoning: None,
        artifact_count: 0,
        streaming: false,
    });
    app.store_mut().set_moe_escalation(MoeEscalationBanner {
        layer: 39,
        score_bps: 8_940,
        band: String::from("high"),
        posture: String::from("auto_escalate"),
        recommended_model: String::from("deepseek-v4p1-flash-1214"),
    });

    for (w, h) in [(68, 20), (80, 24), (100, 32), (120, 36), (160, 45)] {
        let fb = app.render(w, h);
        let audit = fb.audit_geometry();
        assert_eq!(audit.cell_collisions, 0, "cell collisions at {w}x{h}");
        assert_eq!(audit.wide_utf8_shifts, 0, "wide UTF-8 shifts at {w}x{h}");
        let ansi = fb.render_to_ansi_sync();
        assert!(ansi.starts_with("\x1b[?2026h"));
        assert!(ansi.ends_with("\x1b[?2026l"));
        assert_eq!(
            audit.orphan_ansi_escapes, 0,
            "orphan ANSI escapes at {w}x{h}"
        );
    }
}

#[test]
fn multiline_composer_and_bracketed_paste_do_not_submit_prematurely() {
    let raw = b"\x1b[200~line one\nline two\r\nline three\x1b[201~";
    let events = parse_input_events(raw);
    assert_eq!(
        events,
        vec![TerminalEvent::Paste(String::from(
            "line one\nline two\nline three"
        ))]
    );

    let mut app = TuiApp::new(sample_cfg());
    let mut sub = RecordingSubmissionPort::new();
    for ev in events {
        app.handle_terminal_event(ev, &mut sub);
    }
    assert!(
        sub.submissions.is_empty(),
        "bracketed paste must NOT submit turn prematurely"
    );
    assert_eq!(app.composer_text(), "line one\nline two\nline three");

    // Alt+Enter inserts a newline without submitting.
    app.handle_terminal_event(
        TerminalEvent::Key(KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers {
                control: false,
                alt: true,
                shift: false,
            },
        )),
        &mut sub,
    );
    assert!(sub.submissions.is_empty());
    assert_eq!(app.composer_text(), "line one\nline two\nline three\n");

    // Plain Enter submits the full multi-line prompt.
    app.handle_terminal_event(TerminalEvent::Key(KeyEvent::from(KeyCode::Enter)), &mut sub);
    assert_eq!(sub.submissions.len(), 1);
}

#[test]
fn daily_driver_mode_session_compaction_and_realms_commands() {
    let mut app = TuiApp::new(sample_cfg());
    let mut sub = RecordingSubmissionPort::new();

    // /mode switching surfaced in status bar
    for (cmd, expected) in [
        ("/mode research", OperatingMode::Research),
        ("/mode engineer", OperatingMode::Engineer),
        ("/mode chat", OperatingMode::Chat),
    ] {
        app.store_mut().composer_input = cmd.to_owned();
        app.handle_terminal_event(TerminalEvent::Key(KeyEvent::from(KeyCode::Enter)), &mut sub);
        assert_eq!(app.store().operating_mode(), expected);
        let fb = app.render(120, 36);
        let text = fb.plain_text();
        assert!(
            text.contains(expected.badge()),
            "status bar must surface mode badge `{}`",
            expected.badge()
        );
    }

    // Durable session slash commands
    for cmd in [
        "/session save w15-checkpoint",
        "/session search w15",
        "/session fork w15-branch",
        "/session export w15-checkpoint",
        "/session resume w15-checkpoint",
    ] {
        assert!(
            app.store_mut().try_handle_slash_command(cmd),
            "expected `{cmd}` to be handled"
        );
    }

    // 80% -> <= 45% Zone 2 rolling compaction preserving WarrantedFacts
    app.store_mut()
        .pin_warranted_fact("W15-H1: SGNTLES2 wire <= 6.0 MiB");
    app.store_mut()
        .pin_warranted_fact("W15-H4: SGNTESC1 <= 64 KiB");
    let report = app.store_mut().compact_zone2_if_needed(84);
    assert!(report.triggered);
    assert!(report.after_pct <= 45);
    assert_eq!(report.warranted_facts_lost, 0);
    assert_eq!(app.store().pinned_warranted_facts().len(), 2);

    // Realms Knowledge bridge
    app.store_mut().upsert_realms_record(RealmsRecord {
        id: String::from("W15-H1"),
        title: String::from("SGNTLES2 Router-Codomain Lookahead"),
        visibility: String::from("PRIVATE"),
        summary: String::from("5.531 MiB wire slab fits Zen 3 L3 cache."),
    });
    assert!(
        app.store_mut()
            .try_handle_slash_command("/realms search SGNTLES2")
    );
    assert_eq!(app.store().nav_section, NavSection::Knowledge);
    assert!(
        app.store_mut()
            .try_handle_slash_command("/realms show W15-H1")
    );
    assert!(
        app.store_mut()
            .try_handle_slash_command("/realms claim W15-H5b Fenwick p99 < 2ms")
    );

    // SurfaceEvent streaming still works cleanly
    app.store_mut()
        .apply_surface_event(SurfaceEvent::TextDelta {
            turn_id: TurnId(1),
            delta: String::from("Streaming token"),
        });
    assert!(!app.store().cards.is_empty());
}

#[test]
fn pure_rust_framebuffer_to_truecolor_png_rasterizer_emits_valid_png() {
    let mut app = TuiApp::new(sample_cfg());
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        body: String::from("Moiric Loom TUI PNG raster verification."),
        reasoning: None,
        artifact_count: 0,
        streaming: false,
    });
    let fb = app.render(80, 24);

    let png = rasterize_framebuffer_png(&fb, &PngRasterConfig::for_theme(HxTheme::Dark));
    assert!(png.len() > 256, "PNG output unexpectedly tiny");
    assert_eq!(
        &png[..8],
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        "missing PNG magic signature"
    );
    assert_eq!(&png[12..16], b"IHDR");
    let px_w = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let px_h = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    assert_eq!(px_w, 80 * 8);
    assert_eq!(px_h, 24 * 16);
    assert_eq!(png[24], 8, "bit depth must be 8");
    assert_eq!(png[25], 2, "color type must be 2 (Truecolor RGB)");
    assert!(
        png.windows(4).any(|w| w == b"IDAT"),
        "PNG must contain IDAT chunk"
    );
    assert!(
        png.ends_with(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]),
        "PNG must terminate with canonical IEND chunk and CRC"
    );
}
