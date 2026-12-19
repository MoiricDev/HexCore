#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 9 zero-dep pure-Rust ANSI TUI (`surface-tui`).

use std::collections::VecDeque;

use hexcore_ports::surface::{
    DeltaBatch, EventStreamPort, InboxLane, QueueDepth, SequencedEvent, StreamError, Submission,
    SubmissionError, SubmissionKind, SubmissionPort, SubmissionReceipt, SurfaceEvent,
    SurfaceSnapshot, TurnId, TurnStatus, WorkItemId,
};
use hexcore_surface_tui::input::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind, TerminalEvent,
    parse_input_events,
};
use hexcore_surface_tui::{TuiAction, TuiApp, TuiConfig};

#[derive(Default)]
struct MockSurface {
    submissions: Vec<Submission>,
    events: VecDeque<SequencedEvent>,
    next_seq: u64,
}

impl MockSurface {
    fn push_event(&mut self, work_item_id: WorkItemId, payload: SurfaceEvent) {
        self.next_seq += 1;
        self.events.push_back(SequencedEvent {
            seq: self.next_seq,
            work_item_id,
            payload,
        });
    }
}

impl SubmissionPort for MockSurface {
    fn submit(&mut self, submission: Submission) -> Result<SubmissionReceipt, SubmissionError> {
        let receipt = SubmissionReceipt {
            request_id: submission.request_id,
            accepted_seq: self.submissions.len() as u64 + 1,
            lane: InboxLane::ImmediateTurn,
        };
        self.submissions.push(submission);
        Ok(receipt)
    }

    fn queue_depth(&self, _lane: InboxLane) -> QueueDepth {
        QueueDepth {
            len: 0,
            capacity: 16,
        }
    }
}

impl EventStreamPort for MockSurface {
    fn poll_deltas(
        &mut self,
        work_item_id: WorkItemId,
        since_seq: u64,
        max_batch: usize,
    ) -> Result<DeltaBatch, StreamError> {
        let mut out = Vec::new();
        for ev in &self.events {
            if ev.work_item_id == work_item_id && ev.seq > since_seq {
                out.push(ev.clone());
                if out.len() >= max_batch {
                    break;
                }
            }
        }
        Ok(DeltaBatch::Events {
            events: out,
            head_seq: self.next_seq,
        })
    }

    fn snapshot(&self, work_item_id: WorkItemId) -> Result<SurfaceSnapshot, StreamError> {
        Ok(SurfaceSnapshot {
            snapshot_seq: self.next_seq,
            work_item_id,
            turn_status: TurnStatus::Sealed,
            active_head: None,
            visible_records: Vec::new(),
        })
    }
}

fn test_config() -> TuiConfig {
    TuiConfig {
        work_item_id: 42,
        provider_label: String::from("acumen"),
        model_label: String::from("acumen-7b"),
        posture_label: String::from("local"),
        show_reasoning: true,
    }
}

fn type_str(app: &mut TuiApp, text: &str, surface: &mut MockSurface) {
    for ch in text.chars() {
        let action = app.handle_key(KeyEvent::from(KeyCode::Char(ch)), surface);
        assert_eq!(action, TuiAction::Continue);
    }
}

#[test]
fn tui_app_multi_turn_submit_ansi_render_and_policy_gate_confirm_modal() {
    let mut app = TuiApp::new(test_config());
    let mut surface = MockSurface::default();
    let wi = WorkItemId(42);

    // Turn 1: type prompt and press Enter
    type_str(&mut app, "inspect src/lib.rs", &mut surface);
    assert_eq!(
        app.handle_key(KeyEvent::from(KeyCode::Enter), &mut surface),
        TuiAction::Continue
    );
    assert_eq!(surface.submissions.len(), 1);
    assert_eq!(
        surface.submissions[0].kind,
        SubmissionKind::NewTurn {
            text: String::from("inspect src/lib.rs"),
            workflow: None,
        }
    );

    surface.push_event(wi, SurfaceEvent::TurnStarted { turn_id: TurnId(1) });
    surface.push_event(
        wi,
        SurfaceEvent::TextDelta {
            turn_id: TurnId(1),
            delta: String::from("Checked lib.rs"),
        },
    );
    app.poll_events(&mut surface, 16);
    app.tick();

    // Render while active and verify ANSI CSI codes + plain text
    let fb_active = app.render(100, 30);
    let ansi = fb_active.render_to_ansi();
    let plain = fb_active.plain_text();
    assert!(ansi.contains("\x1b["));
    assert!(ansi.contains("HEXCORE"));
    assert!(plain.contains("HEXCORE"));
    assert!(plain.contains("Checked lib.rs"));

    // Turn 2: park on PolicyGate Confirm modal and approve with 'y'
    surface.push_event(
        wi,
        SurfaceEvent::TurnParked {
            turn_id: TurnId(1),
            reason_summary: String::from("Confirm write to Cargo.lock"),
            prompt_digest: None,
            approval: Some(hexcore_ports::surface::ApprovalPayload {
                tool_name: String::from("edit_file"),
                target_path: Some(String::from("Cargo.lock")),
                unified_diff: None,
                command_preview: None,
            }),
        },
    );
    app.poll_events(&mut surface, 16);
    let fb_modal = app.render(100, 30);
    let modal_plain = fb_modal.plain_text();
    assert!(modal_plain.contains("PolicyGate Confirm"));
    assert!(modal_plain.contains("[y] Approve"));
    assert!(modal_plain.contains("Confirm write to Cargo.lock"));

    assert_eq!(
        app.handle_key(KeyEvent::from(KeyCode::Char('y')), &mut surface),
        TuiAction::Continue
    );
    assert_eq!(surface.submissions.len(), 2);
    assert_eq!(
        surface.submissions[1].kind,
        SubmissionKind::ResolvePark {
            turn_id: TurnId(1),
            approved: true,
            approved_digest: None,
            note: None,
        }
    );

    surface.push_event(
        wi,
        SurfaceEvent::TurnFinished {
            turn_id: TurnId(1),
            status: TurnStatus::Sealed,
        },
    );
    app.poll_events(&mut surface, 16);

    // Second turn after completion
    type_str(&mut app, "summarize", &mut surface);
    app.handle_key(KeyEvent::from(KeyCode::Enter), &mut surface);
    assert_eq!(surface.submissions.len(), 3);
    assert_eq!(
        surface.submissions[2].kind,
        SubmissionKind::NewTurn {
            text: String::from("summarize"),
            workflow: None,
        }
    );
}

#[test]
fn parse_input_events_decodes_utf8_ctrl_csi_navigation_and_sgr_1006_mouse() {
    let mut raw = Vec::new();
    raw.extend_from_slice("aé🚀".as_bytes());
    raw.extend_from_slice(&[0x11, 0x12, 0x03, 0x06]); // Ctrl+Q, Ctrl+R, Ctrl+C, Ctrl+F
    raw.extend_from_slice(b"\x1b[A\x1b[B\x1b[C\x1b[D"); // Up, Down, Right, Left
    raw.extend_from_slice(b"\x1b[5~\x1b[6~\x1b[F"); // PageUp, PageDown, End
    raw.extend_from_slice(b"\x1b[<0;11;6M"); // SGR 1006 left click down (1-based 11,6 -> 0-based 10,5)
    raw.extend_from_slice(b"\x1b[<64;21;11M"); // SGR 1006 wheel scroll up
    raw.extend_from_slice(b"\x1b[<65;21;11M"); // SGR 1006 wheel scroll down

    let events = parse_input_events(&raw);
    assert_eq!(
        events,
        vec![
            TerminalEvent::Key(KeyEvent::from(KeyCode::Char('a'))),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Char('é'))),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Char('🚀'))),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Up)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Down)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Right)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Left)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::PageUp)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::PageDown)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::End)),
            TerminalEvent::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 10,
                row: 5,
                modifiers: KeyModifiers::NONE,
            }),
            TerminalEvent::Mouse(MouseEvent {
                kind: MouseEventKind::ScrollUp,
                column: 20,
                row: 10,
                modifiers: KeyModifiers::NONE,
            }),
            TerminalEvent::Mouse(MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 20,
                row: 10,
                modifiers: KeyModifiers::NONE,
            }),
        ]
    );
}
