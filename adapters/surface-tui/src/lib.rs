//! Pure-Rust ANSI driving surface adapter (`hexcore tui`) speaking strictly to
//! [`SubmissionPort`] and [`EventStreamPort`].
//!
//! Zero direct dependencies on `hexcore-kernel`, `hexcore-runtime`, or sibling
//! adapters (`adapters/*`): preserves HexCore's inward-only hexagonal graph and
//! single-brain runtime ownership.
//!
//! Time complexity: `O(B_batch)` per event poll, `O(L_visible)` per frame render.
//! Space complexity: `O(M_lines)` bounded by `MAX_UI_ENTRIES`.

pub mod input;
pub mod render;
mod tty;

use std::io;
use std::time::Instant;

use hexcore_ports::surface::{
    DeltaBatch, EventStreamPort, Submission, SubmissionError, SubmissionKind, SubmissionPort,
    SurfaceEvent,
};

use self::input::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind, TerminalEvent,
    parse_input_events,
};
use self::render::{
    Color, Constraint, FrameBuffer, Rect, Style, centered_rect, split_horizontal, split_vertical,
    wrap_styled_lines,
};
use self::tty::{PollReadResult, TerminalGuard};

/// Maximum retained transcript blocks in the TUI scrollback (`O(1)` amortized cap).
pub const MAX_UI_ENTRIES: usize = 512;

/// Static header metadata supplied by the composition root (`hexcore-cli`).
#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub work_item_id: u128,
    pub provider_label: String,
    pub model_label: String,
    pub posture_label: String,
    pub show_reasoning: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryRole {
    User,
    Assistant,
    Reasoning,
    Tool,
    System,
}

#[derive(Debug, Clone)]
struct UiEntry {
    role: EntryRole,
    text: String,
}

/// Action returned by [`TuiApp::handle_key`] and [`TuiApp::handle_mouse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiAction {
    Continue,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiTurnState {
    Idle,
    Active,
    Parked,
    Interrupted,
}

impl UiTurnState {
    const fn label(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Active => "ACTIVE",
            Self::Parked => "PARKED",
            Self::Interrupted => "INTERRUPTED",
        }
    }

    const fn color(self) -> Color {
        match self {
            Self::Idle => Color::Green,
            Self::Active => Color::Cyan,
            Self::Parked => Color::Yellow,
            Self::Interrupted => Color::Red,
        }
    }
}

/// Braille spinner frames driven by `TuiApp::tick` while a turn is active.
const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Clickable UI hit-target rectangles recorded during `TuiApp::render` (`O(1)` lookup).
#[derive(Debug, Default, Clone, Copy)]
struct UiHitMap {
    transcript: Rect,
    btn_send: Rect,
    btn_abort: Option<Rect>,
    btn_reasoning: Rect,
    btn_quit: Rect,
    modal_approve: Option<Rect>,
    modal_deny: Option<Rect>,
}

/// Pure, testable TUI state machine driven solely by [`EventStreamPort`] and [`SubmissionPort`].
#[derive(Debug)]
pub struct TuiApp {
    cfg: TuiConfig,
    entries: Vec<UiEntry>,
    input: String,
    scroll_offset: u16,
    auto_scroll: bool,
    turn_state: UiTurnState,
    active_turn_id: Option<u64>,
    parked_confirm: Option<(u64, String)>,
    cursor_seq: u64,
    next_req_id: u128,
    status_notice: Option<String>,
    show_reasoning: bool,
    tick_count: u64,
    turn_started_at: Option<Instant>,
    hit_map: UiHitMap,
}

impl TuiApp {
    /// Initializes an empty TUI state bound to `cfg` (`O(1)`).
    #[must_use]
    pub fn new(cfg: TuiConfig) -> Self {
        let show_reasoning = cfg.show_reasoning;
        Self {
            cfg,
            entries: vec![UiEntry {
                role: EntryRole::System,
                text: String::from(
                    "HexCore interactive session ready. Type a prompt and press Enter. Ctrl+R toggles reasoning; Esc aborts active turn; Ctrl+Q exits.",
                ),
            }],
            input: String::new(),
            scroll_offset: 0,
            auto_scroll: true,
            turn_state: UiTurnState::Idle,
            active_turn_id: None,
            parked_confirm: None,
            cursor_seq: 0,
            next_req_id: 1,
            status_notice: None,
            show_reasoning,
            tick_count: 0,
            turn_started_at: None,
            hit_map: UiHitMap::default(),
        }
    }

    /// Advances the deterministic animation tick counter (`O(1)`).
    pub fn tick(&mut self) {
        self.tick_count = self.tick_count.wrapping_add(1);
    }

    fn toggle_reasoning(&mut self) {
        self.show_reasoning = !self.show_reasoning;
        self.status_notice = Some(if self.show_reasoning {
            String::from("reasoning display: ON")
        } else {
            String::from("reasoning display: OFF")
        });
    }

    fn work_item_id(&self) -> hexcore_ports::surface::WorkItemId {
        hexcore_ports::surface::WorkItemId(self.cfg.work_item_id)
    }

    fn push_entry(&mut self, role: EntryRole, text: String) {
        if self.entries.len() >= MAX_UI_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push(UiEntry { role, text });
    }

    fn append_delta(&mut self, role: EntryRole, delta: &str) {
        if let Some(last) = self.entries.last_mut()
            && last.role == role
        {
            last.text.push_str(delta);
            return;
        }
        self.push_entry(role, delta.to_owned());
    }

    /// Drains up to `max_batch` monotonic deltas from `stream`, falling back to
    /// `snapshot()` automatically on [`DeltaBatch::SnapshotRequired`] (`O(max_batch)`).
    pub fn poll_events(&mut self, stream: &mut dyn EventStreamPort, max_batch: usize) {
        let wi = self.work_item_id();
        match stream.poll_deltas(wi, self.cursor_seq, max_batch) {
            Ok(DeltaBatch::Events { events, head_seq }) => {
                self.cursor_seq = head_seq;
                for ev in events {
                    self.apply_surface_event(ev.payload);
                }
            }
            Ok(DeltaBatch::SnapshotRequired { head_seq, .. }) => {
                if let Ok(snap) = stream.snapshot(wi) {
                    self.cursor_seq = snap.snapshot_seq.max(head_seq);
                    self.status_notice = Some(format!(
                        "resynced via snapshot at seq {}",
                        snap.snapshot_seq
                    ));
                }
            }
            Err(err) => {
                self.status_notice = Some(format!("stream poll error: {err:?}"));
            }
        }
    }

    fn apply_surface_event(&mut self, ev: SurfaceEvent) {
        match ev {
            SurfaceEvent::TurnStarted { turn_id } => {
                self.turn_state = UiTurnState::Active;
                self.active_turn_id = Some(turn_id.0);
                self.turn_started_at = Some(Instant::now());
                self.parked_confirm = None;
                self.status_notice = Some(format!("turn #{} running...", turn_id.0));
            }
            SurfaceEvent::ReasoningDelta { delta, .. } => {
                self.append_delta(EntryRole::Reasoning, &delta);
            }
            SurfaceEvent::TextDelta { delta, .. } => {
                self.append_delta(EntryRole::Assistant, &delta);
            }
            SurfaceEvent::ToolProgress { preview, .. } => {
                self.push_entry(EntryRole::Tool, preview);
            }
            SurfaceEvent::TurnParked {
                turn_id,
                reason_summary,
                prompt_digest: _,
            } => {
                self.turn_state = UiTurnState::Parked;
                self.active_turn_id = Some(turn_id.0);
                self.parked_confirm = Some((turn_id.0, reason_summary));
            }
            SurfaceEvent::TurnFinished { turn_id, status } => {
                self.parked_confirm = None;
                self.active_turn_id = None;
                self.turn_started_at = None;
                self.turn_state = match format!("{status:?}").as_str() {
                    "Interrupted" => UiTurnState::Interrupted,
                    _ => UiTurnState::Idle,
                };
                self.status_notice = Some(format!("turn #{} finished ({status:?})", turn_id.0));
            }
            SurfaceEvent::BackpressureNotice { dropped_or_lagged } => {
                self.status_notice = Some(format!(
                    "surface backpressure: {dropped_or_lagged} event(s) lagged"
                ));
            }
            SurfaceEvent::WorkflowProgress {
                label,
                completed_steps,
                total_steps,
                ..
            } => {
                self.status_notice = Some(format!("{label} ({completed_steps}/{total_steps})"));
            }
            SurfaceEvent::EvidencePublished { title, summary, .. } => {
                self.push_entry(EntryRole::System, format!("[{title}] {summary}"));
            }
            SurfaceEvent::RuntimeTelemetry {
                tokens_per_sec,
                kv_total_pct,
                ..
            } => {
                self.status_notice = Some(format!("{tokens_per_sec} tok/s | KV {kv_total_pct}%"));
            }
        }
    }

    /// Processes a single terminal key event and submits typed requests via `sub` (`O(1)`).
    pub fn handle_key(&mut self, key: KeyEvent, sub: &mut dyn SubmissionPort) -> TuiAction {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('q') => return TuiAction::Quit,
                KeyCode::Char('r') => {
                    self.toggle_reasoning();
                    return TuiAction::Continue;
                }
                KeyCode::Char('c') => {
                    if self.turn_state == UiTurnState::Active {
                        self.submit_abort(sub);
                        return TuiAction::Continue;
                    }
                    return TuiAction::Quit;
                }
                KeyCode::Char('f') if self.turn_state == UiTurnState::Active => {
                    self.submit_input(sub, true);
                    return TuiAction::Continue;
                }
                _ => {}
            }
        }

        if let Some((turn_id, _)) = self.parked_confirm.clone() {
            match key.code {
                KeyCode::Char('y' | 'Y') => self.submit_resolve_park(sub, turn_id, true),
                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                    self.submit_resolve_park(sub, turn_id, false);
                }
                _ => {}
            }
            return TuiAction::Continue;
        }

        match key.code {
            KeyCode::Esc => {
                if self.turn_state == UiTurnState::Active {
                    self.submit_abort(sub);
                }
            }
            KeyCode::Enter => self.submit_input(sub, false),
            KeyCode::Backspace => {
                self.input.pop();
            }
            KeyCode::PageUp => {
                self.auto_scroll = false;
                self.scroll_offset = self.scroll_offset.saturating_sub(8);
            }
            KeyCode::PageDown => {
                self.scroll_offset = self.scroll_offset.saturating_add(8);
            }
            KeyCode::Up => {
                self.auto_scroll = false;
                self.scroll_offset = self.scroll_offset.saturating_sub(1);
            }
            KeyCode::Down => {
                self.scroll_offset = self.scroll_offset.saturating_add(1);
            }
            KeyCode::End => {
                self.auto_scroll = true;
            }
            KeyCode::Char(c) => {
                self.input.push(c);
            }
            KeyCode::Left | KeyCode::Right => {}
        }
        TuiAction::Continue
    }

    /// Processes a terminal mouse event (clicks on buttons/modal + wheel scroll) (`O(1)`).
    pub fn handle_mouse(&mut self, mouse: MouseEvent, sub: &mut dyn SubmissionPort) -> TuiAction {
        let col = mouse.column;
        let row = mouse.row;
        match mouse.kind {
            MouseEventKind::ScrollUp => {
                if self.hit_map.transcript.contains(col, row) {
                    self.auto_scroll = false;
                    self.scroll_offset = self.scroll_offset.saturating_sub(3);
                }
            }
            MouseEventKind::ScrollDown => {
                if self.hit_map.transcript.contains(col, row) {
                    self.scroll_offset = self.scroll_offset.saturating_add(3);
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some((turn_id, _)) = self.parked_confirm.clone() {
                    if self
                        .hit_map
                        .modal_approve
                        .is_some_and(|r| r.contains(col, row))
                    {
                        self.submit_resolve_park(sub, turn_id, true);
                    } else if self
                        .hit_map
                        .modal_deny
                        .is_some_and(|r| r.contains(col, row))
                    {
                        self.submit_resolve_park(sub, turn_id, false);
                    }
                    return TuiAction::Continue;
                }

                if self.hit_map.btn_quit.contains(col, row) {
                    return TuiAction::Quit;
                }
                if self.hit_map.btn_reasoning.contains(col, row) {
                    self.toggle_reasoning();
                } else if self.hit_map.btn_abort.is_some_and(|r| r.contains(col, row)) {
                    self.submit_abort(sub);
                } else if self.hit_map.btn_send.contains(col, row) {
                    self.submit_input(sub, false);
                }
            }
            _ => {}
        }
        TuiAction::Continue
    }

    fn next_request_id(&mut self) -> hexcore_ports::surface::RequestId {
        let id = hexcore_ports::surface::RequestId(self.next_req_id);
        self.next_req_id = self.next_req_id.saturating_add(1);
        id
    }

    fn submit_input(&mut self, sub: &mut dyn SubmissionPort, force_followup: bool) {
        let text = self.input.trim().to_owned();
        if text.is_empty() {
            return;
        }
        let kind = match self.turn_state {
            UiTurnState::Active if force_followup => {
                SubmissionKind::FollowUp { text: text.clone() }
            }
            UiTurnState::Active => SubmissionKind::Steer { text: text.clone() },
            _ => SubmissionKind::NewTurn {
                text: text.clone(),
                workflow: None,
            },
        };
        let label = match &kind {
            SubmissionKind::Steer { .. } => "steer queued",
            SubmissionKind::FollowUp { .. } => "follow-up queued",
            _ => "submitted",
        };
        let req = Submission {
            request_id: self.next_request_id(),
            work_item_id: self.work_item_id(),
            kind,
        };
        match sub.submit(req) {
            Ok(_) => {
                self.input.clear();
                self.auto_scroll = true;
                self.push_entry(EntryRole::User, text);
                self.status_notice = Some(String::from(label));
            }
            Err(SubmissionError::QueueFull { lane, capacity }) => {
                self.status_notice = Some(format!("queue full ({lane:?}, cap={capacity})"));
            }
            Err(err) => {
                self.status_notice = Some(format!("submission rejected: {err:?}"));
            }
        }
    }

    fn submit_abort(&mut self, sub: &mut dyn SubmissionPort) {
        let turn_id = hexcore_ports::surface::TurnId(self.active_turn_id.unwrap_or(0));
        let req = Submission {
            request_id: self.next_request_id(),
            work_item_id: self.work_item_id(),
            kind: SubmissionKind::AbortTurn { turn_id },
        };
        let _ = sub.submit(req);
        self.status_notice = Some(String::from("abort requested..."));
    }

    fn submit_resolve_park(&mut self, sub: &mut dyn SubmissionPort, turn_id: u64, approved: bool) {
        let req = Submission {
            request_id: self.next_request_id(),
            work_item_id: self.work_item_id(),
            kind: SubmissionKind::ResolvePark {
                turn_id: hexcore_ports::surface::TurnId(turn_id),
                approved,
                approved_digest: None,
                note: None,
            },
        };
        match sub.submit(req) {
            Ok(_) => {
                self.parked_confirm = None;
                self.status_notice = Some(if approved {
                    String::from("approved parked action")
                } else {
                    String::from("denied parked action")
                });
            }
            Err(err) => {
                self.status_notice = Some(format!("confirm failed: {err:?}"));
            }
        }
    }

    /// Renders the 3-pane ANSI frame (animated header + clickable action pills,
    /// scrollable transcript with streaming cursor, input bar + Send/Stop button,
    /// footer status bar, and clickable `PolicyGate Confirm` modal) (`O(L_visible)`).
    pub fn render(&mut self, width: u16, height: u16) -> FrameBuffer {
        let mut fb = FrameBuffer::new(width, height);
        let area = fb.area();
        let chunks = split_vertical(
            area,
            &[
                Constraint::Length(3),
                Constraint::Min(5),
                Constraint::Length(3),
                Constraint::Length(1),
            ],
        );

        self.hit_map = UiHitMap {
            transcript: chunks[1],
            ..UiHitMap::default()
        };

        self.render_header(&mut fb, chunks[0]);
        self.render_transcript(&mut fb, chunks[1]);
        self.render_input_bar(&mut fb, chunks[2]);
        self.render_footer(&mut fb, chunks[3]);
        self.render_confirm_modal(&mut fb, area);
        fb
    }

    fn render_header(&mut self, fb: &mut FrameBuffer, area: Rect) {
        let cols = split_horizontal(
            area,
            &[
                Constraint::Min(24),
                Constraint::Length(14),
                Constraint::Length(8),
            ],
        );
        self.hit_map.btn_reasoning = cols[1];
        self.hit_map.btn_quit = cols[2];

        fb.draw_box(cols[0], Some("Session"), Style::default());
        let header_inner = cols[0].inner(1);
        if header_inner.height > 0 && header_inner.width > 0 {
            let meta = format!(
                " {} | {} | {} ",
                self.cfg.provider_label, self.cfg.model_label, self.cfg.posture_label
            );
            let badge = if self.turn_state == UiTurnState::Active {
                let spin = SPINNER_FRAMES[(self.tick_count as usize / 2) % SPINNER_FRAMES.len()];
                let elapsed = self
                    .turn_started_at
                    .map(|t| format!(" {:.1}s", t.elapsed().as_secs_f32()))
                    .unwrap_or_default();
                let pulse = if (self.tick_count / 6).is_multiple_of(2) {
                    Color::Cyan
                } else {
                    Color::LightCyan
                };
                (
                    format!(" {spin} ACTIVE{elapsed} "),
                    Style::new().fg(Color::Black).bg(pulse).bold(),
                )
            } else {
                (
                    format!(" [{}] ", self.turn_state.label()),
                    Style::new().fg(self.turn_state.color()).bold(),
                )
            };
            fb.draw_spans(
                header_inner.x,
                header_inner.y,
                header_inner.width,
                &[
                    (
                        " HEXCORE ",
                        Style::new().fg(Color::Black).bg(Color::Cyan).bold(),
                    ),
                    (&meta, Style::default()),
                    (&badge.0, badge.1),
                ],
            );
        }

        fb.draw_box(cols[1], None, Style::default());
        let think_inner = cols[1].inner(1);
        if think_inner.height > 0 && think_inner.width > 0 {
            let (label, style) = if self.show_reasoning {
                (
                    " Think: ON ",
                    Style::new().fg(Color::Black).bg(Color::Green).bold(),
                )
            } else {
                (
                    " Think: OFF ",
                    Style::new().fg(Color::DarkGray).bg(Color::Reset).bold(),
                )
            };
            fb.draw_text(
                think_inner.x,
                think_inner.y,
                think_inner.width,
                label,
                style,
            );
        }

        fb.draw_box(cols[2], None, Style::default());
        let quit_inner = cols[2].inner(1);
        if quit_inner.height > 0 && quit_inner.width > 0 {
            fb.draw_text(
                quit_inner.x,
                quit_inner.y,
                quit_inner.width,
                " Quit ",
                Style::new().fg(Color::Red).bold(),
            );
        }
    }

    fn render_transcript(&self, fb: &mut FrameBuffer, area: Rect) {
        fb.draw_box(area, Some("Transcript"), Style::default());
        let inner = area.inner(1);
        if inner.width == 0 || inner.height == 0 {
            return;
        }

        let mut logical_lines: Vec<Vec<(String, Style)>> = Vec::new();
        let entry_count = self.entries.len();
        let stream_cursor =
            self.turn_state == UiTurnState::Active && (self.tick_count / 4).is_multiple_of(2);

        for (e_idx, entry) in self.entries.iter().enumerate() {
            if entry.role == EntryRole::Reasoning && !self.show_reasoning {
                continue;
            }
            let (prefix, style) = match entry.role {
                EntryRole::User => ("you> ", Style::new().fg(Color::Yellow).bold()),
                EntryRole::Assistant => ("hexcore> ", Style::new().fg(Color::White)),
                EntryRole::Reasoning => ("thinking> ", Style::new().fg(Color::DarkGray)),
                EntryRole::Tool => ("tool> ", Style::new().fg(Color::Magenta)),
                EntryRole::System => ("sys> ", Style::new().fg(Color::Cyan)),
            };
            let is_last_streaming = stream_cursor
                && e_idx + 1 == entry_count
                && matches!(entry.role, EntryRole::Assistant | EntryRole::Reasoning);
            let raw_lines: Vec<&str> = entry.text.lines().collect();
            let last_line_idx = raw_lines.len().saturating_sub(1);
            for (idx, raw_line) in raw_lines.into_iter().enumerate() {
                let mut spans = if idx == 0 {
                    vec![(prefix.to_owned(), style), (raw_line.to_owned(), style)]
                } else {
                    vec![(format!("  {raw_line}"), style)]
                };
                if is_last_streaming && idx == last_line_idx {
                    spans.push((String::from("▍"), Style::new().fg(Color::Cyan)));
                }
                logical_lines.push(spans);
            }
            logical_lines.push(Vec::new());
        }

        let wrapped = wrap_styled_lines(&logical_lines, inner.width);
        let max_scroll = wrapped.len().saturating_sub(usize::from(inner.height)) as u16;
        let scroll = if self.auto_scroll {
            max_scroll
        } else {
            self.scroll_offset.min(max_scroll)
        };

        for (row_offset, line) in wrapped
            .iter()
            .skip(usize::from(scroll))
            .take(usize::from(inner.height))
            .enumerate()
        {
            let refs: Vec<(&str, Style)> = line.iter().map(|(s, st)| (s.as_str(), *st)).collect();
            fb.draw_spans(
                inner.x,
                inner.y.saturating_add(row_offset as u16),
                inner.width,
                &refs,
            );
        }
    }

    fn render_input_bar(&mut self, fb: &mut FrameBuffer, area: Rect) {
        let cols = if self.turn_state == UiTurnState::Active {
            split_horizontal(
                area,
                &[
                    Constraint::Min(16),
                    Constraint::Length(10),
                    Constraint::Length(9),
                ],
            )
        } else {
            split_horizontal(area, &[Constraint::Min(16), Constraint::Length(10)])
        };
        self.hit_map.btn_send = cols[1];
        if self.turn_state == UiTurnState::Active {
            self.hit_map.btn_abort = Some(cols[2]);
        }

        let input_title = match self.turn_state {
            UiTurnState::Active => "Steer (Enter) | FollowUp (Ctrl+F) | Abort (Esc)",
            UiTurnState::Parked => "Approval Required (click or press y / n)",
            _ => "Prompt (Enter or click Send)",
        };
        fb.draw_box(cols[0], Some(input_title), Style::default());
        let input_inner = cols[0].inner(1);
        if input_inner.height > 0 && input_inner.width > 0 {
            let cursor_glyph = if self.turn_state != UiTurnState::Parked
                && (self.tick_count / 10).is_multiple_of(2)
            {
                "▏"
            } else {
                " "
            };
            let text = format!("{}{cursor_glyph}", self.input);
            fb.draw_text(
                input_inner.x,
                input_inner.y,
                input_inner.width,
                &text,
                Style::default(),
            );
        }

        let send_label = if self.turn_state == UiTurnState::Active {
            " Steer "
        } else {
            " Send "
        };
        fb.draw_box(cols[1], None, Style::default());
        let send_inner = cols[1].inner(1);
        if send_inner.height > 0 && send_inner.width > 0 {
            fb.draw_text(
                send_inner.x,
                send_inner.y,
                send_inner.width,
                send_label,
                Style::new().fg(Color::Black).bg(Color::Cyan).bold(),
            );
        }

        if self.turn_state == UiTurnState::Active {
            fb.draw_box(cols[2], None, Style::default());
            let stop_inner = cols[2].inner(1);
            if stop_inner.height > 0 && stop_inner.width > 0 {
                fb.draw_text(
                    stop_inner.x,
                    stop_inner.y,
                    stop_inner.width,
                    " Stop ",
                    Style::new().fg(Color::White).bg(Color::Red).bold(),
                );
            }
        }
    }

    fn render_footer(&self, fb: &mut FrameBuffer, area: Rect) {
        if area.height == 0 || area.width == 0 {
            return;
        }
        let status = self.status_notice.as_deref().unwrap_or(
            "Click buttons or use Ctrl+R: reasoning | Wheel/PgUp/PgDn: scroll | Ctrl+Q: quit",
        );
        fb.draw_text(
            area.x,
            area.y,
            area.width,
            status,
            Style::new().fg(Color::DarkGray),
        );
    }

    fn render_confirm_modal(&mut self, fb: &mut FrameBuffer, area: Rect) {
        let Some((turn_id, reason)) = &self.parked_confirm else {
            return;
        };
        let modal_area = centered_rect(70, 35, area);
        fb.clear_rect(modal_area);
        let yellow = Style::new().fg(Color::Yellow);
        fb.draw_box(modal_area, Some("PolicyGate Confirm"), yellow);
        let inner = modal_area.inner(1);
        if inner.width == 0 || inner.height == 0 {
            return;
        }

        let modal_rows = split_vertical(inner, &[Constraint::Min(3), Constraint::Length(3)]);
        let body_lines = vec![
            vec![(
                format!("Turn #{turn_id} requires confirmation:"),
                Style::new().fg(Color::Yellow).bold(),
            )],
            Vec::new(),
            vec![(reason.clone(), Style::default())],
        ];
        let wrapped = wrap_styled_lines(&body_lines, modal_rows[0].width);
        for (row_offset, line) in wrapped
            .iter()
            .take(usize::from(modal_rows[0].height))
            .enumerate()
        {
            let refs: Vec<(&str, Style)> = line.iter().map(|(s, st)| (s.as_str(), *st)).collect();
            fb.draw_spans(
                modal_rows[0].x,
                modal_rows[0].y.saturating_add(row_offset as u16),
                modal_rows[0].width,
                &refs,
            );
        }

        let btn_cols = split_horizontal(
            modal_rows[1],
            &[
                Constraint::Percentage(45),
                Constraint::Percentage(10),
                Constraint::Percentage(45),
            ],
        );
        self.hit_map.modal_approve = Some(btn_cols[0]);
        self.hit_map.modal_deny = Some(btn_cols[2]);

        fb.draw_box(btn_cols[0], None, Style::default());
        let approve_inner = btn_cols[0].inner(1);
        if approve_inner.height > 0 && approve_inner.width > 0 {
            fb.draw_text(
                approve_inner.x,
                approve_inner.y,
                approve_inner.width,
                " [y] Approve ",
                Style::new().fg(Color::Black).bg(Color::Green).bold(),
            );
        }

        fb.draw_box(btn_cols[2], None, Style::default());
        let deny_inner = btn_cols[2].inner(1);
        if deny_inner.height > 0 && deny_inner.width > 0 {
            fb.draw_text(
                deny_inner.x,
                deny_inner.y,
                deny_inner.width,
                " [n] Deny ",
                Style::new().fg(Color::White).bg(Color::Red).bold(),
            );
        }
    }
}

trait TuiIoBackend {
    fn terminal_size(&self) -> (u16, u16);
    fn write_frame(&mut self, ansi: &str) -> io::Result<()>;
    fn poll_read(&mut self, timeout_ms: i32) -> io::Result<PollReadResult>;
}

impl TuiIoBackend for TerminalGuard {
    fn terminal_size(&self) -> (u16, u16) {
        TerminalGuard::terminal_size(self)
    }

    fn write_frame(&mut self, ansi: &str) -> io::Result<()> {
        TerminalGuard::write_frame(self, ansi)
    }

    fn poll_read(&mut self, timeout_ms: i32) -> io::Result<PollReadResult> {
        TerminalGuard::poll_read(self, timeout_ms)
    }
}

/// Runs the interactive ANSI TUI event loop over `sub` and `stream` until the user quits
/// or stdin reports EOF / PTY hangup.
pub fn run_tui<S, E>(cfg: TuiConfig, sub: &mut S, stream: &mut E) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    let mut guard = TerminalGuard::enter()?;
    run_tui_loop_with(cfg, sub, stream, &mut guard)
}

fn run_tui_loop_with<S, E, B>(
    cfg: TuiConfig,
    sub: &mut S,
    stream: &mut E,
    io_backend: &mut B,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
    B: TuiIoBackend,
{
    let mut app = TuiApp::new(cfg);

    loop {
        app.tick();
        app.poll_events(stream, 32);
        let (width, height) = io_backend.terminal_size();
        let frame = app.render(width, height);
        io_backend.write_frame(&frame.render_to_ansi())?;

        match io_backend.poll_read(33)? {
            PollReadResult::Eof => return Ok(()),
            PollReadResult::Timeout => {}
            PollReadResult::Bytes(raw) => {
                for ev in parse_input_events(&raw) {
                    match ev {
                        TerminalEvent::Key(key) if app.handle_key(key, sub) == TuiAction::Quit => {
                            return Ok(());
                        }
                        TerminalEvent::Mouse(mouse)
                            if app.handle_mouse(mouse, sub) == TuiAction::Quit =>
                        {
                            return Ok(());
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hexcore_ports::surface::{BoundedSurfaceQueue, TurnId, TurnStatus, WorkItemId};

    use super::*;

    fn sample_cfg() -> TuiConfig {
        TuiConfig {
            work_item_id: 7,
            provider_label: String::from("fireworks"),
            model_label: String::from("deepseek-v4p1-flash"),
            posture_label: String::from("workspace-readonly"),
            show_reasoning: true,
        }
    }

    #[test]
    fn tui_app_submits_multi_turn_renders_deltas_and_handles_confirm_modal() {
        let wi = WorkItemId(7);
        let mut queue = BoundedSurfaceQueue::new(wi, 8, 32);
        let mut app = TuiApp::new(sample_cfg());

        for c in ['h', 'i'] {
            app.handle_key(KeyEvent::from(KeyCode::Char(c)), &mut queue);
        }
        assert_eq!(
            app.handle_key(KeyEvent::from(KeyCode::Enter), &mut queue),
            TuiAction::Continue
        );
        let sub = queue.pop_immediate_or_control().expect("NewTurn queued");
        assert!(matches!(sub.kind, SubmissionKind::NewTurn { ref text, .. } if text == "hi"));

        queue.push_event(SurfaceEvent::TurnStarted { turn_id: TurnId(1) });
        queue.push_event(SurfaceEvent::ReasoningDelta {
            turn_id: TurnId(1),
            delta: String::from("checking invariants"),
        });
        queue.push_event(SurfaceEvent::TextDelta {
            turn_id: TurnId(1),
            delta: String::from("ready to proceed"),
        });
        app.poll_events(&mut queue, 16);
        assert_eq!(app.turn_state, UiTurnState::Active);

        let active_fb = app.render(80, 24);
        let active_buf = active_fb.plain_text();
        assert!(active_buf.contains("HEXCORE"));
        assert!(active_buf.contains("ready to proceed"));
        assert!(active_fb.render_to_ansi().contains("HEXCORE"));

        queue.sync_from_ledger(
            TurnStatus::Parked,
            Some(TurnId(1)),
            &hexcore_ports::surface::SessionLedger::new(wi),
        );
        queue.push_event(SurfaceEvent::TurnParked {
            turn_id: TurnId(1),
            reason_summary: String::from("allow patch_apply on src/lib.rs?"),
            prompt_digest: None,
        });
        app.poll_events(&mut queue, 16);
        assert_eq!(app.turn_state, UiTurnState::Parked);

        let parked_buf = app.render(80, 24).plain_text();
        assert!(parked_buf.contains("PolicyGate Confirm"));
        assert!(parked_buf.contains("[y] Approve"));
        assert!(parked_buf.contains("[n] Deny"));

        app.handle_key(KeyEvent::from(KeyCode::Char('y')), &mut queue);
        let resolve = queue
            .pop_immediate_or_control()
            .expect("ResolvePark queued");
        assert!(matches!(
            resolve.kind,
            SubmissionKind::ResolvePark {
                turn_id: TurnId(1),
                approved: true,
                ..
            }
        ));

        queue.push_event(SurfaceEvent::TurnFinished {
            turn_id: TurnId(1),
            status: TurnStatus::Sealed,
        });
        app.poll_events(&mut queue, 16);
        assert_eq!(app.turn_state, UiTurnState::Idle);
    }

    #[test]
    fn tui_app_mouse_clicks_and_spinner_animation_work() {
        let wi = WorkItemId(7);
        let mut queue = BoundedSurfaceQueue::new(wi, 8, 32);
        let mut app = TuiApp::new(sample_cfg());

        let _ = app.render(100, 28);
        assert!(app.show_reasoning);

        let click = |r: Rect| MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: r.x + 1,
            row: r.y + 1,
            modifiers: KeyModifiers::NONE,
        };

        let think_rect = app.hit_map.btn_reasoning;
        assert_eq!(
            app.handle_mouse(click(think_rect), &mut queue),
            TuiAction::Continue
        );
        assert!(!app.show_reasoning);

        for c in "ping".chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(c)), &mut queue);
        }
        let send_rect = app.hit_map.btn_send;
        assert_eq!(
            app.handle_mouse(click(send_rect), &mut queue),
            TuiAction::Continue
        );
        let sub = queue.pop_immediate_or_control().expect("NewTurn via click");
        assert!(matches!(sub.kind, SubmissionKind::NewTurn { ref text, .. } if text == "ping"));

        queue.push_event(SurfaceEvent::TurnStarted { turn_id: TurnId(1) });
        app.poll_events(&mut queue, 8);
        app.tick();
        app.tick();
        let active_buf = app.render(100, 28).plain_text();
        assert!(active_buf.contains("ACTIVE"));
        assert!(active_buf.contains(SPINNER_FRAMES[1]));

        let quit_rect = app.hit_map.btn_quit;
        assert_eq!(
            app.handle_mouse(click(quit_rect), &mut queue),
            TuiAction::Quit
        );
    }

    #[test]
    fn run_tui_loop_exits_cleanly_on_stdin_eof_without_spinning() {
        struct EofIo {
            frames_written: usize,
            polls: usize,
        }

        impl TuiIoBackend for EofIo {
            fn terminal_size(&self) -> (u16, u16) {
                (80, 24)
            }

            fn write_frame(&mut self, ansi: &str) -> io::Result<()> {
                assert!(ansi.contains("HEXCORE"));
                self.frames_written += 1;
                Ok(())
            }

            fn poll_read(&mut self, _timeout_ms: i32) -> io::Result<PollReadResult> {
                self.polls += 1;
                Ok(PollReadResult::Eof)
            }
        }

        let wi = WorkItemId(7);
        let mut sub_queue = BoundedSurfaceQueue::new(wi, 8, 32);
        let mut evt_queue = BoundedSurfaceQueue::new(wi, 8, 32);
        let mut io_backend = EofIo {
            frames_written: 0,
            polls: 0,
        };

        run_tui_loop_with(
            sample_cfg(),
            &mut sub_queue,
            &mut evt_queue,
            &mut io_backend,
        )
        .expect("EOF must terminate loop cleanly");

        assert_eq!(io_backend.frames_written, 1);
        assert_eq!(io_backend.polls, 1);
    }
}
