//! Pure-Rust ANSI driving surface adapter (`hexcore tui`) cut over to
//! [`hexcore_ui::UiWorkspaceStore`] and `O(log N)` [`hexcore_ui::FenwickViewport`].
//!
//! Zero external dependencies and zero lateral adapter edges; speaks strictly
//! to [`SubmissionPort`], [`EventStreamPort`], and `hexcore-ui`.
//!
//! Time complexity: `O(B_batch)` per event poll, `O(log N + W * H)` per frame
//! render with `O(Delta_cells)` dirty-cell ANSI output wrapped in `\x1b[?2026h`.
//! Space complexity: `O(M_cards + W * H)` for front/back cell buffers.

mod cards;
mod chrome;
pub mod input;
pub mod layout;
mod markdown;
mod panes;
pub mod png_raster;
pub mod render;
mod tty;
pub mod web_raster;

use std::io;

use hexcore_ports::surface::{EventStreamPort, SubmissionPort, TurnStatus};
use hexcore_ui::{UiConfig, UiWorkspaceStore};

use self::input::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind, TerminalEvent,
    parse_input_events,
};
use self::layout::{UiHitMap, render_workspace_frame};
use self::render::FrameBuffer;
use self::tty::{PollReadResult, TerminalGuard};

/// Maximum retained transcript cards (`>= 2,000` for `W15-H5b`).
pub const MAX_UI_ENTRIES: usize = hexcore_ui::store::MAX_TIMELINE_CARDS;

/// Static header metadata supplied by the composition root (`hexcore-cli`).
#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub work_item_id: u128,
    pub provider_label: String,
    pub model_label: String,
    pub posture_label: String,
    pub show_reasoning: bool,
}

/// Action returned by [`TuiApp::handle_key`], [`TuiApp::handle_mouse`], and [`TuiApp::handle_terminal_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiAction {
    Continue,
    Quit,
}

/// Pure, testable TUI state machine backed by [`UiWorkspaceStore`] and dirty-cell diffing.
#[derive(Debug)]
pub struct TuiApp {
    store: UiWorkspaceStore,
    prev_frame: Option<FrameBuffer>,
    hit_map: UiHitMap,
}

impl TuiApp {
    /// Initializes a [`TuiApp`] backed by [`UiWorkspaceStore`] (`O(1)`).
    #[must_use]
    pub fn new(cfg: TuiConfig) -> Self {
        let ui_cfg = UiConfig {
            work_item_id: cfg.work_item_id,
            provider_label: cfg.provider_label,
            model_label: cfg.model_label,
            posture_label: cfg.posture_label,
            show_reasoning: cfg.show_reasoning,
            ..UiConfig::default()
        };
        Self {
            store: UiWorkspaceStore::new(ui_cfg),
            prev_frame: None,
            hit_map: UiHitMap::default(),
        }
    }

    /// Borrows the underlying [`UiWorkspaceStore`] (`O(1)`).
    #[must_use]
    pub const fn store(&self) -> &UiWorkspaceStore {
        &self.store
    }

    /// Mutably borrows the underlying [`UiWorkspaceStore`] (`O(1)`).
    pub fn store_mut(&mut self) -> &mut UiWorkspaceStore {
        &mut self.store
    }

    /// Returns the current multi-line composer buffer (`O(1)`).
    #[must_use]
    pub fn composer_text(&self) -> &str {
        &self.store.composer_input
    }

    /// Advances the deterministic animation tick counter (`O(1)`).
    pub fn tick(&mut self) {
        self.store.tick();
    }

    /// Adjusts vertical scroll offset (`delta < 0` scrolls up, `delta > 0` scrolls down) (`O(1)`).
    pub fn scroll_by(&mut self, delta: i32) {
        let total = self.store.fenwick.total_height();
        if delta < 0 {
            let step = delta.unsigned_abs();
            let base = if self.store.auto_scroll {
                total.saturating_sub(1)
            } else {
                self.store.scroll_offset
            };
            self.store.auto_scroll = false;
            self.store.scroll_offset = base.saturating_sub(step);
        } else if delta > 0 {
            let next = self.store.scroll_offset.saturating_add(delta as u32);
            if next >= total.saturating_sub(1) {
                self.store.auto_scroll = true;
                self.store.scroll_offset = total.saturating_sub(1);
            } else {
                self.store.scroll_offset = next;
            }
        }
    }

    /// Drains up to `max_batch` deltas from `stream` into [`UiWorkspaceStore`] (`O(max_batch)`).
    pub fn poll_events(&mut self, stream: &mut dyn EventStreamPort, max_batch: usize) {
        self.store.poll_events(stream, max_batch);
    }

    /// Processes a decoded [`TerminalEvent`] (keyboard, mouse, or bracketed paste) (`O(1)`).
    pub fn handle_terminal_event(
        &mut self,
        ev: TerminalEvent,
        sub: &mut dyn SubmissionPort,
    ) -> TuiAction {
        match ev {
            TerminalEvent::Key(key) => self.handle_key(key, sub),
            TerminalEvent::Mouse(mouse) => self.handle_mouse(mouse, sub),
            TerminalEvent::Paste(text) => {
                self.store.composer_input.push_str(&text);
                self.store.status_notice = Some(format!("Pasted {} bytes", text.len()));
                TuiAction::Continue
            }
        }
    }

    /// Processes a keyboard event (`O(1)`).
    pub fn handle_key(&mut self, key: KeyEvent, sub: &mut dyn SubmissionPort) -> TuiAction {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'q'))
        {
            return TuiAction::Quit;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('r')) {
            self.store.toggle_reasoning();
            return TuiAction::Continue;
        }
        if let Some((turn_id, _digest, _)) = self.store.active_approval() {
            let turn_id_val = turn_id;
            match key.code {
                KeyCode::Char('y' | 'Y') => {
                    self.store.submit_resolve_park(sub, turn_id_val, true, None);
                    return TuiAction::Continue;
                }
                KeyCode::Char('a' | 'A') => {
                    self.store.submit_resolve_park(
                        sub,
                        turn_id_val,
                        true,
                        Some(String::from("session")),
                    );
                    return TuiAction::Continue;
                }
                KeyCode::Char('n' | 'N') => {
                    self.store
                        .submit_resolve_park(sub, turn_id_val, false, None);
                    return TuiAction::Continue;
                }
                _ => {}
            }
        }
        let ac_open = !self.store.active_autocomplete_candidates().is_empty();
        match key.code {
            KeyCode::Esc => {
                if matches!(self.store.turn_status, TurnStatus::Active) {
                    self.store.submit_abort(sub);
                }
            }
            KeyCode::Tab => {
                let _ = self.store.complete_active_at_file();
            }
            KeyCode::Enter => {
                if key.modifiers.alt || key.modifiers.shift {
                    self.store.composer_input.push('\n');
                } else {
                    self.store.submit_composer(sub, None);
                }
            }
            KeyCode::Backspace => {
                self.store.daily.history.reset_cursor();
                self.store.composer_input.pop();
            }
            KeyCode::Char(c) => {
                self.store.daily.history.reset_cursor();
                self.store.composer_input.push(c);
            }
            KeyCode::Up => {
                if ac_open {
                    self.store.move_autocomplete_selection(-1);
                } else if !self.store.history_up() {
                    self.scroll_by(-1);
                }
            }
            KeyCode::Down => {
                if ac_open {
                    self.store.move_autocomplete_selection(1);
                } else if !self.store.history_down() {
                    self.scroll_by(1);
                }
            }
            KeyCode::PageUp => self.scroll_by(-10),
            KeyCode::PageDown => self.scroll_by(10),
            KeyCode::End => {
                self.store.auto_scroll = true;
            }
            KeyCode::Left | KeyCode::Right => {}
        }
        TuiAction::Continue
    }

    /// Processes a mouse event using the last rendered [`UiHitMap`] (`O(1)`).
    pub fn handle_mouse(&mut self, mouse: MouseEvent, sub: &mut dyn SubmissionPort) -> TuiAction {
        match mouse.kind {
            MouseEventKind::ScrollUp => {
                self.scroll_by(-3);
                TuiAction::Continue
            }
            MouseEventKind::ScrollDown => {
                self.scroll_by(3);
                TuiAction::Continue
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let (c, r) = (mouse.column, mouse.row);
                if let Some((turn_id, _digest, _)) = self.store.active_approval() {
                    if self.hit_map.modal_approve.is_some_and(|m| m.contains(c, r)) {
                        self.store.submit_resolve_park(sub, turn_id, true, None);
                        return TuiAction::Continue;
                    }
                    if self.hit_map.modal_session.is_some_and(|m| m.contains(c, r)) {
                        self.store.submit_resolve_park(
                            sub,
                            turn_id,
                            true,
                            Some(String::from("session")),
                        );
                        return TuiAction::Continue;
                    }
                    if self.hit_map.modal_deny.is_some_and(|m| m.contains(c, r)) {
                        self.store.submit_resolve_park(sub, turn_id, false, None);
                        return TuiAction::Continue;
                    }
                }
                if self.hit_map.btn_quit.contains(c, r) {
                    return TuiAction::Quit;
                }
                if self.hit_map.btn_reasoning.contains(c, r) {
                    self.store.toggle_reasoning();
                } else if self.hit_map.btn_abort.is_some_and(|b| b.contains(c, r)) {
                    self.store.submit_abort(sub);
                } else if self.hit_map.btn_send.contains(c, r) {
                    self.store.submit_composer(sub, None);
                }
                TuiAction::Continue
            }
            MouseEventKind::Down(_) | MouseEventKind::Up(_) => TuiAction::Continue,
        }
    }

    /// Renders the current workspace into a fresh [`FrameBuffer`] (`O(log N + W * H)`).
    #[must_use]
    pub fn render(&mut self, width: u16, height: u16) -> FrameBuffer {
        let mut fb = FrameBuffer::new(width, height);
        self.hit_map = render_workspace_frame(&self.store, &mut fb);
        fb
    }

    /// Renders into an existing [`FrameBuffer`] (`O(log N + W * H)`).
    pub fn render_into(&mut self, fb: &mut FrameBuffer) {
        self.hit_map = render_workspace_frame(&self.store, fb);
    }

    /// Renders a synchronized dirty-cell ANSI diff frame (`\x1b[?2026h`..`\x1b[?2026l`) (`O(log N + W * H)`).
    #[must_use]
    pub fn render_diff_ansi(&mut self, width: u16, height: u16) -> String {
        let cur = self.render(width, height);
        let ansi = match &self.prev_frame {
            Some(prev) => cur.diff_to_ansi(prev),
            None => cur.render_to_ansi_sync(),
        };
        self.prev_frame = Some(cur);
        ansi
    }
}

trait TuiBackend {
    fn terminal_size(&self) -> (u16, u16);
    fn write_frame(&mut self, ansi: &str) -> io::Result<()>;
    fn poll_read(&mut self, timeout_ms: i32) -> io::Result<PollReadResult>;
}

impl TuiBackend for TerminalGuard {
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

/// Runs the interactive raw-TTY TUI loop over [`SubmissionPort`] and [`EventStreamPort`].
pub fn run_tui<S, E>(cfg: TuiConfig, sub: &mut S, stream: &mut E) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    run_tui_with_files(cfg, Vec::new(), sub, stream)
}

/// Runs the interactive raw-TTY TUI loop pre-seeded with `@file` autocomplete paths.
pub fn run_tui_with_files<S, E>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    sub: &mut S,
    stream: &mut E,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    let mut guard = TerminalGuard::enter()?;
    run_tui_loop_with(cfg, workspace_files, sub, stream, &mut guard)
}

fn run_tui_loop_with<S, E, B>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    sub: &mut S,
    stream: &mut E,
    backend: &mut B,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
    B: TuiBackend,
{
    let mut app = TuiApp::new(cfg);
    if !workspace_files.is_empty() {
        app.store_mut().set_workspace_files(workspace_files);
    }
    loop {
        app.poll_events(stream, 64);
        app.tick();
        let (w, h) = backend.terminal_size();
        let ansi = app.render_diff_ansi(w, h);
        backend.write_frame(&ansi)?;

        match backend.poll_read(40)? {
            PollReadResult::Timeout => {}
            PollReadResult::Eof => break,
            PollReadResult::Bytes(bytes) => {
                for ev in parse_input_events(&bytes) {
                    if app.handle_terminal_event(ev, sub) == TuiAction::Quit {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}
