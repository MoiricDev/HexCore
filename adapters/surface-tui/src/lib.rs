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
pub mod graphics;
pub mod input;
pub mod layout;
mod markdown;
mod panes;
pub mod png_raster;
pub mod render;
mod tty;
pub mod web_raster;

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;

use hexcore_ports::surface::{EventStreamPort, SubmissionPort, TurnStatus};
use hexcore_ui::daily_driver::{EditPosture, WorkbenchTab};
use hexcore_ui::tokens::HxTheme;
use hexcore_ui::{NavSection, ThemePref, UiConfig, UiWorkspaceStore};

use self::chrome::{PALETTE_ENTRIES, PaletteAction};
use self::graphics::{
    ImagePlacement, KITTY_CLEAR_ALL, TerminalGraphicsCap, detect_terminal_graphics_cap,
    encode_kitty_png_placement, encode_sixel_placement, load_confined_diagram_png,
    load_confined_diagram_png_in, load_confined_diagram_sixel, load_confined_diagram_sixel_in,
};
use self::input::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind, TerminalEvent,
    parse_input_events,
};
use self::layout::{
    FocusPane, SettingsAction, TuiViewState, UiHitMap, render_workspace_frame_with_state,
};
use self::render::FrameBuffer;
use self::tty::{PollReadResult, TerminalGuard};

pub use hexcore_ui::daily_driver::OperatingMode;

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
pub struct TuiApp {
    store: UiWorkspaceStore,
    prev_frame: Option<FrameBuffer>,
    hit_map: UiHitMap,
    focus: FocusPane,
    composer_cursor: usize,
    scroll_from_bottom: usize,
    show_tools: bool,
    expanded_tool_groups: BTreeSet<usize>,
    toggled_think_cards: BTreeSet<usize>,
    left_rail_open: Option<bool>,
    right_rail_open: Option<bool>,
    palette_open: bool,
    palette_index: usize,
    hover_pos: Option<(u16, u16)>,
    graphics_cap: TerminalGraphicsCap,
    diagrams_dir: Option<PathBuf>,
    last_image_placements: Vec<ImagePlacement>,
    on_posture_change: Option<fn(hexcore_ports::containment::EditPosture)>,
    on_phase_change: Option<fn(&str)>,
    on_diagram_open: Option<fn(&std::path::Path)>,
}

impl std::fmt::Debug for TuiApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuiApp")
            .field("focus", &self.focus)
            .field("show_tools", &self.show_tools)
            .field("palette_open", &self.palette_open)
            .field("hover_pos", &self.hover_pos)
            .finish_non_exhaustive()
    }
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
            focus: FocusPane::Composer,
            composer_cursor: 0,
            scroll_from_bottom: 0,
            show_tools: false,
            expanded_tool_groups: BTreeSet::new(),
            toggled_think_cards: BTreeSet::new(),
            left_rail_open: None,
            right_rail_open: None,
            palette_open: false,
            palette_index: 0,
            hover_pos: None,
            graphics_cap: detect_terminal_graphics_cap(),
            diagrams_dir: None,
            last_image_placements: Vec::new(),
            on_posture_change: None,
            on_phase_change: None,
            on_diagram_open: None,
        }
    }

    /// Overrides detected terminal inline graphics capability (deterministic tests) (`O(1)`).
    pub fn set_graphics_cap(&mut self, cap: TerminalGraphicsCap) {
        self.graphics_cap = cap;
    }

    /// Returns the active [`TerminalGraphicsCap`] (`O(1)`).
    #[must_use]
    pub const fn graphics_cap(&self) -> TerminalGraphicsCap {
        self.graphics_cap
    }

    /// Overrides the confined diagrams directory used for inline PNG loading (tests) (`O(1)`).
    pub fn set_diagrams_dir(&mut self, dir: impl Into<PathBuf>) {
        self.diagrams_dir = Some(dir.into());
    }

    /// Explicitly expands or collapses `[TOL]` tool-call groups (walkthroughs/tests) (`O(1)`).
    pub fn set_show_tools(&mut self, show: bool) {
        self.show_tools = show;
    }

    /// Sets the initial [`OperatingMode`] and mode-aligned workbench tab (`O(1)`).
    pub fn set_initial_mode(&mut self, mode: hexcore_ui::daily_driver::OperatingMode) {
        self.store.daily.mode = mode;
        self.store.daily.workbench_tab = match mode {
            hexcore_ui::daily_driver::OperatingMode::Research => WorkbenchTab::Realms,
            hexcore_ui::daily_driver::OperatingMode::Chat
            | hexcore_ui::daily_driver::OperatingMode::Engineer => WorkbenchTab::Trace,
        };
        self.right_rail_open = None;
    }

    /// Sets the initial Engineer CEGIS phase label (`"open" | "spec-lock" | "synthesize"`) (`O(1)`).
    pub fn set_initial_phase(&mut self, phase: &str) {
        self.store.daily.engineering_phase = phase.to_owned();
    }

    /// Installs a host callback notified whenever the user changes [`EditPosture`] live (`O(1)`).
    pub fn set_posture_hook(&mut self, hook: fn(hexcore_ports::containment::EditPosture)) {
        self.on_posture_change = Some(hook);
    }

    /// Installs a host callback notified whenever the user changes `/phase` live (`O(1)`).
    pub fn set_phase_hook(&mut self, hook: fn(&str)) {
        self.on_phase_change = Some(hook);
    }

    /// Installs a deterministic test hook replacing `xdg-open` on `[Open PNG]`/`[Open SVG]` click (`O(1)`).
    pub fn set_diagram_open_hook(&mut self, hook: fn(&std::path::Path)) {
        self.on_diagram_open = Some(hook);
    }

    fn notify_phase_hook(&self) {
        if let Some(hook) = self.on_phase_change {
            hook(&self.store.daily.engineering_phase);
        }
    }

    fn notify_posture_hook(&self) {
        let Some(hook) = self.on_posture_change else {
            return;
        };
        let port_posture = match self.store.daily.edit_posture {
            EditPosture::ReadOnly => hexcore_ports::containment::EditPosture::ReadOnly,
            EditPosture::AskEdits => hexcore_ports::containment::EditPosture::AskEdits,
            EditPosture::AutoWorkspace => hexcore_ports::containment::EditPosture::AutoWorkspace,
            EditPosture::NoBars => hexcore_ports::containment::EditPosture::NoBars,
        };
        hook(port_posture);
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

    /// Borrows the last rendered [`UiHitMap`] (`O(1)`).
    #[must_use]
    pub const fn hit_map(&self) -> &UiHitMap {
        &self.hit_map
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
        if delta < 0 {
            let step = delta.unsigned_abs() as usize;
            self.store.auto_scroll = false;
            self.scroll_from_bottom = self.scroll_from_bottom.saturating_add(step);
        } else if delta > 0 {
            let step = delta as usize;
            self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(step);
            if self.scroll_from_bottom == 0 {
                self.store.auto_scroll = true;
            }
        }
    }

    fn clamp_cursor(&mut self) {
        let len = self.store.composer_input.len();
        if self.composer_cursor > len {
            self.composer_cursor = len;
        }
        while self.composer_cursor > 0
            && !self
                .store
                .composer_input
                .is_char_boundary(self.composer_cursor)
        {
            self.composer_cursor -= 1;
        }
    }

    fn toggle_theme(&mut self) {
        let next = match self.store.prefs.resolved_theme {
            HxTheme::Dark => {
                self.store.prefs.theme_pref = ThemePref::Light;
                HxTheme::Light
            }
            HxTheme::Light => {
                self.store.prefs.theme_pref = ThemePref::Dark;
                HxTheme::Dark
            }
        };
        self.store.prefs.resolved_theme = next;
        self.store.status_notice = Some(match next {
            HxTheme::Light => String::from("Theme: Light (low-glare)"),
            HxTheme::Dark => String::from("Theme: Dark"),
        });
    }

    fn move_nav_section(&mut self, delta: isize) {
        let cur = NavSection::ALL
            .iter()
            .position(|&s| s == self.store.nav_section)
            .unwrap_or(0) as isize;
        let len = NavSection::ALL.len() as isize;
        let next = (cur + delta).rem_euclid(len) as usize;
        self.route_nav_section(NavSection::ALL[next]);
    }

    fn route_nav_section(&mut self, sec: NavSection) {
        self.store.nav_section = sec;
        match sec {
            NavSection::Overview => {
                self.palette_open = false;
                self.focus = FocusPane::Transcript;
            }
            NavSection::Conversations => {
                self.palette_open = false;
                self.left_rail_open = Some(true);
            }
            NavSection::Workflows => {
                self.palette_open = false;
                self.right_rail_open = Some(true);
                self.store.daily.workbench_tab = WorkbenchTab::Workflows;
            }
            NavSection::Activity => {
                self.palette_open = false;
                self.right_rail_open = Some(true);
                self.store.daily.workbench_tab = WorkbenchTab::Trace;
            }
            NavSection::Knowledge => {
                self.palette_open = false;
                self.right_rail_open = Some(true);
                self.store.daily.workbench_tab = WorkbenchTab::Realms;
            }
            NavSection::Settings => {
                self.palette_open = false;
                self.right_rail_open = Some(true);
                self.store.daily.workbench_tab = WorkbenchTab::Settings;
            }
            NavSection::Help => {
                self.palette_open = true;
                self.palette_index = 0;
            }
        }
        self.store.status_notice = Some(format!("Workbench: {}", sec.label()));
    }

    fn toggle_left_rail(&mut self) {
        let currently_open = self
            .left_rail_open
            .unwrap_or(self.hit_map.nav_rail.is_some());
        let next = !currently_open;
        self.left_rail_open = Some(next);
        self.store.status_notice = Some(if next {
            String::from("Sessions rail: opened")
        } else {
            String::from("Sessions rail: collapsed")
        });
    }

    fn toggle_right_rail(&mut self) {
        let currently_open = self
            .right_rail_open
            .unwrap_or(self.hit_map.inspector.is_some());
        let next = !currently_open;
        self.right_rail_open = Some(next);
        self.store.status_notice = Some(if next {
            format!(
                "Workbench: opened ({})",
                self.store.daily.workbench_tab.label()
            )
        } else {
            String::from("Workbench: collapsed")
        });
    }

    fn toggle_tools(&mut self) {
        self.show_tools = !self.show_tools;
        if !self.show_tools {
            self.expanded_tool_groups.clear();
        }
        self.store.status_notice = Some(if self.show_tools {
            String::from("Tools: expanded")
        } else {
            String::from("Tools: collapsed summary")
        });
    }

    fn submit_composer_and_sync_rails(&mut self, sub: &mut dyn SubmissionPort) {
        let trimmed = self.store.composer_input.trim().to_owned();
        self.store.submit_composer(sub, None);
        self.composer_cursor = self.store.composer_input.len();
        self.scroll_from_bottom = 0;
        self.store.auto_scroll = true;
        if trimmed.starts_with("/mode ") {
            self.right_rail_open = None;
        } else if trimmed.starts_with("/realms") {
            self.right_rail_open = Some(true);
            self.store.daily.workbench_tab = WorkbenchTab::Realms;
        } else if trimmed.starts_with("/posture") {
            self.notify_posture_hook();
        } else if trimmed.starts_with("/phase") {
            self.notify_phase_hook();
        }
    }

    fn execute_palette_entry(&mut self, idx: usize, sub: &mut dyn SubmissionPort) {
        self.palette_open = false;
        let Some(entry) = PALETTE_ENTRIES.get(idx) else {
            return;
        };
        match entry.action {
            PaletteAction::Slash(cmd) => {
                self.store.composer_input = cmd.to_owned();
                self.submit_composer_and_sync_rails(sub);
            }
            PaletteAction::ToggleLeftRail => self.toggle_left_rail(),
            PaletteAction::ToggleRightRail => self.toggle_right_rail(),
            PaletteAction::ToggleTheme => self.toggle_theme(),
            PaletteAction::ToggleThinking => {
                self.store.toggle_reasoning();
                self.toggled_think_cards.clear();
            }
            PaletteAction::ToggleTools => self.toggle_tools(),
            PaletteAction::Close => {}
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
                self.focus = FocusPane::Composer;
                self.clamp_cursor();
                self.store
                    .composer_input
                    .insert_str(self.composer_cursor, &text);
                self.composer_cursor += text.len();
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
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('k')) {
            self.palette_open = !self.palette_open;
            if self.palette_open {
                self.palette_index = 0;
                self.store.status_notice =
                    Some(String::from("Command & Help Palette (Esc closes)"));
            }
            return TuiAction::Continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('r')) {
            self.store.toggle_reasoning();
            self.toggled_think_cards.clear();
            return TuiAction::Continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('t')) {
            self.toggle_theme();
            return TuiAction::Continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('o')) {
            self.toggle_tools();
            return TuiAction::Continue;
        }
        if key.modifiers.alt
            && let KeyCode::Char(d @ '1'..='7') = key.code
        {
            let idx = (d as u8 - b'1') as usize;
            self.route_nav_section(NavSection::ALL[idx]);
            return TuiAction::Continue;
        }
        if self.palette_open {
            match key.code {
                KeyCode::Esc => {
                    self.palette_open = false;
                }
                KeyCode::Up => {
                    let len = PALETTE_ENTRIES.len();
                    self.palette_index = (self.palette_index + len - 1) % len;
                }
                KeyCode::Down => {
                    let len = PALETTE_ENTRIES.len();
                    self.palette_index = (self.palette_index + 1) % len;
                }
                KeyCode::Enter => {
                    self.execute_palette_entry(self.palette_index, sub);
                }
                _ => {}
            }
            return TuiAction::Continue;
        }
        if !key.modifiers.control
            && (self.focus != FocusPane::Composer
                || self.store.composer_input.is_empty()
                || key.modifiers.alt)
        {
            match key.code {
                KeyCode::Char('[') => {
                    self.toggle_left_rail();
                    return TuiAction::Continue;
                }
                KeyCode::Char(']') => {
                    self.toggle_right_rail();
                    return TuiAction::Continue;
                }
                _ => {}
            }
        }
        if key.modifiers.shift && matches!(key.code, KeyCode::Tab) {
            self.focus = match self.focus {
                FocusPane::Composer => FocusPane::NavRail,
                FocusPane::NavRail => FocusPane::Transcript,
                FocusPane::Transcript => FocusPane::Composer,
            };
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
        if self.focus == FocusPane::NavRail {
            match key.code {
                KeyCode::Up => {
                    self.move_nav_section(-1);
                    return TuiAction::Continue;
                }
                KeyCode::Down => {
                    self.move_nav_section(1);
                    return TuiAction::Continue;
                }
                KeyCode::Enter | KeyCode::Esc => {
                    self.focus = FocusPane::Composer;
                    return TuiAction::Continue;
                }
                _ => {}
            }
        }
        if key.modifiers.control {
            self.clamp_cursor();
            match key.code {
                KeyCode::Char('a') => {
                    self.focus = FocusPane::Composer;
                    self.composer_cursor = 0;
                    return TuiAction::Continue;
                }
                KeyCode::Char('e') => {
                    self.focus = FocusPane::Composer;
                    self.composer_cursor = self.store.composer_input.len();
                    return TuiAction::Continue;
                }
                KeyCode::Char('u') => {
                    self.focus = FocusPane::Composer;
                    self.store.composer_input.drain(..self.composer_cursor);
                    self.composer_cursor = 0;
                    return TuiAction::Continue;
                }
                KeyCode::Char('w') => {
                    self.focus = FocusPane::Composer;
                    let prefix = &self.store.composer_input[..self.composer_cursor];
                    let trimmed_end = prefix.trim_end().len();
                    let new_pos = prefix[..trimmed_end]
                        .rfind(char::is_whitespace)
                        .map_or(0, |i| i + 1);
                    self.store
                        .composer_input
                        .drain(new_pos..self.composer_cursor);
                    self.composer_cursor = new_pos;
                    return TuiAction::Continue;
                }
                _ => {}
            }
        }
        let ac_open = !self.store.active_autocomplete_candidates().is_empty();
        self.clamp_cursor();
        match key.code {
            KeyCode::Esc => {
                if matches!(self.store.turn_status, TurnStatus::Active) {
                    self.store.submit_abort(sub);
                } else {
                    self.focus = FocusPane::Composer;
                }
            }
            KeyCode::Tab => {
                if self.store.complete_active_at_file() {
                    self.composer_cursor = self.store.composer_input.len();
                }
            }
            KeyCode::Enter => {
                self.focus = FocusPane::Composer;
                if key.modifiers.alt || key.modifiers.shift {
                    self.store.composer_input.insert(self.composer_cursor, '\n');
                    self.composer_cursor += 1;
                } else {
                    self.submit_composer_and_sync_rails(sub);
                }
            }
            KeyCode::Backspace => {
                self.focus = FocusPane::Composer;
                self.store.daily.history.reset_cursor();
                if self.composer_cursor > 0
                    && let Some((prev_idx, _)) = self.store.composer_input[..self.composer_cursor]
                        .char_indices()
                        .next_back()
                {
                    self.store
                        .composer_input
                        .drain(prev_idx..self.composer_cursor);
                    self.composer_cursor = prev_idx;
                }
            }
            KeyCode::Delete => {
                self.focus = FocusPane::Composer;
                self.store.daily.history.reset_cursor();
                if self.composer_cursor < self.store.composer_input.len()
                    && let Some(ch) = self.store.composer_input[self.composer_cursor..]
                        .chars()
                        .next()
                {
                    self.store
                        .composer_input
                        .drain(self.composer_cursor..self.composer_cursor + ch.len_utf8());
                }
            }
            KeyCode::Char(c) => {
                self.focus = FocusPane::Composer;
                self.store.daily.history.reset_cursor();
                self.store.composer_input.insert(self.composer_cursor, c);
                self.composer_cursor += c.len_utf8();
            }
            KeyCode::Left => {
                self.focus = FocusPane::Composer;
                if self.composer_cursor > 0
                    && let Some((prev_idx, _)) = self.store.composer_input[..self.composer_cursor]
                        .char_indices()
                        .next_back()
                {
                    self.composer_cursor = prev_idx;
                }
            }
            KeyCode::Right => {
                self.focus = FocusPane::Composer;
                if self.composer_cursor < self.store.composer_input.len()
                    && let Some(ch) = self.store.composer_input[self.composer_cursor..]
                        .chars()
                        .next()
                {
                    self.composer_cursor += ch.len_utf8();
                }
            }
            KeyCode::Home => {
                if self.focus == FocusPane::Transcript {
                    self.scroll_by(-10_000);
                } else {
                    self.composer_cursor = 0;
                }
            }
            KeyCode::End => {
                if self.focus == FocusPane::Transcript || self.store.composer_input.is_empty() {
                    self.scroll_from_bottom = 0;
                    self.store.auto_scroll = true;
                } else {
                    self.composer_cursor = self.store.composer_input.len();
                }
            }
            KeyCode::Up => {
                if self.focus == FocusPane::Transcript {
                    self.scroll_by(-2);
                } else if ac_open {
                    self.store.move_autocomplete_selection(-1);
                } else if self.store.history_up() {
                    self.composer_cursor = self.store.composer_input.len();
                } else {
                    self.scroll_by(-2);
                }
            }
            KeyCode::Down => {
                if self.focus == FocusPane::Transcript {
                    self.scroll_by(2);
                } else if ac_open {
                    self.store.move_autocomplete_selection(1);
                } else if self.store.history_down() {
                    self.composer_cursor = self.store.composer_input.len();
                } else {
                    self.scroll_by(2);
                }
            }
            KeyCode::PageUp => self.scroll_by(-12),
            KeyCode::PageDown => self.scroll_by(12),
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
                if self.palette_open {
                    if let Some(&(idx, _)) = self
                        .hit_map
                        .palette_item_hits
                        .iter()
                        .find(|(_, rect)| rect.contains(c, r))
                    {
                        self.execute_palette_entry(idx, sub);
                    } else {
                        self.palette_open = false;
                    }
                    return TuiAction::Continue;
                }
                if self
                    .hit_map
                    .btn_toggle_left_rail
                    .is_some_and(|rect| rect.contains(c, r))
                {
                    self.toggle_left_rail();
                    return TuiAction::Continue;
                }
                if self
                    .hit_map
                    .btn_toggle_right_rail
                    .is_some_and(|rect| rect.contains(c, r))
                {
                    self.toggle_right_rail();
                    return TuiAction::Continue;
                }
                if self
                    .hit_map
                    .btn_new_session
                    .is_some_and(|rect| rect.contains(c, r))
                {
                    let msg = self.store.daily.create_new_session(self.store.cards.len());
                    self.store.status_notice = Some(msg);
                    return TuiAction::Continue;
                }
                if let Some((name, _)) = self
                    .hit_map
                    .session_hits
                    .iter()
                    .find(|(_, rect)| rect.contains(c, r))
                    .cloned()
                {
                    self.store.daily.active_session_name = name.clone();
                    self.store.status_notice = Some(format!("Switched session: `{name}`"));
                    return TuiAction::Continue;
                }
                if self
                    .hit_map
                    .btn_custody_shield
                    .is_some_and(|rect| rect.contains(c, r))
                {
                    self.right_rail_open = Some(true);
                    self.store.daily.workbench_tab = WorkbenchTab::Settings;
                    self.store.status_notice = Some(String::from("Workbench: Settings"));
                    return TuiAction::Continue;
                }
                for (tab, rect) in self.hit_map.workbench_tabs {
                    if rect.contains(c, r) {
                        self.store.daily.workbench_tab = tab;
                        self.store.status_notice = Some(format!("Workbench: {}", tab.label()));
                        return TuiAction::Continue;
                    }
                }
                if let Some((fact, _)) = self
                    .hit_map
                    .realms_pin_hits
                    .iter()
                    .find(|(_, rect)| rect.contains(c, r))
                    .cloned()
                {
                    self.store.pin_warranted_fact(fact.clone());
                    self.store.status_notice = Some(format!("Pinned WarrantedFact: {fact}"));
                    return TuiAction::Continue;
                }
                if let Some((cmd, _)) = self
                    .hit_map
                    .workflow_launch_hits
                    .iter()
                    .find(|(_, rect)| rect.contains(c, r))
                    .cloned()
                {
                    self.store.composer_input = cmd;
                    self.submit_composer_and_sync_rails(sub);
                    return TuiAction::Continue;
                }
                if let Some(&(action, _)) = self
                    .hit_map
                    .settings_toggle_hits
                    .iter()
                    .find(|(_, rect)| rect.contains(c, r))
                {
                    match action {
                        SettingsAction::ToggleTheme => self.toggle_theme(),
                        SettingsAction::CycleEditPosture => {
                            let next = if self.store.is_no_bars() {
                                EditPosture::ReadOnly
                            } else {
                                self.store.daily.edit_posture.next()
                            };
                            if next == EditPosture::NoBars {
                                self.store.request_no_bars_posture(false);
                            } else {
                                self.store.set_edit_posture(next);
                            }
                            self.notify_posture_hook();
                        }
                        SettingsAction::ToggleThinking => {
                            self.store.toggle_reasoning();
                            self.toggled_think_cards.clear();
                        }
                        SettingsAction::ToggleToolCards => self.toggle_tools(),
                    }
                    return TuiAction::Continue;
                }
                for &(card_idx, rect) in &self.hit_map.think_card_hits {
                    if rect.contains(c, r) {
                        if !self.toggled_think_cards.remove(&card_idx) {
                            self.toggled_think_cards.insert(card_idx);
                        }
                        self.focus = FocusPane::Transcript;
                        return TuiAction::Continue;
                    }
                }
                if let Some((diag_path, _)) = self
                    .hit_map
                    .diagram_open_hits
                    .iter()
                    .find(|(_, rect)| rect.contains(c, r))
                    .cloned()
                {
                    let res = if let Some(hook) = self.on_diagram_open {
                        let base_opt = self
                            .diagrams_dir
                            .clone()
                            .or_else(graphics::confined_diagrams_dir);
                        match base_opt.and_then(|b| {
                            graphics::resolve_confined_diagram_path_in(&b, &diag_path)
                        }) {
                            Some(canon) => {
                                hook(&canon);
                                Ok(canon)
                            }
                            None => Err(String::from(
                                "diagram path rejected (must be a .png or .svg inside hexcore/diagrams)",
                            )),
                        }
                    } else if let Some(ref dir) = self.diagrams_dir {
                        graphics::open_confined_diagram_externally_in(dir, &diag_path)
                    } else {
                        graphics::open_confined_diagram_externally(&diag_path)
                    };
                    match res {
                        Ok(canon) => {
                            let leaf = canon
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("diagram");
                            self.store.status_notice = Some(format!("Opened diagram: {leaf}"));
                        }
                        Err(err) => {
                            self.store.status_notice = Some(format!("Open diagram failed: {err}"));
                        }
                    }
                    self.focus = FocusPane::Transcript;
                    return TuiAction::Continue;
                }
                if self.hit_map.btn_quit.contains(c, r) {
                    return TuiAction::Quit;
                }
                if self.hit_map.btn_palette.contains(c, r) {
                    self.palette_open = !self.palette_open;
                    self.palette_index = 0;
                } else if self.hit_map.btn_reasoning.contains(c, r) {
                    self.store.toggle_reasoning();
                    self.toggled_think_cards.clear();
                } else if self.hit_map.btn_tools.contains(c, r) {
                    self.toggle_tools();
                } else if self.hit_map.btn_theme.contains(c, r) {
                    self.toggle_theme();
                } else if self.hit_map.btn_abort.is_some_and(|b| b.contains(c, r)) {
                    self.store.submit_abort(sub);
                } else if self.hit_map.btn_send.contains(c, r) {
                    self.submit_composer_and_sync_rails(sub);
                } else if let Some(&(group_start, _)) = self
                    .hit_map
                    .tool_group_hits
                    .iter()
                    .find(|(_, rect)| rect.contains(c, r))
                {
                    if self.show_tools {
                        self.show_tools = false;
                        self.expanded_tool_groups.remove(&group_start);
                        self.store.status_notice = Some(String::from("Tool group collapsed"));
                    } else if self.expanded_tool_groups.contains(&group_start) {
                        self.expanded_tool_groups.remove(&group_start);
                        self.store.status_notice = Some(String::from("Tool group collapsed"));
                    } else {
                        self.expanded_tool_groups.insert(group_start);
                        self.store.status_notice = Some(String::from("Tool group expanded"));
                    }
                    self.focus = FocusPane::Transcript;
                } else if self.hit_map.composer.contains(c, r) {
                    self.focus = FocusPane::Composer;
                } else if self.hit_map.transcript.contains(c, r) {
                    self.focus = FocusPane::Transcript;
                }
                TuiAction::Continue
            }
            MouseEventKind::Moved => {
                self.hover_pos = Some((mouse.column, mouse.row));
                TuiAction::Continue
            }
            MouseEventKind::Down(_) | MouseEventKind::Up(_) => TuiAction::Continue,
        }
    }

    fn view_state(&self) -> TuiViewState {
        TuiViewState {
            focus: self.focus,
            composer_cursor: self.composer_cursor.min(self.store.composer_input.len()),
            scroll_from_bottom: self.scroll_from_bottom,
            show_tools: self.show_tools,
            expanded_tool_groups: self.expanded_tool_groups.clone(),
            toggled_think_cards: self.toggled_think_cards.clone(),
            left_rail_open: self.left_rail_open,
            right_rail_open: self.right_rail_open,
            palette_open: self.palette_open,
            palette_index: self.palette_index,
            hover_pos: self.hover_pos,
            graphics_cap: self.graphics_cap,
            diagrams_dir: self.diagrams_dir.clone(),
        }
    }

    /// Renders the current workspace into a fresh [`FrameBuffer`] (`O(log N + W * H)`).
    #[must_use]
    pub fn render(&mut self, width: u16, height: u16) -> FrameBuffer {
        let mut fb = FrameBuffer::new(width, height);
        self.hit_map = render_workspace_frame_with_state(&self.store, self.view_state(), &mut fb);
        fb
    }

    /// Renders into an existing [`FrameBuffer`] (`O(log N + W * H)`).
    pub fn render_into(&mut self, fb: &mut FrameBuffer) {
        self.hit_map = render_workspace_frame_with_state(&self.store, self.view_state(), fb);
    }

    /// Renders a synchronized dirty-cell ANSI diff frame (`\x1b[?2026h`..`\x1b[?2026l`) (`O(log N + W * H)`).
    #[must_use]
    pub fn render_diff_ansi(&mut self, width: u16, height: u16) -> String {
        let cur = self.render(width, height);
        let mut ansi = match &self.prev_frame {
            Some(prev) => cur.diff_to_ansi(prev),
            None => cur.render_to_ansi_sync(),
        };
        let sync_end = "\x1b[?2026l";
        let had_sync_end = ansi.ends_with(sync_end);
        if had_sync_end {
            ansi.truncate(ansi.len() - sync_end.len());
        }

        let new_placements = if matches!(
            self.graphics_cap,
            TerminalGraphicsCap::Kitty | TerminalGraphicsCap::Sixel
        ) {
            self.hit_map.image_placements.clone()
        } else {
            Vec::new()
        };
        let full_redraw = self
            .prev_frame
            .as_ref()
            .is_none_or(|prev| prev.width != width || prev.height != height);
        let placements_changed = new_placements != self.last_image_placements;
        let rect_dirty = self.prev_frame.as_ref().is_some_and(|prev| {
            prev.width == width
                && prev.height == height
                && new_placements
                    .iter()
                    .any(|p| placement_rect_changed(&cur, prev, p))
        });

        let had_kitty = self
            .last_image_placements
            .iter()
            .any(|p| p.protocol == TerminalGraphicsCap::Kitty);
        if had_kitty && (placements_changed || full_redraw || rect_dirty) {
            ansi.push_str(KITTY_CLEAR_ALL);
        }
        if !new_placements.is_empty() && (placements_changed || full_redraw || rect_dirty) {
            for p in &new_placements {
                match p.protocol {
                    TerminalGraphicsCap::Kitty => {
                        let png_bytes = match self.diagrams_dir.as_deref() {
                            Some(dir) => load_confined_diagram_png_in(dir, &p.asset_path),
                            None => load_confined_diagram_png(&p.asset_path),
                        };
                        if let Some(bytes) = png_bytes
                            && let Some(seq) = encode_kitty_png_placement(
                                &bytes,
                                p.image_id,
                                p.col_1based,
                                p.row_1based,
                                p.cols,
                                p.rows,
                            )
                        {
                            ansi.push_str(&seq);
                        }
                    }
                    TerminalGraphicsCap::Sixel => {
                        let six_bytes = match self.diagrams_dir.as_deref() {
                            Some(dir) => load_confined_diagram_sixel_in(dir, &p.asset_path),
                            None => load_confined_diagram_sixel(&p.asset_path),
                        };
                        if let Some(bytes) = six_bytes
                            && let Some(seq) =
                                encode_sixel_placement(&bytes, p.col_1based, p.row_1based)
                        {
                            ansi.push_str(&seq);
                        }
                    }
                    TerminalGraphicsCap::Plain => {}
                }
            }
        }
        self.last_image_placements = new_placements;

        if let Some((cx, cy)) = self.hit_map.cursor_pos {
            use std::fmt::Write as _;
            let _ = write!(ansi, "\x1b[{};{}H\x1b[5 q\x1b[?25h", cy + 1, cx + 1);
        } else {
            ansi.push_str("\x1b[?25l");
        }
        if had_sync_end {
            ansi.push_str(sync_end);
        }
        self.prev_frame = Some(cur);
        ansi
    }
}

fn placement_rect_changed(cur: &FrameBuffer, prev: &FrameBuffer, p: &ImagePlacement) -> bool {
    let x0 = p.col_1based.saturating_sub(1);
    let y0 = p.row_1based.saturating_sub(1);
    let x1 = x0.saturating_add(p.cols).min(cur.width);
    let y1 = y0.saturating_add(p.rows).min(cur.height);
    for row in y0..y1 {
        for col in x0..x1 {
            if cur.cell(col, row) != prev.cell(col, row) {
                return true;
            }
        }
    }
    false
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
    run_tui_with_files_and_posture_hook(
        cfg,
        workspace_files,
        hexcore_ui::daily_driver::OperatingMode::Chat,
        None,
        sub,
        stream,
    )
}

/// Runs the interactive raw-TTY TUI loop with `@file` autocomplete paths, initial operating mode,
/// and a live [`hexcore_ports::containment::EditPosture`] synchronization callback (`O(1)` per change).
pub fn run_tui_with_files_and_posture_hook<S, E>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    initial_mode: hexcore_ui::daily_driver::OperatingMode,
    posture_hook: Option<fn(hexcore_ports::containment::EditPosture)>,
    sub: &mut S,
    stream: &mut E,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    run_tui_with_hooks(
        cfg,
        workspace_files,
        initial_mode,
        "open",
        posture_hook,
        None,
        sub,
        stream,
    )
}

/// Runs the interactive raw-TTY TUI loop with live `EditPosture` and `/phase` callbacks (`O(1)`).
#[allow(clippy::too_many_arguments)]
pub fn run_tui_with_hooks<S, E>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    initial_mode: hexcore_ui::daily_driver::OperatingMode,
    initial_phase: &str,
    posture_hook: Option<fn(hexcore_ports::containment::EditPosture)>,
    phase_hook: Option<fn(&str)>,
    sub: &mut S,
    stream: &mut E,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    let mut guard = TerminalGuard::enter()?;
    run_tui_loop_with(
        cfg,
        workspace_files,
        initial_mode,
        initial_phase,
        posture_hook,
        phase_hook,
        sub,
        stream,
        &mut guard,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_tui_loop_with<S, E, B>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    initial_mode: hexcore_ui::daily_driver::OperatingMode,
    initial_phase: &str,
    posture_hook: Option<fn(hexcore_ports::containment::EditPosture)>,
    phase_hook: Option<fn(&str)>,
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
    app.set_initial_mode(initial_mode);
    app.set_initial_phase(initial_phase);
    if let Some(hook) = posture_hook {
        app.set_posture_hook(hook);
    }
    if let Some(hook) = phase_hook {
        app.set_phase_hook(hook);
    }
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
            PollReadResult::Eof => {
                if !app.last_image_placements.is_empty() {
                    let _ = backend.write_frame(KITTY_CLEAR_ALL);
                }
                break;
            }
            PollReadResult::Bytes(bytes) => {
                for ev in parse_input_events(&bytes) {
                    if app.handle_terminal_event(ev, sub) == TuiAction::Quit {
                        if !app.last_image_placements.is_empty() {
                            let _ = backend.write_frame(KITTY_CLEAR_ALL);
                        }
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}
