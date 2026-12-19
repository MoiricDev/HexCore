#![forbid(unsafe_code)]

//! Responsive Compounded Split Workbench TUI layout coordinator over
//! [`UiWorkspaceStore`] and `O(log N)` [`hexcore_ui::FenwickViewport`] using
//! `hexcore-ui` `v0.2` design tokens.
//!
//! Time complexity: `O(log N + V_rows * W)`. Space complexity: `O(V_rows)`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use hexcore_ui::daily_driver::{WorkbenchTab, format_usd_cents};
use hexcore_ui::tokens::{HxTheme, HxToken, token_rgb};
use hexcore_ui::{NavSection, OperatingMode, UiWorkspaceStore};

use crate::approval_modal::render_approval_modal;
use crate::chrome::{
    render_autocomplete_popup, render_command_palette, render_composer, render_footer,
};
use crate::graphics::{ImagePlacement, TerminalGraphicsCap};
use crate::panes::{
    render_fenwick_transcript_with_graphics, render_sessions_rail, render_workbench_drawer,
};
use crate::render::{
    Color, Constraint, FrameBuffer, Rect, Style, split_horizontal, split_vertical,
};

/// Active keyboard focus pane in the TUI.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    #[default]
    Composer,
    Transcript,
    NavRail,
}

/// Interactive setting toggle actions inside the Right Workbench `Settings` tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsAction {
    ToggleTheme,
    CycleEditPosture,
    ToggleThinking,
    ToggleToolCards,
}

/// Interactive view state passed into [`render_workspace_frame_with_state`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TuiViewState {
    pub focus: FocusPane,
    pub composer_cursor: usize,
    pub scroll_from_bottom: usize,
    pub show_tools: bool,
    pub expanded_tool_groups: BTreeSet<usize>,
    pub toggled_think_cards: BTreeSet<usize>,
    pub left_rail_open: Option<bool>,
    pub right_rail_open: Option<bool>,
    pub palette_open: bool,
    pub palette_index: usize,
    pub hover_pos: Option<(u16, u16)>,
    pub graphics_cap: TerminalGraphicsCap,
    pub diagrams_dir: Option<PathBuf>,
}

/// Clickable UI hit-target rectangles recorded during frame layout (`O(1)` lookup).
#[derive(Debug, Clone)]
pub struct UiHitMap {
    pub nav_rail: Option<Rect>,
    pub nav_items: [(NavSection, Rect); 7],
    pub transcript: Rect,
    pub composer: Rect,
    pub inspector: Option<Rect>,
    pub tool_group_hits: Vec<(usize, Rect)>,
    pub think_card_hits: Vec<(usize, Rect)>,
    pub btn_toggle_left_rail: Option<Rect>,
    pub btn_toggle_right_rail: Option<Rect>,
    pub btn_new_session: Option<Rect>,
    pub session_hits: Vec<(String, Rect)>,
    pub btn_custody_shield: Option<Rect>,
    pub workbench_tabs: [(WorkbenchTab, Rect); 4],
    pub realms_pin_hits: Vec<(String, Rect)>,
    pub workflow_launch_hits: Vec<(String, Rect)>,
    pub settings_toggle_hits: Vec<(SettingsAction, Rect)>,
    pub btn_palette: Rect,
    pub palette_item_hits: Vec<(usize, Rect)>,
    pub btn_send: Rect,
    pub btn_abort: Option<Rect>,
    pub btn_reasoning: Rect,
    pub btn_tools: Rect,
    pub btn_theme: Rect,
    pub btn_quit: Rect,
    pub modal_approve: Option<Rect>,
    pub modal_session: Option<Rect>,
    pub modal_deny: Option<Rect>,
    /// 0-based `(col, row)` where the terminal hardware cursor should be shown when focused.
    pub cursor_pos: Option<(u16, u16)>,
    /// Active inline Kitty image placements inside the visible transcript viewport.
    pub image_placements: Vec<ImagePlacement>,
    /// Clickable `[Open PNG]` / `[Open SVG]` diagram launch targets in the transcript.
    pub diagram_open_hits: Vec<(String, Rect)>,
}

impl Default for UiHitMap {
    fn default() -> Self {
        Self {
            nav_rail: None,
            nav_items: [
                (NavSection::Overview, Rect::default()),
                (NavSection::Conversations, Rect::default()),
                (NavSection::Workflows, Rect::default()),
                (NavSection::Activity, Rect::default()),
                (NavSection::Knowledge, Rect::default()),
                (NavSection::Settings, Rect::default()),
                (NavSection::Help, Rect::default()),
            ],
            transcript: Rect::default(),
            composer: Rect::default(),
            inspector: None,
            tool_group_hits: Vec::new(),
            think_card_hits: Vec::new(),
            btn_toggle_left_rail: None,
            btn_toggle_right_rail: None,
            btn_new_session: None,
            session_hits: Vec::new(),
            btn_custody_shield: None,
            workbench_tabs: [
                (WorkbenchTab::Trace, Rect::default()),
                (WorkbenchTab::Realms, Rect::default()),
                (WorkbenchTab::Workflows, Rect::default()),
                (WorkbenchTab::Settings, Rect::default()),
            ],
            realms_pin_hits: Vec::new(),
            workflow_launch_hits: Vec::new(),
            settings_toggle_hits: Vec::new(),
            btn_palette: Rect::default(),
            palette_item_hits: Vec::new(),
            btn_send: Rect::default(),
            btn_abort: None,
            btn_reasoning: Rect::default(),
            btn_tools: Rect::default(),
            btn_theme: Rect::default(),
            btn_quit: Rect::default(),
            modal_approve: None,
            modal_session: None,
            modal_deny: None,
            cursor_pos: None,
            image_placements: Vec::new(),
            diagram_open_hits: Vec::new(),
        }
    }
}

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub(crate) fn tok_color(theme: HxTheme, tok: HxToken) -> Color {
    let rgb = token_rgb(theme, tok);
    Color::Rgb(rgb.0, rgb.1, rgb.2)
}

pub(crate) fn ellipsize(text: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_cols {
        return text.to_owned();
    }
    let mut out: String = chars[..max_cols.saturating_sub(1)].iter().collect();
    out.push('…');
    out
}

pub(crate) fn wrap_text_lines(text: &str, max_cols: usize, max_lines: usize) -> Vec<String> {
    if max_cols == 0 || max_lines == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let mut current = String::new();
        for word in raw_line.split_whitespace() {
            let need = if current.is_empty() {
                word.chars().count()
            } else {
                current.chars().count() + 1 + word.chars().count()
            };
            if need <= max_cols {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(word);
            } else {
                if !current.is_empty() {
                    out.push(current);
                    if out.len() >= max_lines {
                        if let Some(last) = out.last_mut() {
                            *last = ellipsize(last, max_cols);
                        }
                        return out;
                    }
                }
                current = ellipsize(word, max_cols);
            }
        }
        if !current.is_empty() || out.is_empty() {
            out.push(current);
        }
        if out.len() >= max_lines {
            break;
        }
    }
    out
}

pub(crate) fn draw_titled_box(
    fb: &mut FrameBuffer,
    rect: Rect,
    title: &str,
    theme: HxTheme,
    bg: Color,
) {
    draw_titled_box_focused(fb, rect, title, theme, bg, false);
}

pub(crate) fn draw_titled_box_focused(
    fb: &mut FrameBuffer,
    rect: Rect,
    title: &str,
    theme: HxTheme,
    bg: Color,
    focused: bool,
) {
    let border_tok = if focused {
        HxToken::Primary
    } else {
        HxToken::Border
    };
    let title_tok = if focused {
        HxToken::PrimaryText
    } else {
        HxToken::Text
    };
    fb.draw_box(
        rect,
        None,
        Style::new().fg(tok_color(theme, border_tok)).bg(bg),
    );
    let avail = rect.width.saturating_sub(4) as usize;
    if avail > 2 {
        let clipped = ellipsize(title, avail);
        fb.draw_text(
            rect.x + 2,
            rect.y,
            rect.width.saturating_sub(3),
            &clipped,
            Style::new().fg(tok_color(theme, title_tok)).bg(bg).bold(),
        );
    }
}

/// Renders `store` onto `fb` using default view state (`O(log N + W*H)`).
pub fn render_workspace_frame(store: &UiWorkspaceStore, fb: &mut FrameBuffer) -> UiHitMap {
    render_workspace_frame_with_state(
        store,
        TuiViewState {
            focus: FocusPane::Composer,
            composer_cursor: store.composer_input.len(),
            scroll_from_bottom: 0,
            show_tools: false,
            expanded_tool_groups: BTreeSet::new(),
            toggled_think_cards: BTreeSet::new(),
            left_rail_open: None,
            right_rail_open: None,
            palette_open: false,
            palette_index: 0,
            hover_pos: None,
            graphics_cap: TerminalGraphicsCap::Plain,
            diagrams_dir: None,
        },
        fb,
    )
}

/// Renders `store` onto `fb` with explicit focus, composer cursor, rail toggles, and palette state (`O(log N + W*H)`).
pub fn render_workspace_frame_with_state(
    store: &UiWorkspaceStore,
    view: TuiViewState,
    fb: &mut FrameBuffer,
) -> UiHitMap {
    let theme = store.prefs.resolved_theme;
    let bg_canvas = tok_color(theme, HxToken::Canvas);
    let bg_surface = tok_color(theme, HxToken::Surface);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);
    let fg_border = tok_color(theme, HxToken::BorderStrong);
    let fg_ok = tok_color(theme, HxToken::Ok);
    let fg_warn = tok_color(theme, HxToken::Warn);
    let fg_crit = tok_color(theme, HxToken::Crit);
    let fg_info = tok_color(theme, HxToken::Info);
    let fg_on_primary = tok_color(theme, HxToken::OnPrimary);

    let area = fb.area();
    fb.fill_rect(area, Style::new().fg(fg_text).bg(bg_canvas));
    let mut hit_map = UiHitMap::default();
    if area.width < 20 || area.height < 8 {
        return hit_map;
    }

    let composer_h: u16 = if area.height >= 28 { 5 } else { 4 };
    let is_active = matches!(
        store.turn_status,
        hexcore_ports::surface::TurnStatus::Active
    );
    let activity_h: u16 = if is_active && area.height >= 14 { 1 } else { 0 };
    let rows = split_vertical(
        area,
        &[
            Constraint::Length(2),
            Constraint::Min(4),
            Constraint::Length(activity_h),
            Constraint::Length(composer_h),
            Constraint::Length(1),
        ],
    );
    let (header_rect, body_rect, activity_rect, composer_rect, footer_rect) =
        (rows[0], rows[1], rows[2], rows[3], rows[4]);

    // 1. Top Header Bar (+ NO_BARS warning badge + clickable rail toggles)
    fb.fill_rect(header_rect, Style::new().fg(fg_text).bg(bg_surface));
    let (status_label, status_fg) = match store.turn_status {
        hexcore_ports::surface::TurnStatus::Idle | hexcore_ports::surface::TurnStatus::Sealed => {
            ("IDLE", fg_ok)
        }
        hexcore_ports::surface::TurnStatus::Active => ("ACTIVE", fg_primary),
        hexcore_ports::surface::TurnStatus::Parked => ("PARKED", fg_warn),
        hexcore_ports::surface::TurnStatus::Interrupted => ("INTERRUPTED", fg_crit),
    };
    let spinner = if is_active {
        SPINNER_FRAMES[(store.tick_count as usize) % SPINNER_FRAMES.len()]
    } else {
        "•"
    };
    let no_bars = store.is_no_bars();
    let short_model = short_model_name(&store.cfg.model_label);
    let rail_toggles_w: u16 = if header_rect.width >= 96 { 22 } else { 0 };
    let no_bars_badge = if header_rect.width >= 96 {
        " ⚠ NO_BARS · FULL HOST "
    } else {
        " ⚠ NO_BARS "
    };
    let fixed_prefix_w = 9 // " HEXCORE "
        + 3 // " • "
        + status_label.len()
        + 3 // " │ "
        + store.operating_mode().badge().len()
        + 3 // " │ "
        + store.cfg.provider_label.len()
        + 3 // " · "
        + if no_bars { no_bars_badge.len() + 2 } else { 0 };
    let model_max = usize::from(header_rect.width.saturating_sub(rail_toggles_w))
        .saturating_sub(fixed_prefix_w + 1)
        .max(10);
    let model_lbl = ellipsize(short_model, model_max);

    let mut hdr_spans: Vec<(&str, Style)> = vec![
        (
            " HEXCORE ",
            Style::new()
                .fg(fg_on_primary)
                .bg(tok_color(theme, HxToken::Primary))
                .bold(),
        ),
        (" ", Style::new().bg(bg_surface)),
        (spinner, Style::new().fg(status_fg).bg(bg_surface).bold()),
        (" ", Style::new().bg(bg_surface)),
        (
            status_label,
            Style::new().fg(status_fg).bg(bg_surface).bold(),
        ),
        (" │ ", Style::new().fg(fg_border).bg(bg_surface)),
        (
            store.operating_mode().badge(),
            Style::new().fg(fg_primary).bg(bg_surface).bold(),
        ),
        (" │ ", Style::new().fg(fg_border).bg(bg_surface)),
        (
            store.cfg.provider_label.as_str(),
            Style::new().fg(fg_text).bg(bg_surface),
        ),
        (" · ", Style::new().fg(fg_muted).bg(bg_surface)),
        (&model_lbl, Style::new().fg(fg_info).bg(bg_surface)),
    ];
    if no_bars {
        hdr_spans.push((" ", Style::new().bg(bg_surface)));
        hdr_spans.push((
            no_bars_badge,
            Style::new().fg(fg_on_primary).bg(fg_crit).bold(),
        ));
    }
    fb.draw_spans(
        header_rect.x,
        header_rect.y,
        header_rect.width.saturating_sub(rail_toggles_w),
        &hdr_spans,
    );

    if rail_toggles_w > 0 {
        let bg_soft = tok_color(theme, HxToken::Soft);
        let right_lbl = " Bench ▶ ";
        let left_lbl = " ◀ Rail ";
        let right_w = right_lbl.chars().count() as u16;
        let left_w = left_lbl.chars().count() as u16;
        let rx = (header_rect.x + header_rect.width).saturating_sub(right_w + 1);
        let lx = rx.saturating_sub(left_w + 1);
        let left_rect = Rect::new(lx, header_rect.y, left_w, 1);
        let right_rect = Rect::new(rx, header_rect.y, right_w, 1);
        fb.fill_rect(left_rect, Style::new().fg(fg_text).bg(bg_soft).bold());
        fb.draw_text(
            lx,
            header_rect.y,
            left_w,
            left_lbl,
            Style::new().fg(fg_text).bg(bg_soft).bold(),
        );
        hit_map.btn_toggle_left_rail = Some(left_rect);
        fb.fill_rect(right_rect, Style::new().fg(fg_primary).bg(bg_soft).bold());
        fb.draw_text(
            rx,
            header_rect.y,
            right_w,
            right_lbl,
            Style::new().fg(fg_primary).bg(bg_soft).bold(),
        );
        hit_map.btn_toggle_right_rail = Some(right_rect);
    }

    let spend_lbl = format_usd_cents(store.daily.session_spend_uusd);
    let cap_lbl = format_usd_cents(store.daily.cloud_daily_cap_uusd);
    let (cloud_lbl, cloud_fg, cloud_bold) = if store.daily.cloud_suspect_orphans > 0 {
        (
            format!("Cloud: ORPHAN({})", store.daily.cloud_suspect_orphans),
            fg_crit,
            true,
        )
    } else if let Some(today) = store.daily.cloud_today_uusd {
        let cap = store.daily.cloud_daily_cap_uusd.max(1);
        let near_cap = today.saturating_mul(10) >= cap.saturating_mul(8);
        if today > cap {
            (
                format!("Cloud: {}/{cap_lbl}/d CAP", format_usd_cents(today)),
                fg_warn,
                true,
            )
        } else if near_cap {
            (
                format!("Cloud: {}/{cap_lbl}/d NEAR", format_usd_cents(today)),
                fg_warn,
                true,
            )
        } else {
            (format!("Cloud: {cap_lbl}/d OK"), fg_muted, false)
        }
    } else {
        (format!("Cloud: {cap_lbl}/d OK"), fg_muted, false)
    };

    let sub_prefix = if let Some(ref esc) = store.daily.moe_escalation {
        if header_rect.width < 92 {
            format!(
                " E_ext L{} {}bps -> 1214 │ Z2 {}% │ Spend: {spend_lbl} │ ",
                esc.layer, esc.score_bps, store.daily.zone2_usage_pct
            )
        } else {
            format!(
                " E_ext L{} {}bps [{}] -> {} │ Zone 2: {}% │ Spend: {spend_lbl} │ ",
                esc.layer,
                esc.score_bps,
                esc.posture,
                esc.recommended_model,
                store.daily.zone2_usage_pct
            )
        }
    } else if header_rect.width < 110 {
        let reason_seg = if store.daily.reasoning_effort_badge != "AUTO" {
            format!(" │ R:{}", store.daily.reasoning_effort_badge)
        } else {
            String::new()
        };
        format!(
            " {} │ {}{reason_seg} │ Z2 {}% │ Spend: {spend_lbl} │ ",
            store.daily.active_session_name,
            store.daily.edit_posture.shield_badge(),
            store.daily.zone2_usage_pct
        )
    } else {
        let reason_seg = if store.daily.reasoning_effort_badge != "AUTO" {
            format!(" │ Reason: {}", store.daily.reasoning_effort_badge)
        } else {
            String::new()
        };
        format!(
            " Session: {} │ Posture: {}{reason_seg} │ Zone 2: {}% │ Spend: {spend_lbl} │ ",
            store.daily.active_session_name,
            store.daily.edit_posture.shield_badge(),
            store.daily.zone2_usage_pct
        )
    };
    let sub_fg = if no_bars {
        fg_crit
    } else if store.daily.moe_escalation.is_some() {
        fg_warn
    } else {
        fg_muted
    };
    let cloud_style = if cloud_bold {
        Style::new().fg(cloud_fg).bg(bg_surface).bold()
    } else {
        Style::new().fg(sub_fg).bg(bg_surface)
    };
    let max_sub_cols = usize::from(header_rect.width.saturating_sub(1));
    let cloud_cols = cloud_lbl.chars().count();
    let prefix_budget = max_sub_cols.saturating_sub(cloud_cols);
    let prefix_clipped = ellipsize(&sub_prefix, prefix_budget);
    fb.draw_spans(
        header_rect.x,
        header_rect.y + 1,
        header_rect.width,
        &[
            (&prefix_clipped, Style::new().fg(sub_fg).bg(bg_surface)),
            (&cloud_lbl, cloud_style),
        ],
    );

    // 2. Mode-Adaptive Compounded Split Workbench Breakpoints (68..165+ cols)
    let want_left = view.left_rail_open.unwrap_or(body_rect.width >= 140);
    let want_right = view
        .right_rail_open
        .unwrap_or(match store.operating_mode() {
            OperatingMode::Chat => false,
            OperatingMode::Research | OperatingMode::Engineer => body_rect.width >= 96,
        });
    let show_left = want_left && body_rect.width >= 76;
    let show_right = want_right && body_rect.width >= 88;

    let (nav_opt, stage_rect, insp_opt) = match (show_left, show_right) {
        (true, true) if body_rect.width >= 136 => {
            let cols = split_horizontal(
                body_rect,
                &[
                    Constraint::Length(24),
                    Constraint::Min(56),
                    Constraint::Length(40),
                ],
            );
            (Some(cols[0]), cols[1], Some(cols[2]))
        }
        (true, true) if body_rect.width >= 100 => {
            let cols = split_horizontal(
                body_rect,
                &[
                    Constraint::Length(22),
                    Constraint::Min(44),
                    Constraint::Length(34),
                ],
            );
            (Some(cols[0]), cols[1], Some(cols[2]))
        }
        (_, true) => {
            let right_w = if body_rect.width >= 120 { 40 } else { 34 };
            let cols = split_horizontal(
                body_rect,
                &[Constraint::Min(40), Constraint::Length(right_w)],
            );
            (None, cols[0], Some(cols[1]))
        }
        (true, false) => {
            let left_w = if body_rect.width >= 120 { 22 } else { 20 };
            let cols = split_horizontal(
                body_rect,
                &[Constraint::Length(left_w), Constraint::Min(44)],
            );
            (Some(cols[0]), cols[1], None)
        }
        (false, false) => (None, body_rect, None),
    };

    let ac_candidates = store.active_autocomplete_candidates();
    let ac_open = store.active_approval().is_none()
        && !view.palette_open
        && !ac_candidates.is_empty()
        && stage_rect.height >= 10
        && stage_rect.width >= 28;
    let (main_stage_rect, ac_rect_opt) = if ac_open {
        let ac_h = (ac_candidates.len() as u16 + 2).min(5);
        let parts = split_vertical(stage_rect, &[Constraint::Min(5), Constraint::Length(ac_h)]);
        (parts[0], Some(parts[1]))
    } else {
        (stage_rect, None)
    };

    if let Some(nav_rect) = nav_opt {
        hit_map.nav_rail = Some(nav_rect);
        render_sessions_rail(
            store,
            fb,
            nav_rect,
            theme,
            view.focus == FocusPane::NavRail,
            &mut hit_map,
        );
    }

    // Center pane ALWAYS keeps the live Transcript visible (never wiped out!).
    hit_map.transcript = main_stage_rect;
    let stage_focused = view.focus == FocusPane::Transcript;
    render_fenwick_transcript_with_graphics(
        store,
        fb,
        main_stage_rect,
        theme,
        stage_focused,
        view.scroll_from_bottom,
        view.show_tools,
        &view.expanded_tool_groups,
        &view.toggled_think_cards,
        view.graphics_cap,
        view.diagrams_dir.as_deref(),
        &mut hit_map,
    );

    if let Some(ac_rect) = ac_rect_opt {
        render_autocomplete_popup(store, fb, ac_rect, theme);
    }
    if let Some(insp_rect) = insp_opt {
        hit_map.inspector = Some(insp_rect);
        render_workbench_drawer(store, fb, insp_rect, theme, view.show_tools, &mut hit_map);
    }

    if activity_rect.height > 0 {
        let bar_pos = ((store.tick_count / 2) as usize) % 10;
        let mut shimmer = String::with_capacity(12);
        for p in 0..10 {
            shimmer.push(if p == bar_pos { '●' } else { '━' });
        }
        let phase = store
            .status_notice
            .as_deref()
            .unwrap_or("Thinking & working…");
        let clip_phase = ellipsize(phase, usize::from(activity_rect.width.saturating_sub(16)));
        fb.fill_rect(activity_rect, Style::new().fg(fg_primary).bg(bg_canvas));
        fb.draw_spans(
            activity_rect.x + 2,
            activity_rect.y,
            activity_rect.width.saturating_sub(4),
            &[
                (&shimmer, Style::new().fg(fg_primary).bg(bg_canvas).bold()),
                ("  ", Style::new().bg(bg_canvas)),
                (&clip_phase, Style::new().fg(fg_muted).bg(bg_canvas)),
            ],
        );
    }

    hit_map.composer = composer_rect;
    render_composer(
        store,
        fb,
        composer_rect,
        theme,
        view.focus == FocusPane::Composer,
        view.composer_cursor,
        &mut hit_map,
    );
    render_footer(store, fb, footer_rect, theme, view.show_tools, &mut hit_map);
    if store.active_approval().is_some() {
        render_approval_modal(store, fb, stage_rect, theme, &mut hit_map);
        hit_map.cursor_pos = None;
        hit_map.image_placements.clear();
    } else if view.palette_open {
        render_command_palette(
            store,
            fb,
            body_rect,
            theme,
            view.palette_index,
            &mut hit_map,
        );
        hit_map.cursor_pos = None;
        hit_map.image_placements.clear();
    }
    if let Some((hx, hy)) = view.hover_pos {
        apply_hover_highlight(fb, &hit_map, hx, hy, theme);
    }
    hit_map
}

fn apply_hover_highlight(
    fb: &mut FrameBuffer,
    hit_map: &UiHitMap,
    hx: u16,
    hy: u16,
    theme: HxTheme,
) {
    let mut target: Option<Rect> = None;
    let candidates_opt = [
        hit_map.modal_approve,
        hit_map.modal_session,
        hit_map.modal_deny,
        hit_map.btn_toggle_left_rail,
        hit_map.btn_toggle_right_rail,
        hit_map.btn_new_session,
        hit_map.btn_custody_shield,
        hit_map.btn_abort,
    ];
    for r in candidates_opt.into_iter().flatten() {
        if r.contains(hx, hy) {
            target = Some(r);
            break;
        }
    }
    if target.is_none() {
        let fixed = [
            hit_map.btn_send,
            hit_map.btn_reasoning,
            hit_map.btn_tools,
            hit_map.btn_theme,
            hit_map.btn_palette,
            hit_map.btn_quit,
        ];
        for r in fixed {
            if r.contains(hx, hy) {
                target = Some(r);
                break;
            }
        }
    }
    if target.is_none() {
        for &(_, r) in &hit_map.workbench_tabs {
            if r.contains(hx, hy) {
                target = Some(r);
                break;
            }
        }
    }
    if target.is_none() {
        for (_, r) in &hit_map.session_hits {
            if r.contains(hx, hy) {
                target = Some(*r);
                break;
            }
        }
    }
    if target.is_none() {
        for (_, r) in &hit_map.settings_toggle_hits {
            if r.contains(hx, hy) {
                target = Some(*r);
                break;
            }
        }
    }
    if target.is_none() {
        for (_, r) in &hit_map.realms_pin_hits {
            if r.contains(hx, hy) {
                target = Some(*r);
                break;
            }
        }
    }
    if target.is_none() {
        for (_, r) in &hit_map.workflow_launch_hits {
            if r.contains(hx, hy) {
                target = Some(*r);
                break;
            }
        }
    }
    if target.is_none() {
        for &(_, r) in &hit_map.palette_item_hits {
            if r.contains(hx, hy) {
                target = Some(r);
                break;
            }
        }
    }
    if target.is_none() {
        for &(_, r) in &hit_map.tool_group_hits {
            if r.contains(hx, hy) {
                target = Some(r);
                break;
            }
        }
    }
    if target.is_none() {
        for &(_, r) in &hit_map.think_card_hits {
            if r.contains(hx, hy) {
                target = Some(r);
                break;
            }
        }
    }
    if target.is_none() {
        for (_, r) in &hit_map.diagram_open_hits {
            if r.contains(hx, hy) {
                target = Some(*r);
                break;
            }
        }
    }
    if let Some(rect) = target {
        let hover_bg = tok_color(theme, HxToken::Primary);
        let hover_fg = tok_color(theme, HxToken::OnPrimary);
        for row in rect.y..rect.y.saturating_add(rect.height) {
            for col in rect.x..rect.x.saturating_add(rect.width) {
                if let Some(cell) = fb.cell_mut(col, row) {
                    cell.style = Style::new().fg(hover_fg).bg(hover_bg).bold();
                }
            }
        }
    }
}

/// Extracts a concise human-readable model name from cloud resource paths
/// (e.g. `accounts/fireworks/models/deepseek-v4p1-flash-1214` -> `deepseek-v4p1-flash-1214`)
/// in `O(L)` time and `O(1)` space.
#[must_use]
pub(crate) fn short_model_name(raw: &str) -> &str {
    let trimmed = raw.trim().trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((_, leaf)) if !leaf.is_empty() => leaf,
        _ => trimmed,
    }
}
