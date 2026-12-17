#![forbid(unsafe_code)]

//! Responsive 5-breakpoint TUI layout coordinator over [`UiWorkspaceStore`] and
//! `O(log N)` [`hexcore_ui::FenwickViewport`] using `hexcore-ui` `v0.2` design tokens.
//!
//! Time complexity: `O(log N + V_rows * W)`. Space complexity: `O(V_rows)`.

use std::collections::BTreeSet;

use hexcore_ui::tokens::{HxTheme, HxToken, token_rgb};
use hexcore_ui::{NavSection, OperatingMode, UiWorkspaceStore};

use crate::chrome::{
    render_approval_modal, render_autocomplete_popup, render_composer, render_footer,
};
use crate::panes::{
    render_activity_stage, render_conversations_stage, render_fenwick_transcript,
    render_help_stage, render_inspector_drawer, render_knowledge_stage, render_nav_rail,
    render_settings_stage, render_workflows_stage,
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

/// Interactive view state passed into [`render_workspace_frame_with_state`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TuiViewState {
    pub focus: FocusPane,
    pub composer_cursor: usize,
    pub scroll_from_bottom: usize,
    pub show_tools: bool,
    pub expanded_tool_groups: BTreeSet<usize>,
    pub toggled_think_cards: BTreeSet<usize>,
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
    fb.draw_box(rect, None, Style::new().fg(tok_color(theme, border_tok)).bg(bg));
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
        },
        fb,
    )
}

/// Renders `store` onto `fb` with explicit focus, composer cursor, and line-scroll state (`O(log N + W*H)`).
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
    fb.fill_rect(header_rect, Style::new().fg(fg_text).bg(bg_surface));
    let (status_label, status_fg) = match store.turn_status {
        hexcore_ports::surface::TurnStatus::Idle | hexcore_ports::surface::TurnStatus::Sealed => {
            ("IDLE", fg_ok)
        }
        hexcore_ports::surface::TurnStatus::Active => ("ACTIVE", fg_primary),
        hexcore_ports::surface::TurnStatus::Parked => ("PARKED", fg_warn),
        hexcore_ports::surface::TurnStatus::Interrupted => ("INTERRUPTED", fg_crit),
    };
    let spinner = if matches!(
        store.turn_status,
        hexcore_ports::surface::TurnStatus::Active
    ) {
        SPINNER_FRAMES[(store.tick_count as usize) % SPINNER_FRAMES.len()]
    } else {
        "•"
    };
    let model_lbl = if header_rect.width < 90 {
        ellipsize(&store.cfg.model_label, 14)
    } else {
        store.cfg.model_label.clone()
    };
    fb.draw_spans(
        header_rect.x,
        header_rect.y,
        header_rect.width,
        &[
            (
                " HEXCORE ",
                Style::new()
                    .fg(tok_color(theme, HxToken::OnPrimary))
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
            ("/", Style::new().fg(fg_muted).bg(bg_surface)),
            (&model_lbl, Style::new().fg(fg_info).bg(bg_surface)),
        ],
    );

    let sub_text = if let Some(ref esc) = store.daily.moe_escalation {
        if header_rect.width < 92 {
            format!(
                " E_ext L{} {}bps -> 1214 │ Zone2 {}% │ {} cards",
                esc.layer,
                esc.score_bps,
                store.daily.zone2_usage_pct,
                store.cards.len()
            )
        } else {
            format!(
                " E_ext L{} {}bps [{}] -> {} │ Zone 2: {}% │ Cards: {}",
                esc.layer,
                esc.score_bps,
                esc.posture,
                esc.recommended_model,
                store.daily.zone2_usage_pct,
                store.cards.len()
            )
        }
    } else {
        format!(
            " Session: {} │ Zone 2: {}% │ Cards: {} │ Realms: {}",
            store.daily.active_session_name,
            store.daily.zone2_usage_pct,
            store.cards.len(),
            store.daily.realms_records.len()
        )
    };
    let sub_clipped = ellipsize(&sub_text, usize::from(header_rect.width.saturating_sub(1)));
    let sub_fg = if store.daily.moe_escalation.is_some() {
        fg_warn
    } else {
        fg_muted
    };
    fb.draw_text(
        header_rect.x,
        header_rect.y + 1,
        header_rect.width,
        &sub_clipped,
        Style::new().fg(sub_fg).bg(bg_surface),
    );

    // 2. Mode-Adaptive Responsive Body Breakpoints (68..165+ cols)
    let (nav_opt, stage_rect, insp_opt) = match store.operating_mode() {
        OperatingMode::Chat => {
            if body_rect.width >= 140 {
                let cols = split_horizontal(
                    body_rect,
                    &[Constraint::Length(20), Constraint::Min(60)],
                );
                (Some(cols[0]), cols[1], None)
            } else {
                (None, body_rect, None)
            }
        }
        OperatingMode::Research => {
            if body_rect.width >= 165 {
                let cols = split_horizontal(
                    body_rect,
                    &[
                        Constraint::Length(20),
                        Constraint::Min(60),
                        Constraint::Length(36),
                    ],
                );
                (Some(cols[0]), cols[1], Some(cols[2]))
            } else if body_rect.width >= 96 {
                let cols = split_horizontal(
                    body_rect,
                    &[Constraint::Length(20), Constraint::Min(60)],
                );
                (Some(cols[0]), cols[1], None)
            } else {
                (None, body_rect, None)
            }
        }
        OperatingMode::Engineer => {
            if body_rect.width >= 140 {
                let cols = split_horizontal(
                    body_rect,
                    &[
                        Constraint::Length(20),
                        Constraint::Min(60),
                        Constraint::Length(38),
                    ],
                );
                (Some(cols[0]), cols[1], Some(cols[2]))
            } else if body_rect.width >= 96 {
                let cols = split_horizontal(
                    body_rect,
                    &[Constraint::Percentage(62), Constraint::Min(36)],
                );
                (None, cols[0], Some(cols[1]))
            } else {
                (None, body_rect, None)
            }
        }
    };

    let ac_candidates = store.active_autocomplete_candidates();
    let ac_open = store.active_approval().is_none()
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
        render_nav_rail(
            store,
            fb,
            nav_rect,
            theme,
            view.focus == FocusPane::NavRail,
            &mut hit_map,
        );
    }
    hit_map.transcript = main_stage_rect;
    let stage_focused = view.focus == FocusPane::Transcript;
    match store.nav_section {
        NavSection::Overview => {
            render_fenwick_transcript(
                store,
                fb,
                main_stage_rect,
                theme,
                stage_focused,
                view.scroll_from_bottom,
                view.show_tools,
                &view.expanded_tool_groups,
                &view.toggled_think_cards,
                &mut hit_map,
            );
        }
        NavSection::Conversations => {
            render_conversations_stage(store, fb, main_stage_rect, theme, stage_focused);
        }
        NavSection::Workflows => {
            render_workflows_stage(store, fb, main_stage_rect, theme, stage_focused);
        }
        NavSection::Activity => {
            render_activity_stage(store, fb, main_stage_rect, theme, stage_focused);
        }
        NavSection::Knowledge => {
            render_knowledge_stage(store, fb, main_stage_rect, theme);
        }
        NavSection::Settings => {
            render_settings_stage(store, fb, main_stage_rect, theme, stage_focused);
        }
        NavSection::Help => {
            render_help_stage(store, fb, main_stage_rect, theme, stage_focused);
        }
    }
    if let Some(ac_rect) = ac_rect_opt {
        render_autocomplete_popup(store, fb, ac_rect, theme);
    }
    if let Some(insp_rect) = insp_opt {
        hit_map.inspector = Some(insp_rect);
        render_inspector_drawer(store, fb, insp_rect, theme);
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
    render_footer(
        store,
        fb,
        footer_rect,
        theme,
        view.show_tools,
        &mut hit_map,
    );
    render_approval_modal(store, fb, stage_rect, theme, &mut hit_map);
    if store.active_approval().is_some() {
        hit_map.cursor_pos = None;
    }
    hit_map
}
