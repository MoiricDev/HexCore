#![forbid(unsafe_code)]

//! Responsive 5-breakpoint TUI layout coordinator over [`UiWorkspaceStore`] and
//! `O(log N)` [`hexcore_ui::FenwickViewport`] using `hexcore-ui` `v0.2` design tokens.
//!
//! Time complexity: `O(log N + V_rows * W)`. Space complexity: `O(V_rows)`.

use hexcore_ui::tokens::{HxTheme, HxToken, token_rgb};
use hexcore_ui::{NavSection, UiWorkspaceStore};

use crate::chrome::{
    render_approval_modal, render_autocomplete_popup, render_composer, render_footer,
};
use crate::panes::{
    render_fenwick_transcript, render_inspector_drawer, render_knowledge_stage, render_nav_rail,
};
use crate::render::{
    Color, Constraint, FrameBuffer, Rect, Style, split_horizontal, split_vertical,
};

/// Clickable UI hit-target rectangles recorded during frame layout (`O(1)` lookup).
#[derive(Debug, Default, Clone, Copy)]
pub struct UiHitMap {
    pub transcript: Rect,
    pub btn_send: Rect,
    pub btn_abort: Option<Rect>,
    pub btn_reasoning: Rect,
    pub btn_quit: Rect,
    pub modal_approve: Option<Rect>,
    pub modal_session: Option<Rect>,
    pub modal_deny: Option<Rect>,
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
    fb.draw_box(
        rect,
        None,
        Style::new()
            .fg(tok_color(theme, HxToken::BorderStrong))
            .bg(bg),
    );
    let avail = rect.width.saturating_sub(4) as usize;
    if avail > 2 {
        let clipped = ellipsize(title, avail);
        fb.draw_text(
            rect.x + 2,
            rect.y,
            rect.width.saturating_sub(3),
            &clipped,
            Style::new()
                .fg(tok_color(theme, HxToken::Text))
                .bg(bg)
                .bold(),
        );
    }
}

/// Renders `store` onto `fb` using `FenwickViewport` visible-range queries (`O(log N + W*H)`).
pub fn render_workspace_frame(store: &UiWorkspaceStore, fb: &mut FrameBuffer) -> UiHitMap {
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
    let rows = split_vertical(
        area,
        &[
            Constraint::Length(2),
            Constraint::Min(4),
            Constraint::Length(composer_h),
            Constraint::Length(1),
        ],
    );
    let (header_rect, body_rect, composer_rect, footer_rect) = (rows[0], rows[1], rows[2], rows[3]);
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

    // 2. Responsive Body Breakpoints (68..160 cols)
    let (nav_opt, stage_rect, insp_opt) = if body_rect.width >= 150 {
        let cols = split_horizontal(
            body_rect,
            &[
                Constraint::Length(22),
                Constraint::Min(60),
                Constraint::Length(44),
            ],
        );
        (Some(cols[0]), cols[1], Some(cols[2]))
    } else if body_rect.width >= 96 {
        let cols = split_horizontal(
            body_rect,
            &[Constraint::Percentage(62), Constraint::Min(38)],
        );
        (None, cols[0], Some(cols[1]))
    } else {
        (None, body_rect, None)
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
        render_nav_rail(store, fb, nav_rect, theme);
    }
    hit_map.transcript = main_stage_rect;
    if store.nav_section == NavSection::Knowledge {
        render_knowledge_stage(store, fb, main_stage_rect, theme);
    } else {
        render_fenwick_transcript(store, fb, main_stage_rect, theme);
    }
    if let Some(ac_rect) = ac_rect_opt {
        render_autocomplete_popup(store, fb, ac_rect, theme);
    }
    if let Some(insp_rect) = insp_opt {
        render_inspector_drawer(store, fb, insp_rect, theme);
    }

    render_composer(store, fb, composer_rect, theme);
    render_footer(store, fb, footer_rect, theme, &mut hit_map);
    render_approval_modal(store, fb, stage_rect, theme, &mut hit_map);
    hit_map
}
