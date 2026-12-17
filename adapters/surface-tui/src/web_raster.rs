#![forbid(unsafe_code)]

//! Pure-Rust zero-dependency Desktop (`1280x880`) and Mobile PWA (`392x848`)
//! Web surface PNG rasterizers over [`UiWorkspaceStore`] and `hexcore-ui` `v0.2`
//! design tokens (`W15-H5b` `web_png_frames_audited >= 2`).
//!
//! Time complexity: `O(W * H)`. Space complexity: `O(W * H * 8 * 16 * 3)`.

use std::collections::BTreeSet;

use hexcore_ui::tokens::HxToken;
use hexcore_ui::{MobileTab, StageTab, UiWorkspaceStore};

use crate::chrome::render_composer;
use crate::layout::{ellipsize, tok_color};
use crate::panes::{
    render_fenwick_transcript, render_sessions_rail, render_workbench_drawer,
};
use crate::png_raster::{PngRasterConfig, rasterize_framebuffer_png};
use crate::render::{Constraint, FrameBuffer, Rect, Style, split_horizontal, split_vertical};

/// Rasterizes the `Desktop 1280x880` (`160x55` cell grid) Web workspace view to Truecolor PNG.
#[must_use]
pub fn render_web_desktop_png(store: &UiWorkspaceStore) -> Vec<u8> {
    let theme = store.prefs.resolved_theme;
    let mut fb = FrameBuffer::new(160, 55);
    let bg_canvas = tok_color(theme, HxToken::Canvas);
    let bg_surface = tok_color(theme, HxToken::Surface);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);
    let fg_ok = tok_color(theme, HxToken::Ok);
    let fg_border = tok_color(theme, HxToken::BorderStrong);

    let area = fb.area();
    fb.fill_rect(area, Style::new().fg(fg_text).bg(bg_canvas));
    let rows = split_vertical(
        area,
        &[
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Min(10),
            Constraint::Length(5),
            Constraint::Length(1),
        ],
    );

    // Top Web App Bar
    fb.fill_rect(rows[0], Style::new().fg(fg_text).bg(bg_surface));
    fb.draw_spans(
        0,
        0,
        160,
        &[
            (
                " HEXCORE WEB ",
                Style::new()
                    .fg(tok_color(theme, HxToken::OnPrimary))
                    .bg(tok_color(theme, HxToken::Primary))
                    .bold(),
            ),
            (
                "  Desktop 1280x880  │  ",
                Style::new().fg(fg_muted).bg(bg_surface),
            ),
            (
                store.cfg.connection_label.as_str(),
                Style::new().fg(fg_ok).bg(bg_surface).bold(),
            ),
            ("  │  ", Style::new().fg(fg_border).bg(bg_surface)),
            (
                store.operating_mode().badge(),
                Style::new().fg(fg_primary).bg(bg_surface).bold(),
            ),
            ("  │  ", Style::new().fg(fg_border).bg(bg_surface)),
            (
                store.cfg.model_label.as_str(),
                Style::new().fg(fg_text).bg(bg_surface),
            ),
        ],
    );
    let sub = format!(
        " Moiric Loom Web Cockpit · Zone 2: {}% (0 WarrantedFacts lost) · Cards: {} · WCAG 2.2 AA 44/44",
        store.daily.zone2_usage_pct,
        store.cards.len()
    );
    fb.draw_text(0, 1, 160, &sub, Style::new().fg(fg_muted).bg(bg_surface));

    // Stage Tab Strip (Conversation | Workflow | Evidence | Metrics)
    fb.fill_rect(rows[1], Style::new().fg(fg_text).bg(bg_canvas));
    let mut tx = 2u16;
    for tab in StageTab::ALL {
        let active = tab == store.stage_tab;
        let lbl = if active {
            format!(" [{}] ", tab.label())
        } else {
            format!("  {}  ", tab.label())
        };
        let st = if active {
            Style::new()
                .fg(fg_primary)
                .bg(tok_color(theme, HxToken::Soft))
                .bold()
        } else {
            Style::new().fg(fg_muted).bg(bg_canvas)
        };
        fb.draw_text(tx, rows[1].y, 24, &lbl, st);
        tx = tx.saturating_add(lbl.len() as u16 + 1);
    }

    // 3-Column Web Layout
    let cols = split_horizontal(
        rows[2],
        &[
            Constraint::Length(24),
            Constraint::Min(64),
            Constraint::Length(44),
        ],
    );
    let mut hit_map = crate::layout::UiHitMap::default();
    let empty_groups = BTreeSet::new();
    render_sessions_rail(store, &mut fb, cols[0], theme, false, &mut hit_map);
    render_fenwick_transcript(
        store,
        &mut fb,
        cols[1],
        theme,
        false,
        0,
        false,
        &empty_groups,
        &empty_groups,
        &mut hit_map,
    );
    render_workbench_drawer(store, &mut fb, cols[2], theme, false, &mut hit_map);
    render_composer(
        store,
        &mut fb,
        rows[3],
        theme,
        true,
        store.composer_input.len(),
        &mut hit_map,
    );

    fb.fill_rect(rows[4], Style::new().fg(fg_muted).bg(bg_surface));
    fb.draw_text(
        1,
        rows[4].y,
        158,
        "HexCore PWA · Local Sovereign Session · Realms Private Vault Air-Gapped",
        Style::new().fg(fg_muted).bg(bg_surface),
    );
    rasterize_framebuffer_png(&fb, &PngRasterConfig::for_theme(theme))
}

/// Rasterizes the `Mobile PWA 392x848` (`49x53` cell grid) Web view to Truecolor PNG.
#[must_use]
pub fn render_web_mobile_png(store: &UiWorkspaceStore) -> Vec<u8> {
    let theme = store.prefs.resolved_theme;
    let mut fb = FrameBuffer::new(49, 53);
    let bg_canvas = tok_color(theme, HxToken::Canvas);
    let bg_surface = tok_color(theme, HxToken::Surface);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);
    let fg_ok = tok_color(theme, HxToken::Ok);
    let fg_warn = tok_color(theme, HxToken::Warn);

    let area = fb.area();
    fb.fill_rect(area, Style::new().fg(fg_text).bg(bg_canvas));
    let rows = split_vertical(
        area,
        &[
            Constraint::Length(3),
            Constraint::Min(14),
            Constraint::Length(4),
            Constraint::Length(2),
        ],
    );

    // Compact 3-row Mobile Top Bar (Brand + E_ext + Zone2)
    fb.fill_rect(rows[0], Style::new().fg(fg_text).bg(bg_surface));
    fb.draw_spans(
        0,
        0,
        49,
        &[
            (
                " HEXCORE ",
                Style::new()
                    .fg(tok_color(theme, HxToken::OnPrimary))
                    .bg(tok_color(theme, HxToken::Primary))
                    .bold(),
            ),
            (" PWA · ", Style::new().fg(fg_muted).bg(bg_surface)),
            (
                store.operating_mode().badge(),
                Style::new().fg(fg_primary).bg(bg_surface).bold(),
            ),
        ],
    );
    let msub = format!(
        " Zone2 {}% · {} cards · {} pinned",
        store.daily.zone2_usage_pct,
        store.cards.len(),
        store.daily.pinned_warranted_facts.len()
    );
    fb.draw_text(0, 1, 49, &msub, Style::new().fg(fg_ok).bg(bg_surface));
    let pill = if let Some(ref esc) = store.daily.moe_escalation {
        format!(
            " E_ext L{} {}bps -> 1214 ({})",
            esc.layer, esc.score_bps, esc.band
        )
    } else {
        String::from(" Local g15-01 · $0 cloud spend")
    };
    fb.draw_text(
        0,
        2,
        49,
        &ellipsize(&pill, 48),
        Style::new().fg(fg_warn).bg(bg_surface).bold(),
    );

    // Mobile Transcript + Composer
    let mut hit_map = crate::layout::UiHitMap::default();
    let empty_groups = BTreeSet::new();
    render_fenwick_transcript(
        store,
        &mut fb,
        rows[1],
        theme,
        false,
        0,
        false,
        &empty_groups,
        &empty_groups,
        &mut hit_map,
    );
    render_composer(
        store,
        &mut fb,
        rows[2],
        theme,
        true,
        store.composer_input.len(),
        &mut hit_map,
    );

    // 4-Item Mobile Bottom Navigation (Chat | Runs | System | Settings)
    fb.fill_rect(rows[3], Style::new().fg(fg_text).bg(bg_surface));
    let tab_w = 49 / 4;
    for (idx, tab) in MobileTab::ALL.iter().enumerate() {
        let x = (idx as u16) * tab_w;
        let active = *tab == store.mobile_tab;
        let st = if active {
            Style::new()
                .fg(fg_primary)
                .bg(tok_color(theme, HxToken::Soft))
                .bold()
        } else {
            Style::new().fg(fg_text).bg(bg_surface)
        };
        let cell_rect = Rect::new(x, rows[3].y, tab_w, 2);
        fb.fill_rect(cell_rect, st);
        fb.draw_text(x + 2, rows[3].y, tab_w.saturating_sub(2), tab.label(), st);
    }

    rasterize_framebuffer_png(&fb, &PngRasterConfig::for_theme(theme))
}
