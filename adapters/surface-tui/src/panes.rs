#![forbid(unsafe_code)]

//! Sub-pane renderers for [`crate::layout`]: Left Nav Rail, `O(log N)`
//! `FenwickViewport` transcript (with clean word wrapping), `Realms` Knowledge
//! stage (with row dividers), and Telemetry & Custody Inspector drawer.
//!
//! Time complexity: `O(log N + V_rows * W)`. Space complexity: `O(V_rows)`.

use hexcore_ui::tokens::{HxTheme, HxToken};
use hexcore_ui::{NavSection, TimelineCard, UiWorkspaceStore};

use crate::layout::{draw_titled_box, ellipsize, tok_color, wrap_text_lines};
use crate::render::{Color, FrameBuffer, Rect, Style};

fn draw_divider(fb: &mut FrameBuffer, inner: Rect, row: u16, border: Color, bg: Color) {
    let w = inner.width.saturating_sub(2);
    fb.draw_text(
        inner.x + 1,
        row,
        w,
        &"─".repeat(usize::from(w)),
        Style::new().fg(border).bg(bg),
    );
}

pub(crate) fn render_nav_rail(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
) {
    let bg = tok_color(theme, HxToken::Surface);
    let soft = tok_color(theme, HxToken::Soft);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);

    fb.fill_rect(rect, Style::new().fg(fg).bg(bg));
    draw_titled_box(fb, rect, " Moiric Loom ", theme, bg);
    let inner = rect.inner(1);
    for (i, sec) in NavSection::ALL.iter().enumerate() {
        let row = inner.y.saturating_add(i as u16);
        if row >= inner.y + inner.height {
            break;
        }
        let active = *sec == store.nav_section;
        let row_bg = if active { soft } else { bg };
        fb.fill_rect(
            Rect::new(inner.x, row, inner.width, 1),
            Style::new().fg(fg).bg(row_bg),
        );
        let marker = if active { " ▸ " } else { "   " };
        let st = if active {
            Style::new().fg(primary).bg(row_bg).bold()
        } else {
            Style::new().fg(muted).bg(row_bg)
        };
        fb.draw_spans(
            inner.x,
            row,
            inner.width,
            &[(marker, st), (sec.label(), st)],
        );
    }
}

pub(crate) fn render_fenwick_transcript(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);
    let info = tok_color(theme, HxToken::Info);

    let title = format!(
        " Transcript · {} cards · Fenwick O(log N) ",
        store.cards.len()
    );
    draw_titled_box(fb, rect, &title, theme, bg);
    let inner = rect.inner(1);
    if inner.width < 12 || inner.height == 0 {
        return;
    }

    let total_h = store.fenwick.total_height();
    let card_cnt = (store.cards.len().max(1) as u32).max(1);
    let avg_card_h = (total_h / card_cnt).max(48);
    let span = u32::from(inner.height).saturating_mul(avg_card_h);
    let max_scroll = total_h.saturating_sub(span);
    let scroll_top = if store.auto_scroll {
        max_scroll
    } else {
        store.scroll_offset.min(max_scroll)
    };
    let vis = store.fenwick.visible_range(scroll_top, span, 2);

    let body_w = usize::from(inner.width.saturating_sub(9));
    let mut rendered_rows: Vec<(Option<(&'static str, Color)>, String)> = Vec::new();
    for idx in vis.start_idx..vis.end_idx {
        let Some(card) = store.cards.get(idx) else {
            continue;
        };
        let (badge, badge_fg, body): (&str, Color, &str) = match card {
            TimelineCard::Message { is_user, body, .. } => {
                if *is_user {
                    ("YOU", primary, body.as_str())
                } else {
                    ("HEX", ok, body.as_str())
                }
            }
            TimelineCard::WorkflowExecution { title, .. } => ("FLW", info, title.as_str()),
            TimelineCard::Evidence { summary, .. } => ("EVD", info, summary.as_str()),
            TimelineCard::SystemNotice { text, .. } => ("SYS", muted, text.as_str()),
            TimelineCard::ApprovalRequired { question, .. } => {
                ("GTE", tok_color(theme, HxToken::Warn), question.as_str())
            }
        };
        let wrapped = wrap_text_lines(body, body_w, 2);
        for (li, line) in wrapped.into_iter().enumerate() {
            rendered_rows.push((
                if li == 0 {
                    Some((badge, badge_fg))
                } else {
                    None
                },
                line,
            ));
        }
    }

    let max_rows = usize::from(inner.height);
    let start_row = if store.auto_scroll {
        rendered_rows.len().saturating_sub(max_rows)
    } else {
        0
    };
    for (i, (badge_opt, line)) in rendered_rows
        .iter()
        .skip(start_row)
        .take(max_rows)
        .enumerate()
    {
        let row = inner.y + i as u16;
        if let Some((badge, badge_fg)) = badge_opt {
            fb.draw_spans(
                inner.x + 1,
                row,
                inner.width.saturating_sub(2),
                &[
                    ("[", Style::new().fg(border).bg(bg)),
                    (badge, Style::new().fg(*badge_fg).bg(bg).bold()),
                    ("] ", Style::new().fg(border).bg(bg)),
                    (line.as_str(), Style::new().fg(fg).bg(bg)),
                ],
            );
        } else {
            fb.draw_text(
                inner.x + 7,
                row,
                inner.width.saturating_sub(8),
                line,
                Style::new().fg(fg).bg(bg),
            );
        }
    }
}

pub(crate) fn render_knowledge_stage(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);

    draw_titled_box(
        fb,
        rect,
        " Realms Knowledge Canon (/realms search|show|claim) ",
        theme,
        bg,
    );
    let inner = rect.inner(1);
    let mut row = inner.y;
    let max_row = inner.y + inner.height.saturating_sub(1);
    let records = store.daily.search_realms(&store.daily.realms_query);
    let count = records.len();
    for (idx, rec) in records.into_iter().enumerate() {
        if row + 2 >= max_row {
            break;
        }
        let vis_fg = if rec.visibility == "PUBLIC" { ok } else { warn };
        let title_clipped = ellipsize(&rec.title, usize::from(inner.width.saturating_sub(24)));
        fb.draw_spans(
            inner.x + 1,
            row,
            inner.width.saturating_sub(2),
            &[
                ("[", Style::new().fg(border).bg(bg)),
                (
                    rec.visibility.as_str(),
                    Style::new().fg(vis_fg).bg(bg).bold(),
                ),
                ("] ", Style::new().fg(border).bg(bg)),
                (rec.id.as_str(), Style::new().fg(primary).bg(bg).bold()),
                (" · ", Style::new().fg(muted).bg(bg)),
                (&title_clipped, Style::new().fg(fg).bg(bg).bold()),
            ],
        );
        row += 1;
        for line in wrap_text_lines(&rec.summary, usize::from(inner.width.saturating_sub(4)), 2) {
            if row >= max_row {
                break;
            }
            fb.draw_text(
                inner.x + 3,
                row,
                inner.width.saturating_sub(4),
                &line,
                Style::new().fg(muted).bg(bg),
            );
            row += 1;
        }
        if idx + 1 < count && row < max_row {
            draw_divider(fb, inner, row, border, bg);
            row += 1;
        }
    }
    let summary = format!(
        " Showing {count}/{} Realms records · Private Vault air-gapped · /realms search|show|claim ",
        store.daily.realms_records.len()
    );
    let foot_row = (row + 1).min(max_row);
    fb.draw_text(
        inner.x + 1,
        foot_row,
        inner.width.saturating_sub(2),
        &ellipsize(&summary, usize::from(inner.width.saturating_sub(2))),
        Style::new().fg(fg).bg(bg),
    );
}

pub(crate) fn render_inspector_drawer(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
) {
    let bg = tok_color(theme, HxToken::Surface);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);

    fb.fill_rect(rect, Style::new().fg(fg).bg(bg));
    draw_titled_box(fb, rect, " Telemetry & Custody ", theme, bg);
    let inner = rect.inner(1);
    let mut row = inner.y;
    let max_row = inner.y + inner.height;
    let val_w = usize::from(inner.width.saturating_sub(13));
    let mut kv = |label: &str, val: &str, val_fg: Color| {
        if row < max_row {
            let clipped = ellipsize(val, val_w);
            fb.draw_spans(
                inner.x + 1,
                row,
                inner.width.saturating_sub(2),
                &[
                    (label, Style::new().fg(muted).bg(bg)),
                    (&clipped, Style::new().fg(val_fg).bg(bg).bold()),
                ],
            );
            row += 1;
        }
    };
    kv("Posture:   ", store.cfg.posture_label.as_str(), primary);
    kv("Mode:      ", store.operating_mode().as_str(), ok);
    kv("VRAM:      ", store.cfg.vram_label.as_str(), ok);
    let z2 = format!("{}% (auto 80->45%)", store.daily.zone2_usage_pct);
    kv(
        "Zone 2:    ",
        &z2,
        if store.daily.zone2_usage_pct >= 80 {
            warn
        } else {
            fg
        },
    );
    let wf = format!(
        "{} WarrantedFacts",
        store.daily.pinned_warranted_facts.len()
    );
    kv("Pinned:    ", &wf, ok);
    if let Some(ref esc) = store.daily.moe_escalation {
        kv("MoE E_ext: ", esc.band.as_str(), warn);
        let sc = format!("L{} ({} bps)", esc.layer, esc.score_bps);
        kv("Router:    ", &sc, warn);
        kv("Target:    ", esc.recommended_model.as_str(), primary);
    } else {
        kv("MoE E_ext: ", "local g15-01", ok);
    }
    drop(kv);

    if row + 2 < max_row && !store.daily.pinned_warranted_facts.is_empty() {
        draw_divider(fb, inner, row, border, bg);
        row += 1;
        fb.draw_text(
            inner.x + 1,
            row,
            inner.width.saturating_sub(2),
            "Pinned WarrantedFacts",
            Style::new().fg(primary).bg(bg).bold(),
        );
        row += 1;
        for fact in &store.daily.pinned_warranted_facts {
            for (fi, wline) in wrap_text_lines(fact, usize::from(inner.width.saturating_sub(4)), 2)
                .into_iter()
                .enumerate()
            {
                if row >= max_row {
                    break;
                }
                let prefix = if fi == 0 { "• " } else { "  " };
                let line = format!("{prefix}{wline}");
                fb.draw_text(
                    inner.x + 1,
                    row,
                    inner.width.saturating_sub(2),
                    &line,
                    Style::new().fg(fg).bg(bg),
                );
                row += 1;
            }
        }
    }
}
