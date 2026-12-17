#![forbid(unsafe_code)]

//! Sub-pane renderers for [`crate::layout`]: Left Nav Rail, `O(log N)`
//! `FenwickViewport` transcript (with clean word wrapping), `Realms` Knowledge
//! stage (with row dividers), and Telemetry & Custody Inspector drawer.
//!
//! Time complexity: `O(log N + V_rows * W)`. Space complexity: `O(V_rows)`.

use std::collections::BTreeSet;

use hexcore_ui::tokens::{HxTheme, HxToken};
use hexcore_ui::{NavSection, TimelineCard, UiWorkspaceStore};

use crate::cards::append_card_rows;
use crate::layout::{
    UiHitMap, draw_titled_box, draw_titled_box_focused, ellipsize, tok_color, wrap_text_lines,
};
use crate::markdown::StyledRow;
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
    focused: bool,
    hit_map: &mut UiHitMap,
) {
    let bg = tok_color(theme, HxToken::Surface);
    let soft = tok_color(theme, HxToken::Soft);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);

    fb.fill_rect(rect, Style::new().fg(fg).bg(bg));
    draw_titled_box_focused(fb, rect, " Moiric Loom ", theme, bg, focused);
    let inner = rect.inner(1);
    for (i, sec) in NavSection::ALL.iter().enumerate() {
        let row = inner.y.saturating_add(i as u16);
        if row >= inner.y + inner.height {
            break;
        }
        let row_rect = Rect::new(inner.x, row, inner.width, 1);
        hit_map.nav_items[i] = (*sec, row_rect);
        let active = *sec == store.nav_section;
        let row_bg = if active { soft } else { bg };
        fb.fill_rect(row_rect, Style::new().fg(fg).bg(row_bg));
        let marker = if active { "▸ " } else { "  " };
        let num = format!("{} ", i + 1);
        let st = if active {
            Style::new().fg(primary).bg(row_bg).bold()
        } else {
            Style::new().fg(muted).bg(row_bg)
        };
        let num_st = Style::new().fg(if active { primary } else { fg }).bg(row_bg);
        fb.draw_spans(
            inner.x,
            row,
            inner.width,
            &[(marker, st), (&num, num_st), (sec.label(), st)],
        );
    }
    if inner.height > 9 {
        let hint_row = inner.y + inner.height - 1;
        fb.draw_text(
            inner.x + 1,
            hint_row,
            inner.width.saturating_sub(2),
            "Click or Alt+1..7",
            Style::new().fg(muted).bg(bg),
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_fenwick_transcript(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    focused: bool,
    scroll_from_bottom: usize,
    show_tools: bool,
    expanded_tool_groups: &BTreeSet<usize>,
    toggled_think_cards: &BTreeSet<usize>,
    hit_map: &mut UiHitMap,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let border = tok_color(theme, HxToken::Border);
    let primary = tok_color(theme, HxToken::PrimaryText);

    let scroll_tag = if store.auto_scroll || scroll_from_bottom == 0 {
        String::from("LIVE")
    } else {
        format!("↑{scroll_from_bottom} lines · End:Live")
    };
    let title = format!(" Transcript · {} cards · {scroll_tag} ", store.cards.len());
    draw_titled_box_focused(fb, rect, &title, theme, bg, focused);
    let inner = rect.inner(1);
    if inner.width < 12 || inner.height == 0 {
        return;
    }

    let pad = if inner.width >= 24 { 2u16 } else { 1u16 };
    let body_w = usize::from(inner.width.saturating_sub(pad.saturating_mul(2) + 6)).max(12);
    let max_rows = usize::from(inner.height);
    let effective_scroll = if store.auto_scroll {
        0
    } else {
        scroll_from_bottom
    };
    let needed_rows = max_rows.saturating_add(effective_scroll).saturating_add(8);

    // Collect only enough tail cards to cover `max_rows + effective_scroll` (`O(V_rows)`).
    // Group contiguous ToolCall runs into clickable collapsible groups (collapsed by default).
    let mut chunks: Vec<Vec<StyledRow>> = Vec::new();
    let mut collected = 0usize;
    let cards_len = store.cards.len();
    let mut idx = cards_len;
    while idx > 0 && collected < needed_rows {
        idx -= 1;
        let card = &store.cards[idx];
        if matches!(card, TimelineCard::ToolCall { .. }) {
            let group_end = idx + 1;
            let mut group_start = idx;
            while group_start > 0
                && matches!(
                    store.cards[group_start - 1],
                    TimelineCard::ToolCall { .. }
                )
            {
                group_start -= 1;
            }
            let is_expanded = show_tools || expanded_tool_groups.contains(&group_start);
            let mut group_rows = render_tool_group_header(
                store.cards.range(group_start..group_end),
                group_start,
                is_expanded,
                body_w,
                theme,
            );
            if is_expanded {
                for g in group_start..group_end {
                    append_card_rows(store, &store.cards[g], g, false, body_w, theme, &mut group_rows);
                }
            }
            collected += group_rows.len();
            chunks.push(group_rows);
            idx = group_start;
            continue;
        }
        let think_expanded = store.show_reasoning ^ toggled_think_cards.contains(&idx);
        let mut card_rows = Vec::new();
        append_card_rows(store, card, idx, think_expanded, body_w, theme, &mut card_rows);
        collected += card_rows.len();
        chunks.push(card_rows);
    }
    let mut rendered_rows: Vec<StyledRow> = Vec::with_capacity(collected);
    for chunk in chunks.into_iter().rev() {
        rendered_rows.extend(chunk);
    }
    while rendered_rows
        .last()
        .is_some_and(|r| r.badge.is_none() && r.spans.is_empty())
    {
        rendered_rows.pop();
    }

    let max_scroll = rendered_rows.len().saturating_sub(max_rows);
    let clamped_scroll = effective_scroll.min(max_scroll);
    let start_row = max_scroll.saturating_sub(clamped_scroll);

    for (i, srow) in rendered_rows
        .iter()
        .skip(start_row)
        .take(max_rows)
        .enumerate()
    {
        let row = inner.y + i as u16;
        if let Some(group_start) = srow.tool_group_start {
            hit_map
                .tool_group_hits
                .push((group_start, Rect::new(inner.x, row, inner.width, 1)));
        }
        if let Some(card_idx) = srow.think_card_idx {
            hit_map
                .think_card_hits
                .push((card_idx, Rect::new(inner.x, row, inner.width, 1)));
        }
        if srow.badge.is_none() && srow.spans.is_empty() {
            continue;
        }
        if let Some((badge, badge_fg)) = srow.badge {
            let mut spans: Vec<(&str, Style)> = vec![
                ("[", Style::new().fg(border).bg(bg)),
                (badge, Style::new().fg(badge_fg).bg(bg).bold()),
                ("] ", Style::new().fg(border).bg(bg)),
            ];
            for (txt, st) in &srow.spans {
                spans.push((txt.as_str(), *st));
            }
            fb.draw_spans(
                inner.x + pad,
                row,
                inner.width.saturating_sub(pad.saturating_mul(2)),
                &spans,
            );
        } else {
            let spans: Vec<(&str, Style)> =
                srow.spans.iter().map(|(t, s)| (t.as_str(), *s)).collect();
            fb.draw_spans(
                inner.x + pad + 6,
                row,
                inner.width.saturating_sub(pad.saturating_mul(2) + 6),
                &spans,
            );
        }
    }

    // Thin 1-column vertical scroll thumb on the right edge when scrollable.
    if rendered_rows.len() > max_rows && inner.width >= 16 && inner.height >= 3 {
        let track_x = inner.x + inner.width - 1;
        let thumb_h = ((max_rows * max_rows) / rendered_rows.len()).clamp(1, max_rows);
        let thumb_top = (start_row * (max_rows - thumb_h))
            .checked_div(max_scroll)
            .unwrap_or(0);
        for r in 0..max_rows {
            let ch = if r >= thumb_top && r < thumb_top + thumb_h {
                '┃'
            } else {
                '│'
            };
            let st = if r >= thumb_top && r < thumb_top + thumb_h {
                Style::new().fg(primary).bg(bg)
            } else {
                Style::new().fg(border).bg(bg)
            };
            fb.set_cell(track_x, inner.y + r as u16, ch, st);
        }
    }
}

fn render_tool_group_header<'a>(
    group: impl IntoIterator<Item = &'a TimelineCard>,
    group_start: usize,
    expanded: bool,
    body_w: usize,
    theme: HxTheme,
) -> Vec<StyledRow> {
    let bg = tok_color(theme, HxToken::Canvas);
    let muted = tok_color(theme, HxToken::Muted);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);
    let crit = tok_color(theme, HxToken::Crit);
    let info = tok_color(theme, HxToken::Info);
    let primary = tok_color(theme, HxToken::PrimaryText);

    let mut total = 0usize;
    let mut ok_cnt = 0usize;
    let mut err_cnt = 0usize;
    let mut running_cnt = 0usize;
    let mut total_ms = 0u64;
    let mut names: Vec<&str> = Vec::new();
    let mut single_info: Option<(&str, Option<i32>, Option<u64>)> = None;

    for card in group {
        if let TimelineCard::ToolCall {
            tool_name,
            running,
            exit_code,
            duration_ms,
            ..
        } = card
        {
            total += 1;
            if *running {
                running_cnt += 1;
            } else if *exit_code == Some(0) || exit_code.is_none() {
                ok_cnt += 1;
            } else {
                err_cnt += 1;
            }
            total_ms = total_ms.saturating_add(duration_ms.unwrap_or(0));
            if !names.contains(&tool_name.as_str()) && names.len() < 3 {
                names.push(tool_name.as_str());
            }
            single_info = Some((tool_name.as_str(), *exit_code, *duration_ms));
        }
    }

    let arrow = if expanded { "▾" } else { "▸" };
    let hint = if expanded {
        "click to collapse"
    } else {
        "click or Ctrl+O"
    };

    let pill = if total == 1
        && let Some((name, code, ms)) = single_info
    {
        let st = if running_cnt > 0 {
            String::from("RUNNING")
        } else if let Some(c) = code {
            if c == 0 {
                format!("OK exit:{c}")
            } else {
                format!("ERR exit:{c}")
            }
        } else {
            String::from("OK")
        };
        let dur = ms.map_or(String::new(), |d| format!(" {d}ms"));
        format!("{arrow} 1 tool · {name} [{st}]{dur} · {hint}")
    } else {
        let dur_txt = if total_ms >= 1000 {
            format!("{:.1}s", total_ms as f64 / 1000.0)
        } else {
            format!("{total_ms}ms")
        };
        let status_part = if running_cnt > 0 {
            format!("{running_cnt} running · {ok_cnt} ok")
        } else if err_cnt > 0 {
            format!("{ok_cnt} ok · {err_cnt} err · {dur_txt}")
        } else {
            format!("{ok_cnt} ok · {dur_txt}")
        };
        let sample = names.join(", ");
        format!("{arrow} {total} tools ({status_part}) · {sample} · {hint}")
    };

    let pill_fg = if running_cnt > 0 {
        warn
    } else if err_cnt > 0 {
        crit
    } else if expanded || total == 1 {
        primary
    } else if ok_cnt > 0 {
        muted
    } else {
        ok
    };

    let mut header_row = StyledRow {
        badge: Some(("TOL", info)),
        spans: vec![(ellipsize(&pill, body_w), Style::new().fg(pill_fg).bg(bg))],
        tool_group_start: Some(group_start),
        think_card_idx: None,
    };
    if expanded {
        for (_, st) in &mut header_row.spans {
            *st = st.bold();
        }
        vec![header_row]
    } else {
        vec![header_row, StyledRow::blank()]
    }
}

pub(crate) fn render_conversations_stage(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    focused: bool,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let ok = tok_color(theme, HxToken::Ok);
    draw_titled_box_focused(fb, rect, " Conversations · Active Session ", theme, bg, focused);
    let inner = rect.inner(1);
    let mut row = inner.y;
    let max_row = inner.y + inner.height;
    let w = inner.width.saturating_sub(2);
    let user_turns = store
        .cards
        .iter()
        .filter(|c| matches!(c, TimelineCard::Message { is_user: true, .. }))
        .count();
    let lines = [
        (format!("Session: {}", store.daily.active_session_name), primary, true),
        (format!("Mode: {} · Posture: {}", store.operating_mode().as_str(), store.cfg.posture_label), ok, false),
        (format!("Turns: {user_turns} · Cards: {} · Zone 2: {}%", store.cards.len(), store.daily.zone2_usage_pct), fg, false),
        (String::from("Use `/session new <name>` or `/mode chat|research|engineer` in Composer."), muted, false),
    ];
    for (txt, color, bold) in lines {
        if row >= max_row {
            break;
        }
        let st = if bold {
            Style::new().fg(color).bg(bg).bold()
        } else {
            Style::new().fg(color).bg(bg)
        };
        fb.draw_text(inner.x + 1, row, w, &ellipsize(&txt, usize::from(w)), st);
        row += 2;
    }
}

pub(crate) fn render_workflows_stage(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    focused: bool,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let ok = tok_color(theme, HxToken::Ok);
    let crit = tok_color(theme, HxToken::Crit);
    draw_titled_box_focused(fb, rect, " Workflows & Tool Receipts ", theme, bg, focused);
    let inner = rect.inner(1);
    let mut row = inner.y;
    let max_row = inner.y + inner.height;
    let w = inner.width.saturating_sub(2);
    let mut found = false;
    for card in &store.cards {
        if row >= max_row {
            break;
        }
        match card {
            TimelineCard::WorkflowExecution { title, pct, status_line, .. } => {
                found = true;
                let txt = format!("[FLW {pct}%] {title} · {status_line}");
                fb.draw_text(inner.x + 1, row, w, &ellipsize(&txt, usize::from(w)), Style::new().fg(primary).bg(bg).bold());
                row += 1;
            }
            TimelineCard::ToolCall { tool_name, exit_code, duration_ms, stdout_sha256, .. } => {
                found = true;
                let code = exit_code.unwrap_or(0);
                let st_fg = if code == 0 { ok } else { crit };
                let dur = duration_ms.map_or(String::new(), |ms| format!("{ms}ms"));
                let sha = stdout_sha256.as_deref().map_or("", |s| &s[..s.len().min(8)]);
                let txt = format!("[exit:{code}] {tool_name} · {dur} {sha}");
                fb.draw_text(inner.x + 1, row, w, &ellipsize(&txt, usize::from(w)), Style::new().fg(st_fg).bg(bg));
                row += 1;
            }
            _ => {}
        }
    }
    if !found && row < max_row {
        fb.draw_text(
            inner.x + 1,
            row,
            w,
            "No workflows or tool calls yet. Try `/improve <plane>` or ask a workspace question.",
            Style::new().fg(muted).bg(bg),
        );
    }
}

pub(crate) fn render_activity_stage(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    focused: bool,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    draw_titled_box_focused(fb, rect, " Activity · Recent Events ", theme, bg, focused);
    let inner = rect.inner(1);
    let max_row = inner.y + inner.height;
    let w = inner.width.saturating_sub(2);
    if store.recent_events.is_empty() {
        fb.draw_text(inner.x + 1, inner.y, w, "No recent events recorded.", Style::new().fg(muted).bg(bg));
        return;
    }
    for (row, ev) in (inner.y..max_row).zip(store.recent_events.iter().rev()) {
        let line = format!("{} {} ({})", ev.tone.terminal_marker(), ev.text, ev.age_label);
        fb.draw_text(inner.x + 1, row, w, &ellipsize(&line, usize::from(w)), Style::new().fg(fg).bg(bg));
    }
}

pub(crate) fn render_settings_stage(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    focused: bool,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let ok = tok_color(theme, HxToken::Ok);
    draw_titled_box_focused(fb, rect, " Settings & Legibility ", theme, bg, focused);
    let inner = rect.inner(1);
    let mut row = inner.y;
    let max_row = inner.y + inner.height;
    let w = inner.width.saturating_sub(2);
    let items = [
        ("Theme:     ", format!("{} (press Ctrl+T or click footer to toggle Light/Dark)", theme.as_str()), primary),
        ("Thinking:  ", format!("{} (press Ctrl+R to collapse/expand THINK blocks)", if store.show_reasoning { "Expanded" } else { "Collapsed" }), ok),
        ("Provider:  ", format!("{} / {}", store.cfg.provider_label, store.cfg.model_label), fg),
        ("Posture:   ", store.cfg.posture_label.clone(), fg),
        ("Mode:      ", store.operating_mode().as_str().to_owned(), ok),
        ("Tip:       ", String::from("Light theme uses warm paper (#F4EFE8) to reduce dark-mode astigmatism halation."), muted),
    ];
    for (k, v, col) in items {
        if row >= max_row {
            break;
        }
        let clipped = ellipsize(&v, usize::from(w.saturating_sub(11)));
        fb.draw_spans(
            inner.x + 1,
            row,
            w,
            &[(k, Style::new().fg(muted).bg(bg)), (&clipped, Style::new().fg(col).bg(bg).bold())],
        );
        row += 2;
    }
}

pub(crate) fn render_help_stage(
    _store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    focused: bool,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    draw_titled_box_focused(fb, rect, " Help · Keybindings & Shortcuts ", theme, bg, focused);
    let inner = rect.inner(1);
    let mut row = inner.y;
    let max_row = inner.y + inner.height;
    let w = inner.width.saturating_sub(2);
    let rows_data = [
        ("Alt+1..Alt+7 / Click", "Switch Moiric Loom sections (1=Overview .. 7=Help)"),
        ("Shift+Tab / Click", "Cycle or set focus (Composer / Moiric Loom / Transcript)"),
        ("Ctrl+T", "Toggle Light / Dark theme (warm paper Light mode reduces glare)"),
        ("Ctrl+O / Click [TOL]", "Expand or collapse tool-call groups in the transcript"),
        ("Ctrl+R", "Collapse or expand model THINK blocks"),
        ("Left / Right / Home / End", "Move cursor inside Composer (Ctrl+A/E/U/W supported)"),
        ("Alt+Enter / Shift+Enter", "Insert newline in Composer; Enter sends"),
        ("Mouse Wheel / PgUp / PgDn", "Scroll transcript smoothly; End jumps back to LIVE"),
        ("Esc", "Abort active model turn"),
        ("Ctrl+Q / Ctrl+C", "Quit HexCore cleanly"),
    ];
    for (key, desc) in rows_data {
        if row >= max_row {
            break;
        }
        let kpad = format!("{key:<27}");
        let dclip = ellipsize(desc, usize::from(w.saturating_sub(27)));
        fb.draw_spans(
            inner.x + 1,
            row,
            w,
            &[
                (&kpad, Style::new().fg(primary).bg(bg).bold()),
                (&dclip, Style::new().fg(fg).bg(bg)),
            ],
        );
        row += 1;
    }
    if row + 1 < max_row {
        fb.draw_text(
            inner.x + 1,
            row + 1,
            w,
            "Slash commands: /mode <chat|research|engineer> · /improve <plane> · /realms <q> · /session <name>",
            Style::new().fg(muted).bg(bg),
        );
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
    let is_local_provider = matches!(
        store.cfg.provider_label.as_str(),
        "local" | "acumen" | "acumen-uds"
    );
    if is_local_provider {
        kv("VRAM:      ", store.cfg.vram_label.as_str(), ok);
    } else {
        kv("Compute:   ", "cloud (remote)", muted);
    }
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
    } else if is_local_provider {
        kv("MoE E_ext: ", "local g15-01", ok);
    } else {
        kv("Routing:   ", "direct (cloud)", muted);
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
