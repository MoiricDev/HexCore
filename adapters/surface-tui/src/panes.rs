#![forbid(unsafe_code)]

//! Sub-pane renderers for the Compounded Split Workbench ([`crate::layout`]):
//! - Collapsible Left Sessions Rail (`[` toggle, `[+ New Session]`, Custody Shield)
//! - `O(log N)` `FenwickViewport` Transcript with clamped `0..=100%` scroll indicator
//! - Collapsible Right Workbench (`]` toggle) with 4 clickable tabs:
//!   `Trace`, `Realms`, `Workflows`, `Settings`.
//!
//! Time complexity: `O(log N + V_rows * W)`. Space complexity: `O(V_rows)`.

use std::collections::BTreeSet;
use std::path::Path;

use hexcore_ui::daily_driver::{EditPosture, WorkbenchTab, format_usd_cents};
use hexcore_ui::tokens::{HxTheme, HxToken};
use hexcore_ui::visual_catalog::{clip_to_display_width, render_budget_gauge_lines};
use hexcore_ui::{TimelineCard, UiWorkspaceStore};

use crate::cards::{append_card_rows, append_visual_tool_output_rows};
use crate::graphics::{ImagePlacement, TerminalGraphicsCap};
use crate::layout::{
    SettingsAction, UiHitMap, draw_titled_box_focused, ellipsize, tok_color, wrap_text_lines,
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

/// Renders the collapsible Left Sessions Rail (`[` toggle, `[+ New Session]`, session list,
/// and plain-English Custody / Edit-Mode Shield).
pub(crate) fn render_sessions_rail(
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
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);
    let info = tok_color(theme, HxToken::Info);
    let warn = tok_color(theme, HxToken::Warn);
    let crit = tok_color(theme, HxToken::Crit);
    let on_primary = tok_color(theme, HxToken::OnPrimary);

    fb.fill_rect(rect, Style::new().fg(fg).bg(bg));
    draw_titled_box_focused(fb, rect, " Sessions · [ ", theme, bg, focused);
    let inner = rect.inner(1);
    if inner.width < 8 || inner.height < 4 {
        return;
    }

    let mut row = inner.y;
    let shield_h: u16 = if inner.height >= 8 { 4 } else { 2 };
    let list_max_row = (inner.y + inner.height).saturating_sub(shield_h);

    // Clickable [+ New Session] button
    let new_lbl = "[+ New Session]";
    let new_rect = Rect::new(inner.x, row, inner.width, 1);
    fb.fill_rect(new_rect, Style::new().fg(primary).bg(soft));
    fb.draw_text(
        inner.x + 1,
        row,
        inner.width.saturating_sub(2),
        &ellipsize(new_lbl, usize::from(inner.width.saturating_sub(2))),
        Style::new().fg(primary).bg(soft).bold(),
    );
    hit_map.btn_new_session = Some(new_rect);
    row += 2;

    // Session list: always include active_session_name first if not already in sessions
    let mut names: Vec<(String, usize)> = Vec::new();
    let has_active = store
        .daily
        .sessions
        .iter()
        .any(|s| s.name == store.daily.active_session_name);
    if !has_active {
        names.push((store.daily.active_session_name.clone(), store.cards.len()));
    }
    for s in &store.daily.sessions {
        let count = if s.name == store.daily.active_session_name {
            store.cards.len()
        } else {
            s.card_count
        };
        names.push((s.name.clone(), count));
    }

    for (name, count) in names {
        if row >= list_max_row {
            break;
        }
        let active = name == store.daily.active_session_name;
        let row_rect = Rect::new(inner.x, row, inner.width, 1);
        let row_bg = if active { soft } else { bg };
        fb.fill_rect(row_rect, Style::new().fg(fg).bg(row_bg));
        let marker = if active { "▸ " } else { "  " };
        let label = format!("{name} ({count})");
        let clipped = ellipsize(&label, usize::from(inner.width.saturating_sub(3)));
        let st = if active {
            Style::new().fg(primary).bg(row_bg).bold()
        } else {
            Style::new().fg(muted).bg(row_bg)
        };
        fb.draw_spans(inner.x, row, inner.width, &[(marker, st), (&clipped, st)]);
        hit_map.session_hits.push((name, row_rect));
        row += 1;
    }

    // Bottom Custody / Edit-Mode Shield
    let shield_top = (inner.y + inner.height).saturating_sub(shield_h);
    if shield_top > inner.y {
        draw_divider(fb, inner, shield_top, border, bg);
    }
    let shield_row = (shield_top + 1).min(inner.y + inner.height - 1);
    let posture = if store.is_no_bars() {
        EditPosture::NoBars
    } else {
        store.daily.edit_posture
    };
    let badge = posture.shield_badge();
    let (badge_style, hint_text) = match posture {
        EditPosture::ReadOnly => (Style::new().fg(ok).bg(bg).bold(), "Safe · read only"),
        EditPosture::AskEdits => (Style::new().fg(info).bg(bg).bold(), "Ask before edits"),
        EditPosture::AutoWorkspace => (Style::new().fg(warn).bg(bg).bold(), "Auto in workspace"),
        EditPosture::NoBars => (
            Style::new().fg(on_primary).bg(crit).bold(),
            "FULL HOST ACCESS",
        ),
    };
    let shield_rect = Rect::new(inner.x, shield_row, inner.width, 1);
    if posture == EditPosture::NoBars {
        fb.fill_rect(shield_rect, badge_style);
    }
    fb.draw_text(
        inner.x + 1,
        shield_row,
        inner.width.saturating_sub(2),
        &ellipsize(badge, usize::from(inner.width.saturating_sub(2))),
        badge_style,
    );
    hit_map.btn_custody_shield = Some(shield_rect);

    if shield_row + 1 < inner.y + inner.height {
        fb.draw_text(
            inner.x + 1,
            shield_row + 1,
            inner.width.saturating_sub(2),
            &ellipsize(hint_text, usize::from(inner.width.saturating_sub(2))),
            Style::new()
                .fg(if posture == EditPosture::NoBars {
                    crit
                } else {
                    muted
                })
                .bg(bg),
        );
    }
}

/// Renders the live `O(log N)` Fenwick transcript with a strictly clamped `0..=100%`
/// line scroll indicator (`Line X/Y · Z%` when browsing history, `LIVE` at bottom).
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
    render_fenwick_transcript_with_graphics(
        store,
        fb,
        rect,
        theme,
        focused,
        scroll_from_bottom,
        show_tools,
        expanded_tool_groups,
        toggled_think_cards,
        TerminalGraphicsCap::Plain,
        None,
        hit_map,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_fenwick_transcript_with_graphics(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    focused: bool,
    scroll_from_bottom: usize,
    show_tools: bool,
    expanded_tool_groups: &BTreeSet<usize>,
    toggled_think_cards: &BTreeSet<usize>,
    graphics_cap: TerminalGraphicsCap,
    diagrams_dir: Option<&Path>,
    hit_map: &mut UiHitMap,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let border = tok_color(theme, HxToken::Border);
    let primary = tok_color(theme, HxToken::PrimaryText);

    let inner = rect.inner(1);
    if inner.width < 12 || inner.height == 0 {
        let title = format!(" Transcript · {} cards · LIVE ", store.cards.len());
        draw_titled_box_focused(fb, rect, &title, theme, bg, focused);
        return;
    }

    let pad = if inner.width >= 24 { 2u16 } else { 1u16 };
    let body_w = usize::from(inner.width.saturating_sub(pad.saturating_mul(2) + 6)).max(12);
    let max_rows = usize::from(inner.height);
    let max_image_rows = max_rows.saturating_sub(3).clamp(1, 24);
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
                && matches!(store.cards[group_start - 1], TimelineCard::ToolCall { .. })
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
                    append_card_rows(
                        store,
                        &store.cards[g],
                        g,
                        false,
                        body_w,
                        theme,
                        graphics_cap,
                        diagrams_dir,
                        max_image_rows,
                        &mut group_rows,
                    );
                }
            } else {
                let mut rendered_visual = false;
                for (offset, card) in store.cards.range(group_start..group_end).enumerate() {
                    if let TimelineCard::ToolCall {
                        tool_name,
                        output_preview,
                        ..
                    } = card
                        && tool_name == "emit_visual_graph"
                        && append_visual_tool_output_rows(
                            output_preview,
                            group_start + offset,
                            body_w,
                            theme,
                            graphics_cap,
                            diagrams_dir,
                            max_image_rows,
                            &mut group_rows,
                        )
                    {
                        rendered_visual = true;
                    }
                }
                if rendered_visual {
                    group_rows.push(StyledRow::blank());
                }
            }
            collected += group_rows.len();
            chunks.push(group_rows);
            idx = group_start;
            continue;
        }
        let think_expanded = store.show_reasoning ^ toggled_think_cards.contains(&idx);
        let mut card_rows = Vec::new();
        append_card_rows(
            store,
            card,
            idx,
            think_expanded,
            body_w,
            theme,
            graphics_cap,
            diagrams_dir,
            max_image_rows,
            &mut card_rows,
        );
        collected += card_rows.len();
        chunks.push(card_rows);
    }
    let mut rendered_rows: Vec<StyledRow> = Vec::with_capacity(collected);
    for chunk in chunks.into_iter().rev() {
        rendered_rows.extend(chunk);
    }
    while rendered_rows
        .last()
        .is_some_and(|r| r.badge.is_none() && r.spans.is_empty() && r.image_slot.is_none())
    {
        rendered_rows.pop();
    }

    let total_lines = rendered_rows.len();
    let max_scroll = total_lines.saturating_sub(max_rows);
    let clamped_scroll = effective_scroll.min(max_scroll);
    let start_row = max_scroll.saturating_sub(clamped_scroll);

    // Strictly clamped 0..=100% scroll indicator (never > 100%).
    let scroll_tag = if store.auto_scroll || clamped_scroll == 0 || total_lines == 0 {
        String::from("LIVE")
    } else {
        let current_line = (start_row + max_rows).min(total_lines);
        let pct = ((current_line * 100) / total_lines).min(100);
        format!("Line {current_line}/{total_lines} · {pct}% · End:LIVE")
    };
    let title = format!(" Transcript · {} cards · {scroll_tag} ", store.cards.len());
    draw_titled_box_focused(fb, rect, &title, theme, bg, focused);

    let mut active_slot: Option<(u32, TerminalGraphicsCap, String, Option<u16>, usize, u16)> = None;
    let body_col_0 = inner.x + pad + 6;
    let body_cols = u16::try_from(body_w).unwrap_or(u16::MAX).max(1);
    for (i, srow) in rendered_rows
        .iter()
        .skip(start_row)
        .take(max_rows)
        .enumerate()
    {
        let row = inner.y + i as u16;
        match (&srow.image_slot, &mut active_slot) {
            (
                Some((id, proto, path, cols_opt)),
                Some((cur_id, cur_proto, cur_path, _, _, count)),
            ) if *id == *cur_id && *proto == *cur_proto && path == cur_path => {
                *count = count.saturating_add(1);
            }
            (Some((id, proto, path, cols_opt)), slot_opt) => {
                if let Some((prev_id, prev_proto, prev_path, prev_cols, start_i, count)) =
                    slot_opt.take()
                {
                    hit_map.image_placements.push(ImagePlacement {
                        image_id: prev_id,
                        protocol: prev_proto,
                        col_1based: body_col_0.saturating_add(1),
                        row_1based: inner.y.saturating_add(start_i as u16).saturating_add(1),
                        cols: prev_cols.unwrap_or(body_cols).min(body_cols).max(1),
                        rows: count,
                        asset_path: prev_path,
                    });
                }
                *slot_opt = Some((*id, *proto, path.clone(), *cols_opt, i, 1));
            }
            (None, slot_opt) => {
                if let Some((prev_id, prev_proto, prev_path, prev_cols, start_i, count)) =
                    slot_opt.take()
                {
                    hit_map.image_placements.push(ImagePlacement {
                        image_id: prev_id,
                        protocol: prev_proto,
                        col_1based: body_col_0.saturating_add(1),
                        row_1based: inner.y.saturating_add(start_i as u16).saturating_add(1),
                        cols: prev_cols.unwrap_or(body_cols).min(body_cols).max(1),
                        rows: count,
                        asset_path: prev_path,
                    });
                }
            }
        }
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
        if let Some((btn_off, btn_w, ref diag_path)) = srow.diagram_open_btn {
            let bx = inner.x + pad + 6 + btn_off;
            let right_lim = inner.x + inner.width.saturating_sub(pad);
            let avail_w = right_lim.saturating_sub(bx).min(btn_w);
            if avail_w > 0 {
                hit_map
                    .diagram_open_hits
                    .push((diag_path.clone(), Rect::new(bx, row, avail_w, 1)));
            }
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
    if let Some((prev_id, prev_proto, prev_path, prev_cols, start_i, count)) = active_slot {
        hit_map.image_placements.push(ImagePlacement {
            image_id: prev_id,
            protocol: prev_proto,
            col_1based: body_col_0.saturating_add(1),
            row_1based: inner.y.saturating_add(start_i as u16).saturating_add(1),
            cols: prev_cols.unwrap_or(body_cols).min(body_cols).max(1),
            rows: count,
            asset_path: prev_path,
        });
    }

    // Thin 1-column vertical scroll thumb on the right edge when scrollable.
    if total_lines > max_rows && inner.width >= 16 && inner.height >= 3 {
        let track_x = inner.x + inner.width - 1;
        let thumb_h = ((max_rows * max_rows) / total_lines).clamp(1, max_rows);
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
        image_slot: None,
        diagram_open_btn: None,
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

/// Renders the collapsible Right Workbench drawer with 4 clickable tabs:
/// `Trace` | `Realms` | `Workflows` | `Settings`.
pub(crate) fn render_workbench_drawer(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    rect: Rect,
    theme: HxTheme,
    show_tools: bool,
    hit_map: &mut UiHitMap,
) {
    let bg = tok_color(theme, HxToken::Surface);
    let soft = tok_color(theme, HxToken::Soft);
    let fg = tok_color(theme, HxToken::Text);
    let border = tok_color(theme, HxToken::BorderStrong);

    fb.fill_rect(rect, Style::new().fg(fg).bg(bg));
    draw_titled_box_focused(fb, rect, " Workbench · ] ", theme, bg, false);
    let inner = rect.inner(1);
    if inner.width < 16 || inner.height < 4 {
        return;
    }

    // 4-tab clickable strip on row 0
    let tab_y = inner.y;
    let mut tx = inner.x;
    for (idx, tab) in WorkbenchTab::ALL.iter().enumerate() {
        let active = *tab == store.daily.workbench_tab;
        let lbl = if inner.width < 36 {
            match tab {
                WorkbenchTab::Trace => "Trc",
                WorkbenchTab::Realms => "Rlm",
                WorkbenchTab::Workflows => "Wfl",
                WorkbenchTab::Settings => "Set",
            }
        } else {
            tab.label()
        };
        let pill = format!(" {lbl} ");
        let w = (pill.chars().count() as u16).min((inner.x + inner.width).saturating_sub(tx));
        if w == 0 {
            break;
        }
        let tab_rect = Rect::new(tx, tab_y, w, 1);
        let st = if active {
            Style::new()
                .fg(tok_color(theme, HxToken::OnPrimary))
                .bg(tok_color(theme, HxToken::Primary))
                .bold()
        } else {
            Style::new().fg(fg).bg(soft)
        };
        fb.fill_rect(tab_rect, st);
        fb.draw_text(tx, tab_y, w, &pill, st);
        hit_map.workbench_tabs[idx] = (*tab, tab_rect);
        tx = tx.saturating_add(w + 1);
    }

    draw_divider(fb, inner, tab_y + 1, border, bg);
    let content = Rect::new(
        inner.x,
        tab_y + 2,
        inner.width,
        inner.height.saturating_sub(2),
    );
    match store.daily.workbench_tab {
        WorkbenchTab::Trace => render_trace_tab(store, fb, content, theme),
        WorkbenchTab::Realms => render_realms_tab(store, fb, content, theme, hit_map),
        WorkbenchTab::Workflows => render_workflows_tab(store, fb, content, theme, hit_map),
        WorkbenchTab::Settings => {
            render_settings_tab(store, fb, content, theme, show_tools, hit_map);
        }
    }
}

fn render_trace_tab(store: &UiWorkspaceStore, fb: &mut FrameBuffer, area: Rect, theme: HxTheme) {
    let bg = tok_color(theme, HxToken::Surface);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);
    let crit = tok_color(theme, HxToken::Crit);

    let mut row = area.y;
    let max_row = area.y + area.height;
    let val_w = usize::from(area.width.saturating_sub(12));

    // Zone 2 KV gauge (distinct filled vs dim empty cells so utilization is unambiguous).
    let z2_pct = store.daily.zone2_usage_pct.min(100);
    let filled = usize::from(z2_pct) / 10;
    let z2_fg = if z2_pct >= 80 { warn } else { ok };
    if row < max_row {
        let pct_str = format!("{z2_pct}% ");
        let filled_str = "█".repeat(filled);
        let empty_str = "░".repeat(10usize.saturating_sub(filled));
        fb.draw_spans(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &[
                ("Zone 2:   ", Style::new().fg(muted).bg(bg)),
                (&pct_str, Style::new().fg(z2_fg).bg(bg).bold()),
                ("[", Style::new().fg(muted).bg(bg)),
                (&filled_str, Style::new().fg(z2_fg).bg(bg).bold()),
                (&empty_str, Style::new().fg(border).bg(bg)),
                ("]", Style::new().fg(muted).bg(bg)),
            ],
        );
        row += 1;
    }

    let mut kv = |label: &str, val: &str, val_fg: Color| {
        if row < max_row {
            let clipped = ellipsize(val, val_w);
            fb.draw_spans(
                area.x + 1,
                row,
                area.width.saturating_sub(2),
                &[
                    (label, Style::new().fg(muted).bg(bg)),
                    (&clipped, Style::new().fg(val_fg).bg(bg).bold()),
                ],
            );
            row += 1;
        }
    };

    let is_local = matches!(
        store.cfg.provider_label.as_str(),
        "local" | "acumen" | "acumen-uds"
    );
    if is_local {
        kv("Compute:  ", store.cfg.vram_label.as_str(), ok);
    } else {
        kv("Compute:  ", "cloud (remote)", muted);
    }
    if let Some(ref esc) = store.daily.moe_escalation {
        let route = format!(
            "L{} {}bps -> {}",
            esc.layer, esc.score_bps, esc.recommended_model
        );
        kv("Routing:  ", &route, warn);
    } else if is_local {
        kv("Routing:  ", "local g15-01", ok);
    } else {
        kv("Routing:  ", "direct", muted);
    }
    let wf = format!("{} pinned facts", store.daily.pinned_warranted_facts.len());
    kv("Custody:  ", &wf, primary);
    drop(kv);

    if row + 6 < max_row {
        draw_divider(fb, area, row, border, bg);
        row += 1;
        fb.draw_text(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            "Cost & Cloud Availability",
            Style::new().fg(primary).bg(bg).bold(),
        );
        row += 1;

        let gauge_w = usize::from(area.width.saturating_sub(2));
        let gauge_spec = store.daily.budget_gauge_spec();
        let gauge_lines = render_budget_gauge_lines(&gauge_spec, gauge_w);
        let gauge_fg = if gauge_spec.suspect_orphans > 0 {
            crit
        } else if gauge_spec.daily_cap_uusd > 0
            && gauge_spec.today_uusd.saturating_mul(10)
                >= gauge_spec.daily_cap_uusd.saturating_mul(8)
        {
            warn
        } else {
            ok
        };
        for (gi, gline) in gauge_lines.into_iter().take(3).enumerate() {
            if row >= max_row {
                break;
            }
            let clipped = clip_to_display_width(&gline, gauge_w);
            if gi == 0
                && let Some(end_bracket) = clipped.find(']')
                && let Some(inner_bar) = clipped.get(1..end_bracket)
            {
                let filled_n = inner_bar.chars().filter(|&c| c == '█').count();
                let empty_n = inner_bar.chars().filter(|&c| c != '█').count();
                let filled_part = "█".repeat(filled_n);
                let empty_part = "░".repeat(empty_n);
                let rest_part = &clipped[end_bracket + 1..];
                fb.draw_spans(
                    area.x + 1,
                    row,
                    area.width.saturating_sub(2),
                    &[
                        ("[", Style::new().fg(muted).bg(bg)),
                        (&filled_part, Style::new().fg(gauge_fg).bg(bg).bold()),
                        (&empty_part, Style::new().fg(border).bg(bg)),
                        ("]", Style::new().fg(muted).bg(bg)),
                        (rest_part, Style::new().fg(fg).bg(bg)),
                    ],
                );
            } else {
                let st = if clipped.starts_with('⚠') {
                    Style::new().fg(gauge_fg).bg(bg).bold()
                } else {
                    Style::new().fg(muted).bg(bg)
                };
                fb.draw_text(area.x + 1, row, area.width.saturating_sub(2), &clipped, st);
            }
            row += 1;
        }

        let mut ckv = |label: &str, val: &str, val_fg: Color| {
            if row < max_row {
                let clipped = ellipsize(val, val_w);
                fb.draw_spans(
                    area.x + 1,
                    row,
                    area.width.saturating_sub(2),
                    &[
                        (label, Style::new().fg(muted).bg(bg)),
                        (&clipped, Style::new().fg(val_fg).bg(bg).bold()),
                    ],
                );
                row += 1;
            }
        };
        let session_usd = format_usd_cents(store.daily.session_spend_uusd);
        ckv("Session:  ", &session_usd, fg);

        let cap_usd = format_usd_cents(store.daily.cloud_daily_cap_uusd);
        let (today_txt, today_fg) = match store.daily.cloud_today_uusd {
            Some(today) => {
                let cap = store.daily.cloud_daily_cap_uusd.max(1);
                let near = today.saturating_mul(10) >= cap.saturating_mul(8);
                let color = if today > cap || near { warn } else { ok };
                (format!("{} / {cap_usd}", format_usd_cents(today)), color)
            }
            None => (format!("cap {cap_usd}/d OK"), ok),
        };
        ckv("Cloud/d:  ", &today_txt, today_fg);

        let (rem_txt, rem_fg) = match store.daily.cloud_month_remaining_uusd {
            Some(rem) => (
                format!("{} left", format_usd_cents(rem)),
                if rem < 2_000_000 { warn } else { ok },
            ),
            None => (String::from("unpolled (startup)"), muted),
        };
        ckv("Headroom: ", &rem_txt, rem_fg);

        let (orphan_txt, orphan_fg) = if store.daily.cloud_suspect_orphans > 0 {
            (
                format!("{} SUSPECT ORPHAN(S)", store.daily.cloud_suspect_orphans),
                crit,
            )
        } else {
            (String::from("0 clean"), ok)
        };
        ckv("Orphans:  ", &orphan_txt, orphan_fg);
        drop(ckv);
    }

    if row + 1 < max_row {
        draw_divider(fb, area, row, border, bg);
        row += 1;
        fb.draw_text(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            "Live Tool Receipts ([TOL])",
            Style::new().fg(primary).bg(bg).bold(),
        );
        row += 1;
    }

    let mut found_tool = false;
    for card in store.cards.iter().rev() {
        if row >= max_row {
            break;
        }
        if let TimelineCard::ToolCall {
            tool_name,
            running,
            exit_code,
            duration_ms,
            stdout_sha256,
            ..
        } = card
        {
            found_tool = true;
            let status_fg = if *running {
                warn
            } else if exit_code.is_some_and(|c| c != 0) {
                crit
            } else {
                ok
            };
            let code_txt = if *running {
                String::from("RUN")
            } else {
                format!("exit:{}", exit_code.unwrap_or(0))
            };
            let dur = duration_ms.map_or(String::new(), |ms| format!(" {ms}ms"));
            let sha = stdout_sha256
                .as_deref()
                .map_or(String::new(), |s| format!(" {}", &s[..s.len().min(8)]));
            let line = format!("[TOL] {tool_name} {code_txt}{dur}{sha}");
            fb.draw_text(
                area.x + 1,
                row,
                area.width.saturating_sub(2),
                &ellipsize(&line, usize::from(area.width.saturating_sub(2))),
                Style::new().fg(status_fg).bg(bg),
            );
            row += 1;
        }
    }
    if !found_tool && row < max_row {
        fb.draw_text(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &ellipsize(
                "No tool calls yet in this session.",
                usize::from(area.width.saturating_sub(2)),
            ),
            Style::new().fg(muted).bg(bg),
        );
        row += 1;
    }

    if row + 2 < max_row && !store.recent_events.is_empty() {
        draw_divider(fb, area, row, border, bg);
        row += 1;
        fb.draw_text(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            "Activity",
            Style::new().fg(primary).bg(bg).bold(),
        );
        row += 1;
        for ev in store.recent_events.iter().take(4) {
            if row >= max_row {
                break;
            }
            let line = format!("{} {}", ev.tone.terminal_marker(), ev.text);
            fb.draw_text(
                area.x + 1,
                row,
                area.width.saturating_sub(2),
                &ellipsize(&line, usize::from(area.width.saturating_sub(2))),
                Style::new().fg(fg).bg(bg),
            );
            row += 1;
        }
    }
}

fn render_realms_tab(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    area: Rect,
    theme: HxTheme,
    hit_map: &mut UiHitMap,
) {
    let bg = tok_color(theme, HxToken::Surface);
    let soft = tok_color(theme, HxToken::Soft);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);

    let mut row = area.y;
    let max_row = area.y + area.height.saturating_sub(1);
    let records = store.daily.search_realms(&store.daily.realms_query);
    let count = records.len();

    for (idx, rec) in records.into_iter().enumerate() {
        if row + 1 >= max_row {
            break;
        }
        let fact_str = format!("{}: {}", rec.id, rec.title);
        let is_pinned = store
            .daily
            .pinned_warranted_facts
            .iter()
            .any(|f| f == &fact_str || f.starts_with(&rec.id));
        let pin_lbl = if is_pinned { "[Pinned]" } else { "[+ Pin]" };
        let pin_w = pin_lbl.len() as u16;
        let vis_fg = if rec.visibility == "PUBLIC" { ok } else { warn };
        let left_w = area.width.saturating_sub(pin_w + 3);
        let hdr = format!("[{}] {}", rec.visibility, rec.id);
        fb.draw_text(
            area.x + 1,
            row,
            left_w,
            &ellipsize(&hdr, usize::from(left_w)),
            Style::new().fg(vis_fg).bg(bg).bold(),
        );
        let pin_x = (area.x + area.width).saturating_sub(pin_w + 1);
        let pin_rect = Rect::new(pin_x, row, pin_w, 1);
        let pin_st = if is_pinned {
            Style::new().fg(ok).bg(soft).bold()
        } else {
            Style::new().fg(primary).bg(soft).bold()
        };
        fb.draw_text(pin_x, row, pin_w, pin_lbl, pin_st);
        hit_map.realms_pin_hits.push((fact_str, pin_rect));
        row += 1;

        for line in wrap_text_lines(&rec.title, usize::from(area.width.saturating_sub(2)), 2) {
            if row >= max_row {
                break;
            }
            fb.draw_text(
                area.x + 1,
                row,
                area.width.saturating_sub(2),
                &line,
                Style::new().fg(fg).bg(bg),
            );
            row += 1;
        }
        if idx + 1 < count && row < max_row {
            draw_divider(fb, area, row, border, bg);
            row += 1;
        }
    }

    let summary = format!(
        "Realms: {count} · Pinned: {} WarrantedFacts",
        store.daily.pinned_warranted_facts.len()
    );
    fb.draw_text(
        area.x + 1,
        max_row,
        area.width.saturating_sub(2),
        &ellipsize(&summary, usize::from(area.width.saturating_sub(2))),
        Style::new().fg(muted).bg(bg),
    );
}

fn render_workflows_tab(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    area: Rect,
    theme: HxTheme,
    hit_map: &mut UiHitMap,
) {
    let bg = tok_color(theme, HxToken::Surface);
    let soft = tok_color(theme, HxToken::Soft);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);

    let mut row = area.y;
    let max_row = area.y + area.height;
    fb.draw_text(
        area.x + 1,
        row,
        area.width.saturating_sub(2),
        "Playbook Launcher (click to run)",
        Style::new().fg(primary).bg(bg).bold(),
    );
    row += 1;

    const PLAYBOOKS: [(&str, &str, &str); 3] = [
        (
            "Improve Plane",
            "/improve router-lookahead",
            "Bounded RSI audit + benchmark probe",
        ),
        (
            "Verify Patch",
            "/verify --sandbox",
            "Read-only cargo check & test oracle",
        ),
        (
            "Claim Audit",
            "/realms claim --audit",
            "Cross-check claims against Realms",
        ),
    ];

    for (title, cmd, desc) in PLAYBOOKS {
        if row + 1 >= max_row {
            break;
        }
        let launch_rect = Rect::new(area.x + 1, row, area.width.saturating_sub(2), 1);
        fb.fill_rect(launch_rect, Style::new().fg(fg).bg(soft));
        let lbl = format!("▸ [Run] {title}");
        fb.draw_text(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &ellipsize(&lbl, usize::from(area.width.saturating_sub(2))),
            Style::new().fg(ok).bg(soft).bold(),
        );
        hit_map
            .workflow_launch_hits
            .push((cmd.to_owned(), launch_rect));
        row += 1;
        if row < max_row {
            fb.draw_text(
                area.x + 2,
                row,
                area.width.saturating_sub(3),
                &ellipsize(desc, usize::from(area.width.saturating_sub(3))),
                Style::new().fg(muted).bg(bg),
            );
            row += 1;
        }
    }

    if row + 1 < max_row {
        draw_divider(fb, area, row, border, bg);
        row += 1;
        for card in store.cards.iter().rev() {
            if row >= max_row {
                break;
            }
            if let TimelineCard::WorkflowExecution {
                title,
                pct,
                status_line,
                ..
            } = card
            {
                let txt = format!("[FLW {pct}%] {title} · {status_line}");
                fb.draw_text(
                    area.x + 1,
                    row,
                    area.width.saturating_sub(2),
                    &ellipsize(&txt, usize::from(area.width.saturating_sub(2))),
                    Style::new().fg(primary).bg(bg),
                );
                row += 1;
            }
        }
    }
}

fn render_settings_tab(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    area: Rect,
    theme: HxTheme,
    show_tools: bool,
    hit_map: &mut UiHitMap,
) {
    let bg = tok_color(theme, HxToken::Surface);
    let soft = tok_color(theme, HxToken::Soft);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);
    let crit = tok_color(theme, HxToken::Crit);
    let on_primary = tok_color(theme, HxToken::OnPrimary);

    let mut row = area.y;
    let max_row = area.y + area.height;
    fb.draw_text(
        area.x + 1,
        row,
        area.width.saturating_sub(2),
        "Settings (click to toggle)",
        Style::new().fg(primary).bg(bg).bold(),
    );
    row += 2;

    let theme_val = match theme {
        HxTheme::Light => "[Warm Paper Light]",
        HxTheme::Dark => "[Obsidian Dark]",
    };
    let posture = if store.is_no_bars() {
        EditPosture::NoBars
    } else {
        store.daily.edit_posture
    };
    let posture_val = match posture {
        EditPosture::ReadOnly => "[read-only]",
        EditPosture::AskEdits => "[ask-edits]",
        EditPosture::AutoWorkspace => "[auto-workspace]",
        EditPosture::NoBars => "[NO_BARS ⚠]",
    };
    let posture_style = match posture {
        EditPosture::NoBars => Style::new().fg(on_primary).bg(crit).bold(),
        EditPosture::AutoWorkspace => Style::new().fg(warn).bg(soft).bold(),
        _ => Style::new().fg(ok).bg(soft).bold(),
    };
    let think_val = if store.show_reasoning {
        "[Show]"
    } else {
        "[Hide]"
    };
    let tools_val = if show_tools { "[Show]" } else { "[Hide]" };

    let toggles: [(&str, &str, Style, SettingsAction); 4] = [
        (
            "Theme:    ",
            theme_val,
            Style::new().fg(primary).bg(soft).bold(),
            SettingsAction::ToggleTheme,
        ),
        (
            "Edit Mode:",
            posture_val,
            posture_style,
            SettingsAction::CycleEditPosture,
        ),
        (
            "Thinking: ",
            think_val,
            Style::new().fg(ok).bg(soft).bold(),
            SettingsAction::ToggleThinking,
        ),
        (
            "Tools:    ",
            tools_val,
            Style::new().fg(ok).bg(soft).bold(),
            SettingsAction::ToggleToolCards,
        ),
    ];

    for (label, val, val_style, action) in toggles {
        if row >= max_row {
            break;
        }
        let toggle_rect = Rect::new(area.x + 1, row, area.width.saturating_sub(2), 1);
        let clipped_val = ellipsize(val, usize::from(area.width.saturating_sub(13)));
        fb.draw_spans(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &[
                (label, Style::new().fg(muted).bg(bg)),
                (" ", Style::new().bg(bg)),
                (&clipped_val, val_style),
            ],
        );
        hit_map.settings_toggle_hits.push((action, toggle_rect));
        row += 2;
    }

    if row < max_row {
        let prov = format!("Provider: {}", store.cfg.provider_label);
        fb.draw_text(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &ellipsize(&prov, usize::from(area.width.saturating_sub(2))),
            Style::new().fg(muted).bg(bg),
        );
        row += 1;
    }
    if row < max_row {
        let short_model = crate::layout::short_model_name(&store.cfg.model_label);
        let meta = format!("Model:    {short_model}");
        fb.draw_text(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &ellipsize(&meta, usize::from(area.width.saturating_sub(2))),
            Style::new().fg(fg).bg(bg),
        );
    }
}
