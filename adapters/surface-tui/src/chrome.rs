#![forbid(unsafe_code)]

//! Chrome sub-renderers for [`crate::layout`]: Multi-line Composer, Two-Group
//! Actionable Footer Bar, Universal `Ctrl+K` Command & Help Palette, and
//! PolicyGate Confirm Modal.
//!
//! Time complexity: `O(W * H_chrome)`. Space complexity: `O(W)`.

use hexcore_ui::UiWorkspaceStore;
use hexcore_ui::tokens::{HxTheme, HxToken};

use crate::layout::{UiHitMap, draw_titled_box, draw_titled_box_focused, ellipsize, tok_color};
use crate::render::{FrameBuffer, Rect, Style};

/// Action executed when a [`PaletteEntry`] is clicked or activated with `Enter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaletteAction {
    Slash(&'static str),
    ToggleLeftRail,
    ToggleRightRail,
    ToggleTheme,
    ToggleThinking,
    ToggleTools,
    Close,
}

/// One row inside the universal `Ctrl+K` Command & Help Palette overlay.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PaletteEntry {
    pub label: &'static str,
    pub desc: &'static str,
    pub action: PaletteAction,
}

pub(crate) const PALETTE_ENTRIES: &[PaletteEntry] = &[
    PaletteEntry {
        label: "/mode chat",
        desc: "Clean wide transcript canvas (Right Workbench collapsed)",
        action: PaletteAction::Slash("/mode chat"),
    },
    PaletteEntry {
        label: "/mode research",
        desc: "Research split workbench (Right Workbench -> Realms)",
        action: PaletteAction::Slash("/mode research"),
    },
    PaletteEntry {
        label: "/mode engineer",
        desc: "Engineer split workbench (Right Workbench -> Trace)",
        action: PaletteAction::Slash("/mode engineer"),
    },
    PaletteEntry {
        label: "/posture read-only",
        desc: "Custody shield: read-only disk posture",
        action: PaletteAction::Slash("/posture read-only"),
    },
    PaletteEntry {
        label: "/posture ask-edits",
        desc: "Custody shield: ask before workspace edits",
        action: PaletteAction::Slash("/posture ask-edits"),
    },
    PaletteEntry {
        label: "/posture auto-workspace",
        desc: "Custody shield: auto-approve workspace edits",
        action: PaletteAction::Slash("/posture auto-workspace"),
    },
    PaletteEntry {
        label: "/posture no-bars",
        desc: "⚠ Arm FULL HOST NO_BARS posture (requires confirm)",
        action: PaletteAction::Slash("/posture no-bars"),
    },
    PaletteEntry {
        label: "/phase spec-lock",
        desc: "Lock writes to tests/ and formal/verus/ specs only",
        action: PaletteAction::Slash("/phase spec-lock"),
    },
    PaletteEntry {
        label: "/phase synthesize",
        desc: "Lock verification specs read-only; synthesize src/ only",
        action: PaletteAction::Slash("/phase synthesize"),
    },
    PaletteEntry {
        label: "/phase open",
        desc: "Unlock Engineer phase restriction (standard posture)",
        action: PaletteAction::Slash("/phase open"),
    },
    PaletteEntry {
        label: "/improve HexCore",
        desc: "Launch Bounded RSI improvement workflow",
        action: PaletteAction::Slash("/improve HexCore"),
    },
    PaletteEntry {
        label: "/realms search",
        desc: "Open Realms Knowledge canon in Right Workbench",
        action: PaletteAction::Slash("/realms search"),
    },
    PaletteEntry {
        label: "/session new",
        desc: "Create a fresh isolated session in Left Rail",
        action: PaletteAction::Slash("/session new"),
    },
    PaletteEntry {
        label: "/reasoning max",
        desc: "Target maximum model reasoning strength (e.g. V4.1 100/MAX)",
        action: PaletteAction::Slash("/reasoning max"),
    },
    PaletteEntry {
        label: "/undo",
        desc: "Rewind most recent sealed turn on WAL ledger",
        action: PaletteAction::Slash("/undo"),
    },
    PaletteEntry {
        label: "/compact",
        desc: "Run Zone 2 KV compaction (preserving WarrantedFacts)",
        action: PaletteAction::Slash("/compact"),
    },
    PaletteEntry {
        label: "[",
        desc: "Toggle Left Sessions Rail",
        action: PaletteAction::ToggleLeftRail,
    },
    PaletteEntry {
        label: "]",
        desc: "Toggle Right Workbench drawer",
        action: PaletteAction::ToggleRightRail,
    },
    PaletteEntry {
        label: "Ctrl+T",
        desc: "Toggle Warm Paper Light / Obsidian Dark theme",
        action: PaletteAction::ToggleTheme,
    },
    PaletteEntry {
        label: "Ctrl+R",
        desc: "Show or hide model THINK reasoning blocks",
        action: PaletteAction::ToggleThinking,
    },
    PaletteEntry {
        label: "Ctrl+O",
        desc: "Expand or collapse [TOL] tool-call groups",
        action: PaletteAction::ToggleTools,
    },
    PaletteEntry {
        label: "Ctrl+K / Esc",
        desc: "Open or close this Command & Help Palette",
        action: PaletteAction::Close,
    },
];

pub(crate) fn render_composer(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    composer_rect: Rect,
    theme: HxTheme,
    focused: bool,
    cursor_byte: usize,
    hit_map: &mut UiHitMap,
) {
    let bg_elev = tok_color(theme, HxToken::Elev);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);
    let bg_primary = tok_color(theme, HxToken::Primary);
    let fg_on_primary = tok_color(theme, HxToken::OnPrimary);

    fb.fill_rect(composer_rect, Style::new().fg(fg_text).bg(bg_elev));
    let focus_tag = if focused {
        "● INPUT"
    } else {
        "○ click to type"
    };
    let comp_title = if composer_rect.width < 92 {
        format!(
            " {focus_tag} ({}) · Enter:Send · Tab:@file ",
            store.composer_lane.label()
        )
    } else {
        format!(
            " {focus_tag} ({}) · Enter:Send · Alt+Enter:Newline · Tab:@file · Ctrl+K:Palette · [/]:Rails ",
            store.composer_lane.label()
        )
    };
    draw_titled_box_focused(fb, composer_rect, &comp_title, theme, bg_elev, focused);
    let comp_inner = composer_rect.inner(1);
    if comp_inner.width > 3 && comp_inner.height > 0 {
        let is_placeholder = store.composer_input.is_empty();
        let text_w = usize::from(comp_inner.width.saturating_sub(4));
        if is_placeholder {
            let placeholder = ellipsize(
                "Ask anything, @file, /mode, /posture, /improve <plane>, /realms, /session ...",
                text_w,
            );
            fb.draw_spans(
                comp_inner.x,
                comp_inner.y,
                comp_inner.width,
                &[
                    (" > ", Style::new().fg(fg_primary).bg(bg_elev).bold()),
                    (&placeholder, Style::new().fg(fg_muted).bg(bg_elev)),
                ],
            );
            if focused {
                let cx = comp_inner.x.saturating_add(3);
                let cy = comp_inner.y;
                hit_map.cursor_pos = Some((cx, cy));
            }
            return;
        }

        let clamped_cursor = cursor_byte.min(store.composer_input.len());
        let before = &store.composer_input[..clamped_cursor];
        let cursor_line_idx = before.bytes().filter(|&b| b == b'\n').count();
        let cursor_col_chars = before.rsplit('\n').next().map_or(0, |s| s.chars().count());

        let lines: Vec<&str> = store.composer_input.split('\n').collect();
        let max_h = usize::from(comp_inner.height);
        let skip = if cursor_line_idx >= max_h {
            cursor_line_idx + 1 - max_h
        } else {
            lines.len().saturating_sub(max_h).min(cursor_line_idx)
        };

        for (i, line) in lines.iter().skip(skip).take(max_h).enumerate() {
            let line_idx = skip + i;
            let row = comp_inner.y + i as u16;
            let prefix = if line_idx == 0 { " > " } else { "   " };
            let chars: Vec<char> = line.chars().collect();
            let h_scroll = if line_idx == cursor_line_idx && cursor_col_chars >= text_w {
                cursor_col_chars + 1 - text_w
            } else {
                0
            };
            let visible: String = chars.iter().skip(h_scroll).take(text_w).collect();
            fb.draw_spans(
                comp_inner.x,
                row,
                comp_inner.width,
                &[
                    (prefix, Style::new().fg(fg_primary).bg(bg_elev).bold()),
                    (&visible, Style::new().fg(fg_text).bg(bg_elev)),
                ],
            );
            if focused && line_idx == cursor_line_idx {
                let rel_col = cursor_col_chars.saturating_sub(h_scroll).min(text_w);
                let cx = comp_inner
                    .x
                    .saturating_add(3)
                    .saturating_add(rel_col as u16);
                hit_map.cursor_pos = Some((cx, row));
                let caret_ch = chars.get(cursor_col_chars).copied().unwrap_or(' ');
                fb.set_cell(
                    cx,
                    row,
                    caret_ch,
                    Style::new().fg(fg_on_primary).bg(bg_primary).bold(),
                );
            }
        }
    }
}

pub(crate) fn render_footer(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    footer_rect: Rect,
    theme: HxTheme,
    show_tools: bool,
    hit_map: &mut UiHitMap,
) {
    let bg_surface = tok_color(theme, HxToken::Surface);
    let bg_soft = tok_color(theme, HxToken::Soft);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);
    let fg_ok = tok_color(theme, HxToken::Ok);
    let fg_crit = tok_color(theme, HxToken::Crit);
    let fg_info = tok_color(theme, HxToken::Info);

    fb.fill_rect(footer_rect, Style::new().fg(fg_muted).bg(bg_surface));
    let mut x = footer_rect.x + 1;
    let y = footer_rect.y;
    let draw_pill = |fb: &mut FrameBuffer, x: u16, label: &str, style: Style| -> Rect {
        let w = label.chars().count() as u16;
        let rect = Rect::new(x, y, w, 1);
        fb.fill_rect(rect, style);
        fb.draw_text(x, y, w, label, style);
        rect
    };

    let send_lbl = " [Enter] Send ";
    hit_map.btn_send = draw_pill(fb, x, send_lbl, Style::new().fg(fg_ok).bg(bg_soft).bold());
    x = x.saturating_add(send_lbl.chars().count() as u16 + 1);

    let reas_lbl = if store.show_reasoning {
        " [Ctrl+R] Hide Think "
    } else {
        " [Ctrl+R] Show Think "
    };
    hit_map.btn_reasoning = draw_pill(fb, x, reas_lbl, Style::new().fg(fg_info).bg(bg_soft));
    x = x.saturating_add(reas_lbl.chars().count() as u16 + 1);

    let tools_lbl = if show_tools {
        " [Ctrl+O] Hide Tools "
    } else {
        " [Ctrl+O] Show Tools "
    };
    if x + (tools_lbl.chars().count() as u16) < footer_rect.x + footer_rect.width {
        hit_map.btn_tools = draw_pill(fb, x, tools_lbl, Style::new().fg(fg_info).bg(bg_soft));
        x = x.saturating_add(tools_lbl.chars().count() as u16 + 1);
    }

    let theme_lbl = match theme {
        HxTheme::Dark => " [Ctrl+T] Light ",
        HxTheme::Light => " [Ctrl+T] Dark ",
    };
    if x + (theme_lbl.chars().count() as u16) < footer_rect.x + footer_rect.width {
        hit_map.btn_theme = draw_pill(fb, x, theme_lbl, Style::new().fg(fg_primary).bg(bg_soft));
        x = x.saturating_add(theme_lbl.chars().count() as u16 + 1);
    }

    let palette_lbl = " [Ctrl+K] Palette ";
    if x + (palette_lbl.chars().count() as u16) < footer_rect.x + footer_rect.width {
        hit_map.btn_palette = draw_pill(
            fb,
            x,
            palette_lbl,
            Style::new().fg(fg_primary).bg(bg_soft).bold(),
        );
        x = x.saturating_add(palette_lbl.chars().count() as u16 + 1);
    }

    if matches!(
        store.turn_status,
        hexcore_ports::surface::TurnStatus::Active
    ) {
        let abort_lbl = " [Esc] Abort ";
        hit_map.btn_abort = Some(draw_pill(
            fb,
            x,
            abort_lbl,
            Style::new().fg(fg_crit).bg(bg_soft).bold(),
        ));
        x = x.saturating_add(abort_lbl.chars().count() as u16 + 1);
    }

    let quit_lbl = " [Ctrl+Q] Quit ";
    if x + (quit_lbl.chars().count() as u16) < footer_rect.x + footer_rect.width {
        hit_map.btn_quit = draw_pill(fb, x, quit_lbl, Style::new().fg(fg_muted).bg(bg_soft));
        x = x.saturating_add(quit_lbl.chars().count() as u16 + 1);
    }

    if let Some(ref notice) = store.status_notice
        && x + 6 < footer_rect.x + footer_rect.width
    {
        let avail = usize::from((footer_rect.x + footer_rect.width).saturating_sub(x + 2));
        let compact_notice = if footer_rect.width < 100 && notice.contains("Zone 2 compacted") {
            format!(
                "Z2 84%->45% ({} pinned)",
                store.daily.pinned_warranted_facts.len()
            )
        } else {
            notice.clone()
        };
        let clipped = ellipsize(&compact_notice, avail);
        let nx =
            (footer_rect.x + footer_rect.width).saturating_sub(clipped.chars().count() as u16 + 1);
        fb.draw_text(
            nx,
            y,
            clipped.chars().count() as u16,
            &clipped,
            Style::new().fg(fg_primary).bg(bg_surface),
        );
    }
}

pub(crate) fn render_autocomplete_popup(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    ac_rect: Rect,
    theme: HxTheme,
) {
    if store.active_approval().is_some() {
        return;
    }
    let candidates = store.active_autocomplete_candidates();
    if candidates.is_empty() || ac_rect.height < 3 || ac_rect.width < 24 {
        return;
    }
    let popup = ac_rect;
    let bg_elev = tok_color(theme, HxToken::Elev);
    let bg_soft = tok_color(theme, HxToken::Soft);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);
    fb.fill_rect(popup, Style::new().fg(fg_text).bg(bg_elev));
    draw_titled_box(fb, popup, " @file (Tab:complete) ", theme, bg_elev);
    let inner = popup.inner(1);
    let active_idx = store.daily.autocomplete_index.min(candidates.len() - 1);
    for (idx, path) in candidates.iter().enumerate() {
        let row = inner.y + idx as u16;
        if row >= inner.y + inner.height {
            break;
        }
        let selected = idx == active_idx;
        let rbg = if selected { bg_soft } else { bg_elev };
        let rfg = if selected { fg_primary } else { fg_text };
        fb.fill_rect(
            Rect::new(inner.x, row, inner.width, 1),
            Style::new().fg(rfg).bg(rbg),
        );
        let prefix = if selected { "▸ " } else { "  " };
        let clipped = ellipsize(path, usize::from(inner.width.saturating_sub(3)));
        fb.draw_spans(
            inner.x,
            row,
            inner.width,
            &[
                (prefix, Style::new().fg(fg_primary).bg(rbg).bold()),
                (&clipped, Style::new().fg(rfg).bg(rbg)),
            ],
        );
    }
}

pub(crate) fn render_approval_modal(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    stage_rect: Rect,
    theme: HxTheme,
    hit_map: &mut UiHitMap,
) {
    let Some((turn_id, _digest, reason)) = store.active_approval() else {
        return;
    };
    let bg_elev = tok_color(theme, HxToken::Elev);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_ok = tok_color(theme, HxToken::Ok);
    let fg_info = tok_color(theme, HxToken::Info);
    let fg_warn = tok_color(theme, HxToken::Warn);
    let fg_crit = tok_color(theme, HxToken::Crit);

    let approval_detail = store.active_approval_payload();
    let mut detail_lines: Vec<String> = Vec::new();
    if let Some(detail) = approval_detail {
        if let Some(ref target_path) = detail.target_path {
            detail_lines.push(format!("path: {target_path}"));
        }
        if let Some(ref cmd_prev) = detail.command_preview {
            detail_lines.push(format!("cmd : {cmd_prev}"));
        }
        if let Some(ref diff) = detail.unified_diff {
            for line in diff.lines().take(8) {
                detail_lines.push(line.to_owned());
            }
        }
    }
    let desired_h = (5u16)
        .saturating_add(detail_lines.len().min(10) as u16)
        .max(6);
    let modal_w = stage_rect.width.saturating_sub(4).min(78);
    let modal_h = stage_rect
        .height
        .saturating_sub(2)
        .clamp(5, desired_h.min(16));
    let mx = stage_rect.x + stage_rect.width.saturating_sub(modal_w) / 2;
    let my = stage_rect.y + stage_rect.height.saturating_sub(modal_h) / 2;
    let modal = Rect::new(mx, my, modal_w, modal_h);
    fb.fill_rect(modal, Style::new().fg(fg_text).bg(bg_elev));
    draw_titled_box(fb, modal, " PolicyGate Confirm ", theme, bg_elev);
    let inner = modal.inner(1);
    if inner.height >= 3 && inner.width >= 28 {
        let hdr = if inner.width >= 48 {
            format!("Turn #{turn_id} · [y] Approve once / [a] Session / [n] Deny")
        } else {
            format!("Turn #{turn_id} [y] Approve:")
        };
        fb.draw_text(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            &ellipsize(&hdr, usize::from(inner.width.saturating_sub(2))),
            Style::new().fg(fg_warn).bg(bg_elev).bold(),
        );
        fb.draw_text(
            inner.x + 1,
            inner.y + 1,
            inner.width.saturating_sub(2),
            &ellipsize(reason, usize::from(inner.width.saturating_sub(2))),
            Style::new().fg(fg_text).bg(bg_elev),
        );
        let btn_y = inner.y + inner.height.saturating_sub(1);
        let fg_muted = tok_color(theme, HxToken::Muted);
        for (idx, dline) in detail_lines.iter().enumerate() {
            let dy = inner.y + 2 + idx as u16;
            if dy >= btn_y {
                break;
            }
            fb.draw_text(
                inner.x + 1,
                dy,
                inner.width.saturating_sub(2),
                &ellipsize(dline, usize::from(inner.width.saturating_sub(2))),
                Style::new().fg(fg_muted).bg(bg_elev),
            );
        }
        let (app_lbl, ses_lbl, den_lbl) = ("[y] allow", "[a] session", "[n] deny");
        let mut bx = inner.x + 1;
        fb.draw_text(
            bx,
            btn_y,
            inner.width.saturating_sub(2),
            app_lbl,
            Style::new().fg(fg_ok).bg(bg_elev).bold(),
        );
        hit_map.modal_approve = Some(Rect::new(bx, btn_y, app_lbl.len() as u16, 1));
        bx = bx.saturating_add(app_lbl.len() as u16 + 2);
        if bx + (ses_lbl.len() as u16) < inner.x + inner.width {
            fb.draw_text(
                bx,
                btn_y,
                (inner.x + inner.width).saturating_sub(bx),
                ses_lbl,
                Style::new().fg(fg_info).bg(bg_elev).bold(),
            );
            hit_map.modal_session = Some(Rect::new(bx, btn_y, ses_lbl.len() as u16, 1));
            bx = bx.saturating_add(ses_lbl.len() as u16 + 2);
        }
        if bx + (den_lbl.len() as u16) <= inner.x + inner.width {
            fb.draw_text(
                bx,
                btn_y,
                (inner.x + inner.width).saturating_sub(bx),
                den_lbl,
                Style::new().fg(fg_crit).bg(bg_elev).bold(),
            );
            hit_map.modal_deny = Some(Rect::new(bx, btn_y, den_lbl.len() as u16, 1));
        }
    }
}

pub(crate) fn render_command_palette(
    _store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    body_rect: Rect,
    theme: HxTheme,
    selected_idx: usize,
    hit_map: &mut UiHitMap,
) {
    if body_rect.width < 32 || body_rect.height < 8 {
        return;
    }
    let bg_elev = tok_color(theme, HxToken::Elev);
    let bg_soft = tok_color(theme, HxToken::Soft);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);

    let modal_w = body_rect.width.saturating_sub(6).clamp(30, 82);
    let max_items = PALETTE_ENTRIES.len() as u16;
    let modal_h = body_rect
        .height
        .saturating_sub(2)
        .clamp(6, max_items.saturating_add(4));
    let mx = body_rect.x + body_rect.width.saturating_sub(modal_w) / 2;
    let my = body_rect.y + body_rect.height.saturating_sub(modal_h) / 2;
    let modal = Rect::new(mx, my, modal_w, modal_h);

    fb.fill_rect(modal, Style::new().fg(fg_text).bg(bg_elev));
    draw_titled_box_focused(
        fb,
        modal,
        " Command & Help Palette · Keybindings & Slash Commands (Esc:Close) ",
        theme,
        bg_elev,
        true,
    );
    let inner = modal.inner(1);
    if inner.height < 2 || inner.width < 20 {
        return;
    }
    let visible_rows = usize::from(inner.height.saturating_sub(1));
    let clamped_sel = selected_idx.min(PALETTE_ENTRIES.len().saturating_sub(1));
    let scroll_top = if clamped_sel >= visible_rows {
        clamped_sel + 1 - visible_rows
    } else {
        0
    };

    let key_col_w = if inner.width >= 54 { 24usize } else { 16usize };
    for (row_offset, (idx, entry)) in PALETTE_ENTRIES
        .iter()
        .enumerate()
        .skip(scroll_top)
        .take(visible_rows)
        .enumerate()
    {
        let row = inner.y + row_offset as u16;
        let is_sel = idx == clamped_sel;
        let rbg = if is_sel { bg_soft } else { bg_elev };
        let item_rect = Rect::new(inner.x, row, inner.width, 1);
        fb.fill_rect(item_rect, Style::new().fg(fg_text).bg(rbg));
        let prefix = if is_sel { "▸ " } else { "  " };
        let lbl = ellipsize(entry.label, key_col_w);
        let padded_lbl = format!("{lbl:<key_col_w$}");
        let desc_w = usize::from(inner.width).saturating_sub(key_col_w + 4);
        let desc = ellipsize(entry.desc, desc_w);
        fb.draw_spans(
            inner.x,
            row,
            inner.width,
            &[
                (prefix, Style::new().fg(fg_primary).bg(rbg).bold()),
                (
                    &padded_lbl,
                    Style::new()
                        .fg(if is_sel { fg_primary } else { fg_text })
                        .bg(rbg)
                        .bold(),
                ),
                (" ", Style::new().bg(rbg)),
                (&desc, Style::new().fg(fg_muted).bg(rbg)),
            ],
        );
        hit_map.palette_item_hits.push((idx, item_rect));
    }

    let foot_y = inner.y + inner.height - 1;
    let hint = "Click or Up/Down + Enter to run · Esc closes · [ / ] toggle rails";
    fb.draw_text(
        inner.x + 1,
        foot_y,
        inner.width.saturating_sub(2),
        &ellipsize(hint, usize::from(inner.width.saturating_sub(2))),
        Style::new().fg(fg_muted).bg(bg_elev),
    );
}
