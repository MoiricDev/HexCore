#![forbid(unsafe_code)]

//! Chrome sub-renderers for [`crate::layout`]: Multi-line Composer, Two-Group
//! Actionable Footer Bar, and PolicyGate Confirm Modal.
//!
//! Time complexity: `O(W * H_chrome)`. Space complexity: `O(W)`.

use hexcore_ui::UiWorkspaceStore;
use hexcore_ui::tokens::{HxTheme, HxToken};

use crate::layout::{UiHitMap, draw_titled_box, ellipsize, tok_color};
use crate::render::{FrameBuffer, Rect, Style};

pub(crate) fn render_composer(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    composer_rect: Rect,
    theme: HxTheme,
) {
    let bg_elev = tok_color(theme, HxToken::Elev);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);

    fb.fill_rect(composer_rect, Style::new().fg(fg_text).bg(bg_elev));
    let comp_title = if composer_rect.width < 92 {
        format!(
            " Composer ({}) · Enter:Send · Tab:@file ",
            store.composer_lane.label()
        )
    } else {
        format!(
            " Composer ({}) · Enter:Send · Alt+Enter:Newline · Tab:@file · Up/Down:History ",
            store.composer_lane.label()
        )
    };
    draw_titled_box(fb, composer_rect, &comp_title, theme, bg_elev);
    let comp_inner = composer_rect.inner(1);
    if comp_inner.width > 3 && comp_inner.height > 0 {
        let lines: Vec<&str> = if store.composer_input.is_empty() {
            vec!["Ask anything, @file, /mode, /improve <plane>, /realms, /session ..."]
        } else {
            store.composer_input.split('\n').collect()
        };
        let is_placeholder = store.composer_input.is_empty();
        let skip = lines.len().saturating_sub(usize::from(comp_inner.height));
        for (i, line) in lines.iter().skip(skip).enumerate() {
            let row = comp_inner.y + i as u16;
            let prefix = if i == 0 { " > " } else { "   " };
            let st = if is_placeholder {
                Style::new().fg(fg_muted).bg(bg_elev)
            } else {
                Style::new().fg(fg_text).bg(bg_elev)
            };
            let clipped = ellipsize(line, usize::from(comp_inner.width.saturating_sub(4)));
            fb.draw_spans(
                comp_inner.x,
                row,
                comp_inner.width,
                &[
                    (prefix, Style::new().fg(fg_primary).bg(bg_elev).bold()),
                    (&clipped, st),
                ],
            );
        }
    }
}

pub(crate) fn render_footer(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    footer_rect: Rect,
    theme: HxTheme,
    hit_map: &mut UiHitMap,
) {
    let bg_surface = tok_color(theme, HxToken::Surface);
    let fg_muted = tok_color(theme, HxToken::Muted);
    let fg_primary = tok_color(theme, HxToken::PrimaryText);
    let fg_ok = tok_color(theme, HxToken::Ok);
    let fg_crit = tok_color(theme, HxToken::Crit);
    let fg_info = tok_color(theme, HxToken::Info);

    fb.fill_rect(footer_rect, Style::new().fg(fg_muted).bg(bg_surface));
    let mut x = footer_rect.x + 1;
    let y = footer_rect.y;
    let send_lbl = "[Enter] Send";
    fb.draw_text(
        x,
        y,
        footer_rect.width.saturating_sub(x),
        send_lbl,
        Style::new().fg(fg_ok).bg(bg_surface).bold(),
    );
    hit_map.btn_send = Rect::new(x, y, send_lbl.len() as u16, 1);
    x = x.saturating_add(send_lbl.len() as u16 + 2);

    let reas_lbl = if store.show_reasoning {
        "[Ctrl+R] Think:ON"
    } else {
        "[Ctrl+R] Think:OFF"
    };
    fb.draw_text(
        x,
        y,
        footer_rect.width.saturating_sub(x),
        reas_lbl,
        Style::new().fg(fg_info).bg(bg_surface),
    );
    hit_map.btn_reasoning = Rect::new(x, y, reas_lbl.len() as u16, 1);
    x = x.saturating_add(reas_lbl.len() as u16 + 2);

    if matches!(
        store.turn_status,
        hexcore_ports::surface::TurnStatus::Active
    ) {
        let abort_lbl = "[Esc] Abort";
        fb.draw_text(
            x,
            y,
            footer_rect.width.saturating_sub(x),
            abort_lbl,
            Style::new().fg(fg_crit).bg(bg_surface).bold(),
        );
        hit_map.btn_abort = Some(Rect::new(x, y, abort_lbl.len() as u16, 1));
        x = x.saturating_add(abort_lbl.len() as u16 + 2);
    }

    let quit_lbl = "[Ctrl+Q] Quit";
    if x + (quit_lbl.len() as u16) < footer_rect.x + footer_rect.width {
        fb.draw_text(
            x,
            y,
            footer_rect.width.saturating_sub(x),
            quit_lbl,
            Style::new().fg(fg_muted).bg(bg_surface),
        );
        hit_map.btn_quit = Rect::new(x, y, quit_lbl.len() as u16, 1);
        x = x.saturating_add(quit_lbl.len() as u16 + 2);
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

    let modal_w = stage_rect.width.saturating_sub(4).min(72);
    let modal_h = stage_rect.height.saturating_sub(2).clamp(5, 7);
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
