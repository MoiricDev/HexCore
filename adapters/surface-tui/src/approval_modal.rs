#![forbid(unsafe_code)]

//! High-contrast PolicyGate approval modal overlay for `hexcore tui`.

use hexcore_ui::UiWorkspaceStore;
use hexcore_ui::tokens::{HxTheme, HxToken};

use crate::layout::{UiHitMap, ellipsize, tok_color};
use crate::render::{FrameBuffer, Rect, Style};

fn dim_backdrop(fb: &mut FrameBuffer, rect: Rect, theme: HxTheme) {
    let dim_fg = tok_color(theme, HxToken::Muted);
    let dim_bg = tok_color(theme, HxToken::Canvas);
    for row in rect.y..rect.y.saturating_add(rect.height) {
        for col in rect.x..rect.x.saturating_add(rect.width) {
            if let Some(cell) = fb.cell_mut(col, row) {
                cell.style = Style::new().fg(dim_fg).bg(dim_bg);
            }
        }
    }
}

fn draw_double_alert_box(
    fb: &mut FrameBuffer,
    rect: Rect,
    title: &str,
    theme: HxTheme,
    bg: crate::render::Color,
) {
    if rect.width < 2 || rect.height < 2 {
        return;
    }
    let border_style = Style::new()
        .fg(tok_color(theme, HxToken::Warn))
        .bg(bg)
        .bold();
    let title_style = Style::new()
        .fg(tok_color(theme, HxToken::OnPrimary))
        .bg(tok_color(theme, HxToken::Warn))
        .bold();
    let right = rect.x + rect.width - 1;
    let bottom = rect.y + rect.height - 1;
    fb.set_cell(rect.x, rect.y, '┌', border_style);
    fb.set_cell(right, rect.y, '┐', border_style);
    fb.set_cell(rect.x, bottom, '└', border_style);
    fb.set_cell(right, bottom, '┘', border_style);
    for x in (rect.x + 1)..right {
        fb.set_cell(x, rect.y, '─', border_style);
        fb.set_cell(x, bottom, '─', border_style);
    }
    for y in (rect.y + 1)..bottom {
        fb.set_cell(rect.x, y, '│', border_style);
        fb.set_cell(right, y, '│', border_style);
    }
    if !title.is_empty() && rect.width > 4 {
        let clipped = ellipsize(title, usize::from(rect.width - 4));
        fb.draw_text(rect.x + 2, rect.y, rect.width - 4, &clipped, title_style);
    }
}

fn draw_button_pill(
    fb: &mut FrameBuffer,
    x: u16,
    y: u16,
    max_right: u16,
    label: &str,
    style: Style,
) -> Option<Rect> {
    let w = label.chars().count() as u16;
    if x.saturating_add(w) > max_right {
        return None;
    }
    let rect = Rect::new(x, y, w, 1);
    fb.fill_rect(rect, style);
    fb.draw_text(x, y, w, label, style);
    Some(rect)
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
    dim_backdrop(fb, stage_rect, theme);

    let bg_elev = tok_color(theme, HxToken::Elev);
    let bg_canvas = tok_color(theme, HxToken::Canvas);
    let fg_text = tok_color(theme, HxToken::Text);
    let fg_on_accent = tok_color(theme, HxToken::OnPrimary);
    let bg_ok = tok_color(theme, HxToken::Ok);
    let bg_info = tok_color(theme, HxToken::Info);
    let bg_warn = tok_color(theme, HxToken::Warn);
    let bg_crit = tok_color(theme, HxToken::Crit);

    let mut detail_lines: Vec<String> = Vec::new();
    if let Some(detail) = store.active_approval_payload() {
        if let Some(ref target_path) = detail.target_path {
            detail_lines.push(format!("path : {target_path}"));
        }
        if let Some(ref cmd_prev) = detail.command_preview {
            let lbl = if matches!(
                detail.tool_name.as_str(),
                "web_verify_fact" | "web_fetch_external"
            ) {
                "query"
            } else {
                "cmd  "
            };
            detail_lines.push(format!("{lbl}: {cmd_prev}"));
        }
        if let Some(ref diff) = detail.unified_diff {
            for line in diff.lines().take(8) {
                detail_lines.push(line.to_owned());
            }
        }
    }
    let desired_h = (6u16)
        .saturating_add(detail_lines.len().min(10) as u16)
        .max(7);
    let modal_w = stage_rect.width.saturating_sub(4).min(80);
    let modal_h = stage_rect
        .height
        .saturating_sub(2)
        .clamp(6, desired_h.min(18));
    let mx = stage_rect.x + stage_rect.width.saturating_sub(modal_w) / 2;
    let my = stage_rect.y + stage_rect.height.saturating_sub(modal_h) / 2;
    let modal = Rect::new(mx, my, modal_w, modal_h);

    let shadow_x = modal.x.saturating_add(modal.width);
    if shadow_x < stage_rect.x.saturating_add(stage_rect.width) {
        fb.fill_rect(
            Rect::new(shadow_x, modal.y.saturating_add(1), 1, modal.height),
            Style::new().bg(bg_canvas),
        );
    }
    let shadow_y = modal.y.saturating_add(modal.height);
    if shadow_y < stage_rect.y.saturating_add(stage_rect.height) {
        fb.fill_rect(
            Rect::new(modal.x.saturating_add(1), shadow_y, modal.width, 1),
            Style::new().bg(bg_canvas),
        );
    }

    fb.fill_rect(modal, Style::new().fg(fg_text).bg(bg_elev));
    draw_double_alert_box(
        fb,
        modal,
        " ⚠ ACTION REQUIRED · PolicyGate Confirm ",
        theme,
        bg_elev,
    );
    let inner = modal.inner(1);
    if inner.height < 3 || inner.width < 24 {
        return;
    }

    let hdr_style = Style::new().fg(fg_on_accent).bg(bg_warn).bold();
    fb.fill_rect(Rect::new(inner.x, inner.y, inner.width, 1), hdr_style);
    let hdr = if inner.width >= 52 {
        format!(" Turn #{turn_id} · WAITING FOR INPUT · [y] Approve / [a] Session / [n] Deny")
    } else {
        format!(" Turn #{turn_id} · [y] Approve / [n] Deny")
    };
    fb.draw_text(
        inner.x,
        inner.y,
        inner.width,
        &ellipsize(&hdr, usize::from(inner.width)),
        hdr_style,
    );

    fb.draw_text(
        inner.x + 1,
        inner.y + 1,
        inner.width.saturating_sub(2),
        &ellipsize(reason, usize::from(inner.width.saturating_sub(2))),
        Style::new().fg(fg_text).bg(bg_elev).bold(),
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

    let max_right = inner.x.saturating_add(inner.width);
    let mut bx = inner.x + 1;
    if let Some(r) = draw_button_pill(
        fb,
        bx,
        btn_y,
        max_right,
        " [y] allow ",
        Style::new().fg(fg_on_accent).bg(bg_ok).bold(),
    ) {
        hit_map.modal_approve = Some(r);
        bx = r.x.saturating_add(r.width + 2);
    }
    if let Some(r) = draw_button_pill(
        fb,
        bx,
        btn_y,
        max_right,
        " [a] session ",
        Style::new().fg(fg_on_accent).bg(bg_info).bold(),
    ) {
        hit_map.modal_session = Some(r);
        bx = r.x.saturating_add(r.width + 2);
    }
    if let Some(r) = draw_button_pill(
        fb,
        bx,
        btn_y,
        max_right,
        " [n] deny ",
        Style::new().fg(fg_on_accent).bg(bg_crit).bold(),
    ) {
        hit_map.modal_deny = Some(r);
    }
}
