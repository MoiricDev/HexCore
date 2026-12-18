#![forbid(unsafe_code)]

//! Rich styled timeline card renderer for `adapters/surface-tui`:
//! collapsible thinking blocks and live `TimelineCard::ToolCall` cards with
//! exit-code and SHA-256 badges.
//!
//! Time complexity: `O(B_visible)` over lines in visible viewport cards.
//! Space complexity: `O(V_rows)` styled span rows for the visible viewport.

use std::path::Path;

use hexcore_ports::json::Json;
use hexcore_ui::tokens::{HxTheme, HxToken};
use hexcore_ui::visual_catalog::{
    FlowGraphSpec, clip_to_display_width, display_width, render_flow_graph_unicode,
};
use hexcore_ui::{StatusTone, TimelineCard, UiWorkspaceStore};

use crate::graphics::{
    TerminalGraphicsCap, compute_aspect_cell_dims, load_confined_diagram_png,
    load_confined_diagram_png_in, load_confined_diagram_sixel, load_confined_diagram_sixel_in,
    read_png_dimensions,
};
use crate::layout::{ellipsize, tok_color, wrap_text_lines};
use crate::markdown::{StyledRow, append_markdown_rows, style_diff_line, style_flow_graph_line};
use crate::render::Style;

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_card_rows(
    store: &UiWorkspaceStore,
    card: &TimelineCard,
    card_idx: usize,
    think_expanded: bool,
    body_w: usize,
    theme: HxTheme,
    graphics_cap: TerminalGraphicsCap,
    diagrams_dir: Option<&Path>,
    max_image_rows: usize,
    rows: &mut Vec<StyledRow>,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);
    let crit = tok_color(theme, HxToken::Crit);
    let info = tok_color(theme, HxToken::Info);

    match card {
        TimelineCard::Message {
            is_user,
            body,
            reasoning,
            streaming,
            ..
        } => {
            let (badge, badge_fg) = if *is_user {
                ("YOU", primary)
            } else {
                ("HEX", ok)
            };
            let mut badge_opt = Some((badge, badge_fg));
            if let Some(reas) = reasoning.as_deref()
                && !reas.trim().is_empty()
            {
                let line_cnt = reas.lines().count().max(1);
                let unit = if line_cnt == 1 { "line" } else { "lines" };
                let is_thinking_live = *streaming && body.trim().is_empty();
                let header_text = if is_thinking_live {
                    const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
                    let spin = SPIN[(store.tick_count as usize) % SPIN.len()];
                    let bar_pos = ((store.tick_count / 2) as usize) % 8;
                    let mut shimmer = String::with_capacity(10);
                    for p in 0..8 {
                        shimmer.push(if p == bar_pos { '●' } else { '━' });
                    }
                    let hint = if think_expanded {
                        "click to collapse"
                    } else {
                        "click to expand"
                    };
                    format!("{spin} THINKING… ({line_cnt} {unit}) · {shimmer} · {hint}")
                } else if think_expanded {
                    format!("▾ THINK ({line_cnt} {unit} · click or Ctrl+R)")
                } else {
                    format!("▸ THINK ({line_cnt} {unit} hidden · click or Ctrl+R)")
                };
                let hdr_style = if is_thinking_live || think_expanded {
                    Style::new().fg(info).bg(bg).bold()
                } else {
                    Style::new().fg(muted).bg(bg)
                };
                let mut hdr_row = StyledRow::new(badge_opt.take(), vec![(header_text, hdr_style)]);
                hdr_row.think_card_idx = Some(card_idx);
                rows.push(hdr_row);
                if think_expanded {
                    let think_w = body_w.saturating_sub(2).max(12);
                    for rline in reas.lines().take(256) {
                        for w in wrap_text_lines(rline, think_w, 32) {
                            rows.push(StyledRow::new(
                                None,
                                vec![
                                    ("│ ".to_owned(), Style::new().fg(info).bg(bg)),
                                    (w, Style::new().fg(muted).bg(bg)),
                                ],
                            ));
                        }
                    }
                }
            }
            append_markdown_rows(body, body_w, theme, badge_opt, *streaming, rows);
        }
        TimelineCard::ToolCall {
            tool_name,
            args_preview,
            running,
            exit_code,
            duration_ms,
            stdout_sha256,
            diff_preview,
            output_preview,
            ..
        } => {
            let (st_lbl, st_fg) = if *running {
                ("RUNNING", warn)
            } else if exit_code == &Some(0) || exit_code.is_none() {
                ("OK", ok)
            } else {
                ("ERR", crit)
            };
            let exit_txt = exit_code.map_or(String::new(), |c| format!(" exit:{c}"));
            let dur_txt = duration_ms.map_or(String::new(), |ms| format!(" {ms}ms"));
            let sha_txt = match stdout_sha256.as_deref() {
                Some(s) if s.len() >= 8 => format!(" sha:{}", &s[..8]),
                Some(s) if !s.is_empty() => format!(" sha:{s}"),
                _ => String::new(),
            };
            rows.push(StyledRow::new(
                Some(("TOL", info)),
                vec![
                    (
                        ellipsize(tool_name, body_w.min(22)),
                        Style::new().fg(primary).bg(bg).bold(),
                    ),
                    (" [".to_owned(), Style::new().fg(muted).bg(bg)),
                    (
                        format!("{st_lbl}{exit_txt}"),
                        Style::new().fg(st_fg).bg(bg).bold(),
                    ),
                    ("]".to_owned(), Style::new().fg(muted).bg(bg)),
                    (
                        ellipsize(&format!("{dur_txt}{sha_txt}"), body_w.saturating_sub(28)),
                        Style::new().fg(muted).bg(bg),
                    ),
                ],
            ));
            let clean_args = summarize_tool_args(tool_name, args_preview);
            if !clean_args.is_empty() {
                rows.push(StyledRow::new(
                    None,
                    vec![(
                        ellipsize(&clean_args, body_w),
                        Style::new().fg(muted).bg(bg),
                    )],
                ));
            }
            if let Some(diff) = diff_preview.as_deref() {
                for line in diff.lines().take(8) {
                    rows.push(StyledRow::new(
                        None,
                        vec![style_diff_line(line, body_w, theme)],
                    ));
                }
            } else if tool_name == "emit_visual_graph"
                && append_visual_tool_output_rows(
                    output_preview,
                    card_idx,
                    body_w,
                    theme,
                    graphics_cap,
                    diagrams_dir,
                    max_image_rows,
                    rows,
                )
            {
            } else if !output_preview.trim().is_empty() {
                let clean_out = summarize_tool_output(output_preview);
                for line in clean_out.lines().take(2) {
                    if !line.trim().is_empty() {
                        rows.push(StyledRow::new(
                            None,
                            vec![(ellipsize(line, body_w), Style::new().fg(fg).bg(bg))],
                        ));
                    }
                }
            }
        }
        TimelineCard::WorkflowExecution {
            title,
            pct,
            status_line,
            ..
        } => rows.push(StyledRow::new(
            Some(("FLW", info)),
            vec![(
                ellipsize(&format!("{title} ({pct}%) · {status_line}"), body_w),
                Style::new().fg(fg).bg(bg),
            )],
        )),
        TimelineCard::Evidence { title, summary, .. } => rows.push(StyledRow::new(
            Some(("EVD", ok)),
            vec![
                (
                    format!("{}: ", ellipsize(title, body_w / 2)),
                    Style::new().fg(ok).bg(bg).bold(),
                ),
                (
                    ellipsize(summary, body_w.saturating_sub(title.len() + 2)),
                    Style::new().fg(fg).bg(bg),
                ),
            ],
        )),
        TimelineCard::SystemNotice { tone, text } => {
            let t_fg = match tone {
                StatusTone::Warn | StatusTone::Attention => warn,
                StatusTone::Crit => crit,
                StatusTone::Ok => ok,
                _ => muted,
            };
            for (li, line) in wrap_text_lines(text, body_w, 2).into_iter().enumerate() {
                rows.push(StyledRow::new(
                    (li == 0).then_some(("SYS", t_fg)),
                    vec![(line, Style::new().fg(t_fg).bg(bg))],
                ));
            }
        }
        TimelineCard::ApprovalRequired { question, .. } => {
            for (li, line) in wrap_text_lines(question, body_w, 2).into_iter().enumerate() {
                rows.push(StyledRow::new(
                    (li == 0).then_some(("GTE", warn)),
                    vec![(line, Style::new().fg(warn).bg(bg).bold())],
                ));
            }
        }
    }
    rows.push(StyledRow::blank());
}

fn extract_json_str<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(&rest[..idx]);
        }
    }
    Some(rest)
}

fn summarize_tool_args(tool_name: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if !trimmed.starts_with('{') {
        return trimmed.to_owned();
    }
    let repo = extract_json_str(trimmed, "repo");
    let mut parts: Vec<String> = Vec::new();
    if let Some(r) = repo {
        parts.push(r.to_owned());
    }
    match tool_name {
        "cargo_verify" => {
            if let Some(mode) = extract_json_str(trimmed, "mode") {
                parts.push(format!("cargo {mode}"));
            }
            if let Some(pkg) = extract_json_str(trimmed, "package") {
                parts.push(format!("-p {pkg}"));
            }
        }
        "grep_search" | "search_literals" | "search_regex" => {
            if let Some(pat) = extract_json_str(trimmed, "pattern") {
                parts.push(format!("\"{pat}\""));
            }
            if let Some(sub) = extract_json_str(trimmed, "subpath") {
                parts.push(sub.to_owned());
            }
        }
        "read_file" | "read_slice" | "edit_file" | "write_file" | "ast_outline" => {
            if let Some(path) = extract_json_str(trimmed, "rel_path") {
                parts.push(path.to_owned());
            }
            if let Some(sym) = extract_json_str(trimmed, "symbol") {
                parts.push(format!("sym:{sym}"));
            }
        }
        "shell_exec" => {
            if let Some(cmd) =
                extract_json_str(trimmed, "command").or_else(|| extract_json_str(trimmed, "cmd"))
            {
                parts.push(cmd.to_owned());
            }
        }
        "exec_command" => {
            if let Some(prog) = extract_json_str(trimmed, "program") {
                parts.push(prog.to_owned());
            }
        }
        "find_files" | "list_dir" => {
            if let Some(p) = extract_json_str(trimmed, "rel_path")
                .or_else(|| extract_json_str(trimmed, "glob"))
                .or_else(|| extract_json_str(trimmed, "pattern"))
            {
                parts.push(p.to_owned());
            }
        }
        _ => {
            for key in [
                "title", "command", "rel_path", "pattern", "query", "mode", "program",
            ] {
                if let Some(v) = extract_json_str(trimmed, key) {
                    parts.push(v.to_owned());
                    break;
                }
            }
        }
    }
    if parts.is_empty() {
        return String::from("(structured args)");
    }
    parts.join(" · ")
}

fn summarize_tool_output(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let is_json_fragment = trimmed.starts_with('"')
        && (trimmed.contains("exit_code") || trimmed.contains("stdout_sha256"));
    if !trimmed.starts_with('{') && !is_json_fragment {
        return trimmed.to_owned();
    }
    if let Some(err) = extract_json_str(trimmed, "error") {
        return format!("error: {err}");
    }
    if let Some(out) = extract_json_str(trimmed, "output")
        .or_else(|| extract_json_str(trimmed, "status"))
        .or_else(|| extract_json_str(trimmed, "summary"))
    {
        return out.replace("\\n", "\n");
    }
    if trimmed.contains("\"hits\"") {
        let count = trimmed.matches("\"path\"").count();
        if let Some(first) = extract_json_str(trimmed, "path") {
            return format!("{count} match(es) · {first}");
        }
        return format!("{count} match(es)");
    }
    if trimmed.contains("\"files\"") {
        let count = trimmed.matches("\"rel_path\"").count();
        if let Some(first) = extract_json_str(trimmed, "rel_path") {
            return format!("{count} file(s) · {first}");
        }
        return format!("{count} file(s)");
    }
    if let Some(path) =
        extract_json_str(trimmed, "rel_path").or_else(|| extract_json_str(trimmed, "path"))
    {
        return format!("verified · {path}");
    }
    if let Some(sha) = extract_json_str(trimmed, "stdout_sha256") {
        return format!("verified · sha:{}", &sha[..sha.len().min(8)]);
    }
    if trimmed.contains("\"exit_code\":0") || trimmed.contains("\"ok\":true") {
        return String::from("ok");
    }
    if trimmed.contains("\"ok\":false") {
        return String::from("failed");
    }
    String::from("(structured result)")
}

/// Renders `emit_visual_graph` JSON output inline into transcript `rows`:
/// - Kitty terminals: aspect-preserving native Kitty PNG placement
/// - Sixel terminals: native DEC Sixel placement
/// - Standard Truecolor terminals (e.g. Ptyxis/VTE): live-reflowed 2D spatial rounded-box diagram
///
/// Always attaches a clickable `[Open PNG]` / `[Open SVG]` button directly on the `[VIS]` header (`O(V*E + W*H)`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_visual_tool_output_rows(
    output_preview: &str,
    card_idx: usize,
    body_w: usize,
    theme: HxTheme,
    graphics_cap: TerminalGraphicsCap,
    diagrams_dir: Option<&Path>,
    max_image_rows: usize,
    rows: &mut Vec<StyledRow>,
) -> bool {
    let Ok(parsed) = Json::parse(output_preview.trim()) else {
        return false;
    };
    let live_spec = parsed
        .field("spec")
        .and_then(|v| FlowGraphSpec::from_json(v).ok());
    let fallback_lines = parsed.field("unicode_lines").and_then(Json::as_array);
    let bg = tok_color(theme, HxToken::Canvas);
    let soft = tok_color(theme, HxToken::Soft);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let info = tok_color(theme, HxToken::Info);

    let title_str = live_spec
        .as_ref()
        .map(|s| s.title.trim())
        .or_else(|| {
            fallback_lines
                .and_then(|arr| arr.first())
                .and_then(Json::as_str)
        })
        .unwrap_or("Visual Graph");

    let open_target: Option<(&str, &str)> = parsed
        .field("png_path")
        .and_then(Json::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|p| ("[Open PNG]", p))
        .or_else(|| {
            parsed
                .field("svg_path")
                .and_then(Json::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(|p| ("[Open SVG]", p))
        });

    let build_header_row = || -> StyledRow {
        if let Some((btn_label, target_path)) = open_target {
            let btn_w = btn_label.len();
            let title_budget = body_w.saturating_sub(btn_w + 2).max(8);
            let clipped_title = clip_to_display_width(title_str, title_budget);
            let title_cols = display_width(&clipped_title);
            let btn_offset = u16::try_from(title_cols + 2).unwrap_or(u16::MAX);
            let mut row = StyledRow::new(
                Some(("VIS", info)),
                vec![
                    (clipped_title, Style::new().fg(primary).bg(bg).bold()),
                    ("  ".to_owned(), Style::new().bg(bg)),
                    (
                        btn_label.to_owned(),
                        Style::new().fg(primary).bg(soft).bold(),
                    ),
                ],
            );
            row.diagram_open_btn = Some((btn_offset, btn_w as u16, target_path.to_owned()));
            row
        } else {
            let clipped_title = clip_to_display_width(title_str, body_w);
            StyledRow::new(
                Some(("VIS", info)),
                style_flow_graph_line(&clipped_title, theme, true),
            )
        }
    };

    // 1. Native Kitty PNG placement with IHDR aspect-ratio preservation.
    if graphics_cap == TerminalGraphicsCap::Kitty
        && let Some(raw_png_path) = parsed
            .field("png_path")
            .and_then(Json::as_str)
            .filter(|raw| !raw.trim().is_empty())
        && let Some(bytes) = match diagrams_dir {
            Some(dir) => load_confined_diagram_png_in(dir, raw_png_path),
            None => load_confined_diagram_png(raw_png_path),
        }
        && bytes.starts_with(b"\x89PNG\r\n\x1a\n")
    {
        rows.push(build_header_row());
        let image_id = u32::try_from(card_idx).unwrap_or(0).saturating_add(1);
        let max_cols = u16::try_from(body_w).unwrap_or(u16::MAX).max(1);
        let max_rows = u16::try_from(max_image_rows.clamp(1, 24)).unwrap_or(16);
        let (target_cols, slot_rows) = match read_png_dimensions(&bytes) {
            Some((iw, ih)) => compute_aspect_cell_dims(iw, ih, max_cols, max_rows),
            None => (max_cols, max_rows.min(14)),
        };
        for _ in 0..slot_rows {
            let mut slot = StyledRow::blank();
            slot.image_slot = Some((
                image_id,
                TerminalGraphicsCap::Kitty,
                raw_png_path.to_owned(),
                Some(target_cols),
            ));
            rows.push(slot);
        }
        return true;
    }

    // 2. Native DEC Sixel placement when a confined `.six` payload is available.
    if graphics_cap == TerminalGraphicsCap::Sixel
        && let Some(raw_six_path) = parsed
            .field("sixel_path")
            .and_then(Json::as_str)
            .filter(|raw| !raw.trim().is_empty())
        && match diagrams_dir {
            Some(dir) => load_confined_diagram_sixel_in(dir, raw_six_path),
            None => load_confined_diagram_sixel(raw_six_path),
        }
        .is_some()
    {
        rows.push(build_header_row());
        let image_id = u32::try_from(card_idx).unwrap_or(0).saturating_add(1);
        let slot_rows = max_image_rows.clamp(6, 20);
        for _ in 0..slot_rows {
            let mut slot = StyledRow::blank();
            slot.image_slot = Some((
                image_id,
                TerminalGraphicsCap::Sixel,
                raw_six_path.to_owned(),
                None,
            ));
            rows.push(slot);
        }
        return true;
    }

    // 3. Universal Truecolor 2D spatial rounded-box canvas (live-reflowed to `body_w`).
    let rendered_lines: Vec<String> = if let Some(ref spec) = live_spec {
        render_flow_graph_unicode(spec, body_w)
    } else {
        let Some(arr) = fallback_lines else {
            return false;
        };
        arr.iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect()
    };
    if rendered_lines.is_empty() {
        return false;
    }

    rows.push(build_header_row());
    let body_lines: Vec<&String> = rendered_lines.iter().skip(1).take(160).collect();
    let last_idx = body_lines.len().saturating_sub(1);
    for (i, line) in body_lines.iter().enumerate() {
        let clipped = clip_to_display_width(line, body_w);
        if i == last_idx
            && let Some((btn_label, target_path)) = open_target
        {
            let btn_w = btn_label.len();
            let line_cols = display_width(&clipped);
            if line_cols + 3 + btn_w <= body_w {
                let mut spans = style_flow_graph_line(&clipped, theme, false);
                spans.push(("   ".to_owned(), Style::new().bg(bg)));
                spans.push((
                    btn_label.to_owned(),
                    Style::new().fg(primary).bg(soft).bold(),
                ));
                let mut row = StyledRow::new(None, spans);
                let btn_off = u16::try_from(line_cols + 3).unwrap_or(u16::MAX);
                row.diagram_open_btn = Some((btn_off, btn_w as u16, target_path.to_owned()));
                rows.push(row);
                continue;
            }
        }
        rows.push(StyledRow::new(
            None,
            style_flow_graph_line(&clipped, theme, false),
        ));
    }
    true
}
