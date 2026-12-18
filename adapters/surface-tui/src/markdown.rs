#![forbid(unsafe_code)]

//! Streaming `O(B)` Markdown, GFM Table, Rust code, and unified `+`/`-` diff
//! renderer for `adapters/surface-tui` [`crate::cards`].
//!
//! Lexes inline spans (`**bold**`, `` `code` ``, `[label](url)`) *before*
//! word-wrapping so styles never leak across line breaks during real-time
//! token streaming. Renders GFM pipe tables into aligned Unicode columns.
//!
//! Time complexity: `O(B_visible)` linear pass over visible card bytes.
//! Space complexity: `O(V_rows)` styled span rows for the visible viewport.

use hexcore_ui::tokens::{HxTheme, HxToken};
use hexcore_ui::visual_catalog::{FlowGraphSpec, clip_to_display_width, render_flow_graph_unicode};

use crate::graphics::TerminalGraphicsCap;
use crate::layout::{ellipsize, tok_color};
use crate::render::{Color, Style, char_display_width};

pub(crate) type StyledSpan = (String, Style);

pub(crate) struct StyledRow {
    pub badge: Option<(&'static str, Color)>,
    pub spans: Vec<StyledSpan>,
    pub tool_group_start: Option<usize>,
    pub think_card_idx: Option<usize>,
    pub image_slot: Option<(u32, TerminalGraphicsCap, String, Option<u16>)>,
    pub diagram_open_btn: Option<(u16, u16, String)>,
}

impl StyledRow {
    pub(crate) fn new(badge: Option<(&'static str, Color)>, spans: Vec<StyledSpan>) -> Self {
        Self {
            badge,
            spans,
            tool_group_start: None,
            think_card_idx: None,
            image_slot: None,
            diagram_open_btn: None,
        }
    }

    pub(crate) fn blank() -> Self {
        Self {
            badge: None,
            spans: Vec::new(),
            tool_group_start: None,
            think_card_idx: None,
            image_slot: None,
            diagram_open_btn: None,
        }
    }
}

const RUST_KEYWORDS: &[&str] = &[
    "pub", "fn", "struct", "enum", "impl", "trait", "let", "mut", "const", "use", "mod", "match",
    "if", "else", "for", "while", "return", "true", "false", "self", "Self",
];

pub(crate) fn style_diff_line(line: &str, body_w: usize, theme: HxTheme) -> StyledSpan {
    let bg = tok_color(theme, HxToken::Canvas);
    let clipped = ellipsize(&format!("│ {line}"), body_w);
    if line.starts_with('+') && !line.starts_with("+++") {
        (
            clipped,
            Style::new().fg(tok_color(theme, HxToken::Ok)).bg(bg),
        )
    } else if line.starts_with('-') && !line.starts_with("---") {
        (
            clipped,
            Style::new().fg(tok_color(theme, HxToken::Crit)).bg(bg),
        )
    } else if line.starts_with("@@") {
        (
            clipped,
            Style::new()
                .fg(tok_color(theme, HxToken::Info))
                .bg(bg)
                .bold(),
        )
    } else {
        (
            clipped,
            Style::new().fg(tok_color(theme, HxToken::Muted)).bg(bg),
        )
    }
}

/// Renders Markdown `body` into `rows` using single-pass block + inline-first lexing (`O(B)`).
pub(crate) fn append_markdown_rows(
    body: &str,
    body_w: usize,
    theme: HxTheme,
    mut badge_opt: Option<(&'static str, Color)>,
    streaming: bool,
    rows: &mut Vec<StyledRow>,
) {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let info = tok_color(theme, HxToken::Info);
    let border = tok_color(theme, HxToken::Border);

    let prose_w = body_w.clamp(16, 112);
    let raw_lines: Vec<&str> = body.lines().collect();
    let mut i = 0usize;
    let mut in_fence = false;
    let mut is_diff_fence = false;
    let mut is_graph_fence = false;
    let mut graph_buf: Vec<&str> = Vec::new();
    let mut line_budget = 0usize;

    while i < raw_lines.len() && line_budget < 512 {
        let raw = raw_lines[i];
        let trimmed = raw.trim_start();

        if trimmed.starts_with("```") {
            if !in_fence {
                let lang = trimmed.trim_start_matches('`').trim();
                in_fence = true;
                is_diff_fence = lang.contains("diff");
                is_graph_fence = lang.eq_ignore_ascii_case("hexcore-graph");
                graph_buf.clear();
            } else {
                if is_graph_fence {
                    let added = render_fenced_flow_graph(
                        &graph_buf,
                        prose_w,
                        body_w,
                        theme,
                        &mut badge_opt,
                        rows,
                    );
                    line_budget += added;
                }
                in_fence = false;
                is_diff_fence = false;
                is_graph_fence = false;
                graph_buf.clear();
            }
            i += 1;
            continue;
        }
        if in_fence {
            if is_graph_fence {
                graph_buf.push(raw);
                i += 1;
                continue;
            }
            line_budget += 1;
            let spans = if is_diff_fence || raw.starts_with('+') || raw.starts_with('-') {
                vec![style_diff_line(raw, body_w, theme)]
            } else {
                highlight_code_line(raw, body_w, theme)
            };
            rows.push(StyledRow::new(badge_opt.take(), spans));
            i += 1;
            continue;
        }

        // GFM pipe table block: header line + `|---|` separator + data rows.
        if is_table_row(trimmed)
            && i + 1 < raw_lines.len()
            && is_table_separator(raw_lines[i + 1].trim_start())
        {
            let start = i;
            i += 2;
            while i < raw_lines.len() && is_table_row(raw_lines[i].trim_start()) {
                i += 1;
            }
            let added = render_markdown_table(
                &raw_lines[start..i],
                body_w.min(112),
                theme,
                &mut badge_opt,
                rows,
            );
            line_budget += added;
            continue;
        }

        if trimmed.is_empty() {
            if rows
                .last()
                .is_some_and(|r| r.badge.is_some() || !r.spans.is_empty())
            {
                line_budget += 1;
                rows.push(StyledRow::blank());
            }
            i += 1;
            continue;
        }

        if is_horizontal_rule(trimmed) {
            line_budget += 1;
            let rule = "─".repeat(prose_w.min(48));
            rows.push(StyledRow::new(
                badge_opt.take(),
                vec![(rule, Style::new().fg(border).bg(bg))],
            ));
            i += 1;
            continue;
        }

        if trimmed.starts_with('#') {
            let level = trimmed.chars().take_while(|&c| c == '#').count();
            let heading = trimmed[level..].trim();
            if !heading.is_empty() {
                if rows
                    .last()
                    .is_some_and(|r| r.badge.is_some() || !r.spans.is_empty())
                {
                    rows.push(StyledRow::blank());
                    line_budget += 1;
                }
                let h_fg = if level <= 2 { primary } else { info };
                let clean = strip_inline_markers(heading);
                rows.push(StyledRow::new(
                    badge_opt.take(),
                    vec![(
                        ellipsize(&clean, prose_w),
                        Style::new().fg(h_fg).bg(bg).bold(),
                    )],
                ));
                line_budget += 1;
                i += 1;
                continue;
            }
        }

        if let Some(quote) = trimmed.strip_prefix("> ") {
            let tokens = lex_inline_markdown(quote, muted, info, primary, bg);
            for wspans in wrap_styled_tokens(&tokens, prose_w.saturating_sub(2)) {
                if line_budget >= 512 {
                    break;
                }
                let mut line_spans = vec![("│ ".to_owned(), Style::new().fg(info).bg(bg))];
                line_spans.extend(wspans);
                rows.push(StyledRow::new(badge_opt.take(), line_spans));
                line_budget += 1;
            }
            i += 1;
            continue;
        }

        if let Some((prefix, rest)) = split_list_item(trimmed) {
            let p_w = display_width(&prefix);
            let indent = " ".repeat(p_w);
            let tokens = lex_inline_markdown(rest, fg, info, primary, bg);
            let wrapped = wrap_styled_tokens(&tokens, prose_w.saturating_sub(p_w).max(10));
            for (li, wspans) in wrapped.into_iter().enumerate() {
                if line_budget >= 512 {
                    break;
                }
                let mut line_spans = if li == 0 {
                    vec![(prefix.clone(), Style::new().fg(primary).bg(bg).bold())]
                } else {
                    vec![(indent.clone(), Style::new().fg(fg).bg(bg))]
                };
                line_spans.extend(wspans);
                rows.push(StyledRow::new(badge_opt.take(), line_spans));
                line_budget += 1;
            }
            i += 1;
            continue;
        }

        // Handle rare mid-stream heading concatenation (e.g. `reporting.## Heading`, `"claims."## Answer`).
        let mut segments: Vec<(&str, bool)> = Vec::new();
        if let Some(hstart) = find_concatenated_heading(raw) {
            segments.push((&raw[..hstart], false));
            segments.push((raw[hstart..].trim_start_matches('#').trim(), true));
        } else {
            segments.push((raw, false));
        }

        for (seg, is_hdr) in segments {
            if is_hdr {
                rows.push(StyledRow::blank());
                rows.push(StyledRow::new(
                    badge_opt.take(),
                    vec![(
                        ellipsize(&strip_inline_markers(seg), prose_w),
                        Style::new().fg(primary).bg(bg).bold(),
                    )],
                ));
                line_budget += 2;
                continue;
            }
            let tokens = lex_inline_markdown(seg, fg, info, primary, bg);
            for wspans in wrap_styled_tokens(&tokens, prose_w) {
                if line_budget >= 512 {
                    break;
                }
                rows.push(StyledRow::new(badge_opt.take(), wspans));
                line_budget += 1;
            }
        }
        i += 1;
    }

    if is_graph_fence && !graph_buf.is_empty() && line_budget < 512 {
        render_fenced_flow_graph(&graph_buf, prose_w, body_w, theme, &mut badge_opt, rows);
    }

    if badge_opt.is_some() || streaming {
        if let Some(last) = rows.last_mut()
            && streaming
        {
            last.spans
                .push((" ▍".to_owned(), Style::new().fg(primary).bg(bg).bold()));
        } else if let Some(b) = badge_opt {
            rows.push(StyledRow::new(
                Some(b),
                vec![(
                    if streaming { "▍" } else { "" }.to_owned(),
                    Style::new().fg(primary).bg(bg),
                )],
            ));
        }
    }
}

fn find_concatenated_heading(raw: &str) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = raw[search..].find("## ") {
        let pos = search + rel;
        let mut hash_start = pos;
        while hash_start > 0 && bytes[hash_start - 1] == b'#' {
            hash_start -= 1;
        }
        if hash_start > 0 && matches!(bytes[hash_start - 1], b'.' | b'"' | b'!' | b'?') {
            return Some(hash_start);
        }
        search = pos + 3;
    }
    None
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    clean.len() >= 3
        && (clean.chars().all(|c| c == '-')
            || clean.chars().all(|c| c == '*')
            || clean.chars().all(|c| c == '_'))
}

fn is_table_row(trimmed: &str) -> bool {
    trimmed.starts_with('|') && trimmed.matches('|').count() >= 2
}

fn is_table_separator(trimmed: &str) -> bool {
    if !is_table_row(trimmed) {
        return false;
    }
    let inner = trimmed.trim_matches('|');
    !inner.is_empty()
        && inner
            .chars()
            .all(|c| matches!(c, '-' | ':' | '|' | ' ' | '\t'))
        && inner.contains('-')
}

fn parse_table_cells(line: &str) -> Vec<String> {
    let trimmed = line.trim().trim_matches('|');
    trimmed
        .split('|')
        .map(|cell| strip_inline_markers(cell.trim()))
        .collect()
}

fn render_markdown_table(
    lines: &[&str],
    max_w: usize,
    theme: HxTheme,
    badge_opt: &mut Option<(&'static str, Color)>,
    rows: &mut Vec<StyledRow>,
) -> usize {
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::Border);

    let header = parse_table_cells(lines[0]);
    let data: Vec<Vec<String>> = lines[2..].iter().map(|l| parse_table_cells(l)).collect();
    let ncols = header
        .len()
        .max(data.iter().map(Vec::len).max().unwrap_or(0));
    if ncols == 0 {
        return 0;
    }

    let mut widths = vec![3usize; ncols];
    for (c, cell) in header.iter().enumerate() {
        widths[c] = widths[c].max(display_width(cell));
    }
    for row in &data {
        for (c, cell) in row.iter().enumerate() {
            widths[c] = widths[c].max(display_width(cell));
        }
    }

    // Water-fill column widths inside `max_w` (accounting for ` │ ` dividers):
    // short columns (<= fair share) keep their full natural width so narrow labels
    // like `Package` / `hexcore-kernel` are never crushed, while wider columns
    // share the remaining budget proportionally and wrap cleanly across lines.
    let sep_total = ncols.saturating_sub(1) * 3;
    let avail = max_w.saturating_sub(sep_total).max(ncols * 4);
    let sum: usize = widths.iter().sum();
    if sum > avail {
        let mut locked = vec![false; ncols];
        let mut remaining_budget = avail;
        let mut remaining_cols = ncols;
        loop {
            if remaining_cols == 0 {
                break;
            }
            let fair = (remaining_budget / remaining_cols).max(4);
            let mut locked_any = false;
            for c in 0..ncols {
                if !locked[c] && widths[c] <= fair {
                    locked[c] = true;
                    remaining_budget = remaining_budget.saturating_sub(widths[c]);
                    remaining_cols -= 1;
                    locked_any = true;
                }
            }
            if !locked_any {
                break;
            }
        }
        if remaining_cols > 0 {
            let wide_sum: usize = (0..ncols)
                .filter(|&c| !locked[c])
                .map(|c| widths[c])
                .sum::<usize>()
                .max(1);
            let mut leftover = remaining_budget;
            let mut last_wide = None;
            for c in 0..ncols {
                if !locked[c] {
                    let scaled = ((widths[c] * remaining_budget) / wide_sum)
                        .max(6)
                        .min(leftover);
                    widths[c] = scaled;
                    leftover = leftover.saturating_sub(scaled);
                    last_wide = Some(c);
                }
            }
            if let Some(c) = last_wide {
                widths[c] = widths[c].saturating_add(leftover);
            }
        }
    }

    let mut emitted = 0usize;
    // Header row (wrapped so headers never truncate with `..`)
    for spans in format_wrapped_table_row_spans(
        &header,
        &widths,
        Style::new().fg(primary).bg(bg).bold(),
        Style::new().fg(border).bg(bg),
    ) {
        rows.push(StyledRow::new(badge_opt.take(), spans));
        emitted += 1;
    }

    // Hairline divider row
    let mut div = String::new();
    for (idx, &w) in widths.iter().enumerate() {
        if idx > 0 {
            div.push_str("─┼─");
        }
        for _ in 0..w {
            div.push('─');
        }
    }
    rows.push(StyledRow::new(
        None,
        vec![(div, Style::new().fg(border).bg(bg))],
    ));
    emitted += 1;

    // Data rows (word-wrapped per cell so zero values truncate)
    for r in &data {
        for spans in format_wrapped_table_row_spans(
            r,
            &widths,
            Style::new().fg(fg).bg(bg),
            Style::new().fg(border).bg(bg),
        ) {
            rows.push(StyledRow::new(None, spans));
            emitted += 1;
        }
    }
    emitted
}

fn wrap_table_cell(text: &str, width: usize) -> Vec<String> {
    let w = width.max(1);
    if display_width(text) <= w {
        return vec![text.to_owned()];
    }
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for word in text.split_whitespace() {
        let word_w = display_width(word);
        if cur_w == 0 {
            if word_w <= w {
                cur.push_str(word);
                cur_w = word_w;
            } else {
                // Hard-break an overlong single token (e.g. a file path or flag).
                for ch in word.chars() {
                    let cw = usize::from(char_display_width(ch));
                    if cur_w + cw > w && cur_w > 0 {
                        lines.push(std::mem::take(&mut cur));
                        cur_w = 0;
                    }
                    cur.push(ch);
                    cur_w += cw;
                }
            }
        } else if cur_w + 1 + word_w <= w {
            cur.push(' ');
            cur.push_str(word);
            cur_w += 1 + word_w;
        } else {
            lines.push(std::mem::take(&mut cur));
            cur_w = 0;
            if word_w <= w {
                cur.push_str(word);
                cur_w = word_w;
            } else {
                for ch in word.chars() {
                    let cw = usize::from(char_display_width(ch));
                    if cur_w + cw > w && cur_w > 0 {
                        lines.push(std::mem::take(&mut cur));
                        cur_w = 0;
                    }
                    cur.push(ch);
                    cur_w += cw;
                }
            }
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn format_wrapped_table_row_spans(
    cells: &[String],
    widths: &[usize],
    cell_style: Style,
    div_style: Style,
) -> Vec<Vec<StyledSpan>> {
    let wrapped: Vec<Vec<String>> = widths
        .iter()
        .enumerate()
        .map(|(c, &w)| {
            let raw = cells.get(c).map(String::as_str).unwrap_or("");
            wrap_table_cell(raw, w)
        })
        .collect();
    let row_h = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);
    let mut out = Vec::with_capacity(row_h);
    for line_idx in 0..row_h {
        let mut spans = Vec::with_capacity(widths.len() * 2);
        for (c, &w) in widths.iter().enumerate() {
            if c > 0 {
                spans.push((" │ ".to_owned(), div_style));
            }
            let seg = wrapped[c].get(line_idx).map(String::as_str).unwrap_or("");
            let pad = w.saturating_sub(display_width(seg));
            let mut padded = seg.to_owned();
            for _ in 0..pad {
                padded.push(' ');
            }
            spans.push((padded, cell_style));
        }
        out.push(spans);
    }
    out
}

fn split_list_item(trimmed: &str) -> Option<(String, &str)> {
    if let Some(rest) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
    {
        return Some((String::from("• "), rest));
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0
        && digits <= 3
        && let Some(rest) = trimmed[digits..].strip_prefix(". ")
    {
        return Some((format!("{}. ", &trimmed[..digits]), rest));
    }
    None
}

fn strip_inline_markers(text: &str) -> String {
    let cleaned = text.replace("**", "").replace('`', "");
    let mut out = String::with_capacity(cleaned.len());
    let bytes = cleaned.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &cleaned[i..];
        if rest.starts_with('*')
            && rest[1..]
                .chars()
                .next()
                .is_some_and(|c| !c.is_whitespace() && c != '*')
            && let Some(end) = find_single_asterisk_close(&rest[1..])
        {
            let inner = &rest[1..1 + end];
            if !inner.is_empty() && !inner.ends_with(char::is_whitespace) {
                out.push_str(inner);
                i += 2 + end;
                continue;
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn find_single_asterisk_close(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find('*') {
        let idx = pos + rel;
        let next_is_star = bytes.get(idx + 1) == Some(&b'*');
        let prev_is_star = idx > 0 && bytes[idx - 1] == b'*';
        if !next_is_star && !prev_is_star {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

fn display_width(text: &str) -> usize {
    text.chars()
        .map(|c| usize::from(char_display_width(c)))
        .sum()
}

/// Single-pass `O(L)` inline Markdown lexer (`**bold**`, `*italic*`, `` `code` ``, `[label](url)`).
/// Unclosed delimiters mid-stream degrade cleanly to plain text without style leaks.
fn lex_inline_markdown(
    line: &str,
    fg: Color,
    info: Color,
    primary: Color,
    bg: Color,
) -> Vec<StyledSpan> {
    let plain = Style::new().fg(fg).bg(bg);
    let bold = Style::new().fg(fg).bg(bg).bold();
    let italic = Style::new().fg(primary).bg(bg);
    let code = Style::new().fg(info).bg(bg).bold();
    let link = Style::new().fg(primary).bg(bg).bold();

    let mut out: Vec<StyledSpan> = Vec::new();
    let mut cur = String::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;

    let flush = |cur: &mut String, out: &mut Vec<StyledSpan>, st: Style| {
        if !cur.is_empty() {
            out.push((core::mem::take(cur), st));
        }
    };

    while i < bytes.len() {
        let rest = &line[i..];
        if rest.starts_with('`')
            && let Some(end) = rest[1..].find('`')
        {
            flush(&mut cur, &mut out, plain);
            let inner = &rest[1..1 + end];
            if !inner.is_empty() {
                out.push((inner.to_owned(), code));
            }
            i += 2 + end;
            continue;
        }
        if rest.starts_with("**")
            && let Some(end) = rest[2..].find("**")
        {
            flush(&mut cur, &mut out, plain);
            let inner = &rest[2..2 + end];
            if !inner.is_empty() {
                out.push((inner.to_owned(), bold));
            }
            i += 4 + end;
            continue;
        }
        if rest.starts_with('*')
            && !rest.starts_with("**")
            && rest[1..]
                .chars()
                .next()
                .is_some_and(|c| !c.is_whitespace() && c != '*')
            && let Some(end) = find_single_asterisk_close(&rest[1..])
        {
            let inner = &rest[1..1 + end];
            if !inner.is_empty() && !inner.ends_with(char::is_whitespace) {
                flush(&mut cur, &mut out, plain);
                out.push((inner.to_owned(), italic));
                i += 2 + end;
                continue;
            }
        }
        if rest.starts_with('[')
            && let Some(mid) = rest[1..].find("](")
            && let Some(close) = rest[1 + mid + 2..].find(')')
        {
            flush(&mut cur, &mut out, plain);
            let label = &rest[1..1 + mid];
            if !label.is_empty() {
                out.push((label.to_owned(), link));
            }
            i += 1 + mid + 2 + close + 1;
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            cur.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    flush(&mut cur, &mut out, plain);
    if out.is_empty() {
        out.push((String::new(), plain));
    }
    out
}

/// Word-wraps an already-lexed styled token stream to `max_w` columns (`O(L)`).
fn wrap_styled_tokens(tokens: &[StyledSpan], max_w: usize) -> Vec<Vec<StyledSpan>> {
    if max_w == 0 {
        return Vec::new();
    }
    let mut lines: Vec<Vec<StyledSpan>> = Vec::new();
    let mut cur_line: Vec<StyledSpan> = Vec::new();
    let mut cur_w = 0usize;

    let push_span = |line: &mut Vec<StyledSpan>, text: &str, style: Style| {
        if let Some((last_t, last_s)) = line.last_mut()
            && *last_s == style
        {
            last_t.push_str(text);
        } else {
            line.push((text.to_owned(), style));
        }
    };

    for (text, style) in tokens {
        let mut idx = 0usize;
        while idx < text.len() {
            let rest = &text[idx..];
            let is_ws = rest.chars().next().is_some_and(char::is_whitespace);
            let chunk_len = if is_ws {
                rest.find(|c: char| !c.is_whitespace())
                    .unwrap_or(rest.len())
            } else {
                rest.find(char::is_whitespace).unwrap_or(rest.len())
            };
            let chunk = &rest[..chunk_len];
            idx += chunk_len;

            if is_ws {
                if cur_w > 0 && cur_w < max_w {
                    push_span(&mut cur_line, " ", *style);
                    cur_w += 1;
                }
                continue;
            }

            let cw = display_width(chunk);
            if cur_w > 0 && cur_w + cw > max_w {
                lines.push(core::mem::take(&mut cur_line));
                cur_w = 0;
            }
            if cw <= max_w {
                push_span(&mut cur_line, chunk, *style);
                cur_w += cw;
            } else {
                // Hard-split oversized single token (e.g. long file path or hash).
                let mut part = String::new();
                let mut pw = 0usize;
                for ch in chunk.chars() {
                    let w = usize::from(char_display_width(ch).max(1));
                    if pw + w > max_w && !part.is_empty() {
                        push_span(&mut cur_line, &part, *style);
                        lines.push(core::mem::take(&mut cur_line));
                        part.clear();
                        pw = 0;
                        cur_w = 0;
                    }
                    part.push(ch);
                    pw += w;
                }
                if !part.is_empty() {
                    push_span(&mut cur_line, &part, *style);
                    cur_w += pw;
                }
            }
        }
    }
    if !cur_line.is_empty() || lines.is_empty() {
        lines.push(cur_line);
    }
    lines
}

fn highlight_code_line(line: &str, body_w: usize, theme: HxTheme) -> Vec<StyledSpan> {
    let clipped = ellipsize(&format!("│ {line}"), body_w);
    let bg = tok_color(theme, HxToken::Canvas);
    let fg = tok_color(theme, HxToken::Text);
    let kw_fg = tok_color(theme, HxToken::Info);
    let str_fg = tok_color(theme, HxToken::Warn);
    let mut spans = Vec::new();
    let mut cur = String::new();
    for ch in clipped.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else {
            if !cur.is_empty() {
                let st = if RUST_KEYWORDS.contains(&cur.as_str()) {
                    Style::new().fg(kw_fg).bg(bg).bold()
                } else {
                    Style::new().fg(fg).bg(bg)
                };
                spans.push((core::mem::take(&mut cur), st));
            }
            let st = if ch == '"' {
                Style::new().fg(str_fg).bg(bg)
            } else {
                Style::new().fg(fg).bg(bg)
            };
            spans.push((ch.to_string(), st));
        }
    }
    if !cur.is_empty() {
        let st = if RUST_KEYWORDS.contains(&cur.as_str()) {
            Style::new().fg(kw_fg).bg(bg).bold()
        } else {
            Style::new().fg(fg).bg(bg)
        };
        spans.push((cur, st));
    }
    if spans.is_empty() {
        spans.push((String::new(), Style::new().fg(fg).bg(bg)));
    }
    spans
}

fn render_fenced_flow_graph(
    graph_lines: &[&str],
    prose_w: usize,
    body_w: usize,
    theme: HxTheme,
    badge_opt: &mut Option<(&'static str, Color)>,
    rows: &mut Vec<StyledRow>,
) -> usize {
    let joined = graph_lines.join("\n");
    if let Ok(spec) = FlowGraphSpec::from_json_str(&joined) {
        let rendered = render_flow_graph_unicode(&spec, prose_w);
        let mut count = 0usize;
        for (idx, line) in rendered.into_iter().take(160).enumerate() {
            let clipped = clip_to_display_width(&line, prose_w);
            rows.push(StyledRow::new(
                badge_opt.take(),
                style_flow_graph_line(&clipped, theme, idx == 0),
            ));
            count += 1;
        }
        return count;
    }
    let mut count = 0usize;
    for raw in graph_lines.iter().take(32) {
        rows.push(StyledRow::new(
            badge_opt.take(),
            highlight_code_line(raw, body_w, theme),
        ));
        count += 1;
    }
    count
}

/// Styles a single rendered 2D spatial [`FlowGraphSpec`] canvas line with Truecolor
/// card backgrounds (`HxToken::Surface`), semantic status tints (`●`/`○`/`✕`),
/// subtle orthogonal connectors, and crisp arrowheads (`O(L)`).
pub(crate) fn style_flow_graph_line(line: &str, theme: HxTheme, is_title: bool) -> Vec<StyledSpan> {
    let bg = tok_color(theme, HxToken::Canvas);
    let card_bg = tok_color(theme, HxToken::Surface);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let primary = tok_color(theme, HxToken::PrimaryText);
    let border = tok_color(theme, HxToken::BorderStrong);
    let info = tok_color(theme, HxToken::Info);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);
    let crit = tok_color(theme, HxToken::Crit);

    if is_title {
        return vec![(line.to_owned(), Style::new().fg(primary).bg(bg).bold())];
    }

    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    // Classify per-char card membership (`0` = canvas, `1` = Built/neutral card, `2` = Planned, `3` = Blocked).
    let mut card_kind = vec![0u8; n];
    let mut i = 0usize;
    while i < n {
        let ch = chars[i];
        if ch == '╭' || ch == '┌' || ch == '╰' || ch == '└' {
            let close = match ch {
                '╭' => '╮',
                '┌' => '┐',
                '╰' => '╯',
                _ => '┘',
            };
            // Only mark as a card border if there is a matching close corner with only ─ / ┬ between.
            let mut j = i + 1;
            let mut valid = false;
            while j < n {
                if chars[j] == close {
                    valid = j > i + 2;
                    break;
                }
                if chars[j] != '─' && chars[j] != '┬' {
                    break;
                }
                j += 1;
            }
            if valid {
                for slot in &mut card_kind[i..=j] {
                    *slot = 1;
                }
                i = j + 1;
                continue;
            }
        } else if ch == '│' && i + 4 < n && chars[i + 1] == ' ' {
            let kind = match chars[i + 2] {
                '●' => 1u8,
                '○' => 2u8,
                '✕' => 3u8,
                _ => 0u8,
            };
            if kind != 0 {
                // Find closing box wall (`│` or `├`).
                let mut j = i + 3;
                while j < n && chars[j] != '│' && chars[j] != '├' {
                    j += 1;
                }
                if j < n {
                    for slot in &mut card_kind[i..=j] {
                        *slot = kind;
                    }
                    i = j + 1;
                    continue;
                }
            }
        }
        i += 1;
    }

    let mut spans: Vec<StyledSpan> = Vec::new();
    let mut cur = String::new();
    let mut cur_style = Style::new().fg(fg).bg(bg);
    for (idx, &ch) in chars.iter().enumerate() {
        let ck = card_kind[idx];
        let st = if ck != 0 {
            let bdr_fg = match ck {
                2 => warn,
                3 => crit,
                _ => border,
            };
            match ch {
                '●' => Style::new().fg(ok).bg(card_bg).bold(),
                '○' => Style::new().fg(warn).bg(card_bg).bold(),
                '✕' => Style::new().fg(crit).bg(card_bg).bold(),
                '╭' | '╮' | '╰' | '╯' | '┌' | '┐' | '└' | '┘' | '─' | '│' | '┬' | '├' => {
                    Style::new().fg(bdr_fg).bg(card_bg)
                }
                _ => {
                    let txt_fg = if ck == 3 { crit } else { fg };
                    Style::new().fg(txt_fg).bg(card_bg).bold()
                }
            }
        } else {
            match ch {
                '●' => Style::new().fg(ok).bg(bg).bold(),
                '○' => Style::new().fg(warn).bg(bg).bold(),
                '✕' => Style::new().fg(crit).bg(bg).bold(),
                '▶' | '▼' | '◄' | '▲' | '↺' | '↳' => {
                    Style::new().fg(info).bg(bg).bold()
                }
                '┌' | '─' | '┐' | '│' | '└' | '┘' | '├' | '┤' | '┬' | '┴' | '┼' => {
                    Style::new().fg(border).bg(bg)
                }
                _ => Style::new().fg(muted).bg(bg),
            }
        };
        if !cur.is_empty() && st != cur_style {
            spans.push((core::mem::take(&mut cur), cur_style));
        }
        cur_style = st;
        cur.push(ch);
    }
    if !cur.is_empty() {
        spans.push((cur, cur_style));
    }
    if spans.is_empty() {
        spans.push((String::new(), Style::new().fg(fg).bg(bg)));
    }
    spans
}
