#![forbid(unsafe_code)]

//! Markdown, Rust code, and unified `+`/`-` diff syntax-highlighting helpers
//! for `adapters/surface-tui` [`crate::cards`].
//!
//! Time complexity: `O(B_visible)` over lines in visible cards.
//! Space complexity: `O(V_rows)` styled spans.

use hexcore_ui::tokens::{HxTheme, HxToken};

use crate::layout::{ellipsize, tok_color, wrap_text_lines};
use crate::render::{Color, Style};

pub(crate) type StyledSpan = (String, Style);

pub(crate) struct StyledRow {
    pub badge: Option<(&'static str, Color)>,
    pub spans: Vec<StyledSpan>,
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
    let primary = tok_color(theme, HxToken::PrimaryText);
    let info = tok_color(theme, HxToken::Info);
    let code_bg = tok_color(theme, HxToken::Soft);

    let mut in_fence = false;
    let mut is_diff_fence = false;
    let mut line_budget = 0usize;
    let prose_w = body_w.min(92);
    for raw in body.lines() {
        if line_budget >= 512 {
            break;
        }
        let trimmed = raw.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            is_diff_fence = in_fence && trimmed.contains("diff");
            continue;
        }
        if in_fence {
            line_budget += 1;
            let spans = if is_diff_fence || raw.starts_with('+') || raw.starts_with('-') {
                vec![style_diff_line(raw, body_w, theme)]
            } else {
                highlight_code_line(raw, body_w, theme)
            };
            rows.push(StyledRow {
                badge: badge_opt.take(),
                spans,
            });
            continue;
        }
        if trimmed.is_empty() {
            if !rows.is_empty() {
                line_budget += 1;
                rows.push(StyledRow {
                    badge: None,
                    spans: Vec::new(),
                });
            }
            continue;
        }
        if trimmed.starts_with('#') {
            line_budget += 1;
            let heading = trimmed.trim_start_matches('#').trim();
            rows.push(StyledRow {
                badge: badge_opt.take(),
                spans: vec![(
                    ellipsize(heading, prose_w),
                    Style::new().fg(primary).bg(bg).bold(),
                )],
            });
            continue;
        }
        for w in wrap_text_lines(raw, prose_w, 64) {
            if line_budget >= 512 {
                break;
            }
            line_budget += 1;
            let spans = if let Some(rest) = w.strip_prefix("- ").or_else(|| w.strip_prefix("* ")) {
                let mut s = vec![("• ".to_owned(), Style::new().fg(primary).bg(bg).bold())];
                s.extend(highlight_inline_markdown(rest, fg, info, bg, code_bg));
                s
            } else {
                highlight_inline_markdown(&w, fg, info, bg, code_bg)
            };
            rows.push(StyledRow {
                badge: badge_opt.take(),
                spans,
            });
        }
    }
    if badge_opt.is_some() || streaming {
        if let Some(last) = rows.last_mut()
            && streaming
        {
            last.spans
                .push((" ▌".to_owned(), Style::new().fg(primary).bg(bg).bold()));
        } else if let Some(b) = badge_opt {
            rows.push(StyledRow {
                badge: Some(b),
                spans: vec![(
                    if streaming { "▌" } else { "" }.to_owned(),
                    Style::new().fg(primary).bg(bg),
                )],
            });
        }
    }
}

fn highlight_inline_markdown(
    line: &str,
    fg: Color,
    info: Color,
    bg: Color,
    _code_bg: Color,
) -> Vec<StyledSpan> {
    let mut out = Vec::new();
    for (idx, part) in line.split('`').enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx % 2 == 1 {
            out.push((part.to_owned(), Style::new().fg(info).bg(bg).bold()));
        } else if part.contains("**") {
            for (bidx, seg) in part.split("**").enumerate() {
                if seg.is_empty() {
                    continue;
                }
                if bidx % 2 == 1 {
                    out.push((seg.to_owned(), Style::new().fg(fg).bg(bg).bold()));
                } else {
                    out.push((seg.to_owned(), Style::new().fg(fg).bg(bg)));
                }
            }
        } else {
            out.push((part.to_owned(), Style::new().fg(fg).bg(bg)));
        }
    }
    if out.is_empty() {
        out.push((String::new(), Style::new().fg(fg).bg(bg)));
    }
    out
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
