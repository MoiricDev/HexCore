#![forbid(unsafe_code)]

//! Rich styled timeline card renderer for `adapters/surface-tui`:
//! collapsible thinking blocks and live `TimelineCard::ToolCall` cards with
//! exit-code and SHA-256 badges.
//!
//! Time complexity: `O(B_visible)` over lines in visible viewport cards.
//! Space complexity: `O(V_rows)` styled span rows for the visible viewport.

use hexcore_ui::tokens::{HxTheme, HxToken};
use hexcore_ui::{StatusTone, TimelineCard, UiWorkspaceStore};

use crate::layout::{ellipsize, tok_color, wrap_text_lines};
use crate::markdown::{StyledRow, append_markdown_rows, style_diff_line};
use crate::render::Style;

pub(crate) fn append_card_rows(
    store: &UiWorkspaceStore,
    card: &TimelineCard,
    body_w: usize,
    theme: HxTheme,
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
                if store.show_reasoning {
                    rows.push(StyledRow {
                        badge: badge_opt.take(),
                        spans: vec![(
                            format!("▾ THINK ({line_cnt} {unit})"),
                            Style::new().fg(info).bg(bg).bold(),
                        )],
                    });
                    for rline in reas.lines().take(4) {
                        for w in wrap_text_lines(rline, body_w.saturating_sub(2), 2) {
                            rows.push(StyledRow {
                                badge: None,
                                spans: vec![
                                    ("│ ".to_owned(), Style::new().fg(info).bg(bg)),
                                    (w, Style::new().fg(muted).bg(bg)),
                                ],
                            });
                        }
                    }
                } else {
                    rows.push(StyledRow {
                        badge: badge_opt.take(),
                        spans: vec![(
                            format!("▸ THINK ({line_cnt} {unit} hidden · Ctrl+R)"),
                            Style::new().fg(muted).bg(bg),
                        )],
                    });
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
            rows.push(StyledRow {
                badge: Some(("TLS", info)),
                spans: vec![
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
            });
            if !args_preview.trim().is_empty() {
                rows.push(StyledRow {
                    badge: None,
                    spans: vec![(
                        ellipsize(args_preview, body_w),
                        Style::new().fg(muted).bg(bg),
                    )],
                });
            }
            if let Some(diff) = diff_preview.as_deref() {
                for line in diff.lines().take(4) {
                    rows.push(StyledRow {
                        badge: None,
                        spans: vec![style_diff_line(line, body_w, theme)],
                    });
                }
            } else if !output_preview.trim().is_empty() {
                for line in output_preview.lines().take(2) {
                    rows.push(StyledRow {
                        badge: None,
                        spans: vec![(ellipsize(line, body_w), Style::new().fg(fg).bg(bg))],
                    });
                }
            }
        }
        TimelineCard::WorkflowExecution {
            title,
            pct,
            status_line,
            ..
        } => rows.push(StyledRow {
            badge: Some(("FLW", info)),
            spans: vec![(
                ellipsize(&format!("{title} ({pct}%) · {status_line}"), body_w),
                Style::new().fg(fg).bg(bg),
            )],
        }),
        TimelineCard::Evidence { title, summary, .. } => rows.push(StyledRow {
            badge: Some(("EVD", ok)),
            spans: vec![
                (
                    format!("{}: ", ellipsize(title, body_w / 2)),
                    Style::new().fg(ok).bg(bg).bold(),
                ),
                (
                    ellipsize(summary, body_w.saturating_sub(title.len() + 2)),
                    Style::new().fg(fg).bg(bg),
                ),
            ],
        }),
        TimelineCard::SystemNotice { tone, text } => {
            let t_fg = match tone {
                StatusTone::Warn | StatusTone::Attention => warn,
                StatusTone::Crit => crit,
                StatusTone::Ok => ok,
                _ => muted,
            };
            for (li, line) in wrap_text_lines(text, body_w, 2).into_iter().enumerate() {
                rows.push(StyledRow {
                    badge: (li == 0).then_some(("SYS", t_fg)),
                    spans: vec![(line, Style::new().fg(t_fg).bg(bg))],
                });
            }
        }
        TimelineCard::ApprovalRequired { question, .. } => {
            for (li, line) in wrap_text_lines(question, body_w, 2).into_iter().enumerate() {
                rows.push(StyledRow {
                    badge: (li == 0).then_some(("GTE", warn)),
                    spans: vec![(line, Style::new().fg(warn).bg(bg).bold())],
                });
            }
        }
    }
}
