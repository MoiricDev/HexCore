#![forbid(unsafe_code)]

//! Token throughput and KV cache-hit rows for the TUI Right Workbench `Trace` pane.

use hexcore_ui::UiWorkspaceStore;
use hexcore_ui::tokens::{HxTheme, HxToken};

use crate::layout::{ellipsize, tok_color};
use crate::render::{FrameBuffer, Rect, Style};

/// Formats a token count compactly (`12.3k`, `1.2m`, or exact count under 1,000).
pub(crate) fn format_token_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{}.{}m", n / 1_000_000, (n % 1_000_000) / 100_000)
    } else if n >= 1_000 {
        format!("{}.{}k", n / 1_000, (n % 1_000) / 100)
    } else {
        n.to_string()
    }
}

/// Renders the `Zone 2`, `Tokens`, and `KV Hit` rows in the Trace pane, returning the next row.
pub(crate) fn render_trace_telemetry_rows(
    store: &UiWorkspaceStore,
    fb: &mut FrameBuffer,
    area: Rect,
    theme: HxTheme,
    mut row: u16,
    max_row: u16,
    val_w: usize,
) -> u16 {
    let bg = tok_color(theme, HxToken::Surface);
    let fg = tok_color(theme, HxToken::Text);
    let muted = tok_color(theme, HxToken::Muted);
    let border = tok_color(theme, HxToken::BorderStrong);
    let ok = tok_color(theme, HxToken::Ok);
    let warn = tok_color(theme, HxToken::Warn);
    let rt = &store.runtime;

    let z2_pct = store.daily.zone2_usage_pct.min(100);
    let filled = usize::from(z2_pct) / 10;
    let z2_fg = if z2_pct >= 80 { warn } else { ok };
    if row < max_row {
        let pct_str = if z2_pct == 0 && rt.input_tokens > 0 {
            String::from("<1% ")
        } else {
            format!("{z2_pct}% ")
        };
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

    if row < max_row {
        let tok_lbl = if rt.input_tokens > 0 || rt.output_tokens > 0 {
            format!(
                "{} in · {} out ({}/s)",
                format_token_count(rt.input_tokens),
                format_token_count(rt.output_tokens),
                rt.tokens_per_sec
            )
        } else if rt.total_tokens > 0 {
            format!(
                "{} ({}/s)",
                format_token_count(rt.total_tokens),
                rt.tokens_per_sec
            )
        } else {
            String::from("0")
        };
        let clipped = ellipsize(&tok_lbl, val_w);
        fb.draw_spans(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &[
                ("Tokens:   ", Style::new().fg(muted).bg(bg)),
                (&clipped, Style::new().fg(fg).bg(bg).bold()),
            ],
        );
        row += 1;
    }

    if row < max_row {
        let kv_lbl = format!(
            "{}% ({} hit) Z1:{} Z2:{} Z3:{}",
            rt.kv_total_pct,
            format_token_count(rt.cached_tokens),
            rt.kv_z1_pct,
            rt.kv_z2_pct,
            rt.kv_z3_pct
        );
        let clipped = ellipsize(&kv_lbl, val_w);
        let kv_fg = if rt.kv_total_pct >= 50 { ok } else { muted };
        fb.draw_spans(
            area.x + 1,
            row,
            area.width.saturating_sub(2),
            &[
                ("KV Hit:   ", Style::new().fg(muted).bg(bg)),
                (&clipped, Style::new().fg(kv_fg).bg(bg).bold()),
            ],
        );
        row += 1;
    }

    row
}
