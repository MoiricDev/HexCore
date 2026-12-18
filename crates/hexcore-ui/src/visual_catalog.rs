#![forbid(unsafe_code)]

//! Declarative Visual Catalog (`FlowGraph` + `BudgetGauge`) and deterministic
//! SVG / Unicode renderers bound to `HexCore UI Reference v0.2` design tokens.
//!
//! Time complexity: `O(V * (V + E))` for bounded graphs (`V <= 16, E <= 32`)
//! and `O(W)` for bounded Unicode/gauge line wrapping.
//! Space complexity: `O(V + E + B_svg)`.

use crate::tokens::{HxTheme, HxToken, token_hex};

pub use hexcore_ports::visual::{
    BudgetGaugeSpec, FlowDirection, FlowEdge, FlowGraphSpec, FlowNode, MAX_FLOW_EDGES,
    MAX_FLOW_LABEL_CHARS, MAX_FLOW_NODES, MAX_FLOW_TITLE_CHARS, NodeStatus, SvgThemePalette,
    char_display_width, clip_to_display_width, display_width, render_budget_gauge_lines,
    render_flow_graph_unicode,
};

/// Builds the [`SvgThemePalette`] directly from the single-source `v0.2`
/// [`HxToken`] table for `theme` (`O(1)`).
#[must_use]
pub const fn svg_palette_for_theme(theme: HxTheme) -> SvgThemePalette {
    SvgThemePalette {
        bg: token_hex(theme, HxToken::Canvas),
        card: token_hex(theme, HxToken::Surface),
        border: token_hex(theme, HxToken::Border),
        border_strong: token_hex(theme, HxToken::BorderStrong),
        fg: token_hex(theme, HxToken::Text),
        muted: token_hex(theme, HxToken::Muted),
        ok: token_hex(theme, HxToken::Ok),
        warn: token_hex(theme, HxToken::Warn),
        crit: token_hex(theme, HxToken::Crit),
        info: token_hex(theme, HxToken::Info),
    }
}

/// Renders [`FlowGraphSpec`] as a standalone minimalist SVG following
/// `human-architecture-diagrams` rules using Warm Paper (`Light`) or
/// Obsidian Dark (`Dark`) design tokens (`O(V * (V + E) + B_svg)`).
#[must_use]
pub fn render_flow_graph_svg(spec: &FlowGraphSpec, theme: HxTheme) -> String {
    let palette = svg_palette_for_theme(theme);
    hexcore_ports::visual::render_flow_graph_svg_with_palette(spec, &palette, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_graph() -> FlowGraphSpec {
        FlowGraphSpec {
            title: String::from("HexCore <Turn> & Flow"),
            direction: FlowDirection::LeftToRight,
            nodes: vec![
                FlowNode {
                    id: String::from("intake"),
                    label: String::from("Intake & Parse"),
                    status: NodeStatus::Built,
                },
                FlowNode {
                    id: String::from("route"),
                    label: String::from("Route <Model>"),
                    status: NodeStatus::Planned,
                },
                FlowNode {
                    id: String::from("gate"),
                    label: String::from("Sandbox \"Gate\""),
                    status: NodeStatus::Blocked,
                },
            ],
            edges: vec![
                FlowEdge {
                    from: String::from("intake"),
                    to: String::from("route"),
                    label: Some(String::from("ok & valid")),
                },
                FlowEdge {
                    from: String::from("route"),
                    to: String::from("gate"),
                    label: None,
                },
            ],
        }
    }

    #[test]
    fn svg_renderer_escapes_xml_and_applies_theme_tokens() {
        let spec = sample_graph();

        let dark_svg = render_flow_graph_svg(&spec, HxTheme::Dark);
        assert!(dark_svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(dark_svg.ends_with("</svg>"));
        assert!(!dark_svg.contains("<script"));
        assert!(!dark_svg.contains("<div"));
        assert!(
            dark_svg.contains("#201A17"),
            "expected Obsidian Dark canvas"
        );
        assert!(dark_svg.contains("#29211C"), "expected Obsidian Dark card");
        assert!(dark_svg.contains("#83B99A"), "expected Dark Ok dot");
        assert!(dark_svg.contains("#D9B16D"), "expected Dark Warn dot");
        assert!(dark_svg.contains("#D58B83"), "expected Dark Crit dot");
        assert!(
            dark_svg.contains("HexCore &lt;Turn&gt; &amp; Flow"),
            "title must be XML-escaped"
        );
        assert!(
            dark_svg.contains("Route &lt;Model&gt;"),
            "node label must be XML-escaped"
        );
        assert!(
            dark_svg.contains("Sandbox &quot;Gate&quot;"),
            "quotes in node label must be XML-escaped"
        );
        assert!(
            dark_svg.contains("ok &amp; valid"),
            "edge label must be XML-escaped"
        );

        let light_svg = render_flow_graph_svg(&spec, HxTheme::Light);
        assert!(light_svg.contains("#F4EFE8"), "expected Warm Paper canvas");
        assert!(light_svg.contains("#FFFDF9"), "expected Warm Paper card");
        assert!(
            !light_svg.contains("#201A17"),
            "light SVG must not leak dark tokens"
        );
    }

    #[test]
    fn unicode_renderer_respects_max_width_and_shows_status_indicators() {
        let spec = sample_graph();
        for max_w in [20, 36, 64, 96] {
            let lines = render_flow_graph_unicode(&spec, max_w);
            assert!(
                !lines.is_empty(),
                "expected non-empty output for width {max_w}"
            );
            for line in &lines {
                assert!(
                    display_width(line) <= max_w,
                    "line exceeded max_width={max_w}: `{line}` (w={})",
                    display_width(line)
                );
            }
            let joined = lines.join("\n");
            assert!(joined.contains('●'), "missing built indicator at {max_w}");
            assert!(joined.contains('○'), "missing planned indicator at {max_w}");
            assert!(joined.contains('✕'), "missing blocked indicator at {max_w}");
        }

        let wide = render_flow_graph_unicode(&spec, 96).join("\n");
        assert!(wide.contains('┌') && wide.contains('┘') && wide.contains("──▶"));
    }

    #[test]
    fn budget_gauge_renders_bar_totals_and_warnings_within_width() {
        let healthy = BudgetGaugeSpec {
            today_uusd: 400_000,
            daily_cap_uusd: 1_330_000,
            month_spot_uusd: 12_000_000,
            monthly_cap_uusd: 40_000_000,
            job_worst_case_uusd: 0,
            suspect_orphans: 0,
        };
        let wide = render_budget_gauge_lines(&healthy, 90);
        assert_eq!(wide.len(), 1);
        assert!(wide[0].contains('█') && wide[0].contains('░'));
        assert!(wide[0].contains("Today $0.40/$1.33"));
        assert!(wide[0].contains("MTD $12.00/$40.00"));
        assert!(wide[0].contains("Orphans: 0"));

        let narrow_orphan = BudgetGaugeSpec {
            suspect_orphans: 2,
            ..healthy
        };
        let narrow = render_budget_gauge_lines(&narrow_orphan, 34);
        assert!(narrow.len() >= 2);
        for line in &narrow {
            assert!(
                display_width(line) <= 34,
                "gauge line exceeded 34 cols: `{line}`"
            );
        }
        assert!(narrow.join("\n").contains("ORPHAN GATE"));

        let over_daily = BudgetGaugeSpec {
            today_uusd: 1_500_000,
            ..healthy
        };
        assert!(
            render_budget_gauge_lines(&over_daily, 80)
                .join("\n")
                .contains("DAILY CAP")
        );
    }
}
