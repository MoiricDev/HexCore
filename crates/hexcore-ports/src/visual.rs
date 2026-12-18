//! Pure `#![no_std]` + `alloc` declarative visual catalog (`FlowGraphSpec`,
//! `BudgetGaugeSpec`), layered non-crossing DAG layout, deterministic SVG &
//! Unicode box-drawing renderers, and micro-USD budget gauge formatting.
//!
//! Shared cleanly between `hexcore-ui`, `hexcore-surface-tui`, and
//! `hexcore-runtime` without introducing UI <-> Runtime coupling.
//!
//! Time complexity: `O(V * (V + E))` for bounded graphs (`V <= 16, E <= 32`)
//! and `O(W)` for bounded Unicode/gauge line wrapping.
//! Space complexity: `O(V + E + B_svg)` bounded output buffers.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use hexcore_kernel::cloud_policy::format_usd_cents;
use hexcore_kernel::json::Json;

/// Hard upper bound on nodes in a [`FlowGraphSpec`] (`O(1)` cognitive/layout cap).
pub const MAX_FLOW_NODES: usize = 16;

/// Hard upper bound on edges in a [`FlowGraphSpec`].
pub const MAX_FLOW_EDGES: usize = 32;

/// Hard upper bound on title length in Unicode scalar values.
pub const MAX_FLOW_TITLE_CHARS: usize = 64;

/// Hard upper bound on node/edge label length in Unicode scalar values.
pub const MAX_FLOW_LABEL_CHARS: usize = 40;

/// Minimal epistemic status of a node in a [`FlowGraphSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeStatus {
    Built,
    Planned,
    Blocked,
}

impl NodeStatus {
    /// Parses `"built"`, `"planned"`, or `"blocked"` case-insensitively (`O(|s|)`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "built" => Ok(Self::Built),
            "planned" => Ok(Self::Planned),
            "blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "invalid node status `{other}`; expected `built`, `planned`, or `blocked`"
            )),
        }
    }

    /// Canonical lowercase identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Built => "built",
            Self::Planned => "planned",
            Self::Blocked => "blocked",
        }
    }

    /// Crisp single-column Unicode status indicator (`●` built, `○` planned, `✕` blocked).
    #[must_use]
    pub const fn unicode_glyph(self) -> char {
        match self {
            Self::Built => '●',
            Self::Planned => '○',
            Self::Blocked => '✕',
        }
    }
}

/// Primary layout axis for [`FlowGraphSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FlowDirection {
    #[default]
    LeftToRight,
    TopDown,
}

impl FlowDirection {
    /// Parses `"left_to_right"` / `"ltr"` or `"top_down"` / `"td"` case-insensitively (`O(|s|)`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "left_to_right" | "lefttoright" | "ltr" | "lr" => Ok(Self::LeftToRight),
            "top_down" | "topdown" | "td" | "tb" => Ok(Self::TopDown),
            other => Err(format!(
                "invalid flow direction `{other}`; expected `left_to_right` or `top_down`"
            )),
        }
    }

    /// Canonical lowercase identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeftToRight => "left_to_right",
            Self::TopDown => "top_down",
        }
    }
}

/// A single component or state node inside a [`FlowGraphSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowNode {
    pub id: String,
    pub label: String,
    pub status: NodeStatus,
}

/// A directed interaction or dependency edge inside a [`FlowGraphSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowEdge {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
}

/// Bounded declarative graph specification for spatial flow diagrams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowGraphSpec {
    pub title: String,
    pub direction: FlowDirection,
    pub nodes: Vec<FlowNode>,
    pub edges: Vec<FlowEdge>,
}

impl FlowGraphSpec {
    /// Validates node/edge count bounds, label budgets, uniqueness, and edge endpoints (`O(V + E)`).
    pub fn validate(&self) -> Result<(), String> {
        let title = self.title.trim();
        if title.is_empty() {
            return Err(String::from("flow graph `title` must not be empty"));
        }
        if title.chars().count() > MAX_FLOW_TITLE_CHARS {
            return Err(format!(
                "flow graph `title` exceeds {MAX_FLOW_TITLE_CHARS} chars"
            ));
        }
        if self.nodes.is_empty() {
            return Err(String::from("flow graph requires at least 1 node"));
        }
        if self.nodes.len() > MAX_FLOW_NODES {
            return Err(format!(
                "flow graph has {} nodes, exceeding max {MAX_FLOW_NODES}",
                self.nodes.len()
            ));
        }
        if self.edges.len() > MAX_FLOW_EDGES {
            return Err(format!(
                "flow graph has {} edges, exceeding max {MAX_FLOW_EDGES}",
                self.edges.len()
            ));
        }

        let mut seen_ids = BTreeSet::new();
        for node in &self.nodes {
            let id = node.id.trim();
            if id.is_empty() || id.chars().count() > MAX_FLOW_LABEL_CHARS {
                return Err(format!(
                    "node id `{id}` must be 1..={MAX_FLOW_LABEL_CHARS} chars"
                ));
            }
            if !seen_ids.insert(id) {
                return Err(format!("duplicate node id `{id}`"));
            }
            let lbl = node.label.trim();
            if lbl.is_empty() || lbl.chars().count() > MAX_FLOW_LABEL_CHARS {
                return Err(format!(
                    "node `{id}` label must be 1..={MAX_FLOW_LABEL_CHARS} chars"
                ));
            }
        }

        for edge in &self.edges {
            let from = edge.from.trim();
            let to = edge.to.trim();
            if !seen_ids.contains(from) {
                return Err(format!("edge `from` references unknown node `{from}`"));
            }
            if !seen_ids.contains(to) {
                return Err(format!("edge `to` references unknown node `{to}`"));
            }
            if let Some(lbl) = edge.label.as_deref()
                && lbl.trim().chars().count() > MAX_FLOW_LABEL_CHARS
            {
                return Err(format!(
                    "edge `{from}` -> `{to}` label exceeds {MAX_FLOW_LABEL_CHARS} chars"
                ));
            }
        }
        Ok(())
    }

    /// Parses and validates a [`FlowGraphSpec`] from a JSON string (`O(B)`).
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let json = Json::parse(raw)?;
        Self::from_json(&json)
    }

    /// Parses and validates a [`FlowGraphSpec`] from a parsed [`Json`] value (`O(V + E)`).
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let title = json
            .field("title")
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| String::from("missing required `title` string"))?
            .to_owned();

        let direction = match json.field("direction").and_then(Json::as_str) {
            Some(raw) => FlowDirection::parse(raw)?,
            None => FlowDirection::LeftToRight,
        };

        let raw_nodes = json
            .field("nodes")
            .and_then(Json::as_array)
            .ok_or_else(|| String::from("missing required `nodes` array"))?;
        if raw_nodes.len() > MAX_FLOW_NODES {
            return Err(format!(
                "flow graph has {} nodes, exceeding max {MAX_FLOW_NODES}",
                raw_nodes.len()
            ));
        }

        let mut nodes = Vec::with_capacity(raw_nodes.len());
        for item in raw_nodes {
            let id = item
                .field("id")
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| String::from("each node requires a non-empty `id` string"))?
                .to_owned();
            let label = item
                .field("label")
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("node `{id}` requires a non-empty `label` string"))?
                .to_owned();
            let status = match item.field("status").and_then(Json::as_str) {
                Some(s) => NodeStatus::parse(s)?,
                None => NodeStatus::Built,
            };
            nodes.push(FlowNode { id, label, status });
        }

        let raw_edges = match json.field("edges") {
            Some(v) => v
                .as_array()
                .ok_or_else(|| String::from("`edges` must be an array"))?,
            None => &[],
        };
        if raw_edges.len() > MAX_FLOW_EDGES {
            return Err(format!(
                "flow graph has {} edges, exceeding max {MAX_FLOW_EDGES}",
                raw_edges.len()
            ));
        }

        let mut edges = Vec::with_capacity(raw_edges.len());
        for item in raw_edges {
            let from = item
                .field("from")
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| String::from("each edge requires a non-empty `from` string"))?
                .to_owned();
            let to = item
                .field("to")
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| String::from("each edge requires a non-empty `to` string"))?
                .to_owned();
            let label = item
                .field("label")
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            edges.push(FlowEdge { from, to, label });
        }

        let spec = Self {
            title,
            direction,
            nodes,
            edges,
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Declarative cloud-offload budget & orphan gauge specification (all values in micro-USD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetGaugeSpec {
    pub today_uusd: u64,
    pub daily_cap_uusd: u64,
    pub month_spot_uusd: u64,
    pub monthly_cap_uusd: u64,
    pub job_worst_case_uusd: u64,
    pub suspect_orphans: u32,
}

/// CSS palette tokens consumed by [`render_flow_graph_svg_with_palette`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SvgThemePalette {
    pub bg: &'static str,
    pub card: &'static str,
    pub border: &'static str,
    pub border_strong: &'static str,
    pub fg: &'static str,
    pub muted: &'static str,
    pub ok: &'static str,
    pub warn: &'static str,
    pub crit: &'static str,
    pub info: &'static str,
}

impl SvgThemePalette {
    /// Warm Paper (`HxTheme::Light`) palette matching `HexCore UI Reference v0.2`.
    pub const WARM_PAPER: Self = Self {
        bg: "#F4EFE8",
        card: "#FFFDF9",
        border: "#D8C9B9",
        border_strong: "#8A7664",
        fg: "#342820",
        muted: "#6E5B4C",
        ok: "#356F4C",
        warn: "#93621E",
        crit: "#AD4840",
        info: "#506C85",
    };

    /// Obsidian Dark (`HxTheme::Dark`) palette matching `HexCore UI Reference v0.2`.
    pub const OBSIDIAN_DARK: Self = Self {
        bg: "#201A17",
        card: "#29211C",
        border: "#554438",
        border_strong: "#8F7A69",
        fg: "#E9DDD1",
        muted: "#B9A99A",
        ok: "#83B99A",
        warn: "#D9B16D",
        crit: "#D58B83",
        info: "#9CAFC1",
    };
}

/// Terminal column width for a single Unicode scalar (`O(1)`).
#[must_use]
pub const fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if cp < 0x20 || cp == 0x7F {
        return 0;
    }
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x2FFFD
    ) {
        2
    } else {
        1
    }
}

/// Total terminal display width of `text` (`O(|text|)`).
#[must_use]
pub fn display_width(text: &str) -> usize {
    text.chars().map(char_display_width).sum()
}

/// Clips `text` to fit strictly within `max_width` terminal columns (`O(|text|)`).
#[must_use]
pub fn clip_to_display_width(text: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if display_width(text) <= max_width {
        return text.to_owned();
    }
    if max_width == 1 {
        let mut out = String::new();
        if let Some(ch) = text.chars().next()
            && char_display_width(ch) <= 1
        {
            out.push(ch);
        }
        return out;
    }
    let mut out = String::new();
    let mut w = 0usize;
    let limit = max_width - 1;
    for ch in text.chars() {
        let cw = char_display_width(ch);
        if w + cw > limit {
            break;
        }
        out.push(ch);
        w += cw;
    }
    out.push('…');
    out
}

fn push_xml_escaped(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
}

struct LayeredLayout {
    layers: Vec<Vec<usize>>,
    node_layer: Vec<usize>,
    edges_idx: Vec<(usize, usize, Option<String>)>,
}

fn compute_layered_layout(spec: &FlowGraphSpec) -> LayeredLayout {
    let n = spec.nodes.len().min(MAX_FLOW_NODES);
    let mut id_to_idx = BTreeMap::new();
    for (idx, node) in spec.nodes.iter().take(n).enumerate() {
        id_to_idx.entry(node.id.trim()).or_insert(idx);
    }

    let mut edges_idx = Vec::new();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indeg: Vec<usize> = vec![0; n];
    for edge in spec.edges.iter().take(MAX_FLOW_EDGES) {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.from.trim()),
            id_to_idx.get(edge.to.trim()),
        ) {
            edges_idx.push((
                u,
                v,
                edge.label
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| clip_to_display_width(s, MAX_FLOW_LABEL_CHARS)),
            ));
            if u != v {
                adj[u].push(v);
                indeg[v] += 1;
            }
        }
    }

    if n == 0 {
        return LayeredLayout {
            layers: Vec::new(),
            node_layer: Vec::new(),
            edges_idx,
        };
    }

    // Kahn topological ordering with deterministic cycle-breaking fallback.
    let mut topo = Vec::with_capacity(n);
    let mut visited = vec![false; n];
    let mut queue = VecDeque::new();
    for (idx, &deg) in indeg.iter().enumerate() {
        if deg == 0 {
            queue.push_back(idx);
            visited[idx] = true;
        }
    }
    while topo.len() < n {
        if let Some(u) = queue.pop_front() {
            topo.push(u);
            for &v in &adj[u] {
                if !visited[v] {
                    indeg[v] = indeg[v].saturating_sub(1);
                    if indeg[v] == 0 {
                        visited[v] = true;
                        queue.push_back(v);
                    }
                }
            }
        } else if let Some(next_unvisited) = (0..n).find(|&i| !visited[i]) {
            visited[next_unvisited] = true;
            queue.push_back(next_unvisited);
        }
    }

    let mut pos_in_topo = vec![0usize; n];
    for (pos, &u) in topo.iter().enumerate() {
        pos_in_topo[u] = pos;
    }

    let mut node_layer = vec![0usize; n];
    for &u in &topo {
        for &v in &adj[u] {
            if pos_in_topo[u] < pos_in_topo[v] {
                node_layer[v] = node_layer[v].max(node_layer[u] + 1);
            }
        }
    }

    let max_layer = node_layer.iter().copied().max().unwrap_or(0);
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); max_layer + 1];
    for (idx, &layer) in node_layer.iter().enumerate() {
        layers[layer].push(idx);
    }

    // Two barycenter sweeps to minimize edge crossings within layers.
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(u, v, _) in &edges_idx {
        if node_layer[u] < node_layer[v] {
            preds[v].push(u);
        }
    }
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(u, v, _) in &edges_idx {
        if node_layer[u] < node_layer[v] {
            succs[u].push(v);
        }
    }
    let mut node_order = vec![0usize; n];
    for layer_nodes in &layers {
        for (ord, &u) in layer_nodes.iter().enumerate() {
            node_order[u] = ord;
        }
    }
    for _ in 0..2 {
        for layer in layers.iter_mut().skip(1) {
            layer.sort_by_key(|&u| {
                let ps = &preds[u];
                if ps.is_empty() {
                    (node_order[u] * 1024, u)
                } else {
                    let sum: usize = ps.iter().map(|&p| node_order[p] * 1024).sum();
                    (sum / ps.len(), u)
                }
            });
            for (ord, &u) in layer.iter().enumerate() {
                node_order[u] = ord;
            }
        }
        for l in (0..layers.len().saturating_sub(1)).rev() {
            layers[l].sort_by_key(|&u| {
                let ss = &succs[u];
                if ss.is_empty() {
                    (node_order[u] * 1024, u)
                } else {
                    let sum: usize = ss.iter().map(|&s| node_order[s] * 1024).sum();
                    (sum / ss.len(), u)
                }
            });
            for (ord, &u) in layers[l].iter().enumerate() {
                node_order[u] = ord;
            }
        }
    }

    LayeredLayout {
        layers,
        node_layer,
        edges_idx,
    }
}

fn push_palette_css_vars(out: &mut String, indent: &str, p: &SvgThemePalette) {
    let _ = writeln!(out, "{indent}--bg: {};", p.bg);
    let _ = writeln!(out, "{indent}--card: {};", p.card);
    let _ = writeln!(out, "{indent}--border: {};", p.border);
    let _ = writeln!(out, "{indent}--border-strong: {};", p.border_strong);
    let _ = writeln!(out, "{indent}--fg: {};", p.fg);
    let _ = writeln!(out, "{indent}--muted: {};", p.muted);
    let _ = writeln!(out, "{indent}--ok: {};", p.ok);
    let _ = writeln!(out, "{indent}--warn: {};", p.warn);
    let _ = writeln!(out, "{indent}--crit: {};", p.crit);
    let _ = writeln!(out, "{indent}--info: {};", p.info);
}

/// Renders [`FlowGraphSpec`] as a standalone minimalist SVG following
/// `human-architecture-diagrams` rules (non-crossing layered layout, generous
/// whitespace, status dots, XML-escaped labels, zero raw HTML).
#[must_use]
pub fn render_flow_graph_svg_with_palette(
    spec: &FlowGraphSpec,
    primary: &SvgThemePalette,
    dark_override: Option<&SvgThemePalette>,
) -> String {
    let layout = compute_layered_layout(spec);
    let n = spec.nodes.len().min(MAX_FLOW_NODES);
    let title = clip_to_display_width(spec.title.trim(), MAX_FLOW_TITLE_CHARS);

    if n == 0 {
        let mut out = String::new();
        let _ = write!(
            out,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 360 120\" role=\"img\" aria-label=\""
        );
        push_xml_escaped(&mut out, &title);
        out.push_str("\">\n  <style>\n    :root {\n");
        push_palette_css_vars(&mut out, "      ", primary);
        out.push_str("      font-family: system-ui, -apple-system, \"Segoe UI\", Roboto, sans-serif;\n    }\n  </style>\n");
        out.push_str("  <rect width=\"100%\" height=\"100%\" rx=\"12\" fill=\"var(--bg)\" />\n");
        out.push_str(
            "  <text x=\"24\" y=\"48\" font-size=\"14\" font-weight=\"600\" fill=\"var(--fg)\">",
        );
        push_xml_escaped(&mut out, &title);
        out.push_str("</text>\n  <text x=\"24\" y=\"76\" font-size=\"12\" fill=\"var(--muted)\">(empty graph)</text>\n</svg>");
        return out;
    }

    // Text-fit guarantee: char_count * 7.5 + 36 <= box_width. Using * 8 + 44 preserves extra margin for status dot.
    let box_h = 44usize;
    let box_widths: Vec<usize> = spec
        .nodes
        .iter()
        .take(n)
        .map(|node| {
            let lbl = clip_to_display_width(node.label.trim(), MAX_FLOW_LABEL_CHARS);
            (lbl.chars().count() * 8 + 44).max(116)
        })
        .collect();

    let margin_x = 40usize;
    let top_header_h = 64usize;
    let legend_h = 48usize;
    let has_back_edge = layout
        .edges_idx
        .iter()
        .any(|&(u, v, _)| layout.node_layer[u] >= layout.node_layer[v]);
    let extra_return_margin = if has_back_edge { 36usize } else { 0usize };

    let mut rects: Vec<(usize, usize, usize, usize)> = vec![(0, 0, 0, 0); n];
    let (canvas_w, canvas_h) = match spec.direction {
        FlowDirection::LeftToRight => {
            let col_gap = 64usize;
            let row_gap = 32usize;
            let col_widths: Vec<usize> = layout
                .layers
                .iter()
                .map(|col| col.iter().map(|&u| box_widths[u]).max().unwrap_or(116))
                .collect();
            let max_rows_in_col = layout.layers.iter().map(Vec::len).max().unwrap_or(1);
            let content_h = max_rows_in_col * box_h + max_rows_in_col.saturating_sub(1) * row_gap;
            let mut x = margin_x;
            for (l_idx, col) in layout.layers.iter().enumerate() {
                let col_w = col_widths[l_idx];
                let col_h = col.len() * box_h + col.len().saturating_sub(1) * row_gap;
                let mut y = top_header_h + (content_h.saturating_sub(col_h)) / 2;
                for &u in col {
                    let w = box_widths[u];
                    let bx = x + (col_w.saturating_sub(w)) / 2;
                    rects[u] = (bx, y, w, box_h);
                    y += box_h + row_gap;
                }
                x += col_w + col_gap;
            }
            let total_w = x.saturating_sub(col_gap) + margin_x;
            let total_h = top_header_h + content_h + extra_return_margin + legend_h;
            (total_w.max(360), total_h.max(180))
        }
        FlowDirection::TopDown => {
            let col_gap = 32usize;
            let row_gap = 56usize;
            let row_widths: Vec<usize> = layout
                .layers
                .iter()
                .map(|row| {
                    let sum: usize = row.iter().map(|&u| box_widths[u]).sum();
                    sum + row.len().saturating_sub(1) * col_gap
                })
                .collect();
            let max_row_w = row_widths.iter().copied().max().unwrap_or(160);
            let mut y = top_header_h;
            for (l_idx, row) in layout.layers.iter().enumerate() {
                let rw = row_widths[l_idx];
                let mut x = margin_x + (max_row_w.saturating_sub(rw)) / 2;
                for &u in row {
                    let w = box_widths[u];
                    rects[u] = (x, y, w, box_h);
                    x += w + col_gap;
                }
                y += box_h + row_gap;
            }
            let total_w = margin_x * 2 + max_row_w + extra_return_margin;
            let total_h = y.saturating_sub(row_gap) + legend_h;
            (total_w.max(360), total_h.max(180))
        }
    };

    let mut out = String::with_capacity(2048);
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {canvas_w} {canvas_h}\" role=\"img\" aria-label=\""
    );
    push_xml_escaped(&mut out, &title);
    out.push_str("\">\n  <style>\n    :root {\n");
    push_palette_css_vars(&mut out, "      ", primary);
    out.push_str(
        "      font-family: system-ui, -apple-system, \"Segoe UI\", Roboto, sans-serif;\n    }\n",
    );
    if let Some(dark) = dark_override {
        out.push_str("    @media (prefers-color-scheme: dark) {\n      :root {\n");
        push_palette_css_vars(&mut out, "        ", dark);
        out.push_str("      }\n    }\n");
    }
    out.push_str("  </style>\n");
    out.push_str(
        "  <defs>\n    <marker id=\"hx-arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\">\n      <path d=\"M 0 1.5 L 10 5 L 0 8.5 z\" fill=\"var(--muted)\" />\n    </marker>\n  </defs>\n",
    );
    out.push_str("  <rect width=\"100%\" height=\"100%\" rx=\"12\" fill=\"var(--bg)\" />\n");
    let _ = write!(
        out,
        "  <text x=\"{margin_x}\" y=\"36\" font-size=\"15\" font-weight=\"600\" fill=\"var(--fg)\">"
    );
    push_xml_escaped(&mut out, &title);
    out.push_str("</text>\n");

    // Draw edges behind nodes.
    let mut back_idx = 0usize;
    for &(u, v, ref lbl_opt) in &layout.edges_idx {
        let (x1, y1, w1, h1) = rects[u];
        let (x2, y2, w2, h2) = rects[v];
        let forward = layout.node_layer[u] < layout.node_layer[v];
        let (path_d, lx, ly, dashed) = if forward {
            let layer_span = layout.node_layer[v] - layout.node_layer[u];
            match spec.direction {
                FlowDirection::LeftToRight => {
                    let sx = x1 + w1;
                    let sy = y1 + h1 / 2;
                    let tx = x2;
                    let ty = y2 + h2 / 2;
                    let mx = (sx + tx) / 2;
                    if layer_span > 1 {
                        let lift = 28 + (layer_span - 1) * 14;
                        let cy = sy.min(ty).saturating_sub(lift);
                        (
                            format!("M {sx} {sy} Q {mx} {cy}, {tx} {ty}"),
                            mx,
                            (sy + ty) / 2 - lift / 2,
                            false,
                        )
                    } else {
                        (
                            format!("M {sx} {sy} C {mx} {sy}, {mx} {ty}, {tx} {ty}"),
                            mx,
                            (sy + ty) / 2,
                            false,
                        )
                    }
                }
                FlowDirection::TopDown => {
                    let sx = x1 + w1 / 2;
                    let sy = y1 + h1;
                    let tx = x2 + w2 / 2;
                    let ty = y2;
                    let my = (sy + ty) / 2;
                    if layer_span > 1 {
                        let shift = 28 + (layer_span - 1) * 14;
                        let cx = sx.max(tx) + shift;
                        (
                            format!("M {sx} {sy} Q {cx} {my}, {tx} {ty}"),
                            (sx + tx) / 2 + shift / 2,
                            my,
                            false,
                        )
                    } else {
                        (
                            format!("M {sx} {sy} C {sx} {my}, {tx} {my}, {tx} {ty}"),
                            (sx + tx) / 2,
                            my,
                            false,
                        )
                    }
                }
            }
        } else {
            back_idx += 1;
            let offset = 18 + back_idx * 14;
            match spec.direction {
                FlowDirection::LeftToRight => {
                    let sx = x1 + w1 / 2;
                    let sy = y1 + h1;
                    let tx = x2 + w2 / 2;
                    let ty = y2 + h2;
                    let rail_y = (canvas_h - legend_h).saturating_sub(offset.min(32));
                    let mx = (sx + tx) / 2;
                    (
                        format!("M {sx} {sy} C {sx} {rail_y}, {tx} {rail_y}, {tx} {ty}"),
                        mx,
                        rail_y.saturating_sub(6),
                        true,
                    )
                }
                FlowDirection::TopDown => {
                    let sx = x1 + w1;
                    let sy = y1 + h1 / 2;
                    let tx = x2 + w2;
                    let ty = y2 + h2 / 2;
                    let rail_x = canvas_w.saturating_sub(offset.min(32));
                    let my = (sy + ty) / 2;
                    (
                        format!("M {sx} {sy} C {rail_x} {sy}, {rail_x} {ty}, {tx} {ty}"),
                        rail_x.saturating_sub(14),
                        my,
                        true,
                    )
                }
            }
        };

        let dash_attr = if dashed {
            " stroke-dasharray=\"5 3\""
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  <path d=\"{path_d}\" fill=\"none\" stroke=\"var(--muted)\" stroke-width=\"1.5\"{dash_attr} marker-end=\"url(#hx-arrow)\" />"
        );
        if let Some(lbl) = lbl_opt {
            let pill_w = (lbl.chars().count() * 7 + 12).max(28);
            let px = lx.saturating_sub(pill_w / 2);
            let py = ly.saturating_sub(10);
            let _ = writeln!(
                out,
                "  <rect x=\"{px}\" y=\"{py}\" width=\"{pill_w}\" height=\"18\" rx=\"4\" fill=\"var(--bg)\" />"
            );
            let _ = write!(
                out,
                "  <text x=\"{lx}\" y=\"{}\" text-anchor=\"middle\" font-size=\"12\" fill=\"var(--muted)\">",
                ly + 3
            );
            push_xml_escaped(&mut out, lbl);
            out.push_str("</text>\n");
        }
    }

    // Draw nodes cleanly above edges.
    for (idx, node) in spec.nodes.iter().take(n).enumerate() {
        let (x, y, w, h) = rects[idx];
        let lbl = clip_to_display_width(node.label.trim(), MAX_FLOW_LABEL_CHARS);
        let (stroke_var, dash_attr, dot_var) = match node.status {
            NodeStatus::Built => ("var(--border-strong)", "", "var(--ok)"),
            NodeStatus::Planned => ("var(--warn)", " stroke-dasharray=\"5 3\"", "var(--warn)"),
            NodeStatus::Blocked => ("var(--crit)", " stroke-dasharray=\"4 3\"", "var(--crit)"),
        };
        let _ = writeln!(
            out,
            "  <rect x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" rx=\"8\" fill=\"var(--card)\" stroke=\"{stroke_var}\" stroke-width=\"1.5\"{dash_attr} />"
        );
        let dot_cx = x + 16;
        let dot_cy = y + h / 2;
        let _ = writeln!(
            out,
            "  <circle cx=\"{dot_cx}\" cy=\"{dot_cy}\" r=\"4.5\" fill=\"{dot_var}\" />"
        );
        let text_x = x + 28;
        let text_y = y + h / 2 + 4;
        let _ = write!(
            out,
            "  <text x=\"{text_x}\" y=\"{text_y}\" font-size=\"13\" font-weight=\"500\" fill=\"var(--fg)\">"
        );
        push_xml_escaped(&mut out, &lbl);
        out.push_str("</text>\n");
    }

    // Minimalist bottom legend.
    let leg_y = canvas_h - 18;
    let leg_dot_y = leg_y - 4;
    let x_built = margin_x + 4;
    let x_planned = x_built + 74;
    let x_blocked = x_planned + 88;
    let _ = writeln!(
        out,
        "  <circle cx=\"{x_built}\" cy=\"{leg_dot_y}\" r=\"4\" fill=\"var(--ok)\" /><text x=\"{}\" y=\"{leg_y}\" font-size=\"12\" fill=\"var(--muted)\">Built</text>",
        x_built + 10
    );
    let _ = writeln!(
        out,
        "  <circle cx=\"{x_planned}\" cy=\"{leg_dot_y}\" r=\"4\" fill=\"var(--warn)\" /><text x=\"{}\" y=\"{leg_y}\" font-size=\"12\" fill=\"var(--muted)\">Planned</text>",
        x_planned + 10
    );
    let _ = writeln!(
        out,
        "  <circle cx=\"{x_blocked}\" cy=\"{leg_dot_y}\" r=\"4\" fill=\"var(--crit)\" /><text x=\"{}\" y=\"{leg_y}\" font-size=\"12\" fill=\"var(--muted)\">Blocked</text>",
        x_blocked + 10
    );
    out.push_str("</svg>");
    out
}

fn render_node_box(node: &FlowNode, inner_w: usize) -> [String; 3] {
    let glyph = node.status.unicode_glyph();
    let max_lbl = inner_w.saturating_sub(4).max(1);
    let lbl = clip_to_display_width(node.label.trim(), max_lbl);
    let lbl_w = display_width(&lbl);
    let pad = inner_w.saturating_sub(lbl_w + 4);
    let horiz = "─".repeat(inner_w);
    let top = format!("┌{horiz}┐");
    let mid = format!("│ {glyph} {lbl}{} │", " ".repeat(pad));
    let bot = format!("└{horiz}┘");
    [top, mid, bot]
}

fn append_wrapped_line(out: &mut Vec<String>, text: &str, max_width: usize) {
    if max_width == 0 {
        return;
    }
    if display_width(text) <= max_width {
        out.push(text.to_owned());
        return;
    }
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for word in text.split_whitespace() {
        let ww = display_width(word);
        if cur_w == 0 {
            if ww <= max_width {
                cur.push_str(word);
                cur_w = ww;
            } else {
                out.push(clip_to_display_width(word, max_width));
            }
        } else if cur_w + 1 + ww <= max_width {
            cur.push(' ');
            cur.push_str(word);
            cur_w += 1 + ww;
        } else {
            out.push(core::mem::take(&mut cur));
            cur_w = 0;
            if ww <= max_width {
                cur.push_str(word);
                cur_w = ww;
            } else {
                out.push(clip_to_display_width(word, max_width));
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
}

/// Renders [`FlowGraphSpec`] into crisp Unicode box-drawing lines strictly
/// bounded by `max_width` terminal columns (`O(V * W)`).
#[must_use]
pub fn render_flow_graph_unicode(spec: &FlowGraphSpec, max_width: usize) -> Vec<String> {
    if max_width == 0 {
        return Vec::new();
    }
    let title = clip_to_display_width(spec.title.trim(), max_width);
    if spec.nodes.is_empty() {
        return vec![title, clip_to_display_width("(empty graph)", max_width)];
    }
    if max_width < 12 {
        let mut lines = vec![title];
        for node in spec.nodes.iter().take(MAX_FLOW_NODES) {
            let line = format!("{} {}", node.status.unicode_glyph(), node.label.trim());
            lines.push(clip_to_display_width(&line, max_width));
        }
        return lines;
    }

    let layout = compute_layered_layout(spec);
    let n = spec.nodes.len().min(MAX_FLOW_NODES);
    let max_inner_allowed = max_width.saturating_sub(2);
    let box_inner_w: Vec<usize> = spec
        .nodes
        .iter()
        .take(n)
        .map(|node| {
            let lbl_w = display_width(node.label.trim()).min(MAX_FLOW_LABEL_CHARS);
            (lbl_w + 4).clamp(6, max_inner_allowed)
        })
        .collect();
    let boxes: Vec<[String; 3]> = spec
        .nodes
        .iter()
        .take(n)
        .enumerate()
        .map(|(i, node)| render_node_box(node, box_inner_w[i]))
        .collect();

    let mut lines = vec![title];

    // Check if LeftToRight fits side-by-side inside `max_width`.
    let col_widths: Vec<usize> = layout
        .layers
        .iter()
        .map(|col| col.iter().map(|&u| box_inner_w[u] + 2).max().unwrap_or(8))
        .collect();
    let arrow_str = " ──▶ ";
    let arrow_w = display_width(arrow_str);
    let ltr_total_w =
        col_widths.iter().sum::<usize>() + col_widths.len().saturating_sub(1) * arrow_w;

    if spec.direction == FlowDirection::LeftToRight && ltr_total_w <= max_width {
        let max_rows_in_col = layout.layers.iter().map(Vec::len).max().unwrap_or(1);
        for row_idx in 0..max_rows_in_col {
            for line_in_box in [0usize, 1, 2] {
                let mut row_str = String::new();
                for (c_idx, col) in layout.layers.iter().enumerate() {
                    if c_idx > 0 {
                        if line_in_box == 1
                            && row_idx < col.len()
                            && row_idx < layout.layers[c_idx - 1].len()
                        {
                            row_str.push_str(arrow_str);
                        } else {
                            row_str.push_str(&" ".repeat(arrow_w));
                        }
                    }
                    let cw = col_widths[c_idx];
                    if let Some(&u) = col.get(row_idx) {
                        let seg = &boxes[u][line_in_box];
                        let sw = display_width(seg);
                        row_str.push_str(seg);
                        row_str.push_str(&" ".repeat(cw.saturating_sub(sw)));
                    } else {
                        row_str.push_str(&" ".repeat(cw));
                    }
                }
                let trimmed_end = row_str.trim_end().to_owned();
                lines.push(clip_to_display_width(&trimmed_end, max_width));
            }
        }
    } else {
        // Layered vertical band layout (TopDown or narrow wrapped LeftToRight).
        for (l_idx, layer) in layout.layers.iter().enumerate() {
            if l_idx > 0 {
                let first_w = layer.first().map(|&u| box_inner_w[u] + 2).unwrap_or(8);
                let indent = " ".repeat(first_w / 2);
                let conn = if spec.direction == FlowDirection::LeftToRight {
                    format!("{indent}└─▶")
                } else {
                    format!("{indent}▼")
                };
                lines.push(clip_to_display_width(&conn, max_width));
            }
            // Pack boxes in this layer into rows fitting within `max_width`.
            let mut row_start = 0usize;
            while row_start < layer.len() {
                let mut row_end = row_start + 1;
                let mut used_w = box_inner_w[layer[row_start]] + 2;
                while row_end < layer.len() {
                    let next_w = box_inner_w[layer[row_end]] + 2;
                    if used_w + 2 + next_w <= max_width {
                        used_w += 2 + next_w;
                        row_end += 1;
                    } else {
                        break;
                    }
                }
                for line_in_box in [0usize, 1, 2] {
                    let mut row_str = String::new();
                    for (pos, &u) in layer[row_start..row_end].iter().enumerate() {
                        if pos > 0 {
                            row_str.push_str("  ");
                        }
                        row_str.push_str(&boxes[u][line_in_box]);
                    }
                    lines.push(clip_to_display_width(&row_str, max_width));
                }
                row_start = row_end;
            }
        }
    }

    // Concise edge annotations for labeled, skip-layer, or back edges (or when stacked vertically).
    let needs_edge_summary =
        !(spec.direction == FlowDirection::LeftToRight && ltr_total_w <= max_width)
            || layout.edges_idx.iter().any(|(u, v, lbl)| {
                lbl.is_some() || layout.node_layer[*v] != layout.node_layer[*u] + 1
            });
    if needs_edge_summary && !layout.edges_idx.is_empty() {
        let mut parts = Vec::with_capacity(layout.edges_idx.len());
        for (u, v, lbl) in &layout.edges_idx {
            let from_id = spec.nodes[*u].id.trim();
            let to_id = spec.nodes[*v].id.trim();
            if let Some(l) = lbl {
                parts.push(format!("{from_id} ─({l})─▶ {to_id}"));
            } else {
                parts.push(format!("{from_id} ─▶ {to_id}"));
            }
        }
        let summary = parts.join(" · ");
        append_wrapped_line(&mut lines, &summary, max_width);
    }

    lines
}

/// Renders [`BudgetGaugeSpec`] into crisp visual bar lines strictly bounded by
/// `max_width` columns (`O(1)` time, zero floats).
#[must_use]
pub fn render_budget_gauge_lines(spec: &BudgetGaugeSpec, max_width: usize) -> Vec<String> {
    if max_width == 0 {
        return Vec::new();
    }

    const SLOTS: usize = 8;
    let daily_cap = spec.daily_cap_uusd.max(1);
    let monthly_cap = spec.monthly_cap_uusd.max(1);
    let daily_pct = ((u128::from(spec.today_uusd) * 100) / u128::from(daily_cap)).min(100) as usize;
    let monthly_pct =
        ((u128::from(spec.month_spot_uusd) * 100) / u128::from(monthly_cap)).min(100) as usize;
    let peak_pct = daily_pct.max(monthly_pct);
    let mut filled = (peak_pct * SLOTS + 50) / 100;
    if (spec.today_uusd > 0 || spec.month_spot_uusd > 0) && filled == 0 {
        filled = 1;
    }
    filled = filled.min(SLOTS);

    let bar = format!(
        "[{}{}]",
        "█".repeat(filled),
        "░".repeat(SLOTS.saturating_sub(filled))
    );
    let today_s = format_usd_cents(spec.today_uusd);
    let dcap_s = format_usd_cents(spec.daily_cap_uusd);
    let mtd_s = format_usd_cents(spec.month_spot_uusd);
    let mcap_s = format_usd_cents(spec.monthly_cap_uusd);

    let full_line = if spec.job_worst_case_uusd > 0 {
        let job_s = format_usd_cents(spec.job_worst_case_uusd);
        format!(
            "{bar} Today {today_s}/{dcap_s} · MTD {mtd_s}/{mcap_s} · Job {job_s} · Orphans: {}",
            spec.suspect_orphans
        )
    } else {
        format!(
            "{bar} Today {today_s}/{dcap_s} · MTD {mtd_s}/{mcap_s} · Orphans: {}",
            spec.suspect_orphans
        )
    };

    let mut lines = Vec::new();
    if display_width(&full_line) <= max_width {
        lines.push(full_line);
    } else {
        let line1 = format!("{bar} Today {today_s}/{dcap_s}");
        let line2 = if spec.job_worst_case_uusd > 0 {
            format!(
                "MTD {mtd_s}/{mcap_s} · Job {} · Orphans: {}",
                format_usd_cents(spec.job_worst_case_uusd),
                spec.suspect_orphans
            )
        } else {
            format!("MTD {mtd_s}/{mcap_s} · Orphans: {}", spec.suspect_orphans)
        };
        lines.push(clip_to_display_width(&line1, max_width));
        append_wrapped_line(&mut lines, &line2, max_width);
    }

    let projected_today = u128::from(spec.today_uusd) + u128::from(spec.job_worst_case_uusd);
    if spec.suspect_orphans > 0 {
        let warn = format!(
            "⚠ ORPHAN GATE: {} suspect unreaped lease(s)",
            spec.suspect_orphans
        );
        lines.push(clip_to_display_width(&warn, max_width));
    } else if spec.today_uusd > spec.daily_cap_uusd
        || (spec.daily_cap_uusd > 0 && projected_today > u128::from(spec.daily_cap_uusd))
    {
        let warn = format!("⚠ DAILY CAP: {today_s}/{dcap_s}");
        lines.push(clip_to_display_width(&warn, max_width));
    } else if spec.monthly_cap_uusd > 0 && spec.month_spot_uusd >= spec.monthly_cap_uusd {
        let warn = format!("⚠ MONTHLY CAP: {mtd_s}/{mcap_s}");
        lines.push(clip_to_display_width(&warn, max_width));
    }

    lines
}
