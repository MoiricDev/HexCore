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
use alloc::collections::BTreeSet;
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

/// Vector renderer backend selected by [`VisualRenderFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorBackend {
    GraphvizDot,
    PureRustSvg,
}

impl VectorBackend {
    /// Canonical lowercase backend identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GraphvizDot => "graphviz-dot",
            Self::PureRustSvg => "pure-rust-svg",
        }
    }
}

/// Out-of-tree rasterizer backend selected by [`VisualRenderFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RasterBackend {
    GraphvizPng,
    RsvgConvert,
    Resvg,
    ImageMagick,
    None,
}

impl RasterBackend {
    /// Canonical lowercase rasterizer identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GraphvizPng => "graphviz-png",
            Self::RsvgConvert => "rsvg-convert",
            Self::Resvg => "resvg",
            Self::ImageMagick => "magick",
            Self::None => "none",
        }
    }
}

/// Terminal inline graphics capability advertised by the active surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalGraphicsProtocol {
    Kitty,
    Sixel,
    Plain,
}

impl TerminalGraphicsProtocol {
    /// Canonical lowercase protocol identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kitty => "kitty",
            Self::Sixel => "sixel",
            Self::Plain => "plain",
        }
    }
}

/// Final presentation mode chosen by [`VisualRenderFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresentationMode {
    InlineKittyPng,
    InlineSixel,
    WebCanvasSvg,
    InlineUnicodeSpine,
}

impl PresentationMode {
    /// Canonical lowercase presentation mode identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InlineKittyPng => "inline-kitty-png",
            Self::InlineSixel => "inline-sixel",
            Self::WebCanvasSvg => "web-canvas-svg",
            Self::InlineUnicodeSpine => "inline-unicode-spine",
        }
    }
}

/// Rejection reason for [`VisualRenderPhase::Rejected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisualRejectReason {
    InvalidSpec,
    EmptyVectorOutput,
    WriteFailed,
    InvalidTransition,
}

impl VisualRejectReason {
    /// Canonical lowercase reason identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSpec => "invalid_spec",
            Self::EmptyVectorOutput => "empty_vector_output",
            Self::WriteFailed => "write_failed",
            Self::InvalidTransition => "invalid_transition",
        }
    }
}

/// Monotonic phase of the pure `#![no_std]` visual rendering lifecycle FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisualRenderPhase {
    Idle,
    SpecValidated {
        effective_direction: FlowDirection,
        layer_count: usize,
        node_count: usize,
        edge_count: usize,
    },
    VectorReady {
        backend: VectorBackend,
        svg_bytes: usize,
    },
    RasterReady {
        rasterizer: RasterBackend,
        png_bytes: usize,
    },
    Presented {
        mode: PresentationMode,
        svg_ready: bool,
        png_ready: bool,
    },
    Rejected {
        reason: VisualRejectReason,
    },
}

impl VisualRenderPhase {
    /// Canonical lowercase phase identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::SpecValidated { .. } => "spec_validated",
            Self::VectorReady { .. } => "vector_ready",
            Self::RasterReady { .. } => "raster_ready",
            Self::Presented { .. } => "presented",
            Self::Rejected { .. } => "rejected",
        }
    }

    /// Returns `true` when this phase is an absorbing terminal state (`O(1)`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Presented { .. } | Self::Rejected { .. })
    }

    /// Monotonic ordinal rank in the lifecycle lattice (`O(1)`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::SpecValidated { .. } => 1,
            Self::VectorReady { .. } => 2,
            Self::RasterReady { .. } => 3,
            Self::Presented { .. } => 4,
            Self::Rejected { .. } => 5,
        }
    }
}

/// Input event driving [`VisualRenderFsm::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisualRenderEvent {
    ValidateSpec {
        requested_direction: FlowDirection,
        layer_count: usize,
        node_count: usize,
        edge_count: usize,
    },
    Reject {
        reason: VisualRejectReason,
    },
    VectorSucceeded {
        backend: VectorBackend,
        svg_bytes: usize,
    },
    VectorFallback {
        svg_bytes: usize,
    },
    RasterSucceeded {
        rasterizer: RasterBackend,
        png_bytes: usize,
    },
    RasterSkippedOrFailed,
    Present {
        protocol: TerminalGraphicsProtocol,
        is_web_surface: bool,
    },
}

/// Folds wide `LeftToRight` layouts (`layer_count > 4`) to `TopDown` to avoid
/// needle-ribbon aspect ratios (`O(1)`).
#[must_use]
pub const fn auto_direction(requested: FlowDirection, layer_count: usize) -> FlowDirection {
    if layer_count > 4 {
        FlowDirection::TopDown
    } else {
        requested
    }
}

/// Pure `#![no_std]` finite state machine governing the end-to-end visual
/// rendering pipeline with monotonic transitions and deterministic fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VisualRenderFsm {
    phase: VisualRenderPhase,
}

impl Default for VisualRenderFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl VisualRenderFsm {
    /// Creates a new state machine in [`VisualRenderPhase::Idle`] (`O(1)`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: VisualRenderPhase::Idle,
        }
    }

    /// Returns the current lifecycle phase (`O(1)`).
    #[must_use]
    pub const fn phase(&self) -> VisualRenderPhase {
        self.phase
    }

    /// Total state transition function enforcing monotonic progression,
    /// absorbing terminal states, and capability degradation (`O(1)`).
    pub fn step(&mut self, ev: VisualRenderEvent) -> VisualRenderPhase {
        self.phase = match (self.phase, ev) {
            (p @ (VisualRenderPhase::Presented { .. } | VisualRenderPhase::Rejected { .. }), _) => {
                p
            }
            (_, VisualRenderEvent::Reject { reason }) => VisualRenderPhase::Rejected { reason },
            (
                VisualRenderPhase::Idle,
                VisualRenderEvent::ValidateSpec {
                    requested_direction,
                    layer_count,
                    node_count,
                    edge_count,
                },
            ) => {
                if node_count == 0 || node_count > MAX_FLOW_NODES || edge_count > MAX_FLOW_EDGES {
                    VisualRenderPhase::Rejected {
                        reason: VisualRejectReason::InvalidSpec,
                    }
                } else {
                    VisualRenderPhase::SpecValidated {
                        effective_direction: auto_direction(requested_direction, layer_count),
                        layer_count,
                        node_count,
                        edge_count,
                    }
                }
            }
            (
                VisualRenderPhase::SpecValidated { .. },
                VisualRenderEvent::VectorSucceeded { backend, svg_bytes },
            ) => {
                if svg_bytes == 0 {
                    VisualRenderPhase::Rejected {
                        reason: VisualRejectReason::EmptyVectorOutput,
                    }
                } else {
                    VisualRenderPhase::VectorReady { backend, svg_bytes }
                }
            }
            (
                VisualRenderPhase::SpecValidated { .. },
                VisualRenderEvent::VectorFallback { svg_bytes },
            ) => {
                if svg_bytes == 0 {
                    VisualRenderPhase::Rejected {
                        reason: VisualRejectReason::EmptyVectorOutput,
                    }
                } else {
                    VisualRenderPhase::VectorReady {
                        backend: VectorBackend::PureRustSvg,
                        svg_bytes,
                    }
                }
            }
            (
                VisualRenderPhase::VectorReady { .. },
                VisualRenderEvent::RasterSucceeded {
                    rasterizer,
                    png_bytes,
                },
            ) => {
                if matches!(rasterizer, RasterBackend::None) || png_bytes == 0 {
                    VisualRenderPhase::RasterReady {
                        rasterizer: RasterBackend::None,
                        png_bytes: 0,
                    }
                } else {
                    VisualRenderPhase::RasterReady {
                        rasterizer,
                        png_bytes,
                    }
                }
            }
            (VisualRenderPhase::VectorReady { .. }, VisualRenderEvent::RasterSkippedOrFailed) => {
                VisualRenderPhase::RasterReady {
                    rasterizer: RasterBackend::None,
                    png_bytes: 0,
                }
            }
            (
                VisualRenderPhase::RasterReady {
                    rasterizer,
                    png_bytes,
                },
                VisualRenderEvent::Present {
                    protocol,
                    is_web_surface,
                },
            ) => {
                let png_ready = png_bytes > 0 && !matches!(rasterizer, RasterBackend::None);
                let mode = if is_web_surface {
                    PresentationMode::WebCanvasSvg
                } else if png_ready {
                    match protocol {
                        TerminalGraphicsProtocol::Kitty => PresentationMode::InlineKittyPng,
                        TerminalGraphicsProtocol::Sixel => PresentationMode::InlineSixel,
                        TerminalGraphicsProtocol::Plain => PresentationMode::InlineUnicodeSpine,
                    }
                } else {
                    PresentationMode::InlineUnicodeSpine
                };
                VisualRenderPhase::Presented {
                    mode,
                    svg_ready: true,
                    png_ready,
                }
            }
            (current, _) => current,
        };
        self.phase
    }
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

/// Pure stack-allocated topological layer solver for bounded graphs (`n <= 16`).
/// Handles self-loops, back-edges, and skip-edges deterministically without panicking (`O(V^2 + E)`).
fn solve_layered_topology(n: usize, edges: &[(usize, usize)]) -> ([usize; MAX_FLOW_NODES], usize) {
    let n = n.min(MAX_FLOW_NODES);
    let mut node_layer = [0usize; MAX_FLOW_NODES];
    if n == 0 {
        return (node_layer, 0);
    }

    let mut adj_mask = [0u16; MAX_FLOW_NODES];
    let mut indeg = [0usize; MAX_FLOW_NODES];
    for &(u, v) in edges {
        if u < n && v < n && u != v {
            let bit = 1u16 << v;
            if (adj_mask[u] & bit) == 0 {
                adj_mask[u] |= bit;
                indeg[v] += 1;
            }
        }
    }

    let mut topo = [0usize; MAX_FLOW_NODES];
    let mut topo_len = 0usize;
    let mut visited = [false; MAX_FLOW_NODES];
    let mut queue = [0usize; MAX_FLOW_NODES];
    let mut q_head = 0usize;
    let mut q_tail = 0usize;
    for idx in 0..n {
        if indeg[idx] == 0 {
            queue[q_tail] = idx;
            q_tail += 1;
            visited[idx] = true;
        }
    }
    while topo_len < n {
        if q_head < q_tail {
            let u = queue[q_head];
            q_head += 1;
            topo[topo_len] = u;
            topo_len += 1;
            for v in 0..n {
                if (adj_mask[u] & (1u16 << v)) != 0 && !visited[v] {
                    indeg[v] = indeg[v].saturating_sub(1);
                    if indeg[v] == 0 {
                        visited[v] = true;
                        queue[q_tail] = v;
                        q_tail += 1;
                    }
                }
            }
        } else {
            let mut found = None;
            for (i, &vis) in visited.iter().enumerate().take(n) {
                if !vis {
                    found = Some(i);
                    break;
                }
            }
            if let Some(next_unvisited) = found {
                visited[next_unvisited] = true;
                queue[q_tail] = next_unvisited;
                q_tail += 1;
            } else {
                break;
            }
        }
    }

    let mut pos_in_topo = [0usize; MAX_FLOW_NODES];
    for pos in 0..topo_len {
        pos_in_topo[topo[pos]] = pos;
    }

    for &u in topo.iter().take(topo_len) {
        for v in 0..n {
            if (adj_mask[u] & (1u16 << v)) != 0 && pos_in_topo[u] < pos_in_topo[v] {
                node_layer[v] = node_layer[v].max(node_layer[u] + 1);
            }
        }
    }

    let mut max_layer = 0usize;
    for &layer in node_layer.iter().take(n) {
        max_layer = max_layer.max(layer);
    }
    (node_layer, max_layer + 1)
}

fn sort_layer_by_key(layer: &mut [usize], mut key_fn: impl FnMut(usize) -> (usize, usize)) {
    for i in 1..layer.len() {
        let mut j = i;
        while j > 0 && key_fn(layer[j - 1]) > key_fn(layer[j]) {
            layer.swap(j - 1, j);
            j -= 1;
        }
    }
}

fn compute_layered_layout(spec: &FlowGraphSpec) -> LayeredLayout {
    let n = spec.nodes.len().min(MAX_FLOW_NODES);
    let find_node_idx = |id: &str| -> Option<usize> {
        spec.nodes
            .iter()
            .take(n)
            .position(|node| node.id.trim() == id)
    };

    let mut edges_idx = Vec::new();
    let mut raw_edges: [(usize, usize); MAX_FLOW_EDGES] = [(0, 0); MAX_FLOW_EDGES];
    let mut raw_edge_len = 0usize;
    for edge in spec.edges.iter().take(MAX_FLOW_EDGES) {
        if let (Some(u), Some(v)) = (
            find_node_idx(edge.from.trim()),
            find_node_idx(edge.to.trim()),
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
            if raw_edge_len < MAX_FLOW_EDGES {
                raw_edges[raw_edge_len] = (u, v);
                raw_edge_len += 1;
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

    let (layer_arr, layer_count) = solve_layered_topology(n, &raw_edges[..raw_edge_len]);
    let node_layer = layer_arr[..n].to_vec();

    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); layer_count.max(1)];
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
            sort_layer_by_key(layer, |u| {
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
            sort_layer_by_key(&mut layers[l], |u| {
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

/// Returns the computed layered depth for `spec` (`O(V * (V + E))`).
#[must_use]
pub fn flow_layer_count(spec: &FlowGraphSpec) -> usize {
    compute_layered_layout(spec).layers.len()
}

fn parse_hex_rgb(hex: &str) -> Option<(u16, u16, u16)> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' {
        return None;
    }
    let hex_byte = |hi: u8, lo: u8| -> Option<u16> {
        let h = match hi {
            b'0'..=b'9' => hi - b'0',
            b'a'..=b'f' => hi - b'a' + 10,
            b'A'..=b'F' => hi - b'A' + 10,
            _ => return None,
        };
        let l = match lo {
            b'0'..=b'9' => lo - b'0',
            b'a'..=b'f' => lo - b'a' + 10,
            b'A'..=b'F' => lo - b'A' + 10,
            _ => return None,
        };
        Some(u16::from((h << 4) | l))
    };
    Some((
        hex_byte(bytes[1], bytes[2])?,
        hex_byte(bytes[3], bytes[4])?,
        hex_byte(bytes[5], bytes[6])?,
    ))
}

fn push_hex_byte(out: &mut String, byte: u16) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(HEX[((byte >> 4) & 0xF) as usize] as char);
    out.push(HEX[(byte & 0xF) as usize] as char);
}

fn semantic_tint_hex(p: &SvgThemePalette, accent: &str) -> String {
    if let (Some((br, bg, bb)), Some((ar, ag, ab))) = (parse_hex_rgb(p.card), parse_hex_rgb(accent))
    {
        let is_dark = (br + bg + bb) < 384;
        let pct = if is_dark { 16u16 } else { 11u16 };
        let keep = 100 - pct;
        let r = (br * keep + ar * pct) / 100;
        let g = (bg * keep + ag * pct) / 100;
        let b = (bb * keep + ab * pct) / 100;
        let mut out = String::with_capacity(7);
        out.push('#');
        push_hex_byte(&mut out, r);
        push_hex_byte(&mut out, g);
        push_hex_byte(&mut out, b);
        out
    } else {
        String::from(p.card)
    }
}

fn push_palette_css_vars(out: &mut String, indent: &str, p: &SvgThemePalette) {
    let ok_bg = semantic_tint_hex(p, p.ok);
    let warn_bg = semantic_tint_hex(p, p.warn);
    let crit_bg = semantic_tint_hex(p, p.crit);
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
    let _ = writeln!(out, "{indent}--ok-bg: {ok_bg};");
    let _ = writeln!(out, "{indent}--warn-bg: {warn_bg};");
    let _ = writeln!(out, "{indent}--crit-bg: {crit_bg};");
}

fn edge_pill_width(lbl: &str) -> usize {
    (lbl.chars().count() * 7 + 16).max(32)
}

fn push_dot_escaped(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
}

/// Renders [`FlowGraphSpec`] as a deterministic styled Graphviz `.dot` source
/// (`O(V + E)`).
#[must_use]
pub fn render_flow_graph_dot(spec: &FlowGraphSpec, palette: &SvgThemePalette) -> String {
    let layout = compute_layered_layout(spec);
    let effective_dir = auto_direction(spec.direction, layout.layers.len());
    let rankdir = match effective_dir {
        FlowDirection::LeftToRight => "LR",
        FlowDirection::TopDown => "TB",
    };
    let ok_bg = semantic_tint_hex(palette, palette.ok);
    let warn_bg = semantic_tint_hex(palette, palette.warn);
    let crit_bg = semantic_tint_hex(palette, palette.crit);
    let title = clip_to_display_width(spec.title.trim(), MAX_FLOW_TITLE_CHARS);

    let mut out = String::with_capacity(1024);
    out.push_str("digraph hexcore_flow {\n");
    out.push_str("  graph [label=\"");
    push_dot_escaped(&mut out, &title);
    let _ = writeln!(
        out,
        "\", labelloc=t, fontsize=15, fontname=\"Helvetica,Arial,sans-serif\", rankdir={rankdir}, splines=true, nodesep=0.55, ranksep=0.75, pad=0.35, bgcolor=\"{}\", fontcolor=\"{}\"];",
        palette.bg, palette.fg
    );
    out.push_str("  node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica,Arial,sans-serif\", fontsize=12, margin=\"0.22,0.14\", penwidth=1.5];\n");
    let _ = writeln!(
        out,
        "  edge [fontname=\"Helvetica,Arial,sans-serif\", fontsize=11, color=\"{}\", fontcolor=\"{}\", penwidth=1.4];",
        palette.muted, palette.muted
    );

    let n = spec.nodes.len().min(MAX_FLOW_NODES);
    for node in spec.nodes.iter().take(n) {
        let lbl = clip_to_display_width(node.label.trim(), MAX_FLOW_LABEL_CHARS);
        let (fill, stroke, style) = match node.status {
            NodeStatus::Built => (ok_bg.as_str(), palette.ok, "rounded,filled"),
            NodeStatus::Planned => (warn_bg.as_str(), palette.warn, "rounded,filled,dashed"),
            NodeStatus::Blocked => (crit_bg.as_str(), palette.crit, "rounded,filled,dashed"),
        };
        out.push_str("  \"");
        push_dot_escaped(&mut out, node.id.trim());
        out.push_str("\" [label=\"");
        out.push(node.status.unicode_glyph());
        out.push(' ');
        push_dot_escaped(&mut out, &lbl);
        let _ = writeln!(
            out,
            "\", fillcolor=\"{fill}\", color=\"{stroke}\", fontcolor=\"{}\", style=\"{style}\"];",
            palette.fg
        );
    }

    for &(u, v, ref lbl_opt) in &layout.edges_idx {
        let from_id = spec.nodes[u].id.trim();
        let to_id = spec.nodes[v].id.trim();
        let is_return = layout.node_layer[u] >= layout.node_layer[v];
        out.push_str("  \"");
        push_dot_escaped(&mut out, from_id);
        out.push_str("\" -> \"");
        push_dot_escaped(&mut out, to_id);
        out.push('"');
        if lbl_opt.is_some() || is_return {
            out.push_str(" [");
            let mut need_comma = false;
            if let Some(lbl) = lbl_opt {
                out.push_str("label=\"");
                push_dot_escaped(&mut out, lbl);
                out.push('"');
                need_comma = true;
            }
            if is_return {
                if need_comma {
                    out.push_str(", ");
                }
                out.push_str("style=dashed");
            }
            out.push(']');
        }
        out.push_str(";\n");
    }

    out.push_str("}\n");
    out
}

fn compute_channel_headroom(
    effective_dir: FlowDirection,
    skip_count: usize,
    max_skip_span: usize,
    self_count: usize,
    max_self_pill_w: usize,
) -> (usize, usize) {
    let title_bottom = 42usize;
    let max_skip_lift = if effective_dir == FlowDirection::LeftToRight && skip_count > 0 {
        44 + max_skip_span.saturating_sub(2) * 20 + skip_count.saturating_sub(1) * 22
    } else if effective_dir == FlowDirection::LeftToRight && self_count > 0 {
        64
    } else {
        0
    };
    let top_header_h = if max_skip_lift > 0 {
        title_bottom + max_skip_lift + 32
    } else {
        68
    };
    let self_loop_headroom = if effective_dir == FlowDirection::TopDown && self_count > 0 {
        76usize.max(max_self_pill_w + 32)
    } else {
        0
    };
    (top_header_h, self_loop_headroom)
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
    let effective_dir = auto_direction(spec.direction, layout.layers.len());
    let n = spec.nodes.len().min(MAX_FLOW_NODES);
    let title = clip_to_display_width(spec.title.trim(), MAX_FLOW_TITLE_CHARS);

    if n == 0 {
        let mut out = String::new();
        let _ = write!(
            out,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"360\" height=\"120\" viewBox=\"0 0 360 120\" role=\"img\" aria-label=\""
        );
        push_xml_escaped(&mut out, &title);
        out.push_str("\">\n  <style>\n    :root {\n");
        push_palette_css_vars(&mut out, "      ", primary);
        out.push_str("      font-family: system-ui, -apple-system, \"Segoe UI\", Roboto, sans-serif;\n    }\n  </style>\n");
        let _ = writeln!(
            out,
            "  <rect class=\"hx-bg\" width=\"360\" height=\"120\" rx=\"12\" fill=\"{}\" />",
            primary.bg
        );
        let _ = write!(
            out,
            "  <text class=\"hx-fg\" x=\"24\" y=\"48\" font-family=\"sans-serif\" font-size=\"14\" font-weight=\"600\" fill=\"{}\">",
            primary.fg
        );
        push_xml_escaped(&mut out, &title);
        let _ = write!(
            out,
            "</text>\n  <text class=\"hx-muted\" x=\"24\" y=\"76\" font-family=\"sans-serif\" font-size=\"12\" fill=\"{}\">(empty graph)</text>\n</svg>",
            primary.muted
        );
        return out;
    }

    let box_h = 48usize;
    let box_widths: Vec<usize> = spec
        .nodes
        .iter()
        .take(n)
        .map(|node| {
            let lbl = clip_to_display_width(node.label.trim(), MAX_FLOW_LABEL_CHARS);
            (lbl.chars().count() * 8 + 48).max(120)
        })
        .collect();

    let mut skip_count = 0usize;
    let mut max_skip_span = 0usize;
    let mut back_count = 0usize;
    let mut self_count = 0usize;
    let mut max_self_pill_w = 0usize;
    let mut max_same_layer_pill_w = 0usize;
    let mut has_same_layer_edge = false;

    for &(u, v, ref lbl_opt) in &layout.edges_idx {
        let pill_w = lbl_opt.as_deref().map_or(0, edge_pill_width);
        if u == v {
            self_count += 1;
            max_self_pill_w = max_self_pill_w.max(pill_w);
        } else if layout.node_layer[u] < layout.node_layer[v] {
            let span = layout.node_layer[v] - layout.node_layer[u];
            if span > 1 {
                skip_count += 1;
                max_skip_span = max_skip_span.max(span);
            }
        } else {
            back_count += 1;
            if layout.node_layer[u] == layout.node_layer[v] {
                has_same_layer_edge = true;
                max_same_layer_pill_w = max_same_layer_pill_w.max(pill_w);
            }
        }
    }

    let margin_x = 40usize;
    let title_y = 34usize;
    let legend_h = 48usize;
    let (top_header_h, self_loop_headroom) = compute_channel_headroom(
        effective_dir,
        skip_count,
        max_skip_span,
        self_count,
        max_self_pill_w,
    );

    let mut rects: Vec<(usize, usize, usize, usize)> = vec![(0, 0, 0, 0); n];
    let (mut canvas_w, mut canvas_h, max_node_bottom, max_box_right) = match effective_dir {
        FlowDirection::LeftToRight => {
            let gap_count = layout.layers.len().saturating_sub(1);
            let mut col_gaps = vec![84usize; gap_count];
            for &(u, v, ref lbl_opt) in &layout.edges_idx {
                if layout.node_layer[u] + 1 == layout.node_layer[v]
                    && let Some(lbl) = lbl_opt.as_deref()
                {
                    let g = layout.node_layer[u];
                    let needed = edge_pill_width(lbl) + 40;
                    col_gaps[g] = col_gaps[g].max(needed);
                }
            }

            let col_widths: Vec<usize> = layout
                .layers
                .iter()
                .map(|col| col.iter().map(|&u| box_widths[u]).max().unwrap_or(120))
                .collect();
            let max_rows_in_col = layout.layers.iter().map(Vec::len).max().unwrap_or(1);
            let row_gap = if self_count > 0 && max_rows_in_col > 1 {
                72usize
            } else {
                36usize
            };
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
                x += col_w;
                if l_idx < gap_count {
                    x += col_gaps[l_idx];
                }
            }
            let max_right = x;
            let node_bottom = top_header_h + content_h;
            let back_channel_h = if back_count > 0 {
                36 + back_count * 34 + 24
            } else {
                0
            };
            let total_w = max_right + margin_x;
            let total_h = node_bottom + back_channel_h + legend_h;
            (total_w.max(360), total_h.max(200), node_bottom, max_right)
        }
        FlowDirection::TopDown => {
            let max_nodes_in_row = layout.layers.iter().map(Vec::len).max().unwrap_or(1);
            let base_col_gap = if max_nodes_in_row >= 2 {
                64usize
            } else {
                44usize
            };
            let col_gap = if has_same_layer_edge {
                base_col_gap.max(max_same_layer_pill_w + 36)
            } else {
                base_col_gap
            };
            let gap_count = layout.layers.len().saturating_sub(1);
            let mut row_gaps = vec![72usize; gap_count];
            let mut labeled_per_gap = vec![0usize; gap_count];
            for &(u, v, ref lbl_opt) in &layout.edges_idx {
                if layout.node_layer[u] + 1 == layout.node_layer[v] && lbl_opt.is_some() {
                    let g = layout.node_layer[u];
                    labeled_per_gap[g] += 1;
                }
            }
            for g in 0..gap_count {
                if labeled_per_gap[g] > 1 {
                    row_gaps[g] = 88;
                }
            }

            let row_widths: Vec<usize> = layout
                .layers
                .iter()
                .map(|row| {
                    let sum: usize = row.iter().map(|&u| box_widths[u]).sum();
                    sum + row.len().saturating_sub(1) * col_gap
                })
                .collect();
            let max_row_w = row_widths.iter().copied().max().unwrap_or(160);
            let left_pad = margin_x + self_loop_headroom;
            let mut y = top_header_h;
            for (l_idx, row) in layout.layers.iter().enumerate() {
                let rw = row_widths[l_idx];
                let mut x = left_pad + (max_row_w.saturating_sub(rw)) / 2;
                for &u in row {
                    let w = box_widths[u];
                    rects[u] = (x, y, w, box_h);
                    x += w + col_gap;
                }
                y += box_h;
                if l_idx < gap_count {
                    y += row_gaps[l_idx];
                }
            }
            let max_right = left_pad + max_row_w;
            let node_bottom = y;
            let total_w = max_right + margin_x;
            let total_h = node_bottom + legend_h;
            (total_w.max(360), total_h.max(200), node_bottom, max_right)
        }
    };

    // Route edges first into a buffer so we can expand `canvas_w` if right-side
    // channels (TopDown skip-arcs or TopDown back-edges) widen it.
    // In TopDown mode, self-loops live on the LEFT margin (zero crossings with right-side
    // skip/back arcs), and skip-arcs are ordered innermost-shortest to outermost-longest.
    let skip_channel_start = max_box_right + 16;
    let skip_channel_w = if effective_dir == FlowDirection::TopDown && skip_count > 0 {
        44 + skip_count * 54
    } else {
        0
    };
    let back_channel_start = skip_channel_start + skip_channel_w;

    // Pre-assign TopDown skip-arc lanes sorted by layer span ascending (innermost = shortest span)
    // so nested skip arcs never cross each other.
    let mut skip_edges_sorted: Vec<(usize, usize)> = Vec::new();
    for (e_idx, &(u, v, _)) in layout.edges_idx.iter().enumerate() {
        if u != v && layout.node_layer[u] + 1 < layout.node_layer[v] {
            skip_edges_sorted.push((layout.node_layer[v] - layout.node_layer[u], e_idx));
        }
    }
    skip_edges_sorted.sort_unstable();
    let mut skip_lane_by_edge = vec![0usize; layout.edges_idx.len()];
    for (lane, &(_, e_idx)) in skip_edges_sorted.iter().enumerate() {
        skip_lane_by_edge[e_idx] = lane;
    }

    let mut edge_buf = String::with_capacity(1024);
    let mut back_lane = 0usize;
    let mut max_right_extent = max_box_right;

    for (e_idx, &(u, v, ref lbl_opt)) in layout.edges_idx.iter().enumerate() {
        let (x1, y1, w1, h1) = rects[u];
        let (x2, y2, w2, h2) = rects[v];
        let pill_w = lbl_opt.as_deref().map_or(0, edge_pill_width);

        let (path_d, lx, ly, dashed) = if u == v {
            // Teardrop cubic self-loop extending >= 48px out from node box (LEFT side in TopDown
            // so retry loops never cross right-side skip/back channels).
            match effective_dir {
                FlowDirection::TopDown => {
                    let sx = x1;
                    let sy = y1 + 14;
                    let tx = x1;
                    let ty = y1 + h1 - 14;
                    let cx = x1.saturating_sub(64);
                    let cy1 = y1.saturating_sub(6);
                    let cy2 = y1 + h1 + 6;
                    let label_x = x1
                        .saturating_sub(48usize.max(pill_w / 2 + 16))
                        .max(pill_w / 2 + 12);
                    let label_y = y1 + h1 / 2;
                    (
                        format!("M {sx} {sy} C {cx} {cy1}, {cx} {cy2}, {tx} {ty}"),
                        label_x,
                        label_y,
                        true,
                    )
                }
                FlowDirection::LeftToRight => {
                    let sx = x1 + w1 / 2 - 14;
                    let sy = y1;
                    let tx = x1 + w1 / 2 + 14;
                    let ty = y1;
                    let cx1 = sx.saturating_sub(6);
                    let cx2 = tx + 6;
                    let cy = y1.saturating_sub(64);
                    let label_x = x1 + w1 / 2;
                    let label_y = y1.saturating_sub(48);
                    (
                        format!("M {sx} {sy} C {cx1} {cy}, {cx2} {cy}, {tx} {ty}"),
                        label_x,
                        label_y,
                        true,
                    )
                }
            }
        } else if layout.node_layer[u] < layout.node_layer[v] {
            let layer_span = layout.node_layer[v] - layout.node_layer[u];
            let s_lane = skip_lane_by_edge[e_idx];
            match effective_dir {
                FlowDirection::LeftToRight => {
                    let sx = x1 + w1;
                    let sy = y1 + h1 / 2;
                    let tx = x2;
                    let ty = y2 + h2 / 2;
                    let mx = (sx + tx) / 2;
                    if layer_span > 1 {
                        let lift = 44 + (layer_span - 2) * 20 + s_lane * 22;
                        let cy = sy.min(ty).saturating_sub(lift);
                        let y_mid = (sy + ty + 2 * cy) / 4;
                        (
                            format!("M {sx} {sy} Q {mx} {cy}, {tx} {ty}"),
                            mx,
                            y_mid,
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
                    if layer_span > 1 {
                        let sx = x1 + w1;
                        let sy = y1 + h1 / 2;
                        let tx = x2 + w2;
                        let ty = y2 + h2 / 2;
                        let target_x = skip_channel_start + 36 + s_lane * 54;
                        let rail_x =
                            target_x.max((8 * target_x).saturating_sub(sx + tx).div_ceil(6));
                        let apex_x = (sx + tx + 6 * rail_x) / 8;
                        let label_x = apex_x.max(skip_channel_start + pill_w / 2 + 12);
                        let label_y = (sy + ty) / 2;
                        max_right_extent = max_right_extent.max(rail_x);
                        (
                            format!("M {sx} {sy} C {rail_x} {sy}, {rail_x} {ty}, {tx} {ty}"),
                            label_x,
                            label_y,
                            false,
                        )
                    } else {
                        let sx = x1 + w1 / 2;
                        let sy = y1 + h1;
                        let tx = x2 + w2 / 2;
                        let ty = y2;
                        let my = (sy + ty) / 2;
                        // Bias fan-out edge pills slightly toward their child node so sibling
                        // branch labels (e.g. `InvalidSpec` vs `dot -Tsvg ok`) never touch.
                        let lx = if sx == tx { sx } else { (sx + 2 * tx) / 3 };
                        let ly = if sx == tx { my } else { (sy + 2 * ty) / 3 };
                        (
                            format!("M {sx} {sy} C {sx} {my}, {tx} {my}, {tx} {ty}"),
                            lx,
                            ly,
                            false,
                        )
                    }
                }
            }
        } else {
            let lane = back_lane;
            back_lane += 1;
            match effective_dir {
                FlowDirection::LeftToRight => {
                    let sx = x1 + w1 / 2;
                    let sy = y1 + h1;
                    let tx = x2 + w2 / 2;
                    let ty = y2 + h2;
                    let rail_y = max_node_bottom + 36 + lane * 34;
                    let mx = (sx + tx) / 2;
                    let y_mid = (sy + ty + 6 * rail_y) / 8;
                    (
                        format!("M {sx} {sy} C {sx} {rail_y}, {tx} {rail_y}, {tx} {ty}"),
                        mx,
                        y_mid,
                        true,
                    )
                }
                FlowDirection::TopDown => {
                    let sx = x1 + w1;
                    let sy = y1 + h1 / 2;
                    let tx = x2 + w2;
                    let ty = y2 + h2 / 2;
                    let target_x = back_channel_start + 44 + lane * 54;
                    let rail_x = target_x.max((8 * target_x).saturating_sub(sx + tx).div_ceil(6));
                    let apex_x = (sx + tx + 6 * rail_x) / 8;
                    let label_x = apex_x.max(back_channel_start + pill_w / 2 + 12);
                    let label_y = (sy + ty) / 2;
                    max_right_extent = max_right_extent.max(rail_x);
                    (
                        format!("M {sx} {sy} C {rail_x} {sy}, {rail_x} {ty}, {tx} {ty}"),
                        label_x,
                        label_y,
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
            edge_buf,
            "  <path class=\"hx-edge\" d=\"{path_d}\" fill=\"none\" stroke=\"{}\" stroke-width=\"1.6\"{dash_attr} marker-end=\"url(#hx-arrow)\" />",
            primary.muted
        );
        if let Some(lbl) = lbl_opt {
            let px = lx.saturating_sub(pill_w / 2);
            let py = ly.saturating_sub(10);
            max_right_extent = max_right_extent.max(px + pill_w);
            canvas_h = canvas_h.max(py + 24 + legend_h);
            let _ = writeln!(
                edge_buf,
                "  <rect class=\"hx-pill\" x=\"{px}\" y=\"{py}\" width=\"{pill_w}\" height=\"20\" rx=\"6\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\" />",
                primary.card, primary.border
            );
            let _ = write!(
                edge_buf,
                "  <text class=\"hx-muted\" x=\"{lx}\" y=\"{}\" text-anchor=\"middle\" font-family=\"sans-serif\" font-size=\"11.5\" font-weight=\"500\" fill=\"{}\">",
                ly + 4,
                primary.muted
            );
            push_xml_escaped(&mut edge_buf, lbl);
            edge_buf.push_str("</text>\n");
        }
    }

    canvas_w = canvas_w.max(max_right_extent + margin_x);
    let ok_bg = semantic_tint_hex(primary, primary.ok);
    let warn_bg = semantic_tint_hex(primary, primary.warn);
    let crit_bg = semantic_tint_hex(primary, primary.crit);

    let mut out = String::with_capacity(2560 + edge_buf.len());
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{canvas_w}\" height=\"{canvas_h}\" viewBox=\"0 0 {canvas_w} {canvas_h}\" role=\"img\" aria-label=\""
    );
    push_xml_escaped(&mut out, &title);
    out.push_str("\">\n  <style>\n    :root {\n");
    push_palette_css_vars(&mut out, "      ", primary);
    out.push_str(
        "      font-family: system-ui, -apple-system, \"Segoe UI\", Roboto, sans-serif;\n    }\n",
    );
    if let Some(dark) = dark_override {
        let dark_ok_bg = semantic_tint_hex(dark, dark.ok);
        let dark_warn_bg = semantic_tint_hex(dark, dark.warn);
        let dark_crit_bg = semantic_tint_hex(dark, dark.crit);
        out.push_str("    @media (prefers-color-scheme: dark) {\n      :root {\n");
        push_palette_css_vars(&mut out, "        ", dark);
        out.push_str("      }\n");
        let _ = writeln!(out, "      .hx-bg {{ fill: {}; }}", dark.bg);
        let _ = writeln!(out, "      .hx-fg {{ fill: {}; }}", dark.fg);
        let _ = writeln!(out, "      .hx-muted {{ fill: {}; }}", dark.muted);
        let _ = writeln!(out, "      .hx-edge {{ stroke: {}; }}", dark.muted);
        let _ = writeln!(out, "      .hx-arrow-path {{ fill: {}; }}", dark.muted);
        let _ = writeln!(
            out,
            "      .hx-pill {{ fill: {}; stroke: {}; }}",
            dark.card, dark.border
        );
        let _ = writeln!(
            out,
            "      .hx-node-built {{ fill: {dark_ok_bg}; stroke: {}; }}",
            dark.border_strong
        );
        let _ = writeln!(
            out,
            "      .hx-node-planned {{ fill: {dark_warn_bg}; stroke: {}; }}",
            dark.warn
        );
        let _ = writeln!(
            out,
            "      .hx-node-blocked {{ fill: {dark_crit_bg}; stroke: {}; }}",
            dark.crit
        );
        let _ = writeln!(out, "      .hx-dot-ok {{ fill: {}; }}", dark.ok);
        let _ = writeln!(out, "      .hx-dot-warn {{ fill: {}; }}", dark.warn);
        let _ = writeln!(out, "      .hx-dot-crit {{ fill: {}; }}", dark.crit);
        out.push_str("    }\n");
    }
    out.push_str("  </style>\n");
    let _ = write!(
        out,
        "  <defs>\n    <marker id=\"hx-arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\">\n      <path class=\"hx-arrow-path\" d=\"M 0 1.5 L 10 5 L 0 8.5 z\" fill=\"{}\" />\n    </marker>\n    <filter id=\"hx-shadow\" x=\"-8%\" y=\"-12%\" width=\"116%\" height=\"128%\">\n      <feDropShadow dx=\"0\" dy=\"1.5\" stdDeviation=\"2\" flood-color=\"#000000\" flood-opacity=\"0.10\" />\n    </filter>\n  </defs>\n",
        primary.muted
    );
    let _ = writeln!(
        out,
        "  <rect class=\"hx-bg\" width=\"{canvas_w}\" height=\"{canvas_h}\" rx=\"12\" fill=\"{}\" />",
        primary.bg
    );
    let _ = write!(
        out,
        "  <text class=\"hx-fg\" x=\"{margin_x}\" y=\"{title_y}\" font-family=\"sans-serif\" font-size=\"15\" font-weight=\"600\" fill=\"{}\">",
        primary.fg
    );
    push_xml_escaped(&mut out, &title);
    out.push_str("</text>\n");

    // Draw edges behind nodes.
    out.push_str(&edge_buf);

    // Draw nodes cleanly above edges.
    for (idx, node) in spec.nodes.iter().take(n).enumerate() {
        let (x, y, w, h) = rects[idx];
        let lbl = clip_to_display_width(node.label.trim(), MAX_FLOW_LABEL_CHARS);
        let (node_cls, fill_hex, stroke_hex, dash_attr, dot_cls, dot_hex) = match node.status {
            NodeStatus::Built => (
                "hx-node-built",
                ok_bg.as_str(),
                primary.border_strong,
                "",
                "hx-dot-ok",
                primary.ok,
            ),
            NodeStatus::Planned => (
                "hx-node-planned",
                warn_bg.as_str(),
                primary.warn,
                " stroke-dasharray=\"5 3\"",
                "hx-dot-warn",
                primary.warn,
            ),
            NodeStatus::Blocked => (
                "hx-node-blocked",
                crit_bg.as_str(),
                primary.crit,
                " stroke-dasharray=\"4 3\"",
                "hx-dot-crit",
                primary.crit,
            ),
        };
        let _ = writeln!(
            out,
            "  <rect class=\"{node_cls}\" x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" rx=\"10\" fill=\"{fill_hex}\" stroke=\"{stroke_hex}\" stroke-width=\"1.5\"{dash_attr} filter=\"url(#hx-shadow)\" />"
        );
        let dot_cx = x + 16;
        let dot_cy = y + h / 2;
        let _ = writeln!(
            out,
            "  <circle class=\"{dot_cls}\" cx=\"{dot_cx}\" cy=\"{dot_cy}\" r=\"4.5\" fill=\"{dot_hex}\" />"
        );
        let text_x = x + 28;
        let text_y = y + h / 2 + 4;
        let _ = write!(
            out,
            "  <text class=\"hx-fg\" x=\"{text_x}\" y=\"{text_y}\" font-family=\"sans-serif\" font-size=\"13\" font-weight=\"500\" fill=\"{}\">",
            primary.fg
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
        "  <circle class=\"hx-dot-ok\" cx=\"{x_built}\" cy=\"{leg_dot_y}\" r=\"4\" fill=\"{}\" /><text class=\"hx-muted\" x=\"{}\" y=\"{leg_y}\" font-family=\"sans-serif\" font-size=\"12\" fill=\"{}\">Built</text>",
        primary.ok,
        x_built + 10,
        primary.muted
    );
    let _ = writeln!(
        out,
        "  <circle class=\"hx-dot-warn\" cx=\"{x_planned}\" cy=\"{leg_dot_y}\" r=\"4\" fill=\"{}\" /><text class=\"hx-muted\" x=\"{}\" y=\"{leg_y}\" font-family=\"sans-serif\" font-size=\"12\" fill=\"{}\">Planned</text>",
        primary.warn,
        x_planned + 10,
        primary.muted
    );
    let _ = writeln!(
        out,
        "  <circle class=\"hx-dot-crit\" cx=\"{x_blocked}\" cy=\"{leg_dot_y}\" r=\"4\" fill=\"{}\" /><text class=\"hx-muted\" x=\"{}\" y=\"{leg_y}\" font-family=\"sans-serif\" font-size=\"12\" fill=\"{}\">Blocked</text>",
        primary.crit,
        x_blocked + 10,
        primary.muted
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
    let top = format!("╭{horiz}╮");
    let mid = format!("│ {glyph} {lbl}{} │", " ".repeat(pad));
    let bot = format!("╰{horiz}╯");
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

    if spec.direction == FlowDirection::LeftToRight
        && layout.layers.len() <= 3
        && ltr_total_w <= max_width
    {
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
        // Concise edge annotations for labeled, skip-layer, or back edges.
        let needs_edge_summary = layout
            .edges_idx
            .iter()
            .any(|(u, v, lbl)| lbl.is_some() || layout.node_layer[*v] != layout.node_layer[*u] + 1);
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
    } else {
        // True 2D spatial layered box-and-arrow canvas with orthogonal connectors,
        // non-overlapping branch labels, and sorted right-hand skip/back-edge channels.
        render_spatial_2d_flow_canvas(spec, &layout, max_width, &mut lines);
    }

    lines
}

const CONN_N: u8 = 1;
const CONN_E: u8 = 2;
const CONN_S: u8 = 4;
const CONN_W: u8 = 8;

fn conn_mask_to_char(mask: u8) -> char {
    match mask {
        CONN_N | CONN_S | 5 => '│',
        CONN_E | CONN_W | 10 => '─',
        6 => '┌',  // S | E
        12 => '┐', // S | W
        3 => '└',  // N | E
        9 => '┘',  // N | W
        7 => '├',  // N | S | E
        13 => '┤', // N | S | W
        14 => '┬', // E | W | S
        11 => '┴', // E | W | N
        15 => '┼', // N | E | S | W
        _ => ' ',
    }
}

struct SpatialGrid {
    width: usize,
    height: usize,
    cells: Vec<char>,
    box_mask: Vec<bool>,
    conn: Vec<u8>,
}

impl SpatialGrid {
    fn new(width: usize, height: usize) -> Self {
        let len = width.saturating_mul(height);
        Self {
            width,
            height,
            cells: vec![' '; len],
            box_mask: vec![false; len],
            conn: vec![0u8; len],
        }
    }

    fn idx(&self, col: usize, row: usize) -> Option<usize> {
        (col < self.width && row < self.height).then_some(row * self.width + col)
    }

    fn put_box_text(&mut self, col: usize, row: usize, text: &str) {
        let mut x = col;
        for ch in text.chars() {
            let cw = char_display_width(ch);
            if cw == 0 {
                continue;
            }
            if x + cw > self.width {
                break;
            }
            if let Some(i) = self.idx(x, row) {
                self.cells[i] = ch;
                self.box_mask[i] = true;
            }
            if cw == 2
                && let Some(i2) = self.idx(x + 1, row)
            {
                self.cells[i2] = '\0';
                self.box_mask[i2] = true;
            }
            x += cw;
        }
    }

    fn draw_node_box(&mut self, x: usize, y: usize, w: usize, node: &FlowNode) {
        let inner_w = w.saturating_sub(2).max(4);
        let b = render_node_box(node, inner_w);
        self.put_box_text(x, y, &b[0]);
        self.put_box_text(x, y + 1, &b[1]);
        self.put_box_text(x, y + 2, &b[2]);
    }

    fn add_conn(&mut self, col: usize, row: usize, bits: u8) {
        if let Some(i) = self.idx(col, row)
            && !self.box_mask[i]
        {
            self.conn[i] |= bits;
        }
    }

    fn draw_vline(&mut self, col: usize, y0: usize, y1: usize) {
        let lo = y0.min(y1);
        let hi = y0.max(y1);
        for r in lo..=hi {
            let mut bits = 0u8;
            if r > lo {
                bits |= CONN_N;
            }
            if r < hi {
                bits |= CONN_S;
            }
            if lo == hi {
                bits = CONN_N | CONN_S;
            }
            self.add_conn(col, r, bits);
        }
    }

    fn draw_hline(&mut self, x0: usize, x1: usize, row: usize) {
        let lo = x0.min(x1);
        let hi = x0.max(x1);
        for c in lo..=hi {
            let mut bits = 0u8;
            if c > lo {
                bits |= CONN_W;
            }
            if c < hi {
                bits |= CONN_E;
            }
            if lo == hi {
                bits = CONN_E | CONN_W;
            }
            self.add_conn(c, row, bits);
        }
    }

    fn can_place_label(&self, start_col: usize, row: usize, w: usize) -> bool {
        if w == 0 || row >= self.height || start_col + w > self.width {
            return false;
        }
        for c in start_col..start_col + w {
            let i = row * self.width + c;
            if self.box_mask[i] || self.conn[i] != 0 || self.cells[i] != ' ' {
                return false;
            }
        }
        true
    }

    fn put_label(&mut self, start_col: usize, row: usize, text: &str) -> bool {
        let w = display_width(text);
        if !self.can_place_label(start_col, row, w) {
            return false;
        }
        let mut x = start_col;
        for ch in text.chars() {
            let cw = char_display_width(ch);
            if cw == 0 {
                continue;
            }
            if let Some(i) = self.idx(x, row) {
                self.cells[i] = ch;
            }
            if cw == 2
                && let Some(i2) = self.idx(x + 1, row)
            {
                self.cells[i2] = '\0';
            }
            x += cw;
        }
        true
    }

    fn put_arrow(&mut self, col: usize, row: usize, ch: char) {
        if let Some(i) = self.idx(col, row)
            && !self.box_mask[i]
        {
            self.cells[i] = ch;
        }
    }

    fn flush_lines(&mut self, max_width: usize, out: &mut Vec<String>) {
        // Materialize connector bitmasks into blank non-box cells.
        for i in 0..self.cells.len() {
            if !self.box_mask[i] && self.cells[i] == ' ' && self.conn[i] != 0 {
                self.cells[i] = conn_mask_to_char(self.conn[i]);
            }
        }
        // Upgrade box borders cleanly where orthogonal connectors exit/enter.
        for r in 0..self.height {
            for c in 0..self.width {
                let i = r * self.width + c;
                if !self.box_mask[i] {
                    continue;
                }
                if self.cells[i] == '─'
                    && r + 1 < self.height
                    && (self.conn[(r + 1) * self.width + c] & CONN_N != 0
                        || self.cells[(r + 1) * self.width + c] == '▼')
                {
                    self.cells[i] = '┬';
                } else if self.cells[i] == '│'
                    && c + 1 < self.width
                    && (self.conn[r * self.width + c + 1] & CONN_W != 0)
                {
                    self.cells[i] = '├';
                }
            }
        }

        for r in 0..self.height {
            let mut row_str = String::with_capacity(self.width);
            for c in 0..self.width {
                let ch = self.cells[r * self.width + c];
                if ch != '\0' {
                    row_str.push(ch);
                }
            }
            let trimmed = row_str.trim_end();
            if !trimmed.is_empty() {
                out.push(clip_to_display_width(trimmed, max_width));
            }
        }
    }
}

fn render_spatial_2d_flow_canvas(
    spec: &FlowGraphSpec,
    layout: &LayeredLayout,
    max_width: usize,
    out: &mut Vec<String>,
) {
    let n = spec.nodes.len().min(MAX_FLOW_NODES);
    if n == 0 || layout.layers.is_empty() {
        return;
    }

    // Partition edges into adjacent-layer, same-layer, and right-channel (skip/back/self).
    let mut adj_by_layer: Vec<Vec<(usize, usize, Option<&str>)>> =
        vec![Vec::new(); layout.layers.len()];
    let mut right_edges: Vec<(usize, usize, Option<&str>, usize)> = Vec::new();
    let mut extra_notes: Vec<String> = Vec::new();

    for (u, v, lbl) in &layout.edges_idx {
        let lu = layout.node_layer[*u];
        let lv = layout.node_layer[*v];
        if *u == *v {
            right_edges.push((*u, *v, lbl.as_deref(), 0));
        } else if lv == lu + 1 {
            adj_by_layer[lu].push((*u, *v, lbl.as_deref()));
        } else if lv == lu {
            let from_lbl = spec.nodes[*u].label.trim();
            let to_lbl = spec.nodes[*v].label.trim();
            if let Some(l) = lbl.as_deref() {
                extra_notes.push(format!("{from_lbl} ─[{l}]─▶ {to_lbl}"));
            } else {
                extra_notes.push(format!("{from_lbl} ──▶ {to_lbl}"));
            }
        } else {
            let span = lv.abs_diff(lu);
            right_edges.push((*u, *v, lbl.as_deref(), span));
        }
    }
    right_edges.sort_by_key(|&(_, _, _, span)| span);

    let lane_count = right_edges.len().min(3);
    let right_gutter = if lane_count > 0 {
        // Reserve 3 cols per channel + compact room for inline right-channel labels when wide.
        let base_g = lane_count * 3 + 2;
        if max_width >= 74 { base_g + 10 } else { base_g }
    } else {
        0
    };
    let node_area_w = max_width.saturating_sub(right_gutter).max(20);

    // Phase 1: Horizontal packing & width allocation per layer (centered in `node_area_w`).
    struct NodeBoxRect {
        x: usize,
        y: usize,
        w: usize,
        cx: usize,
    }
    let mut rects: Vec<NodeBoxRect> = (0..n)
        .map(|_| NodeBoxRect {
            x: 0,
            y: 0,
            w: 10,
            cx: 5,
        })
        .collect();
    let mut layer_subrows: Vec<Vec<Vec<(usize, usize)>>> = Vec::with_capacity(layout.layers.len());

    for layer in &layout.layers {
        let k = layer.len();
        if k == 0 {
            layer_subrows.push(Vec::new());
            continue;
        }
        let ideals: Vec<usize> = layer
            .iter()
            .map(|&u| {
                let lw = display_width(spec.nodes[u].label.trim()).min(MAX_FLOW_LABEL_CHARS);
                (lw + 6).clamp(10, 30).min(node_area_w)
            })
            .collect();
        let ideal_sum: usize = ideals.iter().sum();

        if ideal_sum + k.saturating_sub(1) * 2 <= node_area_w {
            let pairs: Vec<(usize, usize)> = layer.iter().copied().zip(ideals).collect();
            layer_subrows.push(vec![pairs]);
        } else if k * 8 + k.saturating_sub(1) <= node_area_w {
            // Shrink proportionally so all sibling nodes remain side-by-side on one row.
            let avail = node_area_w.saturating_sub(k.saturating_sub(1));
            let base = (avail / k).max(8);
            let rem = avail.saturating_sub(base * k);
            let pairs: Vec<(usize, usize)> = layer
                .iter()
                .copied()
                .enumerate()
                .map(|(i, u)| (u, (base + usize::from(i < rem)).min(ideals[i].max(8))))
                .collect();
            layer_subrows.push(vec![pairs]);
        } else {
            // Extreme narrow viewport: pack into balanced sub-rows.
            let per_row = ((node_area_w + 1) / 9).max(1);
            let mut subs = Vec::new();
            for chunk in layer.chunks(per_row) {
                let ck = chunk.len();
                let avail = node_area_w.saturating_sub(ck.saturating_sub(1));
                let w = (avail / ck).max(8).min(node_area_w);
                subs.push(chunk.iter().copied().map(|u| (u, w)).collect());
            }
            layer_subrows.push(subs);
        }
    }

    // Assign x coordinates per layer sub-row (centered horizontally in `node_area_w`).
    let mut max_box_right = 0usize;
    for subs in &layer_subrows {
        for sub in subs {
            let ck = sub.len();
            let sum_w: usize = sub.iter().map(|&(_, w)| w).sum();
            let gap = if ck <= 1 {
                0
            } else if sum_w + (ck - 1) * 4 <= node_area_w {
                4
            } else if sum_w + (ck - 1) * 3 <= node_area_w {
                3
            } else if sum_w + (ck - 1) * 2 <= node_area_w {
                2
            } else {
                1
            };
            let total_w = sum_w + ck.saturating_sub(1) * gap;
            let mut cur_x = node_area_w.saturating_sub(total_w) / 2;
            for &(u, w) in sub {
                rects[u].x = cur_x;
                rects[u].w = w;
                rects[u].cx = cur_x + w / 2;
                max_box_right = max_box_right.max(cur_x + w);
                cur_x += w + gap;
            }
        }
    }

    // Phase 2: Precompute bus lanes and band heights between consecutive layers.
    struct BandPlan {
        bus_lanes: Vec<usize>,
        num_buses: usize,
        label_rows: usize,
        height: usize,
        has_bend: bool,
    }
    let mut band_plans: Vec<BandPlan> = Vec::with_capacity(layout.layers.len());
    for (l, edges) in adj_by_layer.iter().enumerate() {
        if l + 1 >= layout.layers.len() {
            band_plans.push(BandPlan {
                bus_lanes: Vec::new(),
                num_buses: 0,
                label_rows: 0,
                height: 0,
                has_bend: false,
            });
            continue;
        }
        if edges.is_empty() {
            band_plans.push(BandPlan {
                bus_lanes: Vec::new(),
                num_buses: 0,
                label_rows: 0,
                height: 1,
                has_bend: false,
            });
            continue;
        }
        let labeled_cnt = edges.iter().filter(|e| e.2.is_some()).count();
        let has_bend = edges.iter().any(|&(u, v, _)| rects[u].cx != rects[v].cx);

        // Assign horizontal bus lanes: edges sharing source `u` or target `v` (or disjoint spans)
        // share a bus; crossing spans from distinct sources/targets get distinct bus rows.
        let mut bus_lanes = vec![0usize; edges.len()];
        let mut lane_entries: Vec<Vec<(usize, usize, usize, usize)>> = Vec::new(); // (u, v, lo, hi)
        if has_bend {
            for (ei, &(u, v, _)) in edges.iter().enumerate() {
                let lo = rects[u].cx.min(rects[v].cx);
                let hi = rects[u].cx.max(rects[v].cx);
                let mut chosen = None;
                for (li, entries) in lane_entries.iter().enumerate() {
                    let conflict = entries.iter().any(|&(eu, ev, elo, ehi)| {
                        let shared_endpoint = eu == u || ev == v;
                        let disjoint = hi + 1 < elo || ehi + 1 < lo;
                        !shared_endpoint && !disjoint
                    });
                    if !conflict {
                        chosen = Some(li);
                        break;
                    }
                }
                let li = match chosen {
                    Some(idx) => idx,
                    None => {
                        lane_entries.push(Vec::new());
                        lane_entries.len() - 1
                    }
                };
                lane_entries[li].push((u, v, lo, hi));
                bus_lanes[ei] = li;
            }
        }
        let num_buses = if has_bend {
            lane_entries.len().max(1)
        } else {
            0
        };
        let label_rows = if labeled_cnt == 0 {
            0
        } else if labeled_cnt >= 3 {
            2
        } else {
            1
        };
        let height = if has_bend {
            num_buses + label_rows + 1 // bus row(s) + label row(s) + arrow row
        } else {
            2 // vertical stub/label row, then arrow row
        };
        band_plans.push(BandPlan {
            bus_lanes,
            num_buses,
            label_rows,
            height,
            has_bend,
        });
    }

    // Assign vertical y coordinates to every layer & node box.
    let mut cur_y = 0usize;
    let mut band_start_y = vec![0usize; layout.layers.len()];
    for (l, subs) in layer_subrows.iter().enumerate() {
        for (si, sub) in subs.iter().enumerate() {
            if si > 0 {
                cur_y += 1;
            }
            for &(u, _) in sub {
                rects[u].y = cur_y;
            }
            cur_y += 3;
        }
        band_start_y[l] = cur_y;
        cur_y += band_plans[l].height;
    }
    let total_h = cur_y.max(3);

    let grid_w = max_width.max(1);
    let mut grid = SpatialGrid::new(grid_w, total_h);

    // Draw all rounded node boxes first.
    for (u, node) in spec.nodes.iter().take(n).enumerate() {
        grid.draw_node_box(rects[u].x, rects[u].y, rects[u].w, node);
    }

    // Draw adjacent-layer orthogonal connectors and downward arrowheads first.
    for l in 0..layout.layers.len().saturating_sub(1) {
        let edges = &adj_by_layer[l];
        if edges.is_empty() {
            continue;
        }
        let plan = &band_plans[l];
        let y0 = band_start_y[l];
        let arrow_y = y0 + plan.height - 1;

        if !plan.has_bend {
            for &(u, _, _) in edges {
                let cx = rects[u].cx;
                grid.draw_vline(cx, y0, arrow_y.saturating_sub(1));
                grid.add_conn(cx, y0, CONN_N | CONN_S);
                grid.put_arrow(cx, arrow_y, '▼');
            }
            continue;
        }

        // Draw orthogonal bus segments for every adjacent edge in band `l`.
        for (ei, &(u, v, _)) in edges.iter().enumerate() {
            let ux = rects[u].cx;
            let vx = rects[v].cx;
            let bus_y = y0 + plan.bus_lanes[ei];

            // Vertical stem from parent bottom down to `bus_y`.
            for r in y0..bus_y {
                grid.add_conn(ux, r, CONN_N | CONN_S);
            }
            if ux == vx {
                grid.add_conn(ux, bus_y, CONN_N | CONN_S);
            } else if ux < vx {
                grid.add_conn(ux, bus_y, CONN_N | CONN_E);
                if ux + 1 < vx {
                    grid.draw_hline(ux + 1, vx - 1, bus_y);
                    grid.add_conn(ux + 1, bus_y, CONN_W);
                    grid.add_conn(vx - 1, bus_y, CONN_E);
                }
                grid.add_conn(vx, bus_y, CONN_W | CONN_S);
            } else {
                grid.add_conn(ux, bus_y, CONN_N | CONN_W);
                if vx + 1 < ux {
                    grid.draw_hline(vx + 1, ux - 1, bus_y);
                    grid.add_conn(vx + 1, bus_y, CONN_W);
                    grid.add_conn(ux - 1, bus_y, CONN_E);
                }
                grid.add_conn(vx, bus_y, CONN_E | CONN_S);
            }
            // Vertical drop from `bus_y + 1` down to `arrow_y - 1`.
            for r in (bus_y + 1)..arrow_y {
                grid.add_conn(vx, r, CONN_N | CONN_S);
            }
            grid.put_arrow(vx, arrow_y, '▼');
        }
    }

    // Draw sorted non-crossing right-side channels BEFORE branch labels so labels
    // automatically see and avoid every skip-arc / back-edge vertical rail.
    let channel_base_x = (max_box_right + 2).min(grid_w.saturating_sub(2));
    for (idx, &(u, v, lbl_opt, _)) in right_edges.iter().enumerate() {
        let lane = idx % 3;
        let gx = (channel_base_x + lane * 3).min(grid_w.saturating_sub(1));
        let uy = rects[u].y + 1;
        let rx_u = rects[u].x + rects[u].w;

        if u == v {
            // Compact right-side self-loop.
            if rx_u < gx {
                grid.draw_hline(rx_u, gx.saturating_sub(1), uy);
                grid.add_conn(rx_u, uy, CONN_W);
                grid.add_conn(gx, uy, CONN_W | CONN_S);
                if uy + 1 < total_h {
                    grid.add_conn(gx, uy + 1, CONN_N | CONN_W);
                    if rx_u + 1 < gx {
                        grid.draw_hline(rx_u + 1, gx.saturating_sub(1), uy + 1);
                    }
                    grid.put_arrow(rx_u, uy + 1, '◄');
                }
            }
            if let Some(lbl) = lbl_opt {
                let tag = format!("↺ {lbl}");
                if !grid.put_label(gx + 1, uy, &tag) {
                    extra_notes.push(format!("↺ [{lbl}]─▶ {}", spec.nodes[u].label.trim()));
                }
            }
            continue;
        }

        let vy = rects[v].y + 1;
        let rx_v = rects[v].x + rects[v].w;
        if rx_u < gx && rx_v < gx {
            // Exit right from source node `u` to channel column `gx`.
            grid.draw_hline(rx_u, gx.saturating_sub(1), uy);
            grid.add_conn(rx_u, uy, CONN_W);
            // Vertical travel along `gx`.
            if uy < vy {
                grid.add_conn(gx, uy, CONN_W | CONN_S);
                if uy + 1 < vy {
                    grid.draw_vline(gx, uy + 1, vy - 1);
                    grid.add_conn(gx, uy + 1, CONN_N);
                    grid.add_conn(gx, vy - 1, CONN_S);
                }
                grid.add_conn(gx, vy, CONN_N | CONN_W);
            } else if vy < uy {
                grid.add_conn(gx, uy, CONN_W | CONN_N);
                if vy + 1 < uy {
                    grid.draw_vline(gx, vy + 1, uy - 1);
                    grid.add_conn(gx, vy + 1, CONN_N);
                    grid.add_conn(gx, uy - 1, CONN_S);
                }
                grid.add_conn(gx, vy, CONN_S | CONN_W);
            }
            // Return left from `gx` into target node `v` with arrowhead `◄`.
            if rx_v + 1 < gx {
                grid.draw_hline(rx_v + 1, gx.saturating_sub(1), vy);
                grid.add_conn(gx.saturating_sub(1), vy, CONN_E);
                grid.add_conn(rx_v + 1, vy, CONN_W);
            }
            grid.put_arrow(rx_v, vy, '◄');
        }
        if let Some(lbl) = lbl_opt {
            let mid_y = (uy + vy) / 2;
            let prefix = if vy < uy { "↺ " } else { "" };
            let tag = format!("{prefix}{lbl}");
            if !grid.put_label(gx + 1, mid_y, &tag) {
                let arrow = if vy < uy { "↺" } else { "↳" };
                extra_notes.push(format!(
                    "{arrow} [{lbl}] {} ─▶ {}",
                    spec.nodes[u].label.trim(),
                    spec.nodes[v].label.trim()
                ));
            }
        }
    }

    // Place adjacent-layer branch labels cleanly with full knowledge of all connectors & rails.
    for l in 0..layout.layers.len().saturating_sub(1) {
        let edges = &adj_by_layer[l];
        if edges.is_empty() {
            continue;
        }
        let plan = &band_plans[l];
        let y0 = band_start_y[l];
        let arrow_y = y0 + plan.height - 1;

        if !plan.has_bend {
            for &(u, v, lbl) in edges {
                let Some(lbl_txt) = lbl else {
                    continue;
                };
                let cx = rects[u].cx;
                let placed = grid.put_label(cx + 2, y0, lbl_txt)
                    || (cx > display_width(lbl_txt) + 1
                        && grid.put_label(cx - display_width(lbl_txt) - 1, y0, lbl_txt));
                if !placed {
                    extra_notes.push(format!(
                        "{} ─[{lbl_txt}]─▶ {}",
                        spec.nodes[u].label.trim(),
                        spec.nodes[v].label.trim()
                    ));
                }
            }
            continue;
        }

        if plan.label_rows > 0 {
            let base_lbl_y = y0 + plan.num_buses;
            for &(u, v, lbl_opt) in edges {
                let Some(lbl) = lbl_opt else {
                    continue;
                };
                let lw = display_width(lbl);
                let ux = rects[u].cx;
                let vx = rects[v].cx;
                let mut placed = false;

                for row_off in 0..plan.label_rows {
                    let ly = base_lbl_y + row_off;
                    if ly >= arrow_y {
                        break;
                    }
                    let candidates: [Option<usize>; 4] = if vx < ux {
                        [
                            vx.checked_sub(lw + 1),
                            Some(vx + 2),
                            vx.checked_sub(lw),
                            Some(vx + 1),
                        ]
                    } else {
                        [
                            Some(vx + 2),
                            vx.checked_sub(lw + 1),
                            Some(vx + 1),
                            vx.checked_sub(lw),
                        ]
                    };
                    for cand in candidates.into_iter().flatten() {
                        if grid.put_label(cand, ly, lbl) {
                            placed = true;
                            break;
                        }
                    }
                    if placed {
                        break;
                    }
                }
                if !placed {
                    extra_notes.push(format!(
                        "{} ─[{lbl}]─▶ {}",
                        spec.nodes[u].label.trim(),
                        spec.nodes[v].label.trim()
                    ));
                }
            }
        }
    }

    grid.flush_lines(max_width, out);
    if !extra_notes.is_empty() {
        let joined = extra_notes.join(" · ");
        append_wrapped_line(out, &joined, max_width);
    }
    let legend = "● Built   ○ Planned   ✕ Blocked";
    out.push(clip_to_display_width(legend, max_width));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn six_node_fsm_spec(direction: FlowDirection) -> FlowGraphSpec {
        FlowGraphSpec {
            title: String::from("Six-State Agent Render FSM"),
            direction,
            nodes: vec![
                FlowNode {
                    id: String::from("idle"),
                    label: String::from("Idle"),
                    status: NodeStatus::Built,
                },
                FlowNode {
                    id: String::from("validate"),
                    label: String::from("SpecValidated"),
                    status: NodeStatus::Built,
                },
                FlowNode {
                    id: String::from("vector"),
                    label: String::from("VectorReady"),
                    status: NodeStatus::Built,
                },
                FlowNode {
                    id: String::from("raster"),
                    label: String::from("RasterReady"),
                    status: NodeStatus::Planned,
                },
                FlowNode {
                    id: String::from("present"),
                    label: String::from("Presented"),
                    status: NodeStatus::Built,
                },
                FlowNode {
                    id: String::from("reject"),
                    label: String::from("Rejected"),
                    status: NodeStatus::Blocked,
                },
            ],
            edges: vec![
                FlowEdge {
                    from: String::from("idle"),
                    to: String::from("validate"),
                    label: Some(String::from("validate_spec")),
                },
                FlowEdge {
                    from: String::from("validate"),
                    to: String::from("vector"),
                    label: Some(String::from("dot_or_svg")),
                },
                FlowEdge {
                    from: String::from("vector"),
                    to: String::from("raster"),
                    label: Some(String::from("rasterize_png")),
                },
                FlowEdge {
                    from: String::from("raster"),
                    to: String::from("present"),
                    label: Some(String::from("emit_surface")),
                },
                // Skip arc spanning multiple layers
                FlowEdge {
                    from: String::from("validate"),
                    to: String::from("reject"),
                    label: Some(String::from("reject_invalid")),
                },
                // Back-edge returning to earlier stage
                FlowEdge {
                    from: String::from("raster"),
                    to: String::from("vector"),
                    label: Some(String::from("fallback_svg")),
                },
                // Self-loop
                FlowEdge {
                    from: String::from("vector"),
                    to: String::from("vector"),
                    label: Some(String::from("retry_render")),
                },
            ],
        }
    }

    fn parse_viewbox(svg: &str) -> (usize, usize) {
        let marker = "viewBox=\"0 0 ";
        let start = svg.find(marker).expect("viewBox") + marker.len();
        let rest = &svg[start..];
        let end = rest.find('"').expect("closing quote");
        let mut parts = rest[..end].split_whitespace();
        let w = parts.next().unwrap().parse::<usize>().unwrap();
        let h = parts.next().unwrap().parse::<usize>().unwrap();
        (w, h)
    }

    fn parse_attr_usize(tag: &str, attr: &str) -> Option<usize> {
        let needle = format!("{attr}=\"");
        let start = tag.find(&needle)? + needle.len();
        let rest = &tag[start..];
        let end = rest.find('"')?;
        rest[..end].parse::<usize>().ok()
    }

    #[test]
    fn visual_render_fsm_enforces_monotonic_phases_and_terminal_absorption() {
        let mut fsm = VisualRenderFsm::new();
        assert_eq!(fsm.phase(), VisualRenderPhase::Idle);

        // Skipping SpecValidated must not advance from Idle.
        let skipped = fsm.step(VisualRenderEvent::VectorSucceeded {
            backend: VectorBackend::GraphvizDot,
            svg_bytes: 128,
        });
        assert_eq!(skipped, VisualRenderPhase::Idle);

        // > 4 layers auto-folds LeftToRight -> TopDown.
        let validated = fsm.step(VisualRenderEvent::ValidateSpec {
            requested_direction: FlowDirection::LeftToRight,
            layer_count: 6,
            node_count: 6,
            edge_count: 7,
        });
        assert_eq!(
            validated,
            VisualRenderPhase::SpecValidated {
                effective_direction: FlowDirection::TopDown,
                layer_count: 6,
                node_count: 6,
                edge_count: 7,
            }
        );

        let vec_ready = fsm.step(VisualRenderEvent::VectorFallback { svg_bytes: 2048 });
        assert_eq!(
            vec_ready,
            VisualRenderPhase::VectorReady {
                backend: VectorBackend::PureRustSvg,
                svg_bytes: 2048,
            }
        );

        // Raster failure degrades deterministically to RasterBackend::None.
        let ras_ready = fsm.step(VisualRenderEvent::RasterSkippedOrFailed);
        assert_eq!(
            ras_ready,
            VisualRenderPhase::RasterReady {
                rasterizer: RasterBackend::None,
                png_bytes: 0,
            }
        );

        // With png_bytes == 0, even Kitty protocol must degrade to InlineUnicodeSpine.
        let presented = fsm.step(VisualRenderEvent::Present {
            protocol: TerminalGraphicsProtocol::Kitty,
            is_web_surface: false,
        });
        assert_eq!(
            presented,
            VisualRenderPhase::Presented {
                mode: PresentationMode::InlineUnicodeSpine,
                svg_ready: true,
                png_ready: false,
            }
        );

        // Absorbing terminal state ignores subsequent Reject or ValidateSpec.
        assert_eq!(
            fsm.step(VisualRenderEvent::Reject {
                reason: VisualRejectReason::WriteFailed
            }),
            presented
        );
    }

    #[test]
    fn six_node_fsm_svg_satisfies_all_geometry_invariants() {
        let spec = six_node_fsm_spec(FlowDirection::LeftToRight);
        let svg = render_flow_graph_svg_with_palette(
            &spec,
            &SvgThemePalette::WARM_PAPER,
            Some(&SvgThemePalette::OBSIDIAN_DARK),
        );
        let (w, h) = parse_viewbox(&svg);
        let aspect = (w.max(h) as f64) / (w.min(h).max(1) as f64);
        assert!(
            aspect <= 4.0,
            "expected balanced auto-folded aspect_ratio <= 4.0, got {w}x{h} ({aspect:.2})"
        );
        assert!(svg.contains("--ok-bg:"));
        assert!(svg.contains("--warn-bg:"));
        assert!(svg.contains("--crit-bg:"));
        assert!(svg.contains("id=\"hx-shadow\""));
        assert!(svg.contains("rx=\"10\""));

        // Collect node boxes (rx="10") and verify back-edge & self-loop geometry.
        let mut node_boxes = Vec::new();
        for line in svg.lines() {
            if line.contains("<rect ") && line.contains("rx=\"10\"") {
                let x = parse_attr_usize(line, "x").unwrap();
                let y = parse_attr_usize(line, "y").unwrap();
                let bw = parse_attr_usize(line, "width").unwrap();
                let bh = parse_attr_usize(line, "height").unwrap();
                assert_eq!(bh, 48);
                node_boxes.push((x, y, bw, bh));
            }
        }
        assert_eq!(node_boxes.len(), 6);
        let max_box_right = node_boxes
            .iter()
            .map(|&(x, _, bw, _)| x + bw)
            .max()
            .unwrap();

        // Check self-loop cubic span >= 36px and dashed back-edge rails >= 24px clear of boxes.
        let mut saw_self_loop = false;
        let mut saw_back_edge = false;
        for line in svg.lines() {
            if line.contains("<path ")
                && let Some(d_start) = line.find("d=\"M ")
            {
                let rest = &line[d_start + 3..];
                let d_end = rest.find('"').unwrap();
                let d = &rest[..d_end];
                if line.contains("stroke-dasharray=\"5 3\"")
                    && let Some(c_idx) = d.find(" C ")
                {
                    let start_coords: Vec<usize> = d[2..c_idx]
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    let tail = &d[c_idx + 3..];
                    let nums: Vec<usize> = tail
                        .replace(',', " ")
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    // Self-loop starts & ends at same x, curves left in TopDown.
                    if start_coords.len() == 2 && nums.len() == 6 && start_coords[0] == nums[4] {
                        saw_self_loop = true;
                        let span_x = nums[0].abs_diff(start_coords[0]);
                        assert!(span_x >= 36, "self-loop span {span_x} < 36");
                    } else if nums.len() == 6 {
                        saw_back_edge = true;
                        let rail_x = nums[0];
                        assert!(
                            rail_x >= max_box_right + 24,
                            "back-edge rail_x={rail_x} not >=24px clear of max_box_right={max_box_right}"
                        );
                    }
                }
            }
        }
        assert!(saw_self_loop, "expected self-loop cubic path");
        assert!(saw_back_edge, "expected dashed back-edge rail");
    }

    #[test]
    fn four_layer_ltr_svg_keeps_skip_arcs_below_title_and_wide_col_gaps() {
        let spec = FlowGraphSpec {
            title: String::from("Four-Layer LTR Pipeline"),
            direction: FlowDirection::LeftToRight,
            nodes: vec![
                FlowNode {
                    id: String::from("a"),
                    label: String::from("Intake"),
                    status: NodeStatus::Built,
                },
                FlowNode {
                    id: String::from("b"),
                    label: String::from("Validate"),
                    status: NodeStatus::Built,
                },
                FlowNode {
                    id: String::from("c"),
                    label: String::from("Execute"),
                    status: NodeStatus::Planned,
                },
                FlowNode {
                    id: String::from("d"),
                    label: String::from("Seal"),
                    status: NodeStatus::Built,
                },
            ],
            edges: vec![
                FlowEdge {
                    from: String::from("a"),
                    to: String::from("b"),
                    label: Some(String::from("very_long_adjacent_transition")),
                },
                FlowEdge {
                    from: String::from("b"),
                    to: String::from("c"),
                    label: Some(String::from("dispatch")),
                },
                FlowEdge {
                    from: String::from("c"),
                    to: String::from("d"),
                    label: None,
                },
                FlowEdge {
                    from: String::from("a"),
                    to: String::from("d"),
                    label: Some(String::from("fast_skip")),
                },
                FlowEdge {
                    from: String::from("c"),
                    to: String::from("a"),
                    label: Some(String::from("retry")),
                },
            ],
        };

        let svg = render_flow_graph_svg_with_palette(&spec, &SvgThemePalette::WARM_PAPER, None);
        let mut node_boxes = Vec::new();
        for line in svg.lines() {
            if line.contains("<rect ") && line.contains("rx=\"10\"") {
                let x = parse_attr_usize(line, "x").unwrap();
                let y = parse_attr_usize(line, "y").unwrap();
                let bw = parse_attr_usize(line, "width").unwrap();
                let bh = parse_attr_usize(line, "height").unwrap();
                node_boxes.push((x, y, bw, bh));
            }
        }
        assert_eq!(node_boxes.len(), 4);
        let pill_w = edge_pill_width("very_long_adjacent_transition");
        let gap_ab = node_boxes[1]
            .0
            .saturating_sub(node_boxes[0].0 + node_boxes[0].2);
        assert!(
            gap_ab >= pill_w + 24,
            "adjacent col_gap={gap_ab} must be >= pill_w+24 ({})",
            pill_w + 24
        );

        // Title bottom is 42; skip-arc Q control point y must be >= 42.
        let mut saw_skip = false;
        for line in svg.lines() {
            if let Some(q_idx) = line.find(" Q ") {
                saw_skip = true;
                let tail = &line[q_idx + 3..];
                let end = tail.find(',').unwrap();
                let coords: Vec<usize> = tail[..end]
                    .split_whitespace()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                assert!(
                    coords[1] >= 42,
                    "skip-arc control point cy={} encroaches on title bottom 42",
                    coords[1]
                );
            }
        }
        assert!(saw_skip, "expected quadratic skip-arc path");

        // Back-edge rail_y must be >= max_node_bottom + 24.
        let max_bottom = node_boxes
            .iter()
            .map(|&(_, y, _, bh)| y + bh)
            .max()
            .unwrap();
        let mut saw_back = false;
        for line in svg.lines() {
            if line.contains("stroke-dasharray=\"5 3\"")
                && let Some(c_idx) = line.find(" C ")
            {
                saw_back = true;
                let tail = &line[c_idx + 3..];
                let end = tail.find('"').unwrap();
                let nums: Vec<usize> = tail[..end]
                    .replace(',', " ")
                    .split_whitespace()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                assert!(
                    nums[1] >= max_bottom + 24,
                    "back-edge rail_y={} not >=24px below max_bottom={max_bottom}",
                    nums[1]
                );
            }
        }
        assert!(saw_back, "expected LTR back-edge rail");
    }

    #[test]
    fn dot_emitter_and_unicode_spine_cover_complex_fsm() {
        let spec = six_node_fsm_spec(FlowDirection::LeftToRight);
        let dot = render_flow_graph_dot(&spec, &SvgThemePalette::WARM_PAPER);
        assert!(dot.starts_with("digraph hexcore_flow {"));
        assert!(dot.contains("rankdir=TB"));
        assert!(dot.contains("splines=true"));
        assert!(dot.contains("\"vector\" -> \"vector\""));

        let canvas = render_flow_graph_unicode(&spec, 76);
        let joined = canvas.join("\n");
        assert!(
            joined.contains('╭') && joined.contains('╰') && joined.contains('▼'),
            "expected true 2D spatial boxes and arrowheads:\n{joined}"
        );
        assert!(
            joined.contains("validate_spec") && joined.contains("retry_render"),
            "expected edge labels preserved in 2D spatial canvas:\n{joined}"
        );
        for line in &canvas {
            assert!(
                display_width(line) <= 76,
                "line exceeded 76 cols ({}): {line}",
                display_width(line)
            );
        }
    }

    #[test]
    fn twelve_node_visual_fsm_renders_2d_spatial_boxes_within_bounds() {
        let json = r#"{
            "title": "VisualRenderFsm lifecycle",
            "direction": "top_down",
            "nodes": [
                {"id":"idle","label":"Idle","status":"built"},
                {"id":"valid","label":"SpecValidated","status":"built"},
                {"id":"dot","label":"dot -Tsvg","status":"built"},
                {"id":"rej","label":"Rejected","status":"blocked"},
                {"id":"vg","label":"VectorReady: GraphvizDot","status":"built"},
                {"id":"vr","label":"VectorReady: PureRustSvg","status":"built"},
                {"id":"ras","label":"Rasterize PNG ladder","status":"built"},
                {"id":"rp","label":"RasterReady: PNG","status":"built"},
                {"id":"rn","label":"RasterReady: None","status":"built"},
                {"id":"pres","label":"Present (probe TTY)","status":"built"},
                {"id":"kitty","label":"InlineKittyPng","status":"built"},
                {"id":"sixel","label":"InlineSixel","status":"built"},
                {"id":"plain","label":"InlineUnicodeSpine","status":"built"}
            ],
            "edges": [
                {"from":"idle","to":"valid"},
                {"from":"valid","to":"dot","label":"ok"},
                {"from":"valid","to":"rej","label":"bad spec/write"},
                {"from":"dot","to":"vg","label":"bounded ok"},
                {"from":"dot","to":"vr","label":"absent/fail"},
                {"from":"vg","to":"ras"},
                {"from":"vr","to":"ras","label":"via SVG file"},
                {"from":"ras","to":"rp","label":"verified"},
                {"from":"ras","to":"rn","label":"all fail"},
                {"from":"rp","to":"pres"},
                {"from":"rn","to":"pres"},
                {"from":"rn","to":"plain","label":"degrades"},
                {"from":"pres","to":"kitty","label":"png+Kitty"},
                {"from":"pres","to":"sixel","label":"png+Sixel"},
                {"from":"pres","to":"plain","label":"!png or Plain"}
            ]
        }"#;
        let spec = FlowGraphSpec::from_json_str(json).expect("valid 13-node spec");
        for width in [68usize, 88, 110] {
            let lines = render_flow_graph_unicode(&spec, width);
            let joined = lines.join("\n");
            assert!(
                joined.contains('╭') && joined.contains('▼') && joined.contains("● Built"),
                "expected 2D boxes + arrowheads + legend at width={width}:\n{joined}"
            );
            assert!(
                joined.contains("degrades") && joined.contains("bad spec/write"),
                "expected branch and skip labels preserved at width={width}:\n{joined}"
            );
            for line in &lines {
                assert!(
                    display_width(line) <= width,
                    "line exceeded width={width} ({}): {line}",
                    display_width(line)
                );
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_direction() -> FlowDirection {
        if kani::any::<bool>() {
            FlowDirection::LeftToRight
        } else {
            FlowDirection::TopDown
        }
    }

    fn any_protocol() -> TerminalGraphicsProtocol {
        match kani::any::<u8>() % 3 {
            0 => TerminalGraphicsProtocol::Kitty,
            1 => TerminalGraphicsProtocol::Sixel,
            _ => TerminalGraphicsProtocol::Plain,
        }
    }

    fn any_vector_backend() -> VectorBackend {
        if kani::any::<bool>() {
            VectorBackend::GraphvizDot
        } else {
            VectorBackend::PureRustSvg
        }
    }

    fn any_raster_backend() -> RasterBackend {
        match kani::any::<u8>() % 5 {
            0 => RasterBackend::GraphvizPng,
            1 => RasterBackend::RsvgConvert,
            2 => RasterBackend::Resvg,
            3 => RasterBackend::ImageMagick,
            _ => RasterBackend::None,
        }
    }

    fn any_reject_reason() -> VisualRejectReason {
        match kani::any::<u8>() % 4 {
            0 => VisualRejectReason::InvalidSpec,
            1 => VisualRejectReason::EmptyVectorOutput,
            2 => VisualRejectReason::WriteFailed,
            _ => VisualRejectReason::InvalidTransition,
        }
    }

    fn any_event() -> VisualRenderEvent {
        match kani::any::<u8>() % 7 {
            0 => VisualRenderEvent::ValidateSpec {
                requested_direction: any_direction(),
                layer_count: usize::from(kani::any::<u8>() % 10),
                node_count: usize::from(kani::any::<u8>() % 20),
                edge_count: usize::from(kani::any::<u8>() % 36),
            },
            1 => VisualRenderEvent::Reject {
                reason: any_reject_reason(),
            },
            2 => VisualRenderEvent::VectorSucceeded {
                backend: any_vector_backend(),
                svg_bytes: usize::from(kani::any::<u16>()),
            },
            3 => VisualRenderEvent::VectorFallback {
                svg_bytes: usize::from(kani::any::<u16>()),
            },
            4 => VisualRenderEvent::RasterSucceeded {
                rasterizer: any_raster_backend(),
                png_bytes: usize::from(kani::any::<u16>()),
            },
            5 => VisualRenderEvent::RasterSkippedOrFailed,
            _ => VisualRenderEvent::Present {
                protocol: any_protocol(),
                is_web_surface: kani::any::<bool>(),
            },
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_fsm_monotonic_and_absorbing_terminal() {
        let mut fsm = VisualRenderFsm::new();
        for _ in 0..6 {
            let prev = fsm.phase();
            let ev = any_event();
            let next = fsm.step(ev);
            assert!(next.rank() >= prev.rank());
            if prev.is_terminal() {
                assert_eq!(next, prev);
            }
            if !matches!(next, VisualRenderPhase::Rejected { .. }) {
                assert!(next.rank() <= prev.rank() + 1);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_inline_kitty_and_sixel_require_nonempty_png() {
        let mut fsm = VisualRenderFsm::new();
        for _ in 0..5 {
            let ev = match kani::any::<u8>() % 5 {
                0 => VisualRenderEvent::ValidateSpec {
                    requested_direction: any_direction(),
                    layer_count: usize::from(kani::any::<u8>() % 8) + 1,
                    node_count: usize::from(kani::any::<u8>() % MAX_FLOW_NODES as u8) + 1,
                    edge_count: usize::from(kani::any::<u8>() % MAX_FLOW_EDGES as u8),
                },
                1 => VisualRenderEvent::VectorSucceeded {
                    backend: any_vector_backend(),
                    svg_bytes: usize::from(kani::any::<u16>()),
                },
                2 => VisualRenderEvent::RasterSucceeded {
                    rasterizer: any_raster_backend(),
                    png_bytes: 0,
                },
                3 => VisualRenderEvent::RasterSkippedOrFailed,
                _ => VisualRenderEvent::Present {
                    protocol: any_protocol(),
                    is_web_surface: kani::any::<bool>(),
                },
            };
            let phase = fsm.step(ev);
            if let VisualRenderPhase::Presented {
                mode, png_ready, ..
            } = phase
            {
                assert!(!png_ready);
                assert_ne!(mode, PresentationMode::InlineKittyPng);
                assert_ne!(mode, PresentationMode::InlineSixel);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_auto_direction_folds_wide_graphs_to_top_down() {
        let requested = any_direction();
        let layer_count: usize = kani::any();
        let effective = auto_direction(requested, layer_count);
        if layer_count > 4 {
            assert_eq!(effective, FlowDirection::TopDown);
        } else {
            assert_eq!(effective, requested);
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_bounded_layout_and_svg_never_panic_on_cycles_and_skips() {
        let dir = any_direction();
        const N: usize = 4;
        let u0 = usize::from(kani::any::<u8>() & 3);
        let v0 = usize::from(kani::any::<u8>() & 3);
        // Include forward skip (0 -> 3), back-edge (3 -> 0), self-loop (u0 -> u0), plus symbolic edge.
        let edges = [(0, 3), (3, 0), (u0, u0), (u0, v0)];
        let (node_layer, layer_count) = solve_layered_topology(N, &edges);
        assert!(layer_count >= 1 && layer_count <= N);
        for i in 0..N {
            assert!(node_layer[i] < layer_count);
        }
        let eff = auto_direction(dir, layer_count);
        assert!(matches!(
            eff,
            FlowDirection::LeftToRight | FlowDirection::TopDown
        ));
        let (top_header_h, self_headroom) = compute_channel_headroom(eff, 1, layer_count, 1, 48);
        assert!(top_header_h >= 68);
        assert!(eff != FlowDirection::TopDown || self_headroom >= 64);
    }
}
