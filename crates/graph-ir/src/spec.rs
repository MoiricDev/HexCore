//! Core `#![no_std]` data types for `VisualDocument` and `VisualSpec`.

use alloc::string::String;
use alloc::vec::Vec;

/// Primary reading/layout direction for `Pipeline` and `Graph` visuals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    LeftToRight,
    TopToBottom,
}

impl Direction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeftToRight => "lr",
            Self::TopToBottom => "tb",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lr" | "left_to_right" | "left-to-right" | "horizontal" => Some(Self::LeftToRight),
            "tb" | "top_to_bottom" | "top-to-bottom" | "vertical" => Some(Self::TopToBottom),
            _ => None,
        }
    }
}

/// Semantic status token mapped strictly to `DESIGN.md` colors by renderers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodeStatus {
    #[default]
    Neutral,
    Ok,
    Warn,
    Err,
    Planned,
    Active,
}

impl NodeStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neutral => "neutral",
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Err => "err",
            Self::Planned => "planned",
            Self::Active => "active",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "neutral" | "default" => Some(Self::Neutral),
            "ok" | "done" | "pass" | "passed" | "checked" => Some(Self::Ok),
            "warn" | "warning" | "guarded" | "parked" => Some(Self::Warn),
            "err" | "error" | "fail" | "failed" | "denied" => Some(Self::Err),
            "planned" | "next" | "draft" | "todo" => Some(Self::Planned),
            "active" | "running" | "focus" => Some(Self::Active),
            _ => None,
        }
    }
}

/// Optional tabular metric chip displayed in a visual card header (`0..=4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricChip {
    pub label: String,
    pub value: String,
    pub status: NodeStatus,
}

/// Top-level visual artifact envelope emitted by agents or runtime telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisualDocument {
    pub title: String,
    pub caption: Option<String>,
    pub metrics: Vec<MetricChip>,
    pub spec: VisualSpec,
}

/// Single step in a Tier-1 `Pipeline` visual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepNode {
    pub id: String,
    pub label: String,
    pub subtitle: Option<String>,
    pub status: NodeStatus,
    pub detail: Option<String>,
    pub file_ref: Option<String>,
}

/// Single item inside a Tier-1 `LayerBand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerItem {
    pub id: String,
    pub label: String,
    pub subtitle: Option<String>,
    pub status: NodeStatus,
    pub detail: Option<String>,
    pub file_ref: Option<String>,
}

/// Horizontal architectural band in a Tier-1 `Layers` visual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerBand {
    pub id: String,
    pub label: String,
    pub subtitle: Option<String>,
    pub status: NodeStatus,
    pub items: Vec<LayerItem>,
}

/// Positioned cell in a Tier-1 `Matrix` comparison table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixCell {
    pub row: usize,
    pub col: usize,
    pub text: String,
    pub status: NodeStatus,
    pub detail: Option<String>,
}

/// Participant column in a Tier-1 `Sequence` visual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqActor {
    pub id: String,
    pub label: String,
    pub subtitle: Option<String>,
    pub status: NodeStatus,
}

/// Ordered message/event arrow in a Tier-1 `Sequence` visual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqEvent {
    pub from: String,
    pub to: String,
    pub label: String,
    pub note: Option<String>,
    pub status: NodeStatus,
}

/// Node in a Tier-2 `Graph` visual laid out by a pluggable `GraphLayoutEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub subtitle: Option<String>,
    pub status: NodeStatus,
    pub group: Option<String>,
    pub detail: Option<String>,
    pub file_ref: Option<String>,
}

/// Directed edge between two `GraphNode` IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
    pub dashed: bool,
    pub status: NodeStatus,
}

/// Optional logical container/group hull in a Tier-2 `Graph` visual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphGroup {
    pub id: String,
    pub label: String,
    pub parent: Option<String>,
    pub status: NodeStatus,
}

/// Two-tier visual payload separating conceptual HTML/CSS views from laid-out graphs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisualSpec {
    /// Tier 1: Responsive step chain (HTML/CSS `@container` reflow).
    Pipeline {
        steps: Vec<StepNode>,
        direction: Option<Direction>,
    },
    /// Tier 1: Stacked architectural bands.
    Layers { bands: Vec<LayerBand> },
    /// Tier 1: Semantic comparison matrix (sticky header + mobile stacked cards).
    Matrix {
        rows: Vec<String>,
        cols: Vec<String>,
        cells: Vec<MatrixCell>,
    },
    /// Tier 1: Actor-to-actor ordered interaction sequence.
    Sequence {
        actors: Vec<SeqActor>,
        events: Vec<SeqEvent>,
    },
    /// Tier 2: Arbitrary directed topology requiring a layout engine.
    Graph {
        nodes: Vec<GraphNode>,
        edges: Vec<GraphEdge>,
        groups: Vec<GraphGroup>,
        direction: Option<Direction>,
    },
}

impl VisualSpec {
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Pipeline { .. } => "pipeline",
            Self::Layers { .. } => "layers",
            Self::Matrix { .. } => "matrix",
            Self::Sequence { .. } => "sequence",
            Self::Graph { .. } => "graph",
        }
    }

    #[must_use]
    pub fn primary_count(&self) -> usize {
        match self {
            Self::Pipeline { steps, .. } => steps.len(),
            Self::Layers { bands } => bands.iter().map(|b| b.items.len()).sum(),
            Self::Matrix { cells, .. } => cells.len(),
            Self::Sequence { events, .. } => events.len(),
            Self::Graph { nodes, .. } => nodes.len(),
        }
    }
}
