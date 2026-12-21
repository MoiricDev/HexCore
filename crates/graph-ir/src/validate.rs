//! Referential-integrity and cognitive-density validation for [`VisualDocument`].

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::spec::{GraphGroup, VisualDocument, VisualSpec};

pub const MAX_DOCUMENT_BYTES: usize = 32 * 1024;
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_CAPTION_CHARS: usize = 180;
pub const MAX_METRICS: usize = 4;
pub const MAX_PIPELINE_STEPS: usize = 12;
pub const MAX_LAYER_BANDS: usize = 8;
pub const MAX_LAYER_ITEMS: usize = 8;
pub const MAX_MATRIX_ROWS: usize = 12;
pub const MAX_MATRIX_COLS: usize = 8;
pub const MAX_SEQUENCE_ACTORS: usize = 8;
pub const MAX_SEQUENCE_EVENTS: usize = 24;
pub const MAX_GRAPH_NODES: usize = 24;
pub const MAX_GRAPH_EDGES: usize = 48;
pub const MAX_GRAPH_GROUPS: usize = 8;

/// Structured validation failure returned to LLMs or API callers for self-correction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub code: &'static str,
    pub message: String,
}

impl ValidationError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// Validates referential integrity, density budgets, and acyclic group nesting.
///
/// Time complexity: `O((N + E + G^2) log(N + G))`. Space complexity: `O(N + G)`.
pub fn validate_document(doc: &VisualDocument) -> Result<(), Vec<ValidationError>> {
    let mut errs = Vec::new();
    let title = doc.title.trim();
    if title.is_empty() {
        errs.push(ValidationError::new(
            "empty_title",
            "title must be non-empty",
        ));
    } else if title.chars().count() > MAX_TITLE_CHARS {
        errs.push(ValidationError::new(
            "title_too_long",
            format!("title exceeds {MAX_TITLE_CHARS} chars"),
        ));
    }
    if let Some(ref cap) = doc.caption
        && cap.chars().count() > MAX_CAPTION_CHARS
    {
        errs.push(ValidationError::new(
            "caption_too_long",
            format!("caption exceeds {MAX_CAPTION_CHARS} chars"),
        ));
    }
    if doc.metrics.len() > MAX_METRICS {
        errs.push(ValidationError::new(
            "too_many_metrics",
            format!("metrics exceeds {MAX_METRICS}"),
        ));
    }
    for (idx, m) in doc.metrics.iter().enumerate() {
        if m.label.trim().is_empty() || m.value.trim().is_empty() {
            errs.push(ValidationError::new(
                "empty_metric",
                format!("metrics[{idx}] label and value must be non-empty"),
            ));
        }
    }

    match &doc.spec {
        VisualSpec::Pipeline { steps, .. } => {
            if steps.is_empty() {
                errs.push(ValidationError::new(
                    "empty_pipeline",
                    "pipeline requires at least 1 step",
                ));
            }
            if steps.len() > MAX_PIPELINE_STEPS {
                errs.push(ValidationError::new(
                    "too_many_steps",
                    format!("pipeline exceeds {MAX_PIPELINE_STEPS} steps"),
                ));
            }
            let mut seen = BTreeSet::new();
            for (i, s) in steps.iter().enumerate() {
                check_unique_id(&mut seen, &s.id, "step", i, &mut errs);
                check_non_empty(&s.label, "step label", i, &mut errs);
            }
        }
        VisualSpec::Layers { bands } => {
            if bands.is_empty() {
                errs.push(ValidationError::new(
                    "empty_layers",
                    "layers requires at least 1 band",
                ));
            }
            if bands.len() > MAX_LAYER_BANDS {
                errs.push(ValidationError::new(
                    "too_many_bands",
                    format!("layers exceeds {MAX_LAYER_BANDS} bands"),
                ));
            }
            let mut band_ids = BTreeSet::new();
            let mut item_ids = BTreeSet::new();
            for (bi, b) in bands.iter().enumerate() {
                check_unique_id(&mut band_ids, &b.id, "band", bi, &mut errs);
                check_non_empty(&b.label, "band label", bi, &mut errs);
                if b.items.len() > MAX_LAYER_ITEMS {
                    errs.push(ValidationError::new(
                        "too_many_layer_items",
                        format!("band `{}` exceeds {MAX_LAYER_ITEMS} items", b.id),
                    ));
                }
                for (ii, item) in b.items.iter().enumerate() {
                    check_unique_id(&mut item_ids, &item.id, "layer item", ii, &mut errs);
                    check_non_empty(&item.label, "layer item label", ii, &mut errs);
                }
            }
        }
        VisualSpec::Matrix { rows, cols, cells } => {
            if rows.is_empty() || rows.len() > MAX_MATRIX_ROWS {
                errs.push(ValidationError::new(
                    "matrix_row_bounds",
                    format!("matrix rows must be in 1..={MAX_MATRIX_ROWS}"),
                ));
            }
            if cols.is_empty() || cols.len() > MAX_MATRIX_COLS {
                errs.push(ValidationError::new(
                    "matrix_col_bounds",
                    format!("matrix cols must be in 1..={MAX_MATRIX_COLS}"),
                ));
            }
            let mut coords = BTreeSet::new();
            for (ci, c) in cells.iter().enumerate() {
                if c.row >= rows.len() || c.col >= cols.len() {
                    errs.push(ValidationError::new(
                        "matrix_cell_oob",
                        format!("cells[{ci}] ({}, {}) out of bounds", c.row, c.col),
                    ));
                } else if !coords.insert((c.row, c.col)) {
                    errs.push(ValidationError::new(
                        "duplicate_matrix_cell",
                        format!("duplicate cell at ({}, {})", c.row, c.col),
                    ));
                }
            }
        }
        VisualSpec::Sequence { actors, events } => {
            if actors.is_empty() || actors.len() > MAX_SEQUENCE_ACTORS {
                errs.push(ValidationError::new(
                    "sequence_actor_bounds",
                    format!("sequence actors must be in 1..={MAX_SEQUENCE_ACTORS}"),
                ));
            }
            if events.len() > MAX_SEQUENCE_EVENTS {
                errs.push(ValidationError::new(
                    "too_many_events",
                    format!("sequence exceeds {MAX_SEQUENCE_EVENTS} events"),
                ));
            }
            let mut actor_ids = BTreeSet::new();
            for (ai, a) in actors.iter().enumerate() {
                check_unique_id(&mut actor_ids, &a.id, "actor", ai, &mut errs);
                check_non_empty(&a.label, "actor label", ai, &mut errs);
            }
            for (ei, ev) in events.iter().enumerate() {
                if !actor_ids.contains(ev.from.as_str()) {
                    errs.push(ValidationError::new(
                        "dangling_actor",
                        format!("events[{ei}].from references unknown actor `{}`", ev.from),
                    ));
                }
                if !actor_ids.contains(ev.to.as_str()) {
                    errs.push(ValidationError::new(
                        "dangling_actor",
                        format!("events[{ei}].to references unknown actor `{}`", ev.to),
                    ));
                }
                check_non_empty(&ev.label, "event label", ei, &mut errs);
            }
        }
        VisualSpec::Graph {
            nodes,
            edges,
            groups,
            ..
        } => validate_graph(nodes, edges, groups, &mut errs),
    }

    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

fn validate_graph(
    nodes: &[crate::spec::GraphNode],
    edges: &[crate::spec::GraphEdge],
    groups: &[GraphGroup],
    errs: &mut Vec<ValidationError>,
) {
    if nodes.is_empty() {
        errs.push(ValidationError::new(
            "empty_graph",
            "graph requires at least 1 node",
        ));
    }
    if nodes.len() > MAX_GRAPH_NODES {
        errs.push(ValidationError::new(
            "too_many_nodes",
            format!("graph exceeds {MAX_GRAPH_NODES} nodes"),
        ));
    }
    if edges.len() > MAX_GRAPH_EDGES {
        errs.push(ValidationError::new(
            "too_many_edges",
            format!("graph exceeds {MAX_GRAPH_EDGES} edges"),
        ));
    }
    if groups.len() > MAX_GRAPH_GROUPS {
        errs.push(ValidationError::new(
            "too_many_groups",
            format!("graph exceeds {MAX_GRAPH_GROUPS} groups"),
        ));
    }

    let mut group_ids = BTreeSet::new();
    for (gi, g) in groups.iter().enumerate() {
        check_unique_id(&mut group_ids, &g.id, "group", gi, errs);
        check_non_empty(&g.label, "group label", gi, errs);
    }
    for g in groups {
        if let Some(ref parent) = g.parent
            && !group_ids.contains(parent.as_str())
        {
            errs.push(ValidationError::new(
                "dangling_group_parent",
                format!("group `{}` parent `{parent}` does not exist", g.id),
            ));
        }
    }
    check_group_cycles(groups, errs);

    let mut node_ids = BTreeSet::new();
    for (ni, n) in nodes.iter().enumerate() {
        check_unique_id(&mut node_ids, &n.id, "node", ni, errs);
        check_non_empty(&n.label, "node label", ni, errs);
        if let Some(ref gid) = n.group
            && !group_ids.contains(gid.as_str())
        {
            errs.push(ValidationError::new(
                "dangling_group",
                format!("node `{}` references unknown group `{gid}`", n.id),
            ));
        }
    }
    for (ei, e) in edges.iter().enumerate() {
        if !node_ids.contains(e.from.as_str()) {
            errs.push(ValidationError::new(
                "dangling_edge",
                format!("edges[{ei}].from references unknown node `{}`", e.from),
            ));
        }
        if !node_ids.contains(e.to.as_str()) {
            errs.push(ValidationError::new(
                "dangling_edge",
                format!("edges[{ei}].to references unknown node `{}`", e.to),
            ));
        }
    }
}

fn check_group_cycles(groups: &[GraphGroup], errs: &mut Vec<ValidationError>) {
    for start in groups {
        let mut visited = BTreeSet::new();
        visited.insert(start.id.as_str());
        let mut cur = start.parent.as_deref();
        while let Some(pid) = cur {
            if !visited.insert(pid) {
                errs.push(ValidationError::new(
                    "group_cycle",
                    format!("group `{}` participates in a parent cycle", start.id),
                ));
                break;
            }
            cur = groups
                .iter()
                .find(|g| g.id == pid)
                .and_then(|g| g.parent.as_deref());
        }
    }
}

fn check_unique_id<'a>(
    seen: &mut BTreeSet<&'a str>,
    id: &'a str,
    kind: &str,
    idx: usize,
    errs: &mut Vec<ValidationError>,
) {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        errs.push(ValidationError::new(
            "empty_id",
            format!("{kind}[{idx}] id must be non-empty"),
        ));
    } else if !seen.insert(trimmed) {
        errs.push(ValidationError::new(
            "duplicate_id",
            format!("duplicate {kind} id `{trimmed}`"),
        ));
    }
}

fn check_non_empty(val: &str, label: &str, idx: usize, errs: &mut Vec<ValidationError>) {
    if val.trim().is_empty() {
        errs.push(ValidationError::new(
            "empty_label",
            format!("{label}[{idx}] must be non-empty"),
        ));
    }
}
