//! Deterministic `#![no_std]` JSON decoder for [`VisualDocument`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::json::IrJson as Json;
use crate::spec::{
    Direction, GraphEdge, GraphGroup, GraphNode, LayerBand, LayerItem, MatrixCell, MetricChip,
    NodeStatus, SeqActor, SeqEvent, StepNode, VisualDocument, VisualSpec,
};
use crate::validate::MAX_DOCUMENT_BYTES;

/// Decoding failure returned by [`decode_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError(pub String);

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(msg: impl Into<String>) -> CodecError {
    CodecError(msg.into())
}

fn req_str(obj: &Json, key: &str) -> Result<String, CodecError> {
    obj.field(key)
        .and_then(Json::as_str)
        .map(String::from)
        .ok_or_else(|| err(format!("missing string field `{key}`")))
}

fn opt_str(obj: &Json, key: &str) -> Option<String> {
    obj.field(key)
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn opt_status(obj: &Json) -> Result<NodeStatus, CodecError> {
    match obj.field("status") {
        None | Some(Json::Null) => Ok(NodeStatus::Neutral),
        Some(v) => v
            .as_str()
            .and_then(NodeStatus::parse)
            .ok_or_else(|| err("invalid `status` value")),
    }
}

fn opt_dir(obj: &Json) -> Result<Option<Direction>, CodecError> {
    match obj.field("direction") {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(Direction::parse)
            .map(Some)
            .ok_or_else(|| err("invalid `direction` value")),
    }
}

fn opt_array<'a>(obj: &'a Json, key: &str) -> &'a [Json] {
    obj.field(key).and_then(Json::as_array).unwrap_or(&[])
}

/// Decodes a [`VisualDocument`] from JSON (accepts either nested `spec` or flattened top-level `kind`).
pub fn decode_document(raw: &str) -> Result<VisualDocument, CodecError> {
    let root = Json::parse_bounded(raw, MAX_DOCUMENT_BYTES).map_err(CodecError)?;
    let title = req_str(&root, "title")?;
    let caption = opt_str(&root, "caption");
    let mut metrics = Vec::new();
    for m in opt_array(&root, "metrics") {
        metrics.push(MetricChip {
            label: req_str(m, "label")?,
            value: req_str(m, "value")?,
            status: opt_status(m)?,
        });
    }
    let spec_obj = root.field("spec").unwrap_or(&root);
    let kind = req_str(spec_obj, "kind")?;
    let spec = match kind.trim().to_ascii_lowercase().as_str() {
        "pipeline" => decode_pipeline(spec_obj)?,
        "layers" => decode_layers(spec_obj)?,
        "matrix" => decode_matrix(spec_obj)?,
        "sequence" => decode_sequence(spec_obj)?,
        "graph" => decode_graph(spec_obj)?,
        other => return Err(err(format!("unsupported visual kind `{other}`"))),
    };
    Ok(VisualDocument {
        title,
        caption,
        metrics,
        spec,
    })
}

fn decode_pipeline(obj: &Json) -> Result<VisualSpec, CodecError> {
    let mut steps = Vec::new();
    for s in opt_array(obj, "steps") {
        steps.push(StepNode {
            id: req_str(s, "id")?,
            label: req_str(s, "label")?,
            subtitle: opt_str(s, "subtitle"),
            status: opt_status(s)?,
            detail: opt_str(s, "detail"),
            file_ref: opt_str(s, "file_ref"),
        });
    }
    Ok(VisualSpec::Pipeline {
        steps,
        direction: opt_dir(obj)?,
    })
}

fn decode_layers(obj: &Json) -> Result<VisualSpec, CodecError> {
    let mut bands = Vec::new();
    for b in opt_array(obj, "bands") {
        let mut items = Vec::new();
        for it in opt_array(b, "items") {
            items.push(LayerItem {
                id: req_str(it, "id")?,
                label: req_str(it, "label")?,
                subtitle: opt_str(it, "subtitle"),
                status: opt_status(it)?,
                detail: opt_str(it, "detail"),
                file_ref: opt_str(it, "file_ref"),
            });
        }
        bands.push(LayerBand {
            id: req_str(b, "id")?,
            label: req_str(b, "label")?,
            subtitle: opt_str(b, "subtitle"),
            status: opt_status(b)?,
            items,
        });
    }
    Ok(VisualSpec::Layers { bands })
}

fn decode_matrix(obj: &Json) -> Result<VisualSpec, CodecError> {
    let mut rows = Vec::new();
    for r in opt_array(obj, "rows") {
        rows.push(
            r.as_str()
                .map(String::from)
                .ok_or_else(|| err("matrix row must be string"))?,
        );
    }
    let mut cols = Vec::new();
    for c in opt_array(obj, "cols") {
        cols.push(
            c.as_str()
                .map(String::from)
                .ok_or_else(|| err("matrix col must be string"))?,
        );
    }
    let mut cells = Vec::new();
    for c in opt_array(obj, "cells") {
        let row = c
            .field("row")
            .and_then(Json::as_usize)
            .ok_or_else(|| err("matrix cell missing integer `row`"))?;
        let col = c
            .field("col")
            .and_then(Json::as_usize)
            .ok_or_else(|| err("matrix cell missing integer `col`"))?;
        cells.push(MatrixCell {
            row,
            col,
            text: req_str(c, "text")?,
            status: opt_status(c)?,
            detail: opt_str(c, "detail"),
        });
    }
    Ok(VisualSpec::Matrix { rows, cols, cells })
}

fn decode_sequence(obj: &Json) -> Result<VisualSpec, CodecError> {
    let mut actors = Vec::new();
    for a in opt_array(obj, "actors") {
        actors.push(SeqActor {
            id: req_str(a, "id")?,
            label: req_str(a, "label")?,
            subtitle: opt_str(a, "subtitle"),
            status: opt_status(a)?,
        });
    }
    let mut events = Vec::new();
    for e in opt_array(obj, "events") {
        events.push(SeqEvent {
            from: req_str(e, "from")?,
            to: req_str(e, "to")?,
            label: req_str(e, "label")?,
            note: opt_str(e, "note"),
            status: opt_status(e)?,
        });
    }
    Ok(VisualSpec::Sequence { actors, events })
}

fn decode_graph(obj: &Json) -> Result<VisualSpec, CodecError> {
    let mut nodes = Vec::new();
    for n in opt_array(obj, "nodes") {
        nodes.push(GraphNode {
            id: req_str(n, "id")?,
            label: req_str(n, "label")?,
            subtitle: opt_str(n, "subtitle"),
            status: opt_status(n)?,
            group: opt_str(n, "group"),
            detail: opt_str(n, "detail"),
            file_ref: opt_str(n, "file_ref"),
        });
    }
    let mut edges = Vec::new();
    for e in opt_array(obj, "edges") {
        let dashed = e.field("dashed").and_then(Json::as_bool).unwrap_or(false);
        edges.push(GraphEdge {
            from: req_str(e, "from")?,
            to: req_str(e, "to")?,
            label: opt_str(e, "label"),
            dashed,
            status: opt_status(e)?,
        });
    }
    let mut groups = Vec::new();
    for g in opt_array(obj, "groups") {
        groups.push(GraphGroup {
            id: req_str(g, "id")?,
            label: req_str(g, "label")?,
            parent: opt_str(g, "parent"),
            status: opt_status(g)?,
        });
    }
    Ok(VisualSpec::Graph {
        nodes,
        edges,
        groups,
        direction: opt_dir(obj)?,
    })
}
