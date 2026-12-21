//! Deterministic `#![no_std]` JSON encoder for [`VisualDocument`].

use alloc::format;
use alloc::string::String;

use crate::json::push_json_str;
use crate::spec::{NodeStatus, VisualDocument, VisualSpec};

/// Encodes a [`VisualDocument`] into canonical deterministic JSON.
#[must_use]
pub fn encode_document(doc: &VisualDocument) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"title\":");
    push_json_str(&mut out, &doc.title);
    if let Some(ref cap) = doc.caption {
        out.push_str(",\"caption\":");
        push_json_str(&mut out, cap);
    }
    if !doc.metrics.is_empty() {
        out.push_str(",\"metrics\":[");
        for (i, m) in doc.metrics.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"label\":");
            push_json_str(&mut out, &m.label);
            out.push_str(",\"value\":");
            push_json_str(&mut out, &m.value);
            out.push_str(",\"status\":");
            push_json_str(&mut out, m.status.as_str());
            out.push('}');
        }
        out.push(']');
    }
    out.push_str(",\"spec\":");
    encode_spec(&mut out, &doc.spec);
    out.push('}');
    out
}

fn push_opt_field(out: &mut String, key: &str, val: Option<&str>) {
    if let Some(v) = val {
        out.push(',');
        push_json_str(out, key);
        out.push(':');
        push_json_str(out, v);
    }
}

fn push_node_fields(
    out: &mut String,
    id: &str,
    label: &str,
    sub: Option<&str>,
    status: NodeStatus,
    detail: Option<&str>,
    file_ref: Option<&str>,
) {
    out.push_str("{\"id\":");
    push_json_str(out, id);
    out.push_str(",\"label\":");
    push_json_str(out, label);
    push_opt_field(out, "subtitle", sub);
    out.push_str(",\"status\":");
    push_json_str(out, status.as_str());
    push_opt_field(out, "detail", detail);
    push_opt_field(out, "file_ref", file_ref);
}

fn encode_spec(out: &mut String, spec: &VisualSpec) {
    match spec {
        VisualSpec::Pipeline { steps, direction } => {
            out.push_str("{\"kind\":\"pipeline\"");
            if let Some(d) = direction {
                push_opt_field(out, "direction", Some(d.as_str()));
            }
            out.push_str(",\"steps\":[");
            for (i, s) in steps.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_node_fields(
                    out,
                    &s.id,
                    &s.label,
                    s.subtitle.as_deref(),
                    s.status,
                    s.detail.as_deref(),
                    s.file_ref.as_deref(),
                );
                out.push('}');
            }
            out.push_str("]}");
        }
        VisualSpec::Layers { bands } => {
            out.push_str("{\"kind\":\"layers\",\"bands\":[");
            for (i, b) in bands.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_node_fields(
                    out,
                    &b.id,
                    &b.label,
                    b.subtitle.as_deref(),
                    b.status,
                    None,
                    None,
                );
                out.push_str(",\"items\":[");
                for (j, it) in b.items.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    push_node_fields(
                        out,
                        &it.id,
                        &it.label,
                        it.subtitle.as_deref(),
                        it.status,
                        it.detail.as_deref(),
                        it.file_ref.as_deref(),
                    );
                    out.push('}');
                }
                out.push_str("]}");
            }
            out.push_str("]}");
        }
        VisualSpec::Matrix { rows, cols, cells } => {
            out.push_str("{\"kind\":\"matrix\",\"rows\":[");
            for (i, r) in rows.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_str(out, r);
            }
            out.push_str("],\"cols\":[");
            for (i, c) in cols.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_str(out, c);
            }
            out.push_str("],\"cells\":[");
            for (i, cell) in cells.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&format!(
                    "{{\"row\":{},\"col\":{},\"text\":",
                    cell.row, cell.col
                ));
                push_json_str(out, &cell.text);
                out.push_str(",\"status\":");
                push_json_str(out, cell.status.as_str());
                push_opt_field(out, "detail", cell.detail.as_deref());
                out.push('}');
            }
            out.push_str("]}");
        }
        VisualSpec::Sequence { actors, events } => {
            out.push_str("{\"kind\":\"sequence\",\"actors\":[");
            for (i, a) in actors.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_node_fields(
                    out,
                    &a.id,
                    &a.label,
                    a.subtitle.as_deref(),
                    a.status,
                    None,
                    None,
                );
                out.push('}');
            }
            out.push_str("],\"events\":[");
            for (i, e) in events.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str("{\"from\":");
                push_json_str(out, &e.from);
                out.push_str(",\"to\":");
                push_json_str(out, &e.to);
                out.push_str(",\"label\":");
                push_json_str(out, &e.label);
                push_opt_field(out, "note", e.note.as_deref());
                out.push_str(",\"status\":");
                push_json_str(out, e.status.as_str());
                out.push('}');
            }
            out.push_str("]}");
        }
        VisualSpec::Graph {
            nodes,
            edges,
            groups,
            direction,
        } => {
            out.push_str("{\"kind\":\"graph\"");
            if let Some(d) = direction {
                push_opt_field(out, "direction", Some(d.as_str()));
            }
            out.push_str(",\"nodes\":[");
            for (i, n) in nodes.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_node_fields(
                    out,
                    &n.id,
                    &n.label,
                    n.subtitle.as_deref(),
                    n.status,
                    n.detail.as_deref(),
                    n.file_ref.as_deref(),
                );
                push_opt_field(out, "group", n.group.as_deref());
                out.push('}');
            }
            out.push_str("],\"edges\":[");
            for (i, e) in edges.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str("{\"from\":");
                push_json_str(out, &e.from);
                out.push_str(",\"to\":");
                push_json_str(out, &e.to);
                push_opt_field(out, "label", e.label.as_deref());
                if e.dashed {
                    out.push_str(",\"dashed\":true");
                }
                out.push_str(",\"status\":");
                push_json_str(out, e.status.as_str());
                out.push('}');
            }
            out.push_str("],\"groups\":[");
            for (i, g) in groups.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_node_fields(out, &g.id, &g.label, None, g.status, None, None);
                push_opt_field(out, "parent", g.parent.as_deref());
                out.push('}');
            }
            out.push_str("]}");
        }
    }
}
