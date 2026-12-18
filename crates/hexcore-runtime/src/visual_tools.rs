#![forbid(unsafe_code)]

//! Read-only artifact tool (`emit_visual_graph`) generating clean standalone SVGs
//! and inline Unicode diagrams from declarative [`FlowGraphSpec`] JSON.
//!
//! Time complexity: `O(V * (V + E) + B_svg)` for bounded graphs (`V <= 16, E <= 32`).
//! Space complexity: `O(V + E + B_svg)`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use hexcore_kernel::json::push_json_escaped;
use hexcore_ports::model::ToolSpec;
use hexcore_ports::visual::{
    FlowGraphSpec, SvgThemePalette, render_flow_graph_svg_with_palette, render_flow_graph_unicode,
};

use crate::workspace_tools::json_error;

const DEFAULT_UNICODE_PREVIEW_WIDTH: usize = 76;

/// Returns `ToolSpec` declarations for visual diagram tools (`O(1)`).
#[must_use]
pub fn visual_tool_specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        name: String::from("emit_visual_graph"),
        description: String::from(
            "Renders a bounded declarative FlowGraph (max 16 nodes, 32 edges, short labels) to a clean SVG file under `$XDG_STATE_HOME/hexcore/diagrams/` and an inline Unicode diagram preview. Use only when >= 3 interacting components or states benefit from spatial layout.",
        ),
        parameters_json: String::from(
            "{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"},\"direction\":{\"type\":\"string\",\"enum\":[\"left_to_right\",\"top_down\"]},\"nodes\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"},\"label\":{\"type\":\"string\"},\"status\":{\"type\":\"string\",\"enum\":[\"built\",\"planned\",\"blocked\"]}},\"required\":[\"id\",\"label\",\"status\"]}},\"edges\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"from\":{\"type\":\"string\"},\"to\":{\"type\":\"string\"},\"label\":{\"type\":\"string\"}},\"required\":[\"from\",\"to\"]}}},\"required\":[\"title\",\"nodes\",\"edges\"]}",
        ),
    }]
}

/// Resolves `$XDG_STATE_HOME/hexcore/diagrams` or `~/.local/state/hexcore/diagrams` (`O(1)`).
#[must_use]
pub fn default_diagrams_dir() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("hexcore").join("diagrams");
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/state/hexcore/diagrams");
    }
    PathBuf::from(".local/state/hexcore/diagrams")
}

/// Dispatches `emit_visual_graph` against the default XDG state diagrams directory (`O(V*(V+E)+B_svg)`).
pub(crate) fn exec_visual_tool(name: &str, args_json: &str) -> Option<(String, bool, bool)> {
    if name != "emit_visual_graph" {
        return None;
    }
    let dir = default_diagrams_dir();
    Some(exec_emit_visual_graph_in_dir(args_json, &dir))
}

/// Validates `{ title, direction, nodes, edges }`, saves an adaptive SVG into
/// `diagrams_dir`, and returns `{ ok, svg_path, unicode_lines, node_count, edge_count }` (`O(V*(V+E)+B_svg)`).
pub fn exec_emit_visual_graph_in_dir(args_json: &str, diagrams_dir: &Path) -> (String, bool, bool) {
    let spec = match FlowGraphSpec::from_json_str(args_json) {
        Ok(s) => s,
        Err(e) => return (json_error(&e), false, true),
    };

    let svg = render_flow_graph_svg_with_palette(
        &spec,
        &SvgThemePalette::WARM_PAPER,
        Some(&SvgThemePalette::OBSIDIAN_DARK),
    );
    let unicode_lines = render_flow_graph_unicode(&spec, DEFAULT_UNICODE_PREVIEW_WIDTH);

    let slug = sanitize_title(&spec.title);
    let hash = fnv1a_64(svg.as_bytes());
    let file_name = format!("{slug}_{hash:016x}.svg");
    if let Err(e) = fs::create_dir_all(diagrams_dir) {
        return (
            json_error(&format!(
                "failed to create diagrams directory {}: {e}",
                diagrams_dir.display()
            )),
            false,
            false,
        );
    }
    let svg_path = diagrams_dir.join(file_name);
    if let Err(e) = fs::write(&svg_path, svg.as_bytes()) {
        return (
            json_error(&format!("failed to write SVG {}: {e}", svg_path.display())),
            false,
            false,
        );
    }

    let mut out = String::from("{\"ok\":true,\"svg_path\":");
    push_json_escaped(&mut out, &svg_path.to_string_lossy());
    out.push_str(",\"unicode_lines\":[");
    for (idx, line) in unicode_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, line);
    }
    out.push_str("],\"node_count\":");
    out.push_str(&spec.nodes.len().to_string());
    out.push_str(",\"edge_count\":");
    out.push_str(&spec.edges.len().to_string());
    out.push('}');
    (out, true, false)
}

fn sanitize_title(title: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in title.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        String::from("diagram")
    } else {
        out
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::json::Json;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn emit_visual_graph_writes_svg_and_returns_unicode_preview() {
        let dir = env::temp_dir().join(format!("hexcore-visual-tools-test-{}", std::process::id()));
        let _guard = TempDirGuard(dir.clone());

        let args = r#"{
            "title": "HexCore Turn Pipeline",
            "direction": "left_to_right",
            "nodes": [
                {"id": "intake", "label": "Intake", "status": "built"},
                {"id": "policy", "label": "PolicyGate", "status": "built"},
                {"id": "sandbox", "label": "Sandbox", "status": "planned"}
            ],
            "edges": [
                {"from": "intake", "to": "policy", "label": "parse"},
                {"from": "policy", "to": "sandbox", "label": "admit"}
            ]
        }"#;

        let (out_json, ok, is_input_err) = exec_emit_visual_graph_in_dir(args, &dir);
        assert!(ok, "expected ok=true, got: {out_json}");
        assert!(!is_input_err);

        let parsed = Json::parse(&out_json).expect("valid JSON output");
        assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(true));
        assert_eq!(parsed.field("node_count").and_then(Json::as_u64), Some(3));
        assert_eq!(parsed.field("edge_count").and_then(Json::as_u64), Some(2));
        let svg_path = parsed
            .field("svg_path")
            .and_then(Json::as_str)
            .expect("svg_path");
        assert!(svg_path.ends_with(".svg"));
        let svg_body = fs::read_to_string(svg_path).expect("read generated svg");
        assert!(svg_body.starts_with("<svg ") && svg_body.ends_with("</svg>"));
        assert!(svg_body.contains("HexCore Turn Pipeline"));
        assert!(svg_body.contains("prefers-color-scheme: dark"));

        let lines = parsed
            .field("unicode_lines")
            .and_then(Json::as_array)
            .expect("unicode_lines");
        assert!(lines.len() >= 4);
    }

    #[test]
    fn emit_visual_graph_rejects_oversized_or_invalid_graphs() {
        let dir = env::temp_dir().join(format!("hexcore-visual-tools-err-{}", std::process::id()));
        let _guard = TempDirGuard(dir.clone());

        let mut nodes = Vec::new();
        for i in 0..17 {
            nodes.push(format!(
                r#"{{"id":"n{i}","label":"Node {i}","status":"built"}}"#
            ));
        }
        let too_many_nodes = format!(
            r#"{{"title":"Too Big","direction":"top_down","nodes":[{}],"edges":[]}}"#,
            nodes.join(",")
        );
        let (err_json, ok, is_input_err) = exec_emit_visual_graph_in_dir(&too_many_nodes, &dir);
        assert!(!ok);
        assert!(is_input_err);
        assert!(err_json.contains("exceeding max 16"));

        let bad_edge = r#"{
            "title": "Dangling",
            "direction": "top_down",
            "nodes": [{"id": "a", "label": "A", "status": "built"}],
            "edges": [{"from": "a", "to": "missing"}]
        }"#;
        let (err2, ok2, _) = exec_emit_visual_graph_in_dir(bad_edge, &dir);
        assert!(!ok2);
        assert!(err2.contains("unknown node"));
    }
}
