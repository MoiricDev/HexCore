#![forbid(unsafe_code)]

//! Read-only artifact tool (`emit_visual_graph`) generating clean standalone SVGs,
//! optional out-of-tree PNG rasterizations, and inline Unicode diagrams from
//! declarative [`FlowGraphSpec`] JSON, governed by [`VisualRenderFsm`].
//!
//! Time complexity: `O(V * (V + E) + B_svg)` for bounded graphs (`V <= 16, E <= 32`).
//! Space complexity: `O(V + E + B_svg)`.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use hexcore_kernel::json::push_json_escaped;
use hexcore_ports::model::ToolSpec;
use hexcore_ports::visual::{
    FlowGraphSpec, PresentationMode, RasterBackend, SvgThemePalette, TerminalGraphicsProtocol,
    VectorBackend, VisualRejectReason, VisualRenderEvent, VisualRenderFsm, VisualRenderPhase,
    flow_layer_count, render_flow_graph_dot, render_flow_graph_svg_with_palette,
    render_flow_graph_unicode,
};

use crate::workspace_tools::json_error;

const DEFAULT_UNICODE_PREVIEW_WIDTH: usize = 76;
const MAX_DOT_SVG_BYTES: usize = 512 * 1024;
const MAX_RASTER_PNG_BYTES: usize = 2 * 1024 * 1024;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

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

/// Validates `{ title, direction, nodes, edges }`, drives [`VisualRenderFsm`]
/// through out-of-tree Graphviz `dot` / pure-Rust SVG + optional PNG
/// rasterization, writes artifacts into `diagrams_dir`, and returns compact
/// JSON without raw SVG bytes (`O(V*(V+E)+B_svg)`).
pub fn exec_emit_visual_graph_in_dir(args_json: &str, diagrams_dir: &Path) -> (String, bool, bool) {
    let spec = match FlowGraphSpec::from_json_str(args_json) {
        Ok(s) => s,
        Err(e) => return (json_error(&e), false, true),
    };

    let mut fsm = VisualRenderFsm::new();
    let layer_count = flow_layer_count(&spec);
    let validated = fsm.step(VisualRenderEvent::ValidateSpec {
        requested_direction: spec.direction,
        layer_count,
        node_count: spec.nodes.len(),
        edge_count: spec.edges.len(),
    });
    if matches!(validated, VisualRenderPhase::Rejected { .. }) {
        return (json_error("visual spec rejected by FSM"), false, true);
    }

    let dot_src = render_flow_graph_dot(&spec, &SvgThemePalette::WARM_PAPER);
    let (backend, svg) = if let Some(dot_svg) = try_dot_svg(&dot_src) {
        fsm.step(VisualRenderEvent::VectorSucceeded {
            backend: VectorBackend::GraphvizDot,
            svg_bytes: dot_svg.len(),
        });
        (VectorBackend::GraphvizDot, dot_svg)
    } else {
        let rust_svg = render_flow_graph_svg_with_palette(
            &spec,
            &SvgThemePalette::WARM_PAPER,
            Some(&SvgThemePalette::OBSIDIAN_DARK),
        );
        fsm.step(VisualRenderEvent::VectorFallback {
            svg_bytes: rust_svg.len(),
        });
        (VectorBackend::PureRustSvg, rust_svg)
    };

    let unicode_lines = render_flow_graph_unicode(&spec, DEFAULT_UNICODE_PREVIEW_WIDTH);
    let slug = sanitize_title(&spec.title);
    let hash = fnv1a_64(svg.as_bytes());
    let svg_name = format!("{slug}_{hash:016x}.svg");
    let png_name = format!("{slug}_{hash:016x}.png");
    let sixel_name = format!("{slug}_{hash:016x}.six");
    if let Err(e) = fs::create_dir_all(diagrams_dir) {
        fsm.step(VisualRenderEvent::Reject {
            reason: VisualRejectReason::WriteFailed,
        });
        return (
            json_error(&format!(
                "failed to create diagrams directory {}: {e}",
                diagrams_dir.display()
            )),
            false,
            false,
        );
    }
    let svg_path = diagrams_dir.join(svg_name);
    if let Err(e) = fs::write(&svg_path, svg.as_bytes()) {
        fsm.step(VisualRenderEvent::Reject {
            reason: VisualRejectReason::WriteFailed,
        });
        return (
            json_error(&format!("failed to write SVG {}: {e}", svg_path.display())),
            false,
            false,
        );
    }

    let png_path_candidate = diagrams_dir.join(png_name);
    let png_result = rasterize_diagram_png(backend, &dot_src, &svg_path, &png_path_candidate);
    let png_path_opt = if let Some((rasterizer, png_bytes)) = png_result {
        fsm.step(VisualRenderEvent::RasterSucceeded {
            rasterizer,
            png_bytes,
        });
        Some(png_path_candidate)
    } else {
        let _ = fs::remove_file(&png_path_candidate);
        fsm.step(VisualRenderEvent::RasterSkippedOrFailed);
        None
    };

    let protocol = detect_terminal_graphics_protocol();
    let sixel_path_opt = if protocol == TerminalGraphicsProtocol::Sixel {
        let sixel_candidate = diagrams_dir.join(sixel_name);
        if rasterize_diagram_sixel(&svg_path, &sixel_candidate).is_some() {
            Some(sixel_candidate)
        } else {
            let _ = fs::remove_file(&sixel_candidate);
            None
        }
    } else {
        None
    };

    let final_phase = fsm.step(VisualRenderEvent::Present {
        protocol,
        is_web_surface: false,
    });
    let presentation_mode = match final_phase {
        VisualRenderPhase::Presented { mode, .. } => mode,
        _ => PresentationMode::InlineUnicodeSpine,
    };

    let mut out = String::from("{\"ok\":true,\"backend\":");
    push_json_escaped(&mut out, backend.as_str());
    out.push_str(",\"fsm_phase\":");
    push_json_escaped(&mut out, final_phase.as_str());
    out.push_str(",\"presentation_mode\":");
    push_json_escaped(&mut out, presentation_mode.as_str());
    out.push_str(",\"svg_path\":");
    push_json_escaped(&mut out, &svg_path.to_string_lossy());
    out.push_str(",\"png_path\":");
    if let Some(png_path) = &png_path_opt {
        push_json_escaped(&mut out, &png_path.to_string_lossy());
    } else {
        out.push_str("null");
    }
    out.push_str(",\"sixel_path\":");
    if let Some(sixel_path) = &sixel_path_opt {
        push_json_escaped(&mut out, &sixel_path.to_string_lossy());
    } else {
        out.push_str("null");
    }
    out.push_str(",\"spec\":");
    push_flow_graph_spec_json(&mut out, &spec);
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

fn push_flow_graph_spec_json(out: &mut String, spec: &FlowGraphSpec) {
    out.push_str("{\"title\":");
    push_json_escaped(out, spec.title.trim());
    out.push_str(",\"direction\":");
    push_json_escaped(out, spec.direction.as_str());
    out.push_str(",\"nodes\":[");
    for (idx, node) in spec.nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_escaped(out, node.id.trim());
        out.push_str(",\"label\":");
        push_json_escaped(out, node.label.trim());
        out.push_str(",\"status\":");
        let st = match node.status {
            hexcore_ports::visual::NodeStatus::Built => "built",
            hexcore_ports::visual::NodeStatus::Planned => "planned",
            hexcore_ports::visual::NodeStatus::Blocked => "blocked",
        };
        push_json_escaped(out, st);
        out.push('}');
    }
    out.push_str("],\"edges\":[");
    for (idx, edge) in spec.edges.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"from\":");
        push_json_escaped(out, edge.from.trim());
        out.push_str(",\"to\":");
        push_json_escaped(out, edge.to.trim());
        if let Some(lbl) = edge
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str(",\"label\":");
            push_json_escaped(out, lbl);
        }
        out.push('}');
    }
    out.push_str("]}");
}

fn rasterize_diagram_sixel(svg_path: &Path, sixel_path: &Path) -> Option<usize> {
    let _ = fs::remove_file(sixel_path);
    let out_arg = format!("sixel:{}", sixel_path.display());
    let status = Command::new("magick")
        .arg("-background")
        .arg("none")
        .arg("-density")
        .arg("120")
        .arg(svg_path)
        .arg(out_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    if !status.success() {
        let _ = fs::remove_file(sixel_path);
        return None;
    }
    let meta = fs::metadata(sixel_path).ok()?;
    if !meta.is_file() || meta.len() < 5 || meta.len() > MAX_RASTER_PNG_BYTES as u64 {
        let _ = fs::remove_file(sixel_path);
        return None;
    }
    let bytes = fs::read(sixel_path).ok()?;
    if bytes.starts_with(b"\x1bP") && bytes.ends_with(b"\x1b\\") {
        Some(bytes.len())
    } else {
        let _ = fs::remove_file(sixel_path);
        None
    }
}

fn detect_terminal_graphics_protocol() -> TerminalGraphicsProtocol {
    if let Ok(raw) = env::var("HEXCORE_TUI_GRAPHICS") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "kitty" => return TerminalGraphicsProtocol::Kitty,
            "sixel" => return TerminalGraphicsProtocol::Sixel,
            "none" | "plain" | "off" => return TerminalGraphicsProtocol::Plain,
            _ => {}
        }
    }
    for key in [
        "KITTY_WINDOW_ID",
        "GHOSTTY_RESOURCES_DIR",
        "WEZTERM_EXECUTABLE",
        "KONSOLE_VERSION",
    ] {
        if env::var_os(key).is_some_and(|v| !v.is_empty()) {
            return TerminalGraphicsProtocol::Kitty;
        }
    }
    if let Ok(term) = env::var("TERM") {
        let low = term.to_ascii_lowercase();
        if low.contains("kitty") || low.contains("ghostty") {
            return TerminalGraphicsProtocol::Kitty;
        }
        if low.contains("sixel") || low.contains("mlterm") || low.contains("foot") {
            return TerminalGraphicsProtocol::Sixel;
        }
    }
    TerminalGraphicsProtocol::Plain
}

fn run_dot_piped(dot_src: &str, args: &[&str], max_bytes: usize) -> Option<Vec<u8>> {
    let mut child = Command::new("dot")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(dot_src.as_bytes()).is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let mut bounded = stdout.take((max_bytes + 1) as u64);
        if bounded.read_to_end(&mut buf).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    }
    if buf.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let status = child.wait().ok()?;
    if !status.success() || buf.is_empty() {
        return None;
    }
    Some(buf)
}

fn try_dot_svg(dot_src: &str) -> Option<String> {
    let bytes = run_dot_piped(dot_src, &["-Tsvg"], MAX_DOT_SVG_BYTES)?;
    let svg = String::from_utf8(bytes).ok()?;
    let trimmed = svg.trim();
    if trimmed.contains("<svg") && trimmed.ends_with("</svg>") {
        Some(svg)
    } else {
        None
    }
}

fn verify_png_file(png_path: &Path) -> Option<usize> {
    let meta = fs::metadata(png_path).ok()?;
    if !meta.is_file()
        || meta.len() < PNG_MAGIC.len() as u64
        || meta.len() > MAX_RASTER_PNG_BYTES as u64
    {
        return None;
    }
    let bytes = fs::read(png_path).ok()?;
    if bytes.len() <= MAX_RASTER_PNG_BYTES && bytes.starts_with(PNG_MAGIC) {
        Some(bytes.len())
    } else {
        None
    }
}

fn try_raster_command(
    program: &str,
    configure: impl FnOnce(&mut Command),
    png_path: &Path,
) -> Option<usize> {
    let _ = fs::remove_file(png_path);
    let mut cmd = Command::new(program);
    configure(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let status = cmd.status().ok()?;
    if !status.success() {
        let _ = fs::remove_file(png_path);
        return None;
    }
    if let Some(len) = verify_png_file(png_path) {
        Some(len)
    } else {
        let _ = fs::remove_file(png_path);
        None
    }
}

fn rasterize_diagram_png(
    backend: VectorBackend,
    dot_src: &str,
    svg_path: &Path,
    png_path: &Path,
) -> Option<(RasterBackend, usize)> {
    if backend == VectorBackend::GraphvizDot
        && let Some(bytes) = run_dot_piped(dot_src, &["-Tpng", "-Gdpi=144"], MAX_RASTER_PNG_BYTES)
        && bytes.starts_with(PNG_MAGIC)
        && fs::write(png_path, &bytes).is_ok()
    {
        return Some((RasterBackend::GraphvizPng, bytes.len()));
    }

    if let Some(len) = try_raster_command(
        "rsvg-convert",
        |cmd| {
            cmd.arg("-z").arg("2").arg("-o").arg(png_path).arg(svg_path);
        },
        png_path,
    ) {
        return Some((RasterBackend::RsvgConvert, len));
    }

    if let Some(len) = try_raster_command(
        "resvg",
        |cmd| {
            cmd.arg("--zoom").arg("2").arg(svg_path).arg(png_path);
        },
        png_path,
    ) {
        return Some((RasterBackend::Resvg, len));
    }

    if let Some(len) = try_raster_command(
        "magick",
        |cmd| {
            cmd.arg("-background")
                .arg("none")
                .arg("-density")
                .arg("144")
                .arg(svg_path)
                .arg(png_path);
        },
        png_path,
    ) {
        return Some((RasterBackend::ImageMagick, len));
    }

    None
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
        assert_eq!(
            parsed.field("fsm_phase").and_then(Json::as_str),
            Some("presented")
        );
        let backend = parsed
            .field("backend")
            .and_then(Json::as_str)
            .expect("backend");
        assert!(backend == "graphviz-dot" || backend == "pure-rust-svg");
        assert!(
            parsed
                .field("presentation_mode")
                .and_then(Json::as_str)
                .is_some()
        );
        assert!(!out_json.contains("<svg "));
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

        if let Some(png_path) = parsed.field("png_path").and_then(Json::as_str) {
            assert!(png_path.ends_with(".png"));
            let png_bytes = fs::read(png_path).expect("read generated png");
            assert!(png_bytes.starts_with(PNG_MAGIC));
            assert!(png_bytes.len() <= MAX_RASTER_PNG_BYTES);
        } else if Command::new("magick").arg("--version").output().is_ok() {
            panic!("magick is installed on host so png_path must be generated: {out_json}");
        }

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
