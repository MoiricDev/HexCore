#![forbid(unsafe_code)]

//! Pure-Rust terminal inline graphics capabilities, RFC 4648 base64 encoding,
//! Kitty Graphics Protocol chunked PNG transmission, OSC 8 hyperlinks, and
//! fail-closed confined diagram loading (`#![forbid(unsafe_code)]`, zero new deps).
//!
//! Time complexity: `O(B)` over PNG byte length for base64 + Kitty chunking.
//! Space complexity: `O(B)` for encoded base64 payload.

use std::env;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

/// Escape sequence deleting all visible/cached Kitty images (`O(1)`).
pub const KITTY_CLEAR_ALL: &str = "\x1b_Ga=d,d=A,q=2\x1b\\";

/// Hard upper bound (`2 MiB`) for confined diagram PNG files.
pub const MAX_DIAGRAM_PNG_BYTES: usize = 2 * 1024 * 1024;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const KITTY_CHUNK_BYTES: usize = 4096;

/// Detected terminal inline graphics capability.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TerminalGraphicsCap {
    Kitty,
    Sixel,
    #[default]
    Plain,
}

/// Active inline image placement inside a rendered TUI frame (Kitty PNG or DEC Sixel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePlacement {
    pub image_id: u32,
    pub protocol: TerminalGraphicsCap,
    pub col_1based: u16,
    pub row_1based: u16,
    pub cols: u16,
    pub rows: u16,
    pub asset_path: String,
}

/// Detects [`TerminalGraphicsCap`] from the process environment (`O(1)`).
#[must_use]
pub fn detect_terminal_graphics_cap() -> TerminalGraphicsCap {
    let override_val = env::var("HEXCORE_TUI_GRAPHICS").ok();
    let term = env::var("TERM").ok();
    let kitty_id = env::var("KITTY_WINDOW_ID").ok();
    let ghostty_dir = env::var("GHOSTTY_RESOURCES_DIR").ok();
    let wezterm = env::var("WEZTERM_EXECUTABLE").ok();
    let konsole = env::var("KONSOLE_VERSION").ok();
    detect_terminal_graphics_cap_from(
        override_val.as_deref(),
        term.as_deref(),
        kitty_id.as_deref(),
        ghostty_dir.as_deref(),
        wezterm.as_deref(),
        konsole.as_deref(),
    )
}

/// Pure, deterministic environment capability classifier (`O(L)`).
#[must_use]
pub fn detect_terminal_graphics_cap_from(
    override_val: Option<&str>,
    term: Option<&str>,
    kitty_window_id: Option<&str>,
    ghostty_resources_dir: Option<&str>,
    wezterm_executable: Option<&str>,
    konsole_version: Option<&str>,
) -> TerminalGraphicsCap {
    if let Some(raw) = override_val.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.eq_ignore_ascii_case("kitty") {
            return TerminalGraphicsCap::Kitty;
        }
        if raw.eq_ignore_ascii_case("sixel") {
            return TerminalGraphicsCap::Sixel;
        }
        if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("plain") {
            return TerminalGraphicsCap::Plain;
        }
    }

    let has_non_empty = |opt: Option<&str>| opt.is_some_and(|s| !s.trim().is_empty());
    if has_non_empty(kitty_window_id)
        || has_non_empty(ghostty_resources_dir)
        || has_non_empty(wezterm_executable)
        || has_non_empty(konsole_version)
    {
        return TerminalGraphicsCap::Kitty;
    }

    if let Some(term_lc) = term.map(|t| t.to_ascii_lowercase()) {
        if term_lc.contains("kitty") || term_lc.contains("ghostty") {
            return TerminalGraphicsCap::Kitty;
        }
        if term_lc.contains("sixel") || term_lc.contains("mlterm") || term_lc.contains("foot") {
            return TerminalGraphicsCap::Sixel;
        }
    }

    TerminalGraphicsCap::Plain
}

/// Encodes `input` using standard RFC 4648 base64 with `=` padding (`O(B)`).
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if input.is_empty() {
        return String::new();
    }
    let out_len = input.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(out_len);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Parses PNG `(width, height)` directly from the 8-byte `IHDR` payload (`O(1)`).
#[must_use]
pub fn read_png_dimensions(png_bytes: &[u8]) -> Option<(u32, u32)> {
    if png_bytes.len() < 24 || !png_bytes.starts_with(PNG_MAGIC) || &png_bytes[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([png_bytes[16], png_bytes[17], png_bytes[18], png_bytes[19]]);
    let h = u32::from_be_bytes([png_bytes[20], png_bytes[21], png_bytes[22], png_bytes[23]]);
    (w > 0 && h > 0).then_some((w, h))
}

/// Computes aspect-preserving `(cols, rows)` for an inline terminal image assuming
/// standard `1:2` monospace cell aspect ratio (`cell_h ≈ 2 * cell_w`) (`O(1)`).
#[must_use]
pub fn compute_aspect_cell_dims(
    img_w: u32,
    img_h: u32,
    max_cols: u16,
    max_rows: u16,
) -> (u16, u16) {
    let mc = max_cols.max(1);
    let mr = max_rows.max(1);
    if img_w == 0 || img_h == 0 {
        return (mc, mr);
    }
    // Cell width ~= 1 unit, cell height ~= 2 units => target_cols / target_rows = 2 * img_w / img_h.
    let w_num = u64::from(img_w).saturating_mul(2);
    let h_den = u64::from(img_h);
    let rows_if_full_w = (u64::from(mc).saturating_mul(h_den)).div_ceil(w_num.max(1));
    if rows_if_full_w <= u64::from(mr) {
        let rows = u16::try_from(rows_if_full_w.max(1)).unwrap_or(mr).min(mr);
        (mc, rows)
    } else {
        let cols_if_full_h = (u64::from(mr).saturating_mul(w_num)).div_ceil(h_den.max(1));
        let cols = u16::try_from(cols_if_full_h.max(1)).unwrap_or(mc).min(mc);
        (cols, mr)
    }
}

/// Encodes a cursor-positioned DEC Sixel placement after validating DCS framing (`O(B)`).
#[must_use]
pub fn encode_sixel_placement(
    sixel_bytes: &[u8],
    col_1based: u16,
    row_1based: u16,
) -> Option<String> {
    if sixel_bytes.len() > MAX_DIAGRAM_PNG_BYTES
        || !sixel_bytes.starts_with(b"\x1bP")
        || !sixel_bytes.ends_with(b"\x1b\\")
    {
        return None;
    }
    let body = std::str::from_utf8(sixel_bytes).ok()?;
    let col = col_1based.max(1);
    let row = row_1based.max(1);
    let mut out = String::with_capacity(body.len() + 24);
    let _ = write!(out, "\x1b[{row};{col}H{body}");
    Some(out)
}

/// Loads a confined `.six` DEC Sixel payload under [`confined_diagrams_dir`] (`O(B)`).
#[must_use]
pub fn load_confined_diagram_sixel(raw_path: &str) -> Option<Vec<u8>> {
    let base_dir = confined_diagrams_dir()?;
    load_confined_diagram_sixel_in(&base_dir, raw_path)
}

/// Loads a confined `.six` DEC Sixel payload strictly inside `base_dir` (`O(B)`).
#[must_use]
pub fn load_confined_diagram_sixel_in(base_dir: &Path, raw_path: &str) -> Option<Vec<u8>> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return None;
    }
    let candidate = Path::new(raw_path);
    if candidate.extension() != Some(OsStr::new("six")) {
        return None;
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let canon_base = fs::canonicalize(base_dir).ok()?;
    let canon_file = fs::canonicalize(candidate).ok()?;
    if canon_file == canon_base || !canon_file.starts_with(&canon_base) {
        return None;
    }
    if canon_file.extension() != Some(OsStr::new("six")) {
        return None;
    }
    let meta = fs::metadata(&canon_file).ok()?;
    if !meta.is_file() || meta.len() > MAX_DIAGRAM_PNG_BYTES as u64 {
        return None;
    }
    let file = File::open(&canon_file).ok()?;
    let mut buf = Vec::with_capacity(meta.len().min(MAX_DIAGRAM_PNG_BYTES as u64) as usize);
    file.take(MAX_DIAGRAM_PNG_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_DIAGRAM_PNG_BYTES || !buf.starts_with(b"\x1bP") || !buf.ends_with(b"\x1b\\")
    {
        return None;
    }
    Some(buf)
}

/// Encodes a cursor-positioned Kitty Graphics Protocol PNG transmission (`O(B)`).
///
/// Validates the 8-byte PNG signature and `<= 2 MiB` size ceiling, moves the cursor to
/// `(row_1based, col_1based)`, and emits 4096-byte base64 APC chunks.
#[must_use]
pub fn encode_kitty_png_placement(
    png_bytes: &[u8],
    image_id: u32,
    col_1based: u16,
    row_1based: u16,
    cols: u16,
    rows: u16,
) -> Option<String> {
    if png_bytes.len() > MAX_DIAGRAM_PNG_BYTES
        || !png_bytes.starts_with(PNG_MAGIC)
        || cols == 0
        || rows == 0
    {
        return None;
    }

    let b64 = encode_base64(png_bytes);
    let total_chunks = b64.len().div_ceil(KITTY_CHUNK_BYTES);
    let col = col_1based.max(1);
    let row = row_1based.max(1);

    let mut out = String::with_capacity(b64.len() + total_chunks * 32 + 32);
    let _ = write!(out, "\x1b[{row};{col}H");

    for (idx, chunk) in b64.as_bytes().chunks(KITTY_CHUNK_BYTES).enumerate() {
        let more = u8::from(idx + 1 < total_chunks);
        let chunk_str = std::str::from_utf8(chunk).ok()?;
        if idx == 0 {
            let _ = write!(
                out,
                "\x1b_Ga=T,f=100,t=d,i={image_id},c={cols},r={rows},q=2,m={more};{chunk_str}\x1b\\"
            );
        } else {
            let _ = write!(out, "\x1b_Gm={more};{chunk_str}\x1b\\");
        }
    }
    Some(out)
}

/// Resolves the confined state diagrams directory (`$XDG_STATE_HOME/hexcore/diagrams`
/// or `$HOME/.local/state/hexcore/diagrams`) (`O(1)`).
#[must_use]
pub fn confined_diagrams_dir() -> Option<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("hexcore").join("diagrams"));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(
            PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("hexcore")
                .join("diagrams"),
        );
    }
    None
}

/// Loads a `.png` diagram file strictly confined inside [`confined_diagrams_dir`] (`O(B)`).
///
/// Fails closed against path traversal, symlinks escaping the diagrams directory,
/// non-`.png` files, non-regular files, and payloads exceeding `2 MiB`.
#[must_use]
pub fn load_confined_diagram_png(raw_path: &str) -> Option<Vec<u8>> {
    let base_dir = confined_diagrams_dir()?;
    load_confined_diagram_png_in(&base_dir, raw_path)
}

/// Loads a `.png` diagram file strictly confined inside `base_dir` (`O(B)`).
#[must_use]
pub fn load_confined_diagram_png_in(base_dir: &Path, raw_path: &str) -> Option<Vec<u8>> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return None;
    }
    let candidate = Path::new(raw_path);
    if candidate.extension() != Some(OsStr::new("png")) {
        return None;
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }

    let canon_base = fs::canonicalize(base_dir).ok()?;
    let canon_file = fs::canonicalize(candidate).ok()?;
    if canon_file == canon_base || !canon_file.starts_with(&canon_base) {
        return None;
    }
    if canon_file.extension() != Some(OsStr::new("png")) {
        return None;
    }

    let meta = fs::metadata(&canon_file).ok()?;
    if !meta.is_file() || meta.len() > MAX_DIAGRAM_PNG_BYTES as u64 {
        return None;
    }

    let file = File::open(&canon_file).ok()?;
    let mut buf = Vec::with_capacity(meta.len().min(MAX_DIAGRAM_PNG_BYTES as u64) as usize);
    file.take(MAX_DIAGRAM_PNG_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_DIAGRAM_PNG_BYTES {
        return None;
    }
    Some(buf)
}

/// Resolves and validates a `.png` or `.svg` diagram path strictly confined inside `base_dir`
/// (fail-closed against traversal, NUL bytes, symlinks outside `base_dir`, or other extensions) (`O(L)`).
#[must_use]
pub fn resolve_confined_diagram_path_in(base_dir: &Path, raw_path: &str) -> Option<PathBuf> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return None;
    }
    let candidate = Path::new(raw_path);
    let ext = candidate.extension().and_then(OsStr::to_str)?;
    if !matches!(ext, "png" | "svg") {
        return None;
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let canon_base = fs::canonicalize(base_dir).ok()?;
    let canon_file = fs::canonicalize(candidate).ok()?;
    if canon_file == canon_base || !canon_file.starts_with(&canon_base) {
        return None;
    }
    let canon_ext = canon_file.extension().and_then(OsStr::to_str)?;
    if !matches!(canon_ext, "png" | "svg") {
        return None;
    }
    let meta = fs::metadata(&canon_file).ok()?;
    meta.is_file().then_some(canon_file)
}

/// Launches the host desktop viewer (`xdg-open`) detached with `/dev/null` stdio for a
/// confined `.png`/`.svg` diagram under `base_dir` (`O(L)`).
pub fn open_confined_diagram_externally_in(
    base_dir: &Path,
    raw_path: &str,
) -> Result<PathBuf, String> {
    let canon = resolve_confined_diagram_path_in(base_dir, raw_path).ok_or_else(|| {
        String::from("diagram path rejected (must be a .png or .svg inside hexcore/diagrams)")
    })?;
    Command::new("xdg-open")
        .arg(&canon)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to launch xdg-open: {e}"))?;
    Ok(canon)
}

/// Launches the host desktop viewer (`xdg-open`) detached with `/dev/null` stdio for a
/// confined `.png`/`.svg` diagram under `$XDG_STATE_HOME/hexcore/diagrams` (`O(L)`).
pub fn open_confined_diagram_externally(raw_path: &str) -> Result<PathBuf, String> {
    let base_dir = confined_diagrams_dir()
        .ok_or_else(|| String::from("could not resolve diagrams directory"))?;
    open_confined_diagram_externally_in(&base_dir, raw_path)
}

/// Formats a terminal OSC 8 clickable hyperlink (`\x1b]8;;{uri}\x1b\\{label}\x1b]8;;\x1b\\`) (`O(L)`).
///
/// Strips control characters (including ESC/BEL/CR/LF) from `uri` and `label` so untrusted
/// tool paths cannot inject arbitrary terminal escape sequences.
#[must_use]
pub fn format_osc8_link(uri: &str, label: &str) -> String {
    let clean_uri: String = uri.chars().filter(|c| !c.is_control()).collect();
    let clean_label: String = label.chars().filter(|c| !c.is_control()).collect();
    format!("\x1b]8;;{clean_uri}\x1b\\{clean_label}\x1b]8;;\x1b\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn capability_detection_respects_override_and_terminal_env() {
        assert_eq!(
            detect_terminal_graphics_cap_from(Some("kitty"), None, None, None, None, None),
            TerminalGraphicsCap::Kitty
        );
        assert_eq!(
            detect_terminal_graphics_cap_from(Some("sixel"), None, Some("1"), None, None, None),
            TerminalGraphicsCap::Sixel
        );
        assert_eq!(
            detect_terminal_graphics_cap_from(
                Some("none"),
                Some("xterm-kitty"),
                Some("1"),
                None,
                None,
                None
            ),
            TerminalGraphicsCap::Plain
        );
        assert_eq!(
            detect_terminal_graphics_cap_from(
                Some("auto"),
                Some("xterm-256color"),
                None,
                Some("/usr/share/ghostty"),
                None,
                None
            ),
            TerminalGraphicsCap::Kitty
        );
        assert_eq!(
            detect_terminal_graphics_cap_from(None, Some("foot"), None, None, None, None),
            TerminalGraphicsCap::Sixel
        );
        assert_eq!(
            detect_terminal_graphics_cap_from(None, Some("xterm-256color"), None, None, None, None),
            TerminalGraphicsCap::Plain
        );
    }

    #[test]
    fn kitty_encoder_chunks_large_png_and_rejects_non_png() {
        assert!(encode_kitty_png_placement(b"not-a-png", 1, 1, 1, 10, 5).is_none());

        let mut big_png = PNG_MAGIC.to_vec();
        big_png.resize(5000, 0x42);
        let seq = encode_kitty_png_placement(&big_png, 7, 9, 4, 40, 12).expect("valid png");
        assert!(seq.starts_with("\x1b[4;9H\x1b_Ga=T,f=100,t=d,i=7,c=40,r=12,q=2,m=1;"));
        assert!(seq.contains("\x1b\\\x1b_Gm=0;"));
        assert!(seq.ends_with("\x1b\\"));
    }

    #[test]
    fn osc8_link_strips_control_escapes() {
        let link = format_osc8_link("file:///tmp/a\x1b[31m.svg", "open\n diagram");
        assert_eq!(
            link,
            "\x1b]8;;file:///tmp/a[31m.svg\x1b\\open diagram\x1b]8;;\x1b\\"
        );
    }
}
