//! Pure-Rust lexical/brace-balanced Rust item chunker handling strings, raw strings
//! (`r#"..."#`), char literals, `//` line comments, nested `/* */` block comments,
//! and leading doc/attribute headers. Zero C/C++ parser dependencies.

use hexcore_kernel::council::sha256_digest;

/// One extracted Rust item span bounded by exact UTF-8 byte offsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustItemChunk {
    pub symbol_path: String,
    pub byte_start: u32,
    pub byte_end: u32,
    pub content_sha256: [u8; 32],
    pub text: String,
}

/// Scans forward past a string, raw string, char literal, or comment starting at `i`.
/// Returns `Some(next_index)` if a lexical construct was consumed, else `None`.
fn skip_lexical(bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
        let mut j = i + 2;
        while j < n && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
        let mut j = i + 2;
        let mut depth = 1usize;
        while j + 1 < n && depth > 0 {
            if bytes[j] == b'/' && bytes[j + 1] == b'*' {
                depth += 1;
                j += 2;
            } else if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                depth -= 1;
                j += 2;
            } else {
                j += 1;
            }
        }
        return Some(if depth == 0 { j } else { n });
    }
    if bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < n && bytes[i + 1] == b'r') {
        let start = if bytes[i] == b'b' { i + 2 } else { i + 1 };
        let mut hashes = 0usize;
        while start + hashes < n && bytes[start + hashes] == b'#' {
            hashes += 1;
        }
        if start + hashes < n && bytes[start + hashes] == b'"' {
            let mut j = start + hashes + 1;
            while j < n {
                if bytes[j] == b'"' {
                    let mut matched = 0usize;
                    while matched < hashes && j + 1 + matched < n && bytes[j + 1 + matched] == b'#'
                    {
                        matched += 1;
                    }
                    if matched == hashes {
                        return Some(j + 1 + hashes);
                    }
                }
                j += 1;
            }
            return Some(n);
        }
    }
    if bytes[i] == b'"' {
        let mut j = i + 1;
        while j < n {
            if bytes[j] == b'\\' {
                j = (j + 2).min(n);
                continue;
            }
            if bytes[j] == b'"' {
                return Some(j + 1);
            }
            j += 1;
        }
        return Some(n);
    }
    if bytes[i] == b'\'' {
        let next = i + 1;
        if next < n && bytes[next] == b'\\' {
            let mut j = next + 2;
            while j < n && j <= i + 10 && bytes[j] != b'\'' {
                if bytes[j] == b'\n' || bytes[j] == b' ' {
                    return None;
                }
                j += 1;
            }
            if j < n && bytes[j] == b'\'' {
                return Some(j + 1);
            }
        } else if next + 1 < n && bytes[next + 1] == b'\'' {
            return Some(next + 2);
        }
    }
    None
}

fn extract_item_symbol(header: &str, module_prefix: &str) -> String {
    let tokens: Vec<&str> = header
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    let mut name = String::from("item");
    for idx in 0..tokens.len() {
        let kw = tokens[idx];
        if matches!(
            kw,
            "fn" | "struct" | "enum" | "trait" | "mod" | "type" | "const" | "static"
        ) && let Some(next) = tokens.get(idx + 1)
        {
            name = format!("{kw}::{next}");
            break;
        }
        if kw == "impl" {
            let target = tokens
                .iter()
                .skip(idx + 1)
                .find(|t| !matches!(**t, "for" | "unsafe" | "pub"))
                .copied()
                .unwrap_or("anon");
            name = format!("impl::{target}");
            break;
        }
    }
    if module_prefix.is_empty() {
        name
    } else {
        format!("{module_prefix}::{name}")
    }
}

fn is_item_start(line: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with("#[") || t.starts_with("///") || t.starts_with("//!") {
        return false;
    }
    let prefixes = [
        "pub fn ",
        "pub(crate) fn ",
        "pub async fn ",
        "pub const fn ",
        "pub unsafe fn ",
        "fn ",
        "async fn ",
        "const fn ",
        "unsafe fn ",
        "pub struct ",
        "pub(crate) struct ",
        "struct ",
        "pub enum ",
        "pub(crate) enum ",
        "enum ",
        "pub trait ",
        "pub(crate) trait ",
        "trait ",
        "impl ",
        "impl<",
        "unsafe impl ",
        "pub mod ",
        "mod ",
    ];
    prefixes.iter().any(|p| t.starts_with(p))
}

/// Splits Rust source into content-addressed item chunks bounded by brace balance (`O(B)`).
#[must_use]
pub fn chunk_rust_source(module_prefix: &str, src: &str) -> Vec<RustItemChunk> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut chunks = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut cur_start: Option<usize> = None;
    let mut pending_attr_start: Option<usize> = None;
    let mut at_line_start = true;
    let mut seen_open_brace = false;

    while i < n {
        if depth == 0 && cur_start.is_none() && at_line_start {
            let line_end = src[i..].find('\n').map_or(n, |off| i + off);
            let line = &src[i..line_end];
            let trimmed = line.trim_start();
            if trimmed.starts_with("#[") || trimmed.starts_with("///") {
                if pending_attr_start.is_none() {
                    pending_attr_start = Some(i);
                }
                i = (line_end + 1).min(n);
                continue;
            }
            if is_item_start(line) {
                cur_start = Some(pending_attr_start.take().unwrap_or(i));
                seen_open_brace = false;
            } else if !trimmed.is_empty() {
                pending_attr_start = None;
            }
        }
        if let Some(next) = skip_lexical(bytes, i) {
            if bytes[i] == b'/' && next < n && bytes[next] == b'\n' {
                at_line_start = true;
            }
            i = next;
            continue;
        }
        let b = bytes[i];
        if b == b'{' {
            depth += 1;
            seen_open_brace = true;
        } else if b == b'}' && depth > 0 {
            depth -= 1;
            if depth == 0
                && seen_open_brace
                && let Some(start) = cur_start.take()
            {
                let end = i + 1;
                let text = &src[start..end];
                chunks.push(RustItemChunk {
                    symbol_path: extract_item_symbol(text, module_prefix),
                    byte_start: u32::try_from(start).unwrap_or(u32::MAX),
                    byte_end: u32::try_from(end).unwrap_or(u32::MAX),
                    content_sha256: sha256_digest(text.as_bytes()),
                    text: text.to_owned(),
                });
                seen_open_brace = false;
            }
        } else if b == b';'
            && depth == 0
            && !seen_open_brace
            && let Some(start) = cur_start.take()
        {
            let end = i + 1;
            let text = &src[start..end];
            chunks.push(RustItemChunk {
                symbol_path: extract_item_symbol(text, module_prefix),
                byte_start: u32::try_from(start).unwrap_or(u32::MAX),
                byte_end: u32::try_from(end).unwrap_or(u32::MAX),
                content_sha256: sha256_digest(text.as_bytes()),
                text: text.to_owned(),
            });
        }
        at_line_start = b == b'\n';
        i += 1;
    }

    if let Some(start) = cur_start
        && start < n
    {
        let text = &src[start..n];
        chunks.push(RustItemChunk {
            symbol_path: extract_item_symbol(text, module_prefix),
            byte_start: u32::try_from(start).unwrap_or(u32::MAX),
            byte_end: u32::try_from(n).unwrap_or(u32::MAX),
            content_sha256: sha256_digest(text.as_bytes()),
            text: text.to_owned(),
        });
    }
    if chunks.is_empty() && !src.trim().is_empty() {
        chunks.push(RustItemChunk {
            symbol_path: String::from(module_prefix),
            byte_start: 0,
            byte_end: u32::try_from(n).unwrap_or(u32::MAX),
            content_sha256: sha256_digest(src.as_bytes()),
            text: src.to_owned(),
        });
    }
    chunks
}

/// Code-aware tokenizer preserving `snake_case`, `::`, and alphanumeric identifiers (`O(|text|)`).
#[must_use]
pub fn tokenize_code(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == ':' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if cur.len() >= 2 {
                out.push(core::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 {
        out.push(cur);
    }
    out
}
