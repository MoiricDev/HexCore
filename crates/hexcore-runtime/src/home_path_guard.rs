#![forbid(unsafe_code)]

//! Normalized operator-home and secret-path confinement guards (`O(|path|)`).
//!
//! Collapses lexical `.` / `..` segments and resolves deepest existing canonical
//! ancestors before checking `/`, system mounts, personal `/home/kmosoti`, `$HOME`,
//! and `.ssh` / `.gnupg` / `.cargo` / `.aws` / `.kube` / `.config` secret fragments.
//!
//! Time complexity: `O(|path|)` lexical + ancestor canonicalization.
//! Space complexity: `O(|path|)` normalized `PathBuf`.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::agent_home::CANONICAL_AGENT_HOME;

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push(Component::ParentDir.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(if path.is_absolute() { "/" } else { "." })
    } else {
        out
    }
}

fn resolve_normalized_target(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let expanded = if raw == "~" || raw.starts_with("~/") {
        let rest = raw.strip_prefix("~/").unwrap_or("");
        env::var("HOME")
            .map(|h| {
                if rest.is_empty() {
                    PathBuf::from(h)
                } else {
                    PathBuf::from(h).join(rest)
                }
            })
            .unwrap_or_else(|_| path.to_path_buf())
    } else if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let lexical = normalize_lexical(&expanded);
    let mut tail = Vec::new();
    let mut cur = lexical.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        let Some(p) = cur.parent() else { break };
        cur = p;
    }
    if let Ok(mut base) = fs::canonicalize(cur) {
        tail.into_iter().rev().for_each(|s| base.push(s));
        normalize_lexical(&base)
    } else {
        lexical
    }
}

fn contains_forbidden_fragment(lower: &str) -> bool {
    [
        "/.ssh",
        "/.gnupg",
        "/.aws",
        "/.kube",
        "/.cargo",
        "/.config",
        "keyrings",
        "credentials.env",
        "credentials.toml",
        "/etc/shadow",
        "169.254.169.254",
    ]
    .iter()
    .any(|frag| lower.contains(frag))
}

/// Returns `true` when `path` targets the operator's personal home, system roots,
/// or secret paths after lexical/ancestor normalization (`O(|path|)`).
#[must_use]
pub fn is_forbidden_operator_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    if contains_forbidden_fragment(&lower) {
        return true;
    }
    let needs_res = path.is_absolute()
        || raw == "~"
        || raw.starts_with("~/")
        || path.components().any(|c| matches!(c, Component::ParentDir));
    if !needs_res {
        return lower == "/home/kmosoti" || lower.starts_with("/home/kmosoti/");
    }
    let norm = resolve_normalized_target(path);
    if contains_forbidden_fragment(&norm.to_string_lossy().to_ascii_lowercase())
        || norm == Path::new("/")
        || norm == Path::new("/home")
    {
        return true;
    }
    const SYS: &[&str] = &[
        "/etc", "/usr", "/var", "/root", "/proc", "/sys", "/dev", "/boot", "/bin", "/sbin", "/lib",
        "/lib64", "/opt", "/run",
    ];
    if SYS
        .iter()
        .any(|s| norm == Path::new(s) || norm.starts_with(s))
    {
        return true;
    }
    let xdg_ok = [
        env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|x| resolve_normalized_target(&PathBuf::from(x.trim()).join("hexagent"))),
        env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|h| {
                resolve_normalized_target(&PathBuf::from(h.trim()).join(".local/share/hexagent"))
            }),
    ];
    if xdg_ok
        .into_iter()
        .flatten()
        .any(|h| norm == h || norm.starts_with(&h))
    {
        return false;
    }
    if norm == Path::new("/home/kmosoti") || norm.starts_with("/home/kmosoti") {
        return true;
    }
    env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|h| resolve_normalized_target(Path::new(h.trim())))
        .is_some_and(|h| {
            h != Path::new(CANONICAL_AGENT_HOME) && (norm == h || norm.starts_with(&h))
        })
}
