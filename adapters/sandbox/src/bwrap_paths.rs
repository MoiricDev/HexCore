//! Cross-distro (FHS + NixOS) `bwrap` and probe binary path resolution.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Default `PATH` injected inside confined `bwrap` children across NixOS and FHS Linux.
pub const SANDBOX_DEFAULT_PATH: &str =
    "/run/current-system/sw/bin:/usr/bin:/bin:/opt/cargo/bin:/opt/verus";

const DEFAULT_BWRAP_CANDIDATES: &[&str] = &[
    "/usr/bin/bwrap",
    "/bin/bwrap",
    "/run/current-system/sw/bin/bwrap",
    "/run/wrappers/bin/bwrap",
];

const DEFAULT_PROBE_TRUE_CANDIDATES: &[&str] = &[
    "/usr/bin/true",
    "/run/current-system/sw/bin/true",
    "/bin/true",
];

/// Resolves the `bwrap` binary across FHS, NixOS system, user profile, and `PATH` directories.
#[must_use]
pub fn resolve_default_bwrap() -> PathBuf {
    let fixed: Vec<&Path> = DEFAULT_BWRAP_CANDIDATES.iter().map(Path::new).collect();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path_env = std::env::var_os("PATH");
    resolve_bwrap_with(&fixed, home.as_deref(), path_env.as_deref())
}

/// Deterministic `bwrap` resolver parameterized by fixed candidates, optional `HOME`, and `PATH`.
#[must_use]
pub fn resolve_bwrap_with(
    fixed_candidates: &[&Path],
    home_dir: Option<&Path>,
    path_env: Option<&OsStr>,
) -> PathBuf {
    if let Some(found) = fixed_candidates.iter().find(|p| p.is_file()) {
        return (*found).to_path_buf();
    }
    if let Some(home) = home_dir {
        for rel in [".nix-profile/bin/bwrap", ".local/bin/bwrap"] {
            let candidate = home.join(rel);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            let candidate = dir.join("bwrap");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("/usr/bin/bwrap")
}

/// Resolves the minimal no-op probe executable for `verify_bwrap_and_kernel`.
#[must_use]
pub(crate) fn resolve_probe_true() -> (PathBuf, &'static [&'static str]) {
    let fixed: Vec<&Path> = DEFAULT_PROBE_TRUE_CANDIDATES
        .iter()
        .map(Path::new)
        .collect();
    resolve_probe_true_with(&fixed)
}

/// Deterministic probe executable resolver parameterized by candidate `true` binary paths.
#[must_use]
pub fn resolve_probe_true_with(candidates: &[&Path]) -> (PathBuf, &'static [&'static str]) {
    if let Some(found) = candidates.iter().find(|p| p.is_file()) {
        return ((*found).to_path_buf(), &[]);
    }
    (PathBuf::from("/bin/sh"), &["-c", "true"])
}
