#![forbid(unsafe_code)]

//! Confined Agent Home (`/home/hexagent` with unprivileged XDG fallback)
//! resolution, declarative asset bootstrapping, and `@file` inventory (`O(F)`).
//!
//! Guarantees zero access to personal operator files (`/home/kmosoti/.ssh`,
//! GNOME keyrings, or `credentials.env`) when `--repo` is omitted.
//!
//! Time complexity: `O(F)` bounded by `MAX_INDEXED_FILES` (`512`).
//! Space complexity: `O(F)` for indexed relative paths.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub use crate::home_path_guard::is_forbidden_operator_path;

/// Canonical confined agent home path on Linux hosts.
pub const CANONICAL_AGENT_HOME: &str = "/home/hexagent";

const DEFAULT_AGENTS_MD: &str = "\
# Confined Agent Home (`hexagent`)

This workspace is isolated from personal operator files (`/home/kmosoti/.ssh`, keyrings, credentials).
Use `workspace/` for projects, `playbooks/` for workflows, `tools/` for forged utilities, and `vault/` for private custody artifacts.
";

const DEFAULT_PLATONIC_PLAYBOOK: &str = "\
# Platonic Handoff Playbook (`arXiv:2611.41696`)

1. Separate invariant formal constraints, metrics, and `ExecutionReceipt`s from surface phrasing.
2. Check orthogonal residual (`residual_ratio <= tau_warrant`) via `moirai_route`.
3. Abstain (`Indeterminate`) and fall back to full-text evidence handoff whenever out-of-domain.
";

/// Resolved and initialized confined agent home descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHomeInfo {
    pub root: PathBuf,
    pub is_canonical: bool,
    pub created_assets: Vec<String>,
}

/// Resolves and bootstraps the Confined Agent Home (`override_dir` -> `HEXCORE_AGENT_HOME` ->
/// `/home/hexagent` -> `$XDG_DATA_HOME/hexagent` -> `$HOME/.local/share/hexagent` -> `temp_dir/hexagent`).
pub fn resolve_or_bootstrap_agent_home(
    override_dir: Option<&Path>,
) -> Result<AgentHomeInfo, String> {
    if let Some(dir) = override_dir {
        if is_forbidden_operator_path(dir) {
            return Err(format!(
                "refusing forbidden operator path `{}` as agent home",
                dir.display()
            ));
        }
        return bootstrap_agent_home(dir);
    }

    if let Ok(env_dir) = env::var("HEXCORE_AGENT_HOME")
        && !env_dir.trim().is_empty()
    {
        let p = PathBuf::from(env_dir.trim());
        if is_forbidden_operator_path(&p) {
            return Err(format!(
                "refusing forbidden HEXCORE_AGENT_HOME `{}`",
                p.display()
            ));
        }
        return bootstrap_agent_home(&p);
    }

    let canonical = PathBuf::from(CANONICAL_AGENT_HOME);
    if is_dir_writable_or_creatable(&canonical) {
        return bootstrap_agent_home(&canonical);
    }

    let fallback = env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(env::temp_dir)
        .join("hexagent");
    bootstrap_agent_home(&fallback)
}

fn is_dir_writable_or_creatable(dir: &Path) -> bool {
    if dir.is_dir() {
        let probe = dir.join(".hexcore_probe");
        if fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&probe)
            .is_ok()
        {
            let _ = fs::remove_file(&probe);
            return true;
        }
        return false;
    }
    fs::create_dir_all(dir).is_ok()
}

/// Idempotently creates `workspace/`, `playbooks/`, `tools/`, `vault/` and starter assets (`O(1)`).
pub fn bootstrap_agent_home(root: &Path) -> Result<AgentHomeInfo, String> {
    if is_forbidden_operator_path(root) {
        return Err(format!(
            "refusing to bootstrap forbidden path `{}`",
            root.display()
        ));
    }
    fs::create_dir_all(root)
        .map_err(|e| format!("failed to create agent home `{}`: {e}", root.display()))?;
    #[cfg(unix)]
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));

    let mut created = Vec::new();
    for sub in ["workspace", "playbooks", "tools", "vault"] {
        let sub_path = root.join(sub);
        if !sub_path.exists() {
            fs::create_dir_all(&sub_path)
                .map_err(|e| format!("failed to create `{}`: {e}", sub_path.display()))?;
            created.push(format!("{sub}/"));
        }
        #[cfg(unix)]
        if sub == "vault" {
            let _ = fs::set_permissions(&sub_path, fs::Permissions::from_mode(0o700));
        }
    }

    let seed_files: &[(&str, &str)] = &[
        ("AGENTS.md", DEFAULT_AGENTS_MD),
        (
            "workspace/README.md",
            "# HexAgent Workspace\n\nDefault confined scratch and project root.\n",
        ),
        (
            "playbooks/README.md",
            "# HexAgent Playbooks\n\nReusable engineering and Platonic verification playbooks.\n",
        ),
        ("playbooks/platonic_handoff.md", DEFAULT_PLATONIC_PLAYBOOK),
        (
            "tools/README.md",
            "# Self-Tooling Forge\n\nAgent-authored bounded tools registered in `tools/manifest.toml`.\n",
        ),
        ("tools/manifest.toml", "# Forged tools manifest\n"),
        (
            "vault/README.md",
            "# Private Agent Vault\n\nOwner-only (`0700`) execution receipts and checkpoints.\n",
        ),
    ];
    for (rel, content) in seed_files {
        let path = root.join(rel);
        if !path.exists() {
            fs::write(&path, content)
                .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
            created.push((*rel).to_owned());
        }
    }

    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let is_canonical = canon == Path::new(CANONICAL_AGENT_HOME);
    Ok(AgentHomeInfo {
        root: canon,
        is_canonical,
        created_assets: created,
    })
}

/// Collects up to `cap` relative file paths across `repos` for `@file` autocomplete (`O(F)`).
#[must_use]
pub fn collect_confined_files(repos: &BTreeMap<String, PathBuf>, cap: usize) -> Vec<String> {
    let mut files = Vec::new();
    let multi = repos.len() > 1;
    for (alias, root) in repos {
        let mut stack = vec![PathBuf::new()];
        while let Some(rel) = stack.pop() {
            if files.len() >= cap {
                return files;
            }
            let dir = root.join(&rel);
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if matches!(
                    name_str.as_ref(),
                    ".git" | ".jj" | "target" | "node_modules"
                ) {
                    continue;
                }
                let child = if rel.as_os_str().is_empty() {
                    PathBuf::from(&name)
                } else {
                    rel.join(&name)
                };
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(child);
                } else if ft.is_file() {
                    let rel_str = child.to_string_lossy().replace('\\', "/");
                    if multi {
                        files.push(format!("{alias}:{rel_str}"));
                    } else {
                        files.push(rel_str);
                    }
                    if files.len() >= cap {
                        return files;
                    }
                }
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

/// Emits a declarative NixOS + `systemd-tmpfiles` specification for `/home/hexagent` (`O(1)`).
#[must_use]
pub fn render_declarative_bootstrap_spec(home_dir: &str) -> String {
    format!(
        "# Declarative Confined Agent Home Provisioning (NixOS / systemd-tmpfiles)\n\
         # Zero .sh/.py scripts; apply via NixOS configuration or `systemd-tmpfiles --create`.\n\n\
         # systemd-tmpfiles.d/hexagent.conf:\n\
         d {home_dir} 0700 hexagent hexagent -\n\
         d {home_dir}/workspace 0750 hexagent hexagent -\n\
         d {home_dir}/playbooks 0750 hexagent hexagent -\n\
         d {home_dir}/tools 0750 hexagent hexagent -\n\
         d {home_dir}/vault 0700 hexagent hexagent -\n"
    )
}
