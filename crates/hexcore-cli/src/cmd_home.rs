#![forbid(unsafe_code)]

//! Confined `hexcore home` management and workspace file inventory bridge (`W16-H2`).
//!
//! Time complexity: `O(1)` for bootstrap/status; `O(N_files)` bounded (`<= cap`) via `index_confined_files`.
//! Space complexity: `O(N_files)` bounded relative paths.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hexcore_runtime::agent_home::{
    CANONICAL_AGENT_HOME, collect_confined_files as runtime_collect_confined_files,
    is_forbidden_operator_path, render_declarative_bootstrap_spec, resolve_or_bootstrap_agent_home,
};

use crate::cli::HomeCommand;

/// Executes `hexcore home <init | status | bootstrap-spec>` (`O(1)`).
pub fn dispatch_home(cmd: HomeCommand) -> Result<(), String> {
    match cmd {
        HomeCommand::Init { dir } => {
            let override_dir = dir.as_deref().map(PathBuf::from);
            let home = resolve_or_bootstrap_agent_home(override_dir.as_deref())?;
            println!(
                "Confined hexagent home ready at {} (canonical={}):",
                home.root.display(),
                home.is_canonical
            );
            for sub in ["workspace", "playbooks", "tools", "vault"] {
                println!("  {sub:10} = {}", home.root.join(sub).display());
            }
            Ok(())
        }
        HomeCommand::Status { dir } => {
            let root = dir
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(CANONICAL_AGENT_HOME));
            if is_forbidden_operator_path(&root) {
                return Err(format!(
                    "refusing forbidden operator path `{}`",
                    root.display()
                ));
            }
            println!("Confined agent home target: {}", root.display());
            for sub in ["workspace", "playbooks", "tools", "vault"] {
                let p = root.join(sub);
                let state = if p.is_dir() { "present" } else { "absent" };
                println!("  {sub:10} = {state} ({})", p.display());
            }
            Ok(())
        }
        HomeCommand::BootstrapSpec { dir } => {
            let target = dir.as_deref().unwrap_or(CANONICAL_AGENT_HOME);
            if is_forbidden_operator_path(Path::new(target)) {
                return Err(format!("refusing forbidden operator path `{target}`"));
            }
            println!("{}", render_declarative_bootstrap_spec(target));
            Ok(())
        }
    }
}

/// Collects up to `cap` confined relative paths across `repos` via `agent_home` (`O(min(N, cap))`).
pub fn collect_confined_files(repos: &BTreeMap<String, PathBuf>, cap: usize) -> Vec<String> {
    runtime_collect_confined_files(repos, cap)
}
