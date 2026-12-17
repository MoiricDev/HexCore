#![forbid(unsafe_code)]

//! Confined VCS diff (`diff_status`) and `cargo_verify` verification dispatchers
//! (`W16-H2`).
//!
//! Time complexity: `O(B_out)` bounded by sandbox pipe output caps.
//! Space complexity: `O(B_out)` bounded by `SessionSpillStore` inline summary threshold.

use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;

use hexcore_arena::SessionSpillStore;
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedShellSpec, OsSandboxPort, RuntimeGatedProof, attest_sandbox_confined,
};

use crate::fs_tools::exec_list_dir;
use crate::shell_tools::{ExecutionReceipt, PersistentShellState, run_and_emit_receipt};
use crate::workspace_tools::{json_error, resolve_repo_entry};

/// Executes confined VCS status (`jj --no-pager status` / `git status --short`) or
/// directory fallback (`O(B_out)`).
pub(crate) fn exec_diff_status<S: OsSandboxPort>(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    masked: &[String],
    sandbox: &mut S,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let (alias, root) = match resolve_repo_entry(&parsed, repos) {
        Ok(pair) => pair,
        Err(err) => return err,
    };
    let att = match sandbox.verify_confinement() {
        Ok(a) => a,
        Err(e) => return (json_error(&format!("sandbox error: {e:?}")), false, false),
    };
    let Ok(confined) = attest_sandbox_confined(&att) else {
        return (json_error("sandbox attestation failed"), false, false);
    };
    let (program, args) = if root.join(".jj").is_dir() {
        (
            "jj",
            vec![String::from("--no-pager"), String::from("status")],
        )
    } else if root.join(".git").is_dir() {
        ("git", vec![String::from("status"), String::from("--short")])
    } else {
        return exec_list_dir("{\"rel_path\":\".\"}", repos);
    };
    let spec = ConfinedShellSpec {
        command: ConfinedCommand {
            program: program.to_owned(),
            args,
            workspace_root: root.to_string_lossy().into_owned(),
            is_mcp_server: false,
            masked_rel_paths: masked.to_vec(),
        },
        writable_workspace: false,
        max_cpu_secs: 15,
        max_memory_bytes: 512 * 1024 * 1024,
        ..ConfinedShellSpec::default()
    };
    match sandbox.spawn_confined_shell(spec, lease_proof, gate_proof, &confined) {
        Ok(res) => {
            let mut out = String::from("{\"ok\":true,\"repo\":");
            push_json_escaped(&mut out, alias);
            out.push_str(",\"exit_code\":");
            out.push_str(&res.exit_code.to_string());
            out.push_str(",\"status\":");
            push_json_escaped(&mut out, res.stdout_preview.trim());
            out.push('}');
            (out, res.exit_code == 0, false)
        }
        Err(e) => (json_error(&format!("{e:?}")), false, false),
    }
}

/// Runs confined `cargo check|test|clippy|fmt --locked --offline` and records an
/// [`ExecutionReceipt`] (`O(B_out)`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_cargo_verify<S: OsSandboxPort>(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    masked: &[String],
    spill: &mut SessionSpillStore,
    sandbox: &mut S,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
    shell_state: &mut PersistentShellState,
    receipts: &mut Vec<ExecutionReceipt>,
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let (alias, root) = match resolve_repo_entry(&parsed, repos) {
        Ok(pair) => pair,
        Err(err) => return err,
    };
    let mode = parsed
        .field("mode")
        .and_then(Json::as_str)
        .unwrap_or("check");
    let pkg = parsed
        .field("package")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.starts_with('-'));
    let mut args = match mode {
        "check" => vec!["check", "--locked", "--offline"],
        "test" => vec!["test", "--locked", "--offline"],
        "clippy" => vec!["clippy", "--all-targets", "--locked", "--offline"],
        "fmt" => {
            if pkg.is_some() {
                vec!["fmt", "--check"]
            } else {
                vec!["fmt", "--all", "--check"]
            }
        }
        other => {
            return (
                json_error(&format!("unsupported cargo_verify mode `{other}`")),
                false,
                true,
            );
        }
    }
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    if let Some(pkg) = pkg {
        if mode == "fmt" {
            args.insert(1, String::from("-p"));
            args.insert(2, pkg.to_owned());
        } else {
            args.push(String::from("-p"));
            args.push(pkg.to_owned());
        }
    }
    if mode == "clippy" {
        args.push(String::from("--"));
        args.push(String::from("-D"));
        args.push(String::from("warnings"));
    }
    let att = match sandbox.verify_confinement() {
        Ok(a) => a,
        Err(e) => return (json_error(&format!("sandbox error: {e:?}")), false, false),
    };
    let Ok(confined) = attest_sandbox_confined(&att) else {
        return (json_error("sandbox attestation failed"), false, false);
    };
    let mut ro_binds = Vec::new();
    let mut env_overrides = vec![
        (
            String::from("CARGO_TARGET_DIR"),
            String::from("/tmp/cargo-target"),
        ),
        (String::from("CARGO_BUILD_RUSTC_WRAPPER"), String::new()),
        (String::from("RUSTC_WRAPPER"), String::new()),
        (
            String::from("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"),
            String::new(),
        ),
        (String::from("RUSTC_WORKSPACE_WRAPPER"), String::new()),
    ];
    if let Ok(home) = env::var("HOME") {
        let cargo_dir = PathBuf::from(&home).join(".cargo");
        let rustup_dir = PathBuf::from(&home).join(".rustup");
        if cargo_dir.is_dir() {
            for sub in ["bin", "registry", "git"] {
                let src = cargo_dir.join(sub);
                if src.exists() {
                    ro_binds.push((
                        src.to_string_lossy().into_owned(),
                        format!("/opt/cargo/{sub}"),
                    ));
                }
            }
            env_overrides.push((String::from("CARGO_HOME"), String::from("/opt/cargo")));
        }
        if rustup_dir.is_dir() {
            ro_binds.push((
                rustup_dir.to_string_lossy().into_owned(),
                String::from("/opt/rustup"),
            ));
            env_overrides.push((String::from("RUSTUP_HOME"), String::from("/opt/rustup")));
        }
    }
    let cmd_str = format!("cargo {}", args.join(" "));
    let spec = ConfinedShellSpec {
        command: ConfinedCommand {
            program: String::from("cargo"),
            args,
            workspace_root: root.to_string_lossy().into_owned(),
            is_mcp_server: false,
            masked_rel_paths: masked.to_vec(),
        },
        cwd_rel: String::new(),
        writable_workspace: false,
        env_overrides,
        max_memory_bytes: 8 * 1024 * 1024 * 1024,
        max_cpu_secs: 120,
        extra_ro_binds: ro_binds,
    };
    run_and_emit_receipt(
        alias,
        &cmd_str,
        spec,
        spill,
        sandbox,
        lease_proof,
        gate_proof,
        &confined,
        shell_state,
        receipts,
    )
}
