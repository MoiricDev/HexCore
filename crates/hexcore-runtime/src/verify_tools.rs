#![forbid(unsafe_code)]

//! Confined VCS diff (`diff_status`) and `cargo_verify` verification dispatchers
//! (`W16-H2`).
//!
//! Time complexity: `O(B_out)` bounded by sandbox pipe output caps.
//! Space complexity: `O(B_out)` bounded by `SessionSpillStore` inline summary threshold.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use hexcore_arena::SessionSpillStore;
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedShellSpec, OsSandboxPort, RuntimeGatedProof, attest_sandbox_confined,
};

use crate::fs_tools::exec_list_dir;
use crate::shell_tools::{ExecutionReceipt, PersistentShellState};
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
    let (program, args) = if root.join(".git").is_dir() {
        (
            "git",
            vec![
                String::from("-c"),
                String::from("safe.directory=/workspace"),
                String::from("status"),
                String::from("--short"),
            ],
        )
    } else if root.join(".jj").is_dir() {
        (
            "jj",
            vec![
                String::from("--no-pager"),
                String::from("--ignore-working-copy"),
                String::from("status"),
            ],
        )
    } else {
        return exec_list_dir("{\"rel_path\":\".\"}", repos);
    };
    let spec = build_toolchain_shell_spec(
        ConfinedCommand {
            program: program.to_owned(),
            args,
            workspace_root: root.to_string_lossy().into_owned(),
            is_mcp_server: false,
            masked_rel_paths: masked.to_vec(),
        },
        String::new(),
        false,
        Vec::new(),
        1024 * 1024 * 1024,
        15,
    );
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
    if mode == "check" || mode == "clippy" {
        args.push(String::from("--message-format=json"));
    }
    if mode == "test"
        && let Some(test_name) = parsed
            .field("test")
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.starts_with('-'))
    {
        args.push(test_name.to_owned());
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
    let cmd_str = format!("cargo {}", args.join(" "));
    let ctx = crate::verify_diag::ReceiptCtx {
        alias,
        cmd_str: &cmd_str,
        spill,
        sandbox,
        lease_proof,
        gate_proof,
        confined: &confined,
        shell_state,
        receipts,
    };
    crate::verify_diag::exec_cargo_verify_confined(ctx, root, masked, mode, args)
}

/// Discovers the canonical host Verus toolchain directory portably (`VERUS_HOME` -> `PATH`
/// symlink canonicalization -> `XDG_DATA_HOME`/home fallbacks) (`O(P)`).
#[must_use]
pub(crate) fn discover_verus_toolchain_dir() -> Option<PathBuf> {
    if let Some(vh) = env::var_os("VERUS_HOME").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(vh);
        if dir.join("verus").is_file() {
            return Some(fs::canonicalize(&dir).unwrap_or(dir));
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for entry in env::split_paths(&path_var) {
            let candidate = entry.join("verus");
            if candidate.is_file()
                && let Ok(canon_bin) = fs::canonicalize(&candidate)
                && let Some(parent) = canon_bin.parent()
                && parent.is_dir()
            {
                return Some(parent.to_path_buf());
            }
        }
    }
    if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(xdg).join("verus");
        if dir.join("verus").is_file() {
            return Some(fs::canonicalize(&dir).unwrap_or(dir));
        }
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home_dir = PathBuf::from(home);
        for rel in [".local/opt/verus", ".verus"] {
            let dir = home_dir.join(rel);
            if dir.join("verus").is_file() {
                return Some(fs::canonicalize(&dir).unwrap_or(dir));
            }
        }
    }
    None
}

/// Resolves any Kani `kani-*/toolchain` absolute symlinks pointing inside `$HOME/.rustup/toolchains`
/// so Kani's bundled nightly toolchain resolves cleanly inside `bwrap` without exposing `$HOME` (`O(K)`).
fn collect_kani_toolchain_symlink_binds(kani_dir: &Path, rustup_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(canon_toolchains) = fs::canonicalize(rustup_dir.join("toolchains")) else {
        return out;
    };
    let Ok(entries) = fs::read_dir(kani_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let link = entry.path().join("toolchain");
        if let Ok(target) = fs::read_link(&link)
            && target.is_absolute()
            && let Ok(canon_target) = fs::canonicalize(&target)
            && canon_target.starts_with(&canon_toolchains)
            && canon_target.is_dir()
            && !out.contains(&target)
        {
            out.push(target);
        }
    }
    out
}

/// Shared read-only toolchain sandbox builder used by all confined runtime execution tools
/// (`verify_probe`, `profile_probe`, `cargo_verify`, `diff_status`, `shell_exec`, `exec_command`,
/// `verify_milestone`).
///
/// Mounts host Cargo (`bin`/`registry`/`git`), Rustup, Kani (including its resolved nightly
/// symlink target), and Verus strictly read-only under `/opt/*`, clears host `RUSTC_WRAPPER`
/// overrides, enables `CARGO_NET_OFFLINE=true`, and preserves caller `extra_env` overrides (`O(P)`).
#[must_use]
pub(crate) fn build_toolchain_shell_spec(
    command: ConfinedCommand,
    cwd_rel: String,
    writable_workspace: bool,
    extra_env: Vec<(String, String)>,
    max_memory_bytes: u64,
    max_cpu_secs: u64,
) -> ConfinedShellSpec {
    let mut ro_binds: Vec<(String, String)> = Vec::new();
    let mut env_overrides: Vec<(String, String)> = vec![
        (String::from("CARGO_TERM_COLOR"), String::from("never")),
        (
            String::from("CARGO_TARGET_DIR"),
            String::from("/tmp/hexcore-sandbox-target"),
        ),
        (String::from("CARGO_NET_OFFLINE"), String::from("true")),
        (String::from("CARGO_BUILD_RUSTC_WRAPPER"), String::new()),
        (String::from("RUSTC_WRAPPER"), String::new()),
        (
            String::from("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"),
            String::new(),
        ),
        (String::from("RUSTC_WORKSPACE_WRAPPER"), String::new()),
    ];

    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home_dir = PathBuf::from(home);
        let cargo_dir = home_dir.join(".cargo");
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
        let rustup_dir = home_dir.join(".rustup");
        if rustup_dir.is_dir() {
            ro_binds.push((
                rustup_dir.to_string_lossy().into_owned(),
                String::from("/opt/rustup"),
            ));
            env_overrides.push((String::from("RUSTUP_HOME"), String::from("/opt/rustup")));
        }
        let kani_dir = env::var_os("KANI_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".kani"));
        if kani_dir.is_dir() {
            ro_binds.push((
                kani_dir.to_string_lossy().into_owned(),
                String::from("/opt/kani"),
            ));
            env_overrides.push((String::from("KANI_HOME"), String::from("/opt/kani")));
            for tc_target in collect_kani_toolchain_symlink_binds(&kani_dir, &rustup_dir) {
                let tc_str = tc_target.to_string_lossy().into_owned();
                ro_binds.push((tc_str.clone(), tc_str));
            }
        }
    }

    if let Some(verus_dir) = discover_verus_toolchain_dir() {
        ro_binds.push((
            verus_dir.to_string_lossy().into_owned(),
            String::from("/opt/verus"),
        ));
    }
    env_overrides.push((
        String::from("PATH"),
        String::from("/usr/bin:/bin:/opt/cargo/bin:/opt/verus"),
    ));
    env_overrides.extend(extra_env);

    ConfinedShellSpec {
        command,
        cwd_rel,
        writable_workspace,
        env_overrides,
        max_memory_bytes,
        max_cpu_secs,
        wall_timeout_ms: max_cpu_secs.saturating_mul(1_000),
        extra_ro_binds: ro_binds,
        extra_rw_binds: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::lease::LeaseState;
    use hexcore_kernel::ledger::{WorkItemId, WorkerId};
    use hexcore_ports::containment::{GateDecision, PolicyGate, ResolvedArgs};
    use hexcore_sandbox::LinuxOsSandbox;

    #[test]
    fn diff_status_succeeds_inside_real_bwrap_on_colocated_jj_git_repo() {
        let mut sbx = LinuxOsSandbox::default();
        if sbx.verify_confinement().is_err() {
            return;
        }
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root");
        let mut repos = BTreeMap::new();
        repos.insert(String::from("hexcore"), repo_root);
        let mut lease_state = LeaseState::new(WorkItemId(43));
        let guard = lease_state.claim_lease(WorkerId(1), 0).unwrap();
        let mut gate = PolicyGate::new();
        let GateDecision::Cleared { proof: gate_p, .. } = gate.evaluate(ResolvedArgs {
            tool_name: String::from("diff_status"),
            call_id: String::from("diff-bwrap-1"),
            canonical_json: String::from("{}"),
        }) else {
            panic!("empty gate should clear");
        };

        let (out_json, ok, is_input_err) = exec_diff_status(
            r#"{"repo":"hexcore"}"#,
            &repos,
            &[],
            &mut sbx,
            guard.proof(),
            gate_p,
        );
        assert!(!is_input_err, "unexpected input error: {out_json}");
        assert!(ok, "diff_status inside real bwrap failed: {out_json}");
        assert!(
            out_json.contains("\"exit_code\":0"),
            "expected exit_code 0 from confined diff_status: {out_json}"
        );
    }
}
