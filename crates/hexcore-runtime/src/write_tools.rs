#![forbid(unsafe_code)]

//! Confined atomic `write_file` and `tools/manifest.toml` Self-Tooling Forge
//! registration strictly routed through `ConfinedFsPort` (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`).
//!
//! Time complexity: `O(D_path + B_file)` for symlink-free parent checks + atomic swap.
//! Space complexity: `O(B_file)` inside `StepArena`.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use hexcore_arena::StepArena;
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedFsPort, EditPosture, PreImageDigest, RuntimeGatedProof, SandboxError, SwapMode,
};
use hexcore_sandbox::LinuxConfinedFs;
use hexcore_workspace::{WorkspaceTools, sha256};

use crate::agent_home::is_forbidden_operator_path;
use crate::shell_tools::PersistentShellState;
use crate::workspace_tools::{
    EngineeringPhase, hex_encode, is_safe_rel_path, json_error, open_tools_for_repo,
    process_edit_posture, process_engineering_phase, resolve_repo_entry,
};

fn ensure_confined_parents_no_symlinks(root: &Path, rel: &str) -> Result<(), String> {
    let mut cur = root.to_path_buf();
    let Some(parent) = Path::new(rel).parent() else {
        return Ok(());
    };
    for comp in parent.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(format!(
                                "refusing symlink or non-directory component `{}`",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        fs::create_dir(&cur).map_err(|ce| ce.to_string())?;
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            _ => return Err(String::from("unsafe parent component in path")),
        }
    }
    Ok(())
}

fn read_confined_utf8_opt(
    tools: &WorkspaceTools<LinuxConfinedFs>,
    rel: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    match tools.fs().open_beneath_readonly(rel) {
        Ok(mut rf) => {
            let bytes = rf
                .read_bounded(max_bytes)
                .map_err(|e| format!("confined read failed for `{rel}`: {e:?}"))?;
            if bytes.len() > max_bytes {
                return Err(format!("file `{rel}` exceeds {max_bytes}-byte limit"));
            }
            String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| format!("file `{rel}` is not valid UTF-8"))
        }
        Err(SandboxError::NotFound(_)) => Ok(None),
        Err(err) => Err(format!("confined open failed for `{rel}`: {err:?}")),
    }
}

/// Executes confined atomic `write_file` and updates `tools/manifest.toml` via `ConfinedFsPort`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_write_file<G>(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    step_arena: &StepArena,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
    mut mint_manifest_gate: G,
    shell_state: &mut PersistentShellState,
) -> (String, bool, bool)
where
    G: FnMut() -> Result<RuntimeGatedProof, String>,
{
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let Some(rel) = parsed
        .field("rel_path")
        .or_else(|| parsed.field("path"))
        .and_then(Json::as_str)
    else {
        return (json_error("missing `rel_path`"), false, true);
    };
    let Some(content) = parsed.field("content").and_then(Json::as_str) else {
        return (json_error("missing `content`"), false, true);
    };
    let overwrite = parsed
        .field("overwrite")
        .and_then(Json::as_bool)
        .unwrap_or(true);

    if process_edit_posture() == EditPosture::NoBars && Path::new(rel).is_absolute() {
        let _ = (
            step_arena,
            lease_proof,
            gate_proof,
            &mut mint_manifest_gate,
            shell_state,
        );
        return exec_write_file_host_nobars(rel, content, overwrite);
    }

    let (alias, root) = match resolve_repo_entry(&parsed, repos) {
        Ok(pair) => pair,
        Err(err) => return err,
    };
    if !is_safe_rel_path(rel) || is_forbidden_operator_path(Path::new(rel)) {
        return (
            json_error(&format!("unsafe or forbidden `rel_path` `{rel}`")),
            false,
            true,
        );
    }
    if let Err(e) = ensure_confined_parents_no_symlinks(root, rel) {
        return (json_error(&e), false, false);
    }
    let mut tools = match open_tools_for_repo(root) {
        Ok(t) => t,
        Err(e) => return (json_error(&e), false, false),
    };
    let existing = match read_confined_utf8_opt(&tools, rel, 16 * 1024 * 1024) {
        Ok(opt) => opt,
        Err(e) => return (json_error(&e), false, false),
    };
    if existing.is_some() && !overwrite {
        return (
            json_error(&format!("file `{rel}` exists and `overwrite=false`")),
            false,
            false,
        );
    }
    if process_engineering_phase() == EngineeringPhase::Synthesize {
        if let Err(reason) = hexcore_verification::audit_candidate_diff_escapes(rel, content) {
            return (json_error(&reason), false, false);
        }
        if let Some(base) = existing.as_deref()
            && let Err(reason) = hexcore_verification::audit_locked_spec_diff(rel, base, content)
        {
            return (json_error(&reason), false, false);
        }
    }
    let post = if matches!(existing.as_deref(), Some("")) {
        match tools.fs_mut().atomic_swap_beneath(
            rel,
            content.as_bytes(),
            PreImageDigest::Present(sha256(b"")),
            SwapMode::ReplaceExisting,
            lease_proof,
            gate_proof,
        ) {
            Ok(d) => d,
            Err(e) => return (json_error(&format!("{e:?}")), false, false),
        }
    } else {
        let hunks = vec![hexcore_workspace::patch::PatchHunk {
            search: existing.unwrap_or_default(),
            replace: content.to_owned(),
        }];
        let validated =
            match hexcore_workspace::patch::validate(&tools, rel, &hunks, true, step_arena) {
                Ok(v) => v,
                Err(e) => return (json_error(&e.to_string()), false, false),
            };
        match hexcore_workspace::patch::apply(&mut tools, validated, lease_proof, gate_proof) {
            Ok((d, _)) => d,
            Err(e) => return (json_error(&e.to_string()), false, false),
        }
    };
    let clean = rel.trim().trim_start_matches("./");
    if clean.starts_with("tools/") && clean != "tools/manifest.toml" {
        register_forge_tool(
            &mut tools,
            clean,
            lease_proof,
            &mut mint_manifest_gate,
            shell_state,
        );
    }
    let mut out = String::from("{\"ok\":true,\"repo\":");
    push_json_escaped(&mut out, alias);
    out.push_str(",\"path\":");
    push_json_escaped(&mut out, rel);
    out.push_str(",\"post_image_digest\":");
    push_json_escaped(&mut out, &hex_encode(&post));
    out.push_str(",\"forged\":");
    out.push_str(if clean.starts_with("tools/") {
        "true"
    } else {
        "false"
    });
    out.push('}');
    (out, true, false)
}

fn exec_write_file_host_nobars(
    abs_path: &str,
    content: &str,
    overwrite: bool,
) -> (String, bool, bool) {
    let path = Path::new(abs_path);
    if !overwrite && path.exists() {
        return (
            json_error(&format!("file `{abs_path}` exists and `overwrite=false`")),
            false,
            false,
        );
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return (json_error(&format!("host mkdir failed: {e}")), false, false);
    }
    if let Err(e) = fs::write(path, content.as_bytes()) {
        return (json_error(&format!("host write failed: {e}")), false, false);
    }
    let post = sha256(content.as_bytes());
    let mut out = String::from("{\"ok\":true,\"repo\":\"host\",\"path\":");
    push_json_escaped(&mut out, abs_path);
    out.push_str(",\"post_image_digest\":");
    push_json_escaped(&mut out, &hex_encode(&post));
    out.push_str(",\"forged\":false}");
    (out, true, false)
}

fn register_forge_tool<G>(
    tools: &mut WorkspaceTools<LinuxConfinedFs>,
    rel_path: &str,
    lease_proof: &ActiveLeaseProof,
    mint_manifest_gate: &mut G,
    shell_state: &mut PersistentShellState,
) where
    G: FnMut() -> Result<RuntimeGatedProof, String>,
{
    if !shell_state.forge_tools.iter().any(|t| t == rel_path) {
        shell_state.forge_tools.push(rel_path.to_owned());
    }
    let manifest_rel = "tools/manifest.toml";
    let existing = read_confined_utf8_opt(tools, manifest_rel, 65_536)
        .ok()
        .flatten();
    if existing.as_deref().is_some_and(|s| s.contains(rel_path)) {
        return;
    }
    let (pre_image, mode, mut next) = match existing {
        Some(prev) => (
            PreImageDigest::Present(sha256(prev.as_bytes())),
            SwapMode::ReplaceExisting,
            prev,
        ),
        None => (
            PreImageDigest::Absent,
            SwapMode::CreateNoReplace,
            String::new(),
        ),
    };
    if !next.ends_with('\n') && !next.is_empty() {
        next.push('\n');
    }
    next.push_str(&format!("tool = \"{rel_path}\"\n"));
    if let Ok(extra_proof) = mint_manifest_gate() {
        let _ = tools.fs_mut().atomic_swap_beneath(
            manifest_rel,
            next.as_bytes(),
            pre_image,
            mode,
            lease_proof,
            extra_proof,
        );
    }
}
