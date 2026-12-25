#![forbid(unsafe_code)]

//! Canonical `W16-H2` read-only filesystem/editor dispatchers (`list_dir`,
//! `find_files`, `read_file`, `grep_search`, `ast_outline`, `edit_file`, and
//! delegation to `write_tools::exec_write_file`).
//!
//! Time complexity: `O(F)` for `list_dir` and `O(B_file + B_hunks)` for `edit_file`/`write_file`.
//! Space complexity: `O(F)` bounded by `256` entries for directory listing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use hexcore_arena::StepArena;
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{ConfinedFsPort, EditPosture, RuntimeGatedProof};

use crate::agent_home::is_forbidden_operator_path;
use crate::shell_tools::PersistentShellState;
use crate::workspace_tools::{
    exec_patch_apply, exec_read_outline, exec_read_slice, exec_read_symbol, exec_search_files,
    exec_search_literals, exec_search_regex, is_safe_rel_path, json_error, open_tools_for_repo,
    process_edit_posture, resolve_repo_entry,
};
use crate::write_tools::exec_write_file;

/// Dispatches canonical filesystem/editor `W16-H2` tools (`O(1)` lookup + tool cost).
#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_fs_tool<G>(
    name: &str,
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    default_search_roots: &[String],
    step_arena: &StepArena,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
    mint_manifest_gate: G,
    verified_read_paths: &mut BTreeSet<String>,
    usable_input_tokens: u64,
    shell_state: &mut PersistentShellState,
) -> Option<(String, bool, bool)>
where
    G: FnMut() -> Result<RuntimeGatedProof, String>,
{
    match name {
        "list_dir" => Some(exec_list_dir(args_json, repos)),
        "find_files" => Some(exec_find_files_alias(
            args_json,
            repos,
            default_search_roots,
        )),
        "read_file" => Some(exec_read_slice(
            args_json,
            repos,
            verified_read_paths,
            usable_input_tokens,
        )),
        "grep_search" => Some(exec_grep_search(args_json, repos, default_search_roots)),
        "ast_outline" => Some(exec_ast_outline(args_json, repos, verified_read_paths)),
        "edit_file" => Some(exec_patch_apply(
            args_json,
            repos,
            step_arena,
            lease_proof,
            gate_proof,
        )),
        "write_file" => Some(exec_write_file(
            args_json,
            repos,
            step_arena,
            lease_proof,
            gate_proof,
            mint_manifest_gate,
            shell_state,
        )),
        _ => None,
    }
}

/// Lists confined entries in a directory (`O(E_dir)` capped at `256`).
pub(crate) fn exec_list_dir(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let rel = parsed
        .field("rel_path")
        .or_else(|| parsed.field("path"))
        .and_then(Json::as_str)
        .unwrap_or(".");
    if process_edit_posture() == EditPosture::NoBars && Path::new(rel).is_absolute() {
        return exec_list_dir_host_nobars(rel);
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
    let tools = match open_tools_for_repo(root) {
        Ok(t) => t,
        Err(e) => return (json_error(&e), false, false),
    };
    match tools.fs().open_dir_beneath(rel) {
        Ok(entries) => {
            let mut out = String::from("{\"ok\":true,\"repo\":");
            push_json_escaped(&mut out, alias);
            out.push_str(",\"rel_path\":");
            push_json_escaped(&mut out, rel);
            out.push_str(",\"entries\":[");
            for (idx, e) in entries.iter().take(256).enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"name\":");
                push_json_escaped(&mut out, &e.name);
                out.push_str(",\"kind\":\"");
                out.push_str(match e.kind {
                    hexcore_ports::containment::ConfinedEntryKind::Directory => "dir",
                    hexcore_ports::containment::ConfinedEntryKind::File => "file",
                    hexcore_ports::containment::ConfinedEntryKind::Symlink => "symlink",
                    hexcore_ports::containment::ConfinedEntryKind::Other => "other",
                });
                out.push_str("\"}");
            }
            out.push_str("]}");
            (out, true, false)
        }
        Err(err) => (json_error(&format!("{err:?}")), false, false),
    }
}

fn exec_list_dir_host_nobars(abs_path: &str) -> (String, bool, bool) {
    let rd = match fs::read_dir(abs_path) {
        Ok(r) => r,
        Err(e) => {
            return (
                json_error(&format!("host read_dir failed: {e}")),
                false,
                false,
            );
        }
    };
    let mut entries: Vec<(String, &'static str)> = Vec::new();
    for item in rd.take(256).flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let kind = match item.file_type() {
            Ok(ft) if ft.is_dir() => "dir",
            Ok(ft) if ft.is_file() => "file",
            Ok(ft) if ft.is_symlink() => "symlink",
            _ => "other",
        };
        entries.push((name, kind));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::from("{\"ok\":true,\"repo\":\"host\",\"rel_path\":");
    push_json_escaped(&mut out, abs_path);
    out.push_str(",\"entries\":[");
    for (idx, (name, kind)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_escaped(&mut out, name);
        out.push_str(",\"kind\":\"");
        out.push_str(kind);
        out.push_str("\"}");
    }
    out.push_str("]}");
    (out, true, false)
}

fn exec_find_files_alias(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    default_roots: &[String],
) -> (String, bool, bool) {
    if let Ok(parsed) = Json::parse(args_json)
        && parsed.field("glob").is_none()
    {
        let pat = parsed
            .field("pattern")
            .and_then(Json::as_str)
            .unwrap_or("*");
        let mut norm = String::from("{\"glob\":");
        push_json_escaped(&mut norm, pat);
        if let Some(repo) = parsed.field("repo").and_then(Json::as_str) {
            norm.push_str(",\"repo\":");
            push_json_escaped(&mut norm, repo);
        }
        if let Some(sub) = parsed.field("subpath").and_then(Json::as_str) {
            norm.push_str(",\"subpath\":");
            push_json_escaped(&mut norm, sub);
        }
        if let Some(max_hits) = parsed.field("max_hits").and_then(Json::as_u64_lenient) {
            norm.push_str(&format!(",\"max_hits\":{max_hits}"));
        }
        norm.push('}');
        return exec_search_files(&norm, repos, default_roots);
    }
    exec_search_files(args_json, repos, default_roots)
}

fn exec_grep_search(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    default_roots: &[String],
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    if parsed
        .field("regex")
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        exec_search_regex(args_json, repos, default_roots)
    } else {
        exec_search_literals(args_json, repos, default_roots)
    }
}

fn exec_ast_outline(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    verified_read_paths: &mut BTreeSet<String>,
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    if parsed.field("symbol").and_then(Json::as_str).is_some() {
        exec_read_symbol(args_json, repos, verified_read_paths)
    } else {
        exec_read_outline(args_json, repos)
    }
}
