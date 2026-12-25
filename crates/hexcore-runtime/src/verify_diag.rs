#![forbid(unsafe_code)]

//! Persistent isolated `CARGO_TARGET_DIR` resolution and structured `rustc` JSON
//! diagnostic formatting for `cargo_verify` and `profile_arbiter` witnesses.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use hexcore_arena::{ArenaHandle, SessionSpillStore};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, OsSandboxPort, RuntimeGatedProof, SandboxConfinedProof,
};

use crate::rustc_diag::parse_rustc_json_diagnostics;
use crate::shell_tools::{ExecutionReceipt, PersistentShellState, finalize_shell_receipt};
use crate::verify_tools::build_toolchain_shell_spec;
use crate::workspace_tools::json_error;

/// Borrowed execution context shared by `shell_tools` and `cargo_verify`.
pub(crate) struct ReceiptCtx<'a, S: OsSandboxPort> {
    pub(crate) alias: &'a str,
    pub(crate) cmd_str: &'a str,
    pub(crate) spill: &'a mut SessionSpillStore,
    pub(crate) sandbox: &'a mut S,
    pub(crate) lease_proof: &'a ActiveLeaseProof,
    pub(crate) gate_proof: RuntimeGatedProof,
    pub(crate) confined: &'a SandboxConfinedProof,
    pub(crate) shell_state: &'a mut PersistentShellState,
    pub(crate) receipts: &'a mut Vec<ExecutionReceipt>,
}

pub(crate) fn run_and_emit_receipt_with_raw<S: OsSandboxPort>(
    ctx: ReceiptCtx<'_, S>,
    spec: hexcore_ports::containment::ConfinedShellSpec,
    parse_rustc_diags: bool,
) -> (String, bool, bool) {
    let writable = spec.writable_workspace;
    let cwd_rel = spec.cwd_rel.clone();
    let t0 = std::time::Instant::now();
    let out =
        match ctx
            .sandbox
            .spawn_confined_shell(spec, ctx.lease_proof, ctx.gate_proof, ctx.confined)
        {
            Ok(o) => o,
            Err(e) => return (json_error(&format!("{e:?}")), false, false),
        };
    let duration_ms = t0.elapsed().as_millis().max(1) as u64;
    let (json, ok, denied) = finalize_shell_receipt(
        ctx.alias,
        ctx.cmd_str,
        out.exit_code,
        &out.stdout_preview,
        &out.stderr_preview,
        duration_ms,
        true,
        writable,
        &cwd_rel,
        ctx.spill,
        ctx.shell_state,
        ctx.receipts,
    );
    if parse_rustc_diags {
        return (
            attach_cargo_diagnostics(&json, &out.stdout_preview, &out.stderr_preview, ctx.spill),
            ok,
            denied,
        );
    }
    (json, ok, denied)
}

const MAX_ERROR_DIAGS: usize = 16;
const MAX_WARNING_DIAGS: usize = 8;

/// Sanitizes a repository alias for safe single-segment cache directory naming (`O(|alias|)`).
fn sanitize_cache_alias(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('_');
    if trimmed.is_empty() {
        String::from("default")
    } else {
        trimmed.to_owned()
    }
}

/// Resolves and creates a persistent isolated host `CARGO_TARGET_DIR` for sandboxed
/// `cargo_verify` invocations so dependencies survive across calls without using `/tmp`.
pub(crate) fn resolve_sandbox_cargo_target_dir(repo_alias: &str) -> Option<PathBuf> {
    let seg = sanitize_cache_alias(repo_alias);
    if let Some(explicit) =
        env::var_os("HEXCORE_SANDBOX_CARGO_TARGET_DIR").filter(|v| !v.is_empty())
    {
        let dir = PathBuf::from(explicit).join(&seg);
        if fs::create_dir_all(&dir).is_ok() {
            return Some(dir);
        }
    }
    let data_root = Path::new("/data/cargo-target");
    if data_root.is_dir() {
        let dir = data_root.join("hexcore-sandbox").join(&seg);
        if fs::create_dir_all(&dir).is_ok() {
            return Some(dir);
        }
    }
    let base = env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })?;
    let dir = base.join("hexcore").join("cargo-target").join(&seg);
    if fs::create_dir_all(&dir).is_ok() {
        Some(dir)
    } else {
        None
    }
}

fn json_as_i64(val: &Json) -> Option<i64> {
    match val {
        Json::Int(i) => Some(*i),
        Json::Uint(u) => i64::try_from(*u).ok(),
        _ => None,
    }
}

/// Reads raw stdout from `stdout_preview` or the spilled handle referenced by `result_json`.
fn collect_full_stdout(result_json: &str, preview: &str, spill: &SessionSpillStore) -> String {
    if preview.contains("\"reason\":\"compiler-message\"") {
        return preview.to_owned();
    }
    if let Ok(root) = Json::parse(result_json)
        && let Some(hid) = root.field("handle").and_then(Json::as_u64_lenient)
        && let Some(bytes) = spill.get(ArenaHandle(hid))
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return text.to_owned();
    }
    preview.to_owned()
}

/// Executes confined `cargo_verify` using persistent `/var/cache/cargo-target`,
/// `CARGO_BUILD_JOBS=2`, and structured `rustc` diagnostic parsing on `check`/`clippy`.
pub(crate) fn exec_cargo_verify_confined<S: OsSandboxPort>(
    ctx: ReceiptCtx<'_, S>,
    root: &Path,
    masked: &[String],
    mode: &str,
    args: Vec<String>,
) -> (String, bool, bool) {
    let cache_dir = resolve_sandbox_cargo_target_dir(ctx.alias);
    let target_guest = if cache_dir.is_some() {
        "/var/cache/cargo-target"
    } else {
        "/tmp/cargo-target"
    };
    let mut spec = build_toolchain_shell_spec(
        ConfinedCommand {
            program: String::from("cargo"),
            args,
            workspace_root: root.to_string_lossy().into_owned(),
            is_mcp_server: false,
            masked_rel_paths: masked.to_vec(),
        },
        String::new(),
        false,
        vec![
            (String::from("CARGO_TARGET_DIR"), String::from(target_guest)),
            (String::from("CARGO_BUILD_JOBS"), String::from("2")),
        ],
        8 * 1024 * 1024 * 1024,
        120,
    );
    if let Some(dir) = cache_dir {
        spec.extra_rw_binds.push((
            dir.to_string_lossy().into_owned(),
            String::from("/var/cache/cargo-target"),
        ));
    }
    run_and_emit_receipt_with_raw(ctx, spec, mode == "check" || mode == "clippy")
}

/// Replaces verbose `cargo --message-format=json` artifact stdout lines with a compact
/// structured `diagnostics` array plus `error_count` and `warning_count`.
#[must_use]
pub(crate) fn attach_cargo_diagnostics(
    result_json: &str,
    raw_stdout: &str,
    raw_stderr: &str,
    spill: &SessionSpillStore,
) -> String {
    let full_stdout = collect_full_stdout(result_json, raw_stdout, spill);
    let spans = parse_rustc_json_diagnostics(&full_stdout);
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for span in &spans {
        if span.level == "error" {
            errors.push(span);
        } else if span.level == "warning" {
            warnings.push(span);
        }
    }
    let error_count = errors.len();
    let warning_count = warnings.len();
    let Ok(root) = Json::parse(result_json) else {
        return result_json.to_owned();
    };
    let ok = root.field("ok").and_then(Json::as_bool).unwrap_or(false);
    let mut out = String::with_capacity(512);
    out.push_str(&format!(
        "{{\"ok\":{ok},\"error_count\":{error_count},\"warning_count\":{warning_count},\"diagnostics\":["
    ));
    for (emitted, span) in errors
        .into_iter()
        .take(MAX_ERROR_DIAGS)
        .chain(warnings.into_iter().take(MAX_WARNING_DIAGS))
        .enumerate()
    {
        if emitted > 0 {
            out.push(',');
        }
        let line = span.to_summary_line();
        push_json_escaped(&mut out, &line);
    }
    out.push(']');
    if !raw_stderr.trim().is_empty() {
        out.push_str(",\"stderr\":");
        push_json_escaped(&mut out, raw_stderr.trim());
    }
    if let Some(rcpt) = root.field("execution_receipt") {
        let cmd = rcpt.field("cmd").and_then(Json::as_str).unwrap_or("");
        let exit_code = rcpt.field("exit_code").and_then(json_as_i64).unwrap_or(-1);
        let sha = rcpt
            .field("stdout_sha256")
            .and_then(Json::as_str)
            .unwrap_or("");
        let conf = rcpt
            .field("confined")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        out.push_str(",\"execution_receipt\":{\"cmd\":");
        push_json_escaped(&mut out, cmd);
        out.push_str(&format!(",\"exit_code\":{exit_code},\"stdout_sha256\":"));
        push_json_escaped(&mut out, sha);
        if let Some(dur) = rcpt.field("duration_ms").and_then(Json::as_u64_lenient) {
            out.push_str(&format!(",\"duration_ms\":{dur}"));
        }
        if let Some(tid) = rcpt.field("trace_id").and_then(Json::as_u64_lenient) {
            out.push_str(&format!(",\"trace_id\":{tid}"));
        }
        out.push_str(&format!(",\"confined\":{conf}}}"));
    }
    out.push('}');
    out
}

/// Formats a compact, actionable witness line for `profile_arbiter`'s `## Failed Witnesses` section.
///
/// Prioritizes structured `cargo_verify` `diagnostics`, then `error`/`stderr`, before
/// falling back to truncated raw JSON (`<= 900` bytes).
#[must_use]
pub(crate) fn format_witness_line(tool_name: &str, result_json: &str) -> String {
    if let Ok(root) = Json::parse(result_json) {
        let exit = root
            .field("execution_receipt")
            .and_then(|r| r.field("exit_code"))
            .and_then(json_as_i64);
        let err_count = root.field("error_count").and_then(Json::as_u64_lenient);
        if let Some(diags) = root.field("diagnostics").and_then(Json::as_array)
            && !diags.is_empty()
        {
            let joined: Vec<&str> = diags.iter().filter_map(Json::as_str).take(6).collect();
            let count_tag = err_count.map_or_else(|| String::from("?"), |n| n.to_string());
            let header = match exit {
                Some(code) => format!("- {tool_name} (exit={code}, errors={count_tag}): "),
                None => format!("- {tool_name} (errors={count_tag}): "),
            };
            let body = joined.join("; ");
            let mut full = header;
            full.push_str(&body);
            if full.len() > 900 {
                let mut end = 900;
                while end > 0 && !full.is_char_boundary(end) {
                    end -= 1;
                }
                full.truncate(end);
            }
            full.push('\n');
            return full;
        }
        if let Some(err) = root.field("error").and_then(Json::as_str) {
            return format!("- {tool_name}: {err}\n");
        }
    }
    let mut end = result_json.len().min(600);
    while end > 0 && !result_json.is_char_boundary(end) {
        end -= 1;
    }
    format!("- {tool_name}: {}\n", &result_json[..end])
}
