#![forbid(unsafe_code)]

//! Confined Sovereign Agent Shell (`shell_exec`), persistent working-directory and
//! allowlisted environment state, and cryptographic [`ExecutionReceipt`] emission
//! wired into `EpistemicBlackboard` (`W16-H2`).
//!
//! Time complexity: `O(B_out + |cmd|)` per shell execution.
//! Space complexity: `O(B_out + E_env)` bounded by `256 KiB` pipe caps and `32` env entries.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use hexcore_arena::SessionSpillStore;
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedShellSpec, OsSandboxPort, RuntimeGatedProof, SandboxConfinedProof,
    attest_sandbox_confined,
};
use hexcore_workspace::exec::{self, MAX_INLINE_SUMMARY_BYTES};
use hexcore_workspace::sha256;

use crate::agent_home::is_forbidden_operator_path;
use crate::workspace_tools::{
    ArenaSpillBridge, hex_encode, is_safe_rel_path, json_error, resolve_repo_entry,
};

/// Cryptographic execution receipt emitted by `shell_exec` and `cargo_verify` (`W16-H2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub cmd: String,
    pub exit_code: i32,
    pub stdout_sha256: String,
    pub duration_ms: u64,
    pub trace_id: u64,
    pub confined: bool,
    pub writable: bool,
    pub cwd_rel: String,
}

impl ExecutionReceipt {
    /// Formats a `WarrantedFact` summary string for `EpistemicBlackboard` (`O(|cmd|)`).
    #[must_use]
    pub fn warranted_fact_object(&self) -> String {
        format!(
            "cmd={} exit_code={} stdout_sha256={} duration_ms={} trace_id={} confined={}",
            self.cmd,
            self.exit_code,
            self.stdout_sha256,
            self.duration_ms,
            self.trace_id,
            self.confined
        )
    }
}

/// Persistent confined shell state maintained across turns inside [`super::session::PersistentSession`].
#[derive(Debug, Clone)]
pub struct PersistentShellState {
    pub cwd_rel: String,
    pub env: BTreeMap<String, String>,
    pub next_trace_id: u64,
    pub forge_tools: Vec<String>,
}

impl Default for PersistentShellState {
    fn default() -> Self {
        Self {
            cwd_rel: String::new(),
            env: BTreeMap::new(),
            next_trace_id: 1,
            forge_tools: Vec::new(),
        }
    }
}

impl PersistentShellState {
    fn alloc_trace_id(&mut self) -> u64 {
        let id = self.next_trace_id;
        self.next_trace_id = self.next_trace_id.saturating_add(1);
        id
    }
}

/// Applies safe `cd <rel>` and `export K=V` prefix clauses into `shell_state` (`O(|cmd|)`).
fn update_persistent_shell_prefix(cmd: &str, root: &Path, state: &mut PersistentShellState) {
    for seg in cmd.split("&&") {
        let trimmed = seg.trim();
        if let Some(target) = trimmed.strip_prefix("cd ") {
            let t = target.trim().trim_matches(|c| c == '"' || c == '\'');
            if t == "." || t == "~" || t == "/workspace" {
                state.cwd_rel.clear();
            } else if is_safe_rel_path(t) && root.join(t).is_dir() {
                state.cwd_rel = t.trim_start_matches("./").to_owned();
            }
        } else if let Some(assign) = trimmed.strip_prefix("export ")
            && let Some((k, v)) = assign.split_once('=')
        {
            let key = k.trim();
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
            if !key.is_empty() && state.env.len() < 32 {
                state.env.insert(key.to_owned(), val.to_owned());
            }
        }
    }
}

/// Executes a confined command through `OsSandboxPort::spawn_confined_shell` and records
/// a cryptographic [`ExecutionReceipt`] (`O(B_out)`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_shell_exec<S: OsSandboxPort>(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    masked: &[String],
    spill: &mut SessionSpillStore,
    sandbox: &mut S,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
    allow_write_or_session: bool,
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
    let Some(cmd_raw) = parsed
        .field("cmd")
        .or_else(|| parsed.field("program"))
        .and_then(Json::as_str)
    else {
        return (json_error("missing `cmd`"), false, true);
    };
    if cmd_raw.trim().is_empty() {
        return (json_error("`cmd` must be non-empty"), false, true);
    }
    if is_forbidden_operator_path(Path::new(cmd_raw))
        || cmd_raw.contains("/home/kmosoti/.ssh")
        || cmd_raw.contains("credentials.env")
    {
        return (
            json_error("forbidden access to operator credentials or .ssh"),
            false,
            false,
        );
    }
    let writable = allow_write_or_session
        && parsed
            .field("writable")
            .and_then(Json::as_bool)
            .unwrap_or(false);
    update_persistent_shell_prefix(cmd_raw, root, shell_state);
    let att = match sandbox.verify_confinement() {
        Ok(a) => a,
        Err(e) => {
            return (
                json_error(&format!("sandbox verify failed: {e:?}")),
                false,
                false,
            );
        }
    };
    let Ok(confined) = attest_sandbox_confined(&att) else {
        return (json_error("sandbox attestation failed"), false, false);
    };
    let spec = ConfinedShellSpec {
        command: ConfinedCommand {
            program: String::from("/bin/sh"),
            args: vec![String::from("-c"), cmd_raw.to_owned()],
            workspace_root: root.to_string_lossy().into_owned(),
            is_mcp_server: false,
            masked_rel_paths: masked.to_vec(),
        },
        cwd_rel: shell_state.cwd_rel.clone(),
        writable_workspace: writable,
        env_overrides: shell_state
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        max_memory_bytes: 1024 * 1024 * 1024,
        max_cpu_secs: 30,
        extra_ro_binds: Vec::new(),
    };
    run_and_emit_receipt(
        alias,
        cmd_raw,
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

/// Runs `spec` via `OsSandboxPort::spawn_confined_shell`, hashes stdout into an
/// [`ExecutionReceipt`], and spills overflow output (`O(B_out)`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_and_emit_receipt<S: OsSandboxPort>(
    alias: &str,
    cmd_str: &str,
    spec: ConfinedShellSpec,
    spill: &mut SessionSpillStore,
    sandbox: &mut S,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
    confined: &SandboxConfinedProof,
    shell_state: &mut PersistentShellState,
    receipts: &mut Vec<ExecutionReceipt>,
) -> (String, bool, bool) {
    let writable = spec.writable_workspace;
    let cwd_rel = spec.cwd_rel.clone();
    let t0 = Instant::now();
    let out = match sandbox.spawn_confined_shell(spec, lease_proof, gate_proof, confined) {
        Ok(o) => o,
        Err(e) => return (json_error(&format!("{e:?}")), false, false),
    };
    let duration_ms = t0.elapsed().as_millis().max(1) as u64;
    let combined = if out.stderr_preview.is_empty() {
        out.stdout_preview.clone()
    } else if out.stdout_preview.is_empty() {
        format!("[stderr]\n{}", out.stderr_preview)
    } else {
        format!("{}\n[stderr]\n{}", out.stdout_preview, out.stderr_preview)
    };
    let stdout_sha256 = hex_encode(&sha256(out.stdout_preview.as_bytes()));
    let trace_id = shell_state.alloc_trace_id();
    receipts.push(ExecutionReceipt {
        cmd: cmd_str.to_owned(),
        exit_code: out.exit_code,
        stdout_sha256: stdout_sha256.clone(),
        duration_ms,
        trace_id,
        confined: true,
        writable,
        cwd_rel: cwd_rel.clone(),
    });

    let mut bridge = ArenaSpillBridge(spill);
    let (spilled_handle, summary) = if combined.len() > MAX_INLINE_SUMMARY_BYTES {
        match hexcore_workspace::SpillStore::put_bytes(&mut bridge, combined.as_bytes()) {
            Ok(h) => (
                Some(h.0),
                exec::build_head_tail_summary(&combined, h, MAX_INLINE_SUMMARY_BYTES),
            ),
            Err(_) => (None, combined.chars().take(1500).collect()),
        }
    } else {
        (None, combined)
    };

    let mut json = String::from("{\"ok\":");
    json.push_str(if out.exit_code == 0 { "true" } else { "false" });
    json.push_str(",\"repo\":");
    push_json_escaped(&mut json, alias);
    json.push_str(",\"execution_receipt\":{\"cmd\":");
    push_json_escaped(&mut json, cmd_str);
    json.push_str(&format!(
        ",\"exit_code\":{},\"stdout_sha256\":\"{}\",\"duration_ms\":{},\"trace_id\":{},\"confined\":true,\"writable\":{},\"cwd_rel\":",
        out.exit_code, stdout_sha256, duration_ms, trace_id, writable
    ));
    push_json_escaped(&mut json, &cwd_rel);
    json.push('}');
    if let Some(h) = spilled_handle {
        json.push_str(&format!(",\"handle\":{h}"));
    }
    json.push_str(",\"output\":");
    push_json_escaped(&mut json, &summary);
    json.push('}');
    (json, out.exit_code == 0, false)
}
