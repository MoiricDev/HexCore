#![forbid(unsafe_code)]

//! Confined Sovereign Agent Shell (`shell_exec`), persistent working-directory and
//! allowlisted environment state, and cryptographic [`ExecutionReceipt`] emission
//! wired into `EpistemicBlackboard` (`W16-H2`).
//!
//! Time complexity: `O(B_out + |cmd|)` per shell execution.
//! Space complexity: `O(B_out + E_env)` bounded by `256 KiB` pipe caps and `32` env entries.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use hexcore_arena::SessionSpillStore;
use hexcore_kernel::council::Sha256Hasher;
use hexcore_kernel::epistemic::{
    EpistemicError, OracleReceiptDigest, OracleWarrantProof, is_signal_termination,
    mint_oracle_warrant,
};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedShellSpec, EditPosture, OsSandboxPort, RuntimeGatedProof,
    SandboxConfinedProof, attest_sandbox_confined,
};
use hexcore_workspace::exec::{self, MAX_INLINE_SUMMARY_BYTES};
use hexcore_workspace::sha256;

use crate::agent_home::is_forbidden_operator_path;
use crate::verify_tools::build_toolchain_shell_spec;
use crate::workspace_tools::{
    ArenaSpillBridge, hex_encode, is_safe_rel_path, json_error, process_edit_posture,
    redact_host_secrets, resolve_repo_entry,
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

    /// Computes a domain-separated SHA-256 digest over `(cmd, cwd_rel)` (`O(|cmd| + |cwd_rel|)`).
    /// Returns `[0u8; 32]` when `cmd` is empty or whitespace-only so minting fails closed.
    #[must_use]
    pub fn command_spec_digest(&self) -> [u8; 32] {
        if self.cmd.trim().is_empty() {
            return [0u8; 32];
        }
        let mut hasher = Sha256Hasher::new();
        hasher.update(b"hexcore.exec_spec.v1\0");
        hasher.update(self.cmd.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.cwd_rel.as_bytes());
        hasher.finalize()
    }

    /// Strictly decodes `self.stdout_sha256` from 64 hex characters into 32 bytes (`O(1)`).
    /// Returns `None` on malformed hex, wrong length, or an all-zero digest.
    #[must_use]
    pub fn decode_stdout_sha256(&self) -> Option<[u8; 32]> {
        let bytes = self.stdout_sha256.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        let mut non_zero = false;
        for (idx, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[idx * 2])?;
            let lo = hex_nibble(bytes[idx * 2 + 1])?;
            let val = (hi << 4) | lo;
            if val != 0 {
                non_zero = true;
            }
            *slot = val;
        }
        non_zero.then_some(out)
    }

    /// Derives the cryptographic [`OracleReceiptDigest`] binding `stdout_sha256` and
    /// `command_spec_digest`, failing closed on empty commands or malformed/zero hashes (`O(|cmd|)`).
    pub fn oracle_receipt_digest(&self) -> Result<OracleReceiptDigest, EpistemicError> {
        let stdout_sha256 = self
            .decode_stdout_sha256()
            .ok_or(EpistemicError::UnboundReceiptDigest)?;
        let digest = OracleReceiptDigest::new(stdout_sha256, self.command_spec_digest());
        if digest.is_bound() {
            Ok(digest)
        } else {
            Err(EpistemicError::UnboundReceiptDigest)
        }
    }

    /// Mints a digest-bound [`OracleWarrantProof`] from this receipt and a paired negative probe
    /// exit code, rejecting unconfined executions, signal deaths (`>= 128` or `< 0`), vacuous
    /// negative probes, and malformed/unbound digests (`O(|cmd|)`).
    pub fn mint_oracle_warrant(
        &self,
        negative_exit_code: i32,
    ) -> Result<OracleWarrantProof, EpistemicError> {
        if !self.confined {
            return Err(EpistemicError::UnconfinedOracle);
        }
        if is_signal_termination(self.exit_code) {
            return Err(EpistemicError::SignalTerminated(self.exit_code));
        }
        if self.exit_code != 0 {
            return Err(EpistemicError::PositiveCheckFailed(self.exit_code));
        }
        if negative_exit_code == 0 {
            return Err(EpistemicError::VacuousFalsifiabilityCheck);
        }
        if is_signal_termination(negative_exit_code) {
            return Err(EpistemicError::SignalTerminated(negative_exit_code));
        }
        let digest = self.oracle_receipt_digest()?;
        mint_oracle_warrant(self.exit_code, negative_exit_code, self.confined, digest)
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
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

    if process_edit_posture() == EditPosture::NoBars {
        let _ = (
            sandbox,
            lease_proof,
            gate_proof,
            masked,
            allow_write_or_session,
        );
        return exec_shell_exec_host_nobars(&parsed, cmd_raw, repos, spill, shell_state, receipts);
    }

    let (alias, root) = match resolve_repo_entry(&parsed, repos) {
        Ok(pair) => pair,
        Err(err) => return err,
    };
    if is_forbidden_operator_path(Path::new(cmd_raw))
        || cmd_raw.contains("/.ssh")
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
    let prev_cwd = shell_state.cwd_rel.clone();
    let prev_env = shell_state.env.clone();
    update_persistent_shell_prefix(cmd_raw, root, shell_state);
    let att = match sandbox.verify_confinement() {
        Ok(a) => a,
        Err(e) => {
            shell_state.cwd_rel = prev_cwd;
            shell_state.env = prev_env;
            return (
                json_error(&format!("sandbox verify failed: {e:?}")),
                false,
                false,
            );
        }
    };
    let Ok(confined) = attest_sandbox_confined(&att) else {
        shell_state.cwd_rel = prev_cwd;
        shell_state.env = prev_env;
        return (json_error("sandbox attestation failed"), false, false);
    };
    let timeout_ms = parsed
        .field("timeout_ms")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(60_000)
        .clamp(25, 300_000);
    let cpu_secs = timeout_ms.div_ceil(1_000).max(1);
    let mut spec = build_toolchain_shell_spec(
        ConfinedCommand {
            program: String::from("/bin/sh"),
            args: vec![String::from("-c"), cmd_raw.to_owned()],
            workspace_root: root.to_string_lossy().into_owned(),
            is_mcp_server: false,
            masked_rel_paths: masked.to_vec(),
        },
        shell_state.cwd_rel.clone(),
        writable,
        shell_state
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        8 * 1024 * 1024 * 1024,
        cpu_secs,
    );
    spec.wall_timeout_ms = timeout_ms;
    let res = run_and_emit_receipt(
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
    );
    if !res.1 {
        shell_state.cwd_rel = prev_cwd;
        shell_state.env = prev_env;
    }
    res
}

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
    let env = crate::verify_diag::ReceiptCtx {
        alias,
        cmd_str,
        spill,
        sandbox,
        lease_proof,
        gate_proof,
        confined,
        shell_state,
        receipts,
    };
    crate::verify_diag::run_and_emit_receipt_with_raw(env, spec, false)
}

/// Executes an unconfined host shell command ONLY when [`EditPosture::NoBars`] is explicitly armed.
///
/// Retains output secret redaction and emits a full [`ExecutionReceipt`] with `confined: false`.
fn exec_shell_exec_host_nobars(
    parsed: &Json,
    cmd_raw: &str,
    repos: &BTreeMap<String, PathBuf>,
    spill: &mut SessionSpillStore,
    shell_state: &mut PersistentShellState,
    receipts: &mut Vec<ExecutionReceipt>,
) -> (String, bool, bool) {
    let fallback_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let (alias, root): (&str, &Path) = match resolve_repo_entry(parsed, repos) {
        Ok((a, r)) => (a, r.as_path()),
        Err(_) => ("host", fallback_dir.as_path()),
    };
    update_persistent_shell_prefix(cmd_raw, root, shell_state);
    let cwd_rel = shell_state.cwd_rel.clone();
    let work_dir = if cwd_rel.is_empty() {
        root.to_path_buf()
    } else {
        let joined = root.join(&cwd_rel);
        if joined.is_dir() {
            joined
        } else {
            root.to_path_buf()
        }
    };

    let timeout_ms = parsed
        .field("timeout_ms")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(60_000)
        .clamp(25, 300_000);
    let timeout = std::time::Duration::from_millis(timeout_ms);
    const MAX_CAPTURE_BYTES: usize = 256 * 1024;

    fn drain_pipe_to_eof<R: std::io::Read>(mut r: R, cap: usize) -> Vec<u8> {
        let mut captured = Vec::with_capacity(cap.min(8_192));
        let mut scratch = [0u8; 8_192];
        loop {
            match r.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = cap.saturating_sub(captured.len());
                    if rem > 0 {
                        captured.extend_from_slice(&scratch[..n.min(rem)]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        captured
    }

    let t0 = Instant::now();
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(cmd_raw)
        .current_dir(&work_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in &shell_state.env {
        cmd.env(k, v);
    }
    hexcore_sandbox::configure_isolated_process_group(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                json_error(&format!("host sh spawn failed: {e}")),
                false,
                false,
            );
        }
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = std::sync::mpsc::sync_channel(1);
    let (err_tx, err_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let buf = stdout_pipe.map_or_else(Vec::new, |p| drain_pipe_to_eof(p, MAX_CAPTURE_BYTES));
        let _ = out_tx.send(buf);
    });
    std::thread::spawn(move || {
        let buf = stderr_pipe.map_or_else(Vec::new, |p| drain_pipe_to_eof(p, MAX_CAPTURE_BYTES));
        let _ = err_tx.send(buf);
    });
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if t0.elapsed() >= timeout {
                    timed_out = true;
                    hexcore_sandbox::reap_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    break 124;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
        }
    };
    let drain_wait = std::time::Duration::from_millis(if timed_out { 25 } else { 500 });
    let raw_out = out_rx.recv_timeout(drain_wait).unwrap_or_default();
    let mut raw_err = err_rx.recv_timeout(drain_wait).unwrap_or_default();
    if timed_out {
        let msg = format!("\n[timeout] host shell_exec exceeded {timeout_ms} ms");
        raw_err.extend_from_slice(msg.as_bytes());
    }
    let duration_ms = t0.elapsed().as_millis().max(1) as u64;
    let stdout = redact_host_secrets(&String::from_utf8_lossy(&raw_out));
    let stderr = redact_host_secrets(&String::from_utf8_lossy(&raw_err));
    let redacted_cmd = redact_host_secrets(cmd_raw);
    finalize_shell_receipt(
        alias,
        &redacted_cmd,
        exit_code,
        &stdout,
        &stderr,
        duration_ms,
        false,
        true,
        &cwd_rel,
        spill,
        shell_state,
        receipts,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_shell_receipt(
    alias: &str,
    cmd_str: &str,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
    confined: bool,
    writable: bool,
    cwd_rel: &str,
    spill: &mut SessionSpillStore,
    shell_state: &mut PersistentShellState,
    receipts: &mut Vec<ExecutionReceipt>,
) -> (String, bool, bool) {
    let combined = if stderr.is_empty() {
        stdout.to_owned()
    } else if stdout.is_empty() {
        format!("[stderr]\n{stderr}")
    } else {
        format!("{stdout}\n[stderr]\n{stderr}")
    };
    let stdout_sha256 = hex_encode(&sha256(stdout.as_bytes()));
    let trace_id = shell_state.alloc_trace_id();
    receipts.push(ExecutionReceipt {
        cmd: cmd_str.to_owned(),
        exit_code,
        stdout_sha256: stdout_sha256.clone(),
        duration_ms,
        trace_id,
        confined,
        writable,
        cwd_rel: cwd_rel.to_owned(),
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
    json.push_str(if exit_code == 0 { "true" } else { "false" });
    json.push_str(",\"repo\":");
    push_json_escaped(&mut json, alias);
    json.push_str(",\"execution_receipt\":{\"cmd\":");
    push_json_escaped(&mut json, cmd_str);
    json.push_str(&format!(
        ",\"exit_code\":{exit_code},\"stdout_sha256\":\"{stdout_sha256}\",\"duration_ms\":{duration_ms},\"trace_id\":{trace_id},\"confined\":{confined},\"writable\":{writable},\"cwd_rel\":",
    ));
    push_json_escaped(&mut json, cwd_rel);
    json.push('}');
    if let Some(h) = spilled_handle {
        json.push_str(&format!(",\"handle\":{h}"));
    }
    json.push_str(",\"output\":");
    push_json_escaped(&mut json, &summary);
    json.push('}');
    (json, exit_code == 0, false)
}

/// Runs an optional read-only host CLI (`realms` plane helper) under a strict wall-clock timeout
/// and bounded output cap, reaping the process tree on timeout.
pub(crate) fn run_host_cli_bounded(
    bin: &Path,
    args: &[&str],
    timeout_ms: u64,
    max_bytes: usize,
) -> Option<String> {
    fn drain_pipe<R: Read>(mut r: R, cap: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(cap.min(8_192));
        let mut buf = [0u8; 8_192];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = cap.saturating_sub(out.len());
                    if rem > 0 {
                        out.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        out
    }

    let mut child = hexcore_sandbox::configure_isolated_process_group(
        Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )
    .spawn()
    .ok()?;
    let out_pipe = child.stdout.take();
    let (tx, rx) = sync_channel(1);
    std::thread::spawn(move || {
        let bytes = out_pipe.map_or_else(Vec::new, |p| drain_pipe(p, max_bytes));
        tx.send(bytes).is_ok()
    });
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) | Err(_) => {
                hexcore_sandbox::reap_process_tree(child.id());
                let bad_kill = child
                    .kill()
                    .is_err_and(|e| e.kind() != std::io::ErrorKind::InvalidInput);
                if bad_kill || child.wait().is_err() {
                    return None;
                }
                return None;
            }
        }
    };
    let raw = status
        .success()
        .then(|| rx.recv_timeout(Duration::from_millis(250)).ok())??;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::lease::LeaseState;
    use hexcore_kernel::ledger::{WorkItemId, WorkerId};
    use hexcore_ports::containment::{GateDecision, PolicyGate, ResolvedArgs};
    use hexcore_sandbox::LinuxOsSandbox;

    #[test]
    fn shell_exec_exposes_readonly_toolchains_inside_bwrap_while_blocking_ssh() {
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
        let mut spill = SessionSpillStore::new(256 * 1024).unwrap();
        let mut state = PersistentShellState::default();
        let mut receipts = Vec::new();
        let mut lease_state = LeaseState::new(WorkItemId(45));
        let guard = lease_state.claim_lease(WorkerId(1), 0).unwrap();
        let mut gate = PolicyGate::new();

        // 1. `cargo --version` resolves cleanly inside confined bwrap via `/opt/cargo/bin`.
        let GateDecision::Cleared { proof: g1, .. } = gate.evaluate(ResolvedArgs {
            tool_name: String::from("shell_exec"),
            call_id: String::from("sh-bwrap-1"),
            canonical_json: String::from("{}"),
        }) else {
            panic!("empty gate should clear");
        };
        let (out1, ok1, _) = exec_shell_exec(
            r#"{"repo":"hexcore","cmd":"cargo --version"}"#,
            &repos,
            &[],
            &mut spill,
            &mut sbx,
            guard.proof(),
            g1,
            false,
            &mut state,
            &mut receipts,
        );
        assert!(ok1, "confined shell_exec `cargo --version` failed: {out1}");
        assert!(out1.contains("cargo "), "{out1}");

        // 2. Generic `/.ssh` access remains blocked pre-spawn.
        let GateDecision::Cleared { proof: g2, .. } = gate.evaluate(ResolvedArgs {
            tool_name: String::from("shell_exec"),
            call_id: String::from("sh-bwrap-2"),
            canonical_json: String::from("{}"),
        }) else {
            panic!("empty gate should clear");
        };
        let (out2, ok2, _) = exec_shell_exec(
            r#"{"repo":"hexcore","cmd":"cat /home/anyuser/.ssh/id_ed25519"}"#,
            &repos,
            &[],
            &mut spill,
            &mut sbx,
            guard.proof(),
            g2,
            false,
            &mut state,
            &mut receipts,
        );
        assert!(!ok2);
        assert!(out2.contains("forbidden access"), "{out2}");
    }
}
