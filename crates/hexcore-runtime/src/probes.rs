//! Emergence-amplifying confined verification and profiling probes (`verify_probe`, `profile_probe`).
//!
//! `verify_probe` stages optional in-memory `patch_validate` hunks inside an ephemeral
//! `DropGuard`-cleaned copy so compiler/test/Kani checks never mutate the caller's repository.
//!
//! Time complexity: `O(B_staged + B_hunks)` staging + bounded subprocess execution.
//! Space complexity: `O(B_staged + Q_spill)` capped at `32 MiB` staging bytes.

use std::collections::BTreeMap;
use std::fs;
use std::mem::DropGuard;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use hexcore_arena::{ArenaHandle, SessionSpillStore, StepArena};
use hexcore_kernel::epistemic::{ObligationId, OracleWarrantProof};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::blackboard::{CounterexampleWitness, OracleKind};
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedShellSpec, OsSandboxPort, RuntimeGatedProof, SandboxConfinedProof,
    attest_sandbox_confined,
};
use hexcore_ports::model::ToolSpec;
use hexcore_ports::verification::{CheckStatus, GateRejection, TerminalReceipt, sha256_bytes};
use hexcore_sandbox::LinuxConfinedFs;
use hexcore_verification::{
    audit_candidate_diff_escapes, audit_locked_spec_diff, extract_counterexample_witness,
    verify_differential_falsifiability,
};
use hexcore_workspace::WorkspaceTools;
use hexcore_workspace::exec::{self, MAX_INLINE_SUMMARY_BYTES};
use hexcore_workspace::patch::{self, PatchHunk};

use crate::hierarchy::ContextHierarchy;
use crate::verify_tools::build_toolchain_shell_spec;
use crate::workspace_tools::{
    ArenaSpillBridge, EngineeringPhase, is_safe_rel_path, json_error, process_engineering_phase,
    resolve_repo_entry,
};

const MAX_STAGED_BYTES: usize = 32 * 1024 * 1024;
const MAX_STAGED_FILES: usize = 2_048;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Tool declaration for read-only ephemeral compiler/test/Kani/Verus verification (`verify_probe`).
#[must_use]
pub fn verify_probe_tool_spec() -> ToolSpec {
    ToolSpec {
        name: String::from("verify_probe"),
        description: String::from(
            "Validates optional in-memory `hunks_by_file` inside an ephemeral sandboxed copy (zero repo mutation), enforces pre-solver anti-escape gates, and runs `compile`, `test`, `kani`, or `verus` oracles (`repo` optional if single repo).",
        ),
        parameters_json: String::from(
            "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"mode\":{\"type\":\"string\",\"enum\":[\"compile\",\"test\",\"kani\",\"verus\"]},\"target\":{\"type\":\"string\"},\"hunks_by_file\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"rel_path\":{\"type\":\"string\"},\"allow_create\":{\"type\":\"boolean\"},\"hunks\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"search\":{\"type\":\"string\"},\"replace\":{\"type\":\"string\"}},\"required\":[\"search\",\"replace\"]}}},\"required\":[\"rel_path\",\"hunks\"]}}},\"required\":[\"mode\"]}",
        ),
    }
}

/// Tool declaration for bounded sandboxed timing runs (`profile_probe`, `--allow-write` posture).
#[must_use]
pub fn profile_probe_tool_spec() -> ToolSpec {
    ToolSpec {
        name: String::from("profile_probe"),
        description: String::from(
            "Executes a binary 1..=7 times inside OS kernel confinement (`bwrap` + Landlock + seccomp), reporting min/median/max wall-clock microseconds and spilling full output.",
        ),
        parameters_json: String::from(
            "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"program\":{\"type\":\"string\"},\"args\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"runs\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":7}},\"required\":[\"program\"]}",
        ),
    }
}

struct VerifyProbeReport {
    ok: bool,
    repo: String,
    mode: String,
    program: String,
    args: Vec<String>,
    exit_code: i32,
    staged_ephemerally: bool,
    staged_file_count: usize,
    spilled_handle: Option<u64>,
    truncated: bool,
    diagnostics_preview: String,
    counterexample_witness: Option<CounterexampleWitness>,
}

impl VerifyProbeReport {
    /// Serializes this probe report via `hexcore_kernel::json` (`O(B)` time & space).
    fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(384 + self.diagnostics_preview.len());
        out.push_str(r#"{"ok":"#);
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(r#","repo":"#);
        push_json_escaped(&mut out, &self.repo);
        out.push_str(r#","mode":"#);
        push_json_escaped(&mut out, &self.mode);
        out.push_str(r#","program":"#);
        push_json_escaped(&mut out, &self.program);
        out.push_str(r#","args":["#);
        for (idx, arg) in self.args.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, arg);
        }
        out.push_str(&format!(
            r#"],"exit_code":{},"staged_ephemerally":{},"staged_file_count":{},"spilled_handle":"#,
            self.exit_code, self.staged_ephemerally, self.staged_file_count
        ));
        match self.spilled_handle {
            Some(h) => out.push_str(&h.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(&format!(
            r#","truncated":{},"diagnostics_preview":"#,
            self.truncated
        ));
        push_json_escaped(&mut out, &self.diagnostics_preview);
        out.push_str(r#","counterexample_witness":"#);
        match &self.counterexample_witness {
            None => out.push_str("null"),
            Some(w) => {
                out.push_str(r#"{"oracle_kind":"#);
                push_json_escaped(&mut out, w.oracle_kind.as_str());
                out.push_str(r#","error_code":"#);
                push_json_escaped(&mut out, &w.error_code);
                out.push_str(r#","rel_path":"#);
                match w.rel_path.as_deref() {
                    Some(p) => push_json_escaped(&mut out, p),
                    None => out.push_str("null"),
                }
                out.push_str(r#","line_span":"#);
                match w.line_span {
                    Some((start, end)) => out.push_str(&format!("[{start},{end}]")),
                    None => out.push_str("null"),
                }
                out.push_str(r#","minimal_message":"#);
                push_json_escaped(&mut out, &w.minimal_message);
                out.push_str(&format!(
                    r#","falsifiability_proven":{}}}"#,
                    w.falsifiability_proven
                ));
            }
        }
        out.push('}');
        out
    }
}

fn oracle_kind_for_mode(mode: &str) -> OracleKind {
    match mode {
        "compile" => OracleKind::Compiler,
        "kani" => OracleKind::Kani,
        "verus" => OracleKind::Verus,
        _ => OracleKind::TestSuite,
    }
}

struct ProfileProbeReport {
    ok: bool,
    repo: String,
    program: String,
    runs: usize,
    min_us: u128,
    median_us: u128,
    max_us: u128,
    last_exit_code: i32,
    total_bytes: usize,
    spilled_handle: Option<u64>,
    truncated: bool,
    output_preview: String,
}

impl ProfileProbeReport {
    /// Serializes this profile report via `hexcore_kernel::json` (`O(B)` time & space).
    fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(256 + self.output_preview.len());
        out.push_str(r#"{"ok":"#);
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(r#","repo":"#);
        push_json_escaped(&mut out, &self.repo);
        out.push_str(r#","program":"#);
        push_json_escaped(&mut out, &self.program);
        out.push_str(&format!(
            r#","runs":{},"min_us":{},"median_us":{},"max_us":{},"last_exit_code":{},"total_bytes":{},"spilled_handle":"#,
            self.runs,
            self.min_us,
            self.median_us,
            self.max_us,
            self.last_exit_code,
            self.total_bytes
        ));
        match self.spilled_handle {
            Some(h) => out.push_str(&h.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(&format!(
            r#","truncated":{},"output_preview":"#,
            self.truncated
        ));
        push_json_escaped(&mut out, &self.output_preview);
        out.push('}');
        out
    }
}

struct FilePatchSpec {
    rel_path: String,
    allow_create: bool,
    hunks: Vec<PatchHunk>,
}

type StagedCandidates = Vec<(String, Vec<u8>)>;
type ProbeArgError = (String, bool, bool);
type DifferentialFailure = Box<(GateRejection, CounterexampleWitness)>;

/// Executes `verify_probe` in an ephemeral staged workspace or read-only repo mount.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_verify_probe<S: OsSandboxPort>(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    hierarchy: Option<&ContextHierarchy>,
    step_arena: &StepArena,
    spill: &mut SessionSpillStore,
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
    let Some(mode) = parsed.field("mode").and_then(Json::as_str) else {
        return (
            json_error("missing `mode` (`compile`, `test`, `kani`, or `verus`)"),
            false,
            true,
        );
    };
    if !matches!(mode, "compile" | "test" | "kani" | "verus") {
        return (
            json_error("`mode` must be `compile`, `test`, `kani`, or `verus`"),
            false,
            true,
        );
    }
    let target = parsed
        .field("target")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(t) = target
        && !is_safe_probe_target(t)
    {
        return (
            json_error(
                "unsafe relative path in `target` (flags and shell metacharacters are forbidden)",
            ),
            false,
            true,
        );
    }

    let file_specs = match parse_hunks_by_file(&parsed) {
        Ok(specs) => specs,
        Err(err) => return err,
    };

    let masked_rel_paths: &[String] = hierarchy
        .map(|h| h.out_of_scope_prefixes.as_slice())
        .unwrap_or(&[]);

    let staged_candidates = match validate_hunk_candidates(root, &file_specs, step_arena) {
        Ok(c) => c,
        Err(err) => return err,
    };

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
    let confined_proof = match attest_sandbox_confined(&att) {
        Ok(p) => p,
        Err(e) => {
            return (
                json_error(&format!("sandbox attestation failed: {e:?}")),
                false,
                false,
            );
        }
    };

    match run_staged_probe_once(
        root,
        alias,
        mode,
        target,
        &staged_candidates,
        masked_rel_paths,
        spill,
        sandbox,
        lease_proof,
        gate_proof,
        &confined_proof,
    ) {
        Ok((report, _receipt, _raw_summary)) => (report.to_json_string(), report.ok, false),
        Err(err_json) => (err_json, false, false),
    }
}

/// Runs differential falsifiability (`unpatched pre-image` vs. `patched candidate`) using
/// the identical checker command inside `OsSandboxPort` (`O(B_staged + B_hunks)`).
///
/// Returns `Ok((warrant, pos_receipt, neg_receipt))` only when the unpatched pre-image fails
/// (`exit_code != 0`) and the patched candidate passes (`exit_code == 0`) inside confinement.
#[allow(clippy::too_many_arguments)]
pub fn run_differential_verify_probe<S, G>(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    hierarchy: Option<&ContextHierarchy>,
    step_arena: &StepArena,
    spill: &mut SessionSpillStore,
    sandbox: &mut S,
    lease_proof: &ActiveLeaseProof,
    obligation_id: Option<ObligationId>,
    mut mint_gate: G,
) -> Result<(OracleWarrantProof, TerminalReceipt, TerminalReceipt), DifferentialFailure>
where
    S: OsSandboxPort,
    G: FnMut(&str) -> Result<RuntimeGatedProof, String>,
{
    let oracle_kind = OracleKind::TestSuite;
    let make_err = |code: &str, msg: &str| {
        let witness = CounterexampleWitness::bounded(
            oracle_kind,
            String::from(code),
            None,
            None,
            msg,
            obligation_id,
            false,
        );
        let rej = GateRejection {
            stage: hexcore_ports::verification::GateStage::Challenger,
            reason: String::from(msg),
            failing_receipts: Vec::new(),
        };
        Box::new((rej, witness))
    };

    let parsed =
        Json::parse(args_json).map_err(|_| make_err("INVALID_ARGS", "invalid arguments JSON"))?;
    let (alias, root) =
        resolve_repo_entry(&parsed, repos).map_err(|(msg, _, _)| make_err("REPO_ERR", &msg))?;
    let mode = parsed.field("mode").and_then(Json::as_str).ok_or_else(|| {
        make_err(
            "MISSING_MODE",
            "missing `mode` (`compile`, `test`, `kani`, or `verus`)",
        )
    })?;
    if !matches!(mode, "compile" | "test" | "kani" | "verus") {
        return Err(make_err(
            "BAD_MODE",
            "`mode` must be `compile`, `test`, `kani`, or `verus`",
        ));
    }
    let oracle_kind = oracle_kind_for_mode(mode);
    let target = parsed
        .field("target")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(t) = target
        && !is_safe_probe_target(t)
    {
        return Err(make_err(
            "UNSAFE_TARGET",
            "unsafe relative path in `target`",
        ));
    }
    let file_specs =
        parse_hunks_by_file(&parsed).map_err(|(msg, _, _)| make_err("BAD_HUNKS", &msg))?;
    let staged_candidates = validate_hunk_candidates(root, &file_specs, step_arena)
        .map_err(|(msg, _, _)| make_err("PATCH_INVALID", &msg))?;
    if staged_candidates.is_empty() {
        return Err(make_err(
            "EMPTY_CANDIDATE",
            "differential falsifiability requires at least one candidate hunk",
        ));
    }
    let enforce_spec_lock = process_engineering_phase() == EngineeringPhase::Synthesize;
    for (rel, bytes) in &staged_candidates {
        let src = String::from_utf8_lossy(bytes);
        if let Err(reason) = audit_candidate_diff_escapes(rel, &src) {
            return Err(make_err("ANTI_ESCAPE_REJECTED", &reason));
        }
        if enforce_spec_lock
            && let Ok(baseline) = fs::read_to_string(root.join(rel))
            && let Err(reason) = audit_locked_spec_diff(rel, &baseline, &src)
        {
            return Err(make_err("SPEC_LOCK_REJECTED", &reason));
        }
    }

    let masked_rel_paths: &[String] = hierarchy
        .map(|h| h.out_of_scope_prefixes.as_slice())
        .unwrap_or(&[]);
    let att = sandbox
        .verify_confinement()
        .map_err(|e| make_err("SANDBOX_ERR", &format!("sandbox verify failed: {e:?}")))?;
    let confined_proof = attest_sandbox_confined(&att).map_err(|e| {
        make_err(
            "SANDBOX_ATTEST_ERR",
            &format!("sandbox attestation failed: {e:?}"),
        )
    })?;

    let neg_gate =
        mint_gate("verify_probe_differential_negative").map_err(|e| make_err("GATE_DENIED", &e))?;
    let (_, neg_receipt, _) = run_staged_probe_once(
        root,
        alias,
        mode,
        target,
        &[],
        masked_rel_paths,
        spill,
        sandbox,
        lease_proof,
        neg_gate,
        &confined_proof,
    )
    .map_err(|e| make_err("NEG_PROBE_EXEC", &e))?;

    let pos_gate =
        mint_gate("verify_probe_differential_positive").map_err(|e| make_err("GATE_DENIED", &e))?;
    let (_, pos_receipt, pos_summary) = run_staged_probe_once(
        root,
        alias,
        mode,
        target,
        &staged_candidates,
        masked_rel_paths,
        spill,
        sandbox,
        lease_proof,
        pos_gate,
        &confined_proof,
    )
    .map_err(|e| make_err("POS_PROBE_EXEC", &e))?;

    match verify_differential_falsifiability(&pos_receipt, &neg_receipt) {
        Ok(warrant) => Ok((warrant, pos_receipt, neg_receipt)),
        Err(rej) => {
            let falsifiability_proven = neg_receipt.exit_code != 0
                && !hexcore_kernel::epistemic::is_signal_termination(neg_receipt.exit_code);
            let witness = extract_counterexample_witness(
                oracle_kind,
                pos_summary.as_bytes(),
                rej.reason.as_bytes(),
                obligation_id,
                falsifiability_proven,
            );
            Err(Box::new((rej, witness)))
        }
    }
}

fn validate_hunk_candidates(
    root: &Path,
    file_specs: &[FilePatchSpec],
    step_arena: &StepArena,
) -> Result<StagedCandidates, ProbeArgError> {
    let tools = match LinuxConfinedFs::new(root) {
        Ok(fs_port) => WorkspaceTools::new(fs_port),
        Err(e) => {
            return Err((
                json_error(&format!("confined fs init failed: {e:?}")),
                false,
                false,
            ));
        }
    };
    let mut staged_candidates = Vec::with_capacity(file_specs.len());
    for spec in file_specs {
        match patch::validate(
            &tools,
            &spec.rel_path,
            &spec.hunks,
            spec.allow_create,
            step_arena,
        ) {
            Ok(v) => staged_candidates.push((spec.rel_path.clone(), v.candidate_bytes.to_vec())),
            Err(e) => return Err((json_error(&e.to_string()), false, false)),
        }
    }
    Ok(staged_candidates)
}

#[allow(clippy::too_many_arguments)]
fn run_staged_probe_once<S: OsSandboxPort>(
    root: &Path,
    alias: &str,
    mode: &str,
    target: Option<&str>,
    staged_candidates: &[(String, Vec<u8>)],
    masked_rel_paths: &[String],
    spill: &mut SessionSpillStore,
    sandbox: &mut S,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
    confined_proof: &SandboxConfinedProof,
) -> Result<(VerifyProbeReport, TerminalReceipt, String), String> {
    // Pre-solver O(B) anti-escape and intra-file Spec-Lock diff gates before launching any checker.
    let enforce_spec_lock = process_engineering_phase() == EngineeringPhase::Synthesize;
    for (rel, bytes) in staged_candidates {
        let src = String::from_utf8_lossy(bytes);
        audit_candidate_diff_escapes(rel, &src).map_err(|reason| json_error(&reason))?;
        if enforce_spec_lock && let Ok(baseline) = fs::read_to_string(root.join(rel)) {
            audit_locked_spec_diff(rel, &baseline, &src).map_err(|reason| json_error(&reason))?;
        }
    }

    let needs_ephemeral_stage = !staged_candidates.is_empty()
        || (mode == "kani" && !root.join("xtask/src/prove.rs").is_file());
    let (exec_root, staged_ephemerally, staged_file_count, guard_holder) = if !needs_ephemeral_stage
    {
        (root.to_path_buf(), false, 0usize, None)
    } else {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir =
            std::env::temp_dir().join(format!("hexcore-verify-probe-{}-{seq}", std::process::id()));
        if stage_dir.exists() {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        fs::create_dir_all(&stage_dir)
            .map_err(|e| json_error(&format!("failed to create staging dir: {e}")))?;
        let guard = DropGuard::new(stage_dir.clone(), cleanup_dir as fn(PathBuf));
        let file_count =
            copy_repo_subset(root, &stage_dir, masked_rel_paths).map_err(|e| json_error(&e))?;
        for (rel, bytes) in staged_candidates {
            let dst = stage_dir.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    json_error(&format!("failed to create parent dir for `{rel}`: {e}"))
                })?;
            }
            fs::write(&dst, bytes)
                .map_err(|e| json_error(&format!("failed to write staged `{rel}`: {e}")))?;
        }
        (stage_dir, true, file_count, Some(guard))
    };
    let _keep_stage_alive = guard_holder;

    let (program, cmd_args) =
        select_checker_command(&exec_root, mode, target).map_err(|e| json_error(&e))?;

    // Audit on-disk Verus targets too when invoked without staged hunks so escapes cannot slip in.
    if mode == "verus"
        && let Some(t) = target
        && !staged_candidates.iter().any(|(rel, _)| rel == t)
    {
        let on_disk = fs::read_to_string(exec_root.join(t))
            .map_err(|e| json_error(&format!("failed to read Verus target `{t}`: {e}")))?;
        audit_candidate_diff_escapes(t, &on_disk).map_err(|reason| json_error(&reason))?;
    }

    let cmd = ConfinedCommand {
        program: program.clone(),
        args: cmd_args.clone(),
        workspace_root: exec_root.to_string_lossy().into_owned(),
        is_mcp_server: false,
        masked_rel_paths: if staged_ephemerally {
            Vec::new()
        } else {
            masked_rel_paths.to_vec()
        },
    };
    let shell_spec = build_probe_shell_spec(cmd, staged_ephemerally);
    let mut bridge = ArenaSpillBridge(spill);
    let outcome = exec::shell_command(
        sandbox,
        &mut bridge,
        shell_spec,
        false,
        lease_proof,
        gate_proof,
        confined_proof,
    )
    .map_err(|err| json_error(&err.to_string()))?;

    let full_diag_bytes: &[u8] = outcome
        .spilled_handle
        .and_then(|h| spill.get(ArenaHandle(h.0)))
        .unwrap_or(outcome.summary.as_bytes());
    let mut preview = clamp_preview(&outcome.summary, MAX_INLINE_SUMMARY_BYTES);
    if mode == "verus"
        && let Some(verus_line) = summarize_verus_json_results(full_diag_bytes)
    {
        preview = clamp_preview(
            &format!("{verus_line}\n{preview}"),
            MAX_INLINE_SUMMARY_BYTES,
        );
    }
    let digest = sha256_bytes(outcome.summary.as_bytes());
    let receipt = TerminalReceipt {
        command: format!("{program} {}", cmd_args.join(" ")),
        exit_code: outcome.exit_code,
        stdout_digest: digest,
        stderr_digest: digest,
        sandbox_confined: true,
        status: if outcome.exit_code == 0 {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
    };
    let counterexample_witness = if outcome.exit_code != 0 {
        Some(extract_counterexample_witness(
            oracle_kind_for_mode(mode),
            b"",
            full_diag_bytes,
            None,
            false,
        ))
    } else {
        None
    };
    let report = VerifyProbeReport {
        ok: outcome.exit_code == 0,
        repo: alias.to_owned(),
        mode: mode.to_owned(),
        program,
        args: cmd_args,
        exit_code: outcome.exit_code,
        staged_ephemerally,
        staged_file_count,
        spilled_handle: outcome.spilled_handle.map(|h| h.0),
        truncated: outcome.truncated,
        diagnostics_preview: preview,
        counterexample_witness,
    };
    Ok((report, receipt, outcome.summary))
}

/// Executes `profile_probe` (`1..=7` iterations) inside `OsSandboxPort`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_profile_probe<S, G>(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    masked_rel_paths: &[String],
    spill: &mut SessionSpillStore,
    sandbox: &mut S,
    lease_proof: &ActiveLeaseProof,
    gate_proof: RuntimeGatedProof,
    mut mint_extra_gate: G,
) -> (String, bool, bool)
where
    S: OsSandboxPort,
    G: FnMut() -> Result<RuntimeGatedProof, String>,
{
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let (alias, root) = match resolve_repo_entry(&parsed, repos) {
        Ok(pair) => pair,
        Err(err) => return err,
    };
    let Some(program) = parsed.field("program").and_then(Json::as_str) else {
        return (json_error("missing `program`"), false, true);
    };
    if program.trim().is_empty() {
        return (json_error("`program` must be non-empty"), false, true);
    }
    let cmd_args = parsed
        .field("args")
        .map(Json::as_str_array)
        .unwrap_or_default();
    let runs = parsed
        .field("runs")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(3)
        .clamp(1, 7) as usize;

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
    let confined_proof = match attest_sandbox_confined(&att) {
        Ok(p) => p,
        Err(e) => {
            return (
                json_error(&format!("sandbox attestation failed: {e:?}")),
                false,
                false,
            );
        }
    };

    let mut timings_us = Vec::with_capacity(runs);
    let mut gate_opt = Some(gate_proof);
    let mut last_outcome = None;

    for idx in 0..runs {
        let iter_proof = if idx == 0 {
            match gate_opt.take() {
                Some(p) => p,
                None => {
                    return (
                        json_error("missing initial RuntimeGatedProof"),
                        false,
                        false,
                    );
                }
            }
        } else {
            match mint_extra_gate() {
                Ok(p) => p,
                Err(e) => return (json_error(&e), false, false),
            }
        };
        let cmd = ConfinedCommand {
            program: program.to_owned(),
            args: cmd_args.clone(),
            workspace_root: root.to_string_lossy().into_owned(),
            is_mcp_server: false,
            masked_rel_paths: masked_rel_paths.to_vec(),
        };
        let spec = build_toolchain_shell_spec(
            cmd,
            String::new(),
            false,
            Vec::new(),
            4 * 1024 * 1024 * 1024,
            60,
        );
        let mut bridge = ArenaSpillBridge(spill);
        let t0 = Instant::now();
        let res = exec::shell_command(
            sandbox,
            &mut bridge,
            spec,
            false,
            lease_proof,
            iter_proof,
            &confined_proof,
        );
        let elapsed_us = t0.elapsed().as_micros();
        match res {
            Ok(o) => {
                timings_us.push(elapsed_us);
                last_outcome = Some((
                    o.exit_code,
                    o.total_bytes,
                    o.truncated,
                    o.spilled_handle.map(|h| h.0),
                    o.summary,
                ));
            }
            Err(err) => return (json_error(&err.to_string()), false, false),
        }
    }

    let Some((exit_code, total_bytes, truncated, spilled_handle, summary)) = last_outcome else {
        return (json_error("profile_probe executed zero runs"), false, false);
    };
    timings_us.sort_unstable();
    let min_us = timings_us[0];
    let median_us = timings_us[timings_us.len() / 2];
    let max_us = *timings_us.last().unwrap_or(&min_us);

    let report = ProfileProbeReport {
        ok: exit_code == 0,
        repo: alias.to_owned(),
        program: program.to_owned(),
        runs: timings_us.len(),
        min_us,
        median_us,
        max_us,
        last_exit_code: exit_code,
        total_bytes,
        spilled_handle,
        truncated,
        output_preview: clamp_preview(&summary, MAX_INLINE_SUMMARY_BYTES),
    };
    (report.to_json_string(), exit_code == 0, false)
}

/// Builds a [`ConfinedShellSpec`] for `verify_probe` via the shared toolchain helper (`O(P)`).
///
/// Real repository checkouts are always mounted read-only (`writable_workspace = false`);
/// only throwaway ephemeral `DropGuard` staging directories may be mounted writable so
/// checkers like `cargo kani` (whose internal `cargo metadata` touches `Cargo.lock`) can
/// run without ever mutating the caller's repository.
fn build_probe_shell_spec(command: ConfinedCommand, writable_workspace: bool) -> ConfinedShellSpec {
    build_toolchain_shell_spec(
        command,
        String::new(),
        writable_workspace,
        vec![(
            String::from("CARGO_TARGET_DIR"),
            String::from("/tmp/probe-target"),
        )],
        8 * 1024 * 1024 * 1024,
        180,
    )
}

/// Extracts compact `"verification results:: V verified, E errors"` summary from Verus
/// `--output-json` output so obligation counts never vanish behind head/tail truncation (`O(B)`).
fn summarize_verus_json_results(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let idx = text.find("\"verification-results\"")?;
    let tail = &text[idx..];
    let verified = extract_json_u64_after(tail, "\"verified\"")?;
    let errors = extract_json_u64_after(tail, "\"errors\"")?;
    Some(format!(
        "verification results:: {verified} verified, {errors} errors"
    ))
}

fn extract_json_u64_after(haystack: &str, key: &str) -> Option<u64> {
    let pos = haystack.find(key)?;
    let rest = haystack[pos + key.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

fn cleanup_dir(path: PathBuf) {
    let _ = fs::remove_dir_all(path);
}

fn clamp_preview(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let cut = text.floor_char_boundary(max_bytes);
    format!("{}...[truncated]", &text[..cut])
}

fn parse_hunks_by_file(parsed: &Json) -> Result<Vec<FilePatchSpec>, (String, bool, bool)> {
    let Some(arr_val) = parsed.field("hunks_by_file") else {
        return Ok(Vec::new());
    };
    let Some(items) = arr_val.as_array() else {
        return Err((json_error("`hunks_by_file` must be an array"), false, true));
    };
    let mut specs = Vec::with_capacity(items.len());
    for item in items {
        let Some(rel_path) = item.field("rel_path").and_then(Json::as_str) else {
            return Err((
                json_error("each `hunks_by_file` item requires `rel_path`"),
                false,
                true,
            ));
        };
        if !is_safe_rel_path(rel_path) {
            return Err((
                json_error(&format!(
                    "unsafe relative path `{rel_path}` in `hunks_by_file`"
                )),
                false,
                true,
            ));
        }
        let allow_create = item
            .field("allow_create")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let Some(raw_hunks) = item.field("hunks").and_then(Json::as_array) else {
            return Err((
                json_error("each `hunks_by_file` item requires `hunks` array"),
                false,
                true,
            ));
        };
        let mut hunks = Vec::with_capacity(raw_hunks.len());
        for h in raw_hunks {
            let Some(search) = h.field("search").and_then(Json::as_str) else {
                return Err((json_error("hunk missing `search`"), false, true));
            };
            let Some(replace) = h.field("replace").and_then(Json::as_str) else {
                return Err((json_error("hunk missing `replace`"), false, true));
            };
            hunks.push(PatchHunk {
                search: search.to_owned(),
                replace: replace.to_owned(),
            });
        }
        specs.push(FilePatchSpec {
            rel_path: rel_path.to_owned(),
            allow_create,
            hunks,
        });
    }
    Ok(specs)
}

fn copy_repo_subset(
    src_root: &Path,
    dst_root: &Path,
    masked_rel_paths: &[String],
) -> Result<usize, String> {
    let mut copied_files = 0usize;
    let mut copied_bytes = 0usize;
    let mut stack = vec![PathBuf::new()];

    while let Some(rel_dir) = stack.pop() {
        let src_dir = src_root.join(&rel_dir);
        let dst_dir = dst_root.join(&rel_dir);
        fs::create_dir_all(&dst_dir)
            .map_err(|e| format!("failed to create {}: {e}", dst_dir.display()))?;
        let entries = fs::read_dir(&src_dir)
            .map_err(|e| format!("failed to read {}: {e}", src_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                ".git" | ".jj" | "target" | "node_modules"
            ) {
                continue;
            }
            let child_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };
            let child_rel_str = child_rel.to_string_lossy();
            if masked_rel_paths.iter().any(|prefix| {
                let p = prefix.trim().trim_start_matches("./").trim_end_matches('/');
                !p.is_empty() && (child_rel_str == p || child_rel_str.starts_with(&format!("{p}/")))
            }) {
                continue;
            }
            let ft = entry.file_type().map_err(|e| e.to_string())?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(child_rel);
            } else if ft.is_file() {
                copied_files += 1;
                if copied_files > MAX_STAGED_FILES {
                    return Err(format!(
                        "repository exceeds staging cap ({MAX_STAGED_FILES} files); narrow scope"
                    ));
                }
                let meta = entry.metadata().map_err(|e| e.to_string())?;
                copied_bytes = copied_bytes.saturating_add(meta.len() as usize);
                if copied_bytes > MAX_STAGED_BYTES {
                    return Err(format!(
                        "repository exceeds {MAX_STAGED_BYTES}-byte staging cap"
                    ));
                }
                fs::copy(entry.path(), dst_root.join(&child_rel))
                    .map_err(|e| format!("failed to copy `{child_rel_str}`: {e}"))?;
            }
        }
    }
    Ok(copied_files)
}

/// Validates `verify_probe` `target` paths/filters against traversal, leading `-`
/// flag injection, whitespace, and shell metacharacters (`O(|target|)`).
#[must_use]
pub(crate) fn is_safe_probe_target(target: &str) -> bool {
    if target.is_empty() || target.starts_with('-') || !is_safe_rel_path(target) {
        return false;
    }
    target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
}

fn select_checker_command(
    workspace_root: &Path,
    mode: &str,
    target: Option<&str>,
) -> Result<(String, Vec<String>), String> {
    if mode == "verus" {
        let Some(t) = target else {
            return Err(String::from(
                "`verus` mode requires an explicit `.rs` `target` file (e.g. `formal/verus/cloud_policy_verus.rs`)",
            ));
        };
        if !is_safe_probe_target(t) {
            return Err(format!("unsafe probe target `{t}`"));
        }
        if !t.ends_with(".rs") {
            return Err(format!(
                "`verus` mode requires a `.rs` target file, got `{t}`"
            ));
        }
        if !workspace_root.join(t).is_file() {
            return Err(format!(
                "Verus probe target `{t}` does not exist in workspace"
            ));
        }
        return Ok((
            String::from("verus"),
            vec![
                String::from("--crate-type=lib"),
                String::from("--output-json"),
                t.to_owned(),
            ],
        ));
    }

    if let Some(t) = target {
        if !is_safe_probe_target(t) {
            return Err(format!("unsafe probe target `{t}`"));
        }
        if t.ends_with(".c") {
            if !workspace_root.join(t).is_file() {
                return Err(format!("C probe target `{t}` does not exist in workspace"));
            }
            return match mode {
                "compile" => Ok((
                    String::from("/usr/bin/cc"),
                    vec![
                        String::from("-std=c11"),
                        String::from("-Wall"),
                        String::from("-Wextra"),
                        String::from("-Werror"),
                        String::from("-fsyntax-only"),
                        String::from("-Iinclude"),
                        t.to_owned(),
                    ],
                )),
                "test" => Ok((
                    String::from("/usr/bin/sh"),
                    vec![
                        String::from("-c"),
                        String::from(
                            "/usr/bin/cc -std=c11 -Wall -Wextra -Werror -Iinclude \"$1\" -o /tmp/probe_bin && /tmp/probe_bin",
                        ),
                        String::from("--"),
                        t.to_owned(),
                    ],
                )),
                _ => Err(format!(
                    "`{mode}` mode is supported only for Rust crates/specs"
                )),
            };
        }
        if t.ends_with(".py") {
            if !workspace_root.join(t).is_file() {
                return Err(format!(
                    "Python probe target `{t}` does not exist in workspace"
                ));
            }
            return match mode {
                "compile" => Ok((
                    String::from("/usr/bin/python3"),
                    vec![
                        String::from("-m"),
                        String::from("py_compile"),
                        String::from("--"),
                        t.to_owned(),
                    ],
                )),
                "test" => Ok((
                    String::from("/usr/bin/python3"),
                    vec![String::from("--"), t.to_owned()],
                )),
                _ => Err(format!(
                    "`{mode}` mode is supported only for Rust crates/specs"
                )),
            };
        }
    }

    if workspace_root.join("Cargo.toml").is_file() {
        return match mode {
            "compile" => Ok((
                String::from("cargo"),
                vec![
                    String::from("check"),
                    String::from("--offline"),
                    String::from("--message-format=short"),
                    String::from("--target-dir"),
                    String::from("/tmp/probe-target"),
                ],
            )),
            "test" => {
                let mut args = vec![
                    String::from("test"),
                    String::from("--offline"),
                    String::from("--target-dir"),
                    String::from("/tmp/probe-target"),
                ];
                if let Some(t) = target {
                    args.push(t.to_owned());
                }
                Ok((String::from("cargo"), args))
            }
            "kani" => {
                if workspace_root.join("xtask/src/prove.rs").is_file() {
                    let mut args = vec![
                        String::from("run"),
                        String::from("--package"),
                        String::from("xtask"),
                        String::from("--locked"),
                        String::from("--offline"),
                        String::from("--"),
                        String::from("prove"),
                        String::from("--only-kani"),
                    ];
                    if let Some(t) = target {
                        args.push(String::from("--harness"));
                        args.push(t.to_owned());
                    }
                    Ok((String::from("cargo"), args))
                } else {
                    let mut args =
                        vec![String::from("kani"), String::from("--output-format=terse")];
                    if let Some(t) = target {
                        args.push(String::from("--harness"));
                        args.push(t.to_owned());
                    }
                    Ok((String::from("cargo"), args))
                }
            }
            _ => Err(format!("unsupported mode `{mode}`")),
        };
    }

    Err(String::from(
        "no supported checker target found (pass `target` ending in `.c`/`.py`, or target a Cargo workspace)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_target_rejects_shell_metacharacters_and_flag_injection() {
        assert!(is_safe_probe_target("src/wal.c"));
        assert!(is_safe_probe_target("tests/verify.py"));
        assert!(is_safe_probe_target("lease::tests::epoch"));

        for bad in [
            "",
            "src/wal.c; id #.c",
            "src/wal.c && echo pwned #.c",
            "$(whoami).c",
            "`id`.c",
            "-cprint(1)#.py",
            "--manifest-path=/etc/passwd",
            "../escape.c",
            "/etc/passwd",
            "src/a b.c",
        ] {
            assert!(!is_safe_probe_target(bad), "should reject `{bad}`");
        }
    }

    #[test]
    fn verus_mode_selects_lib_command_and_fails_closed_on_bad_targets() {
        let dir =
            std::env::temp_dir().join(format!("hexcore-verus-select-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("formal/verus")).unwrap();
        fs::write(dir.join("formal/verus/sample_verus.rs"), "verus! {}\n").unwrap();

        let (prog, args) =
            select_checker_command(&dir, "verus", Some("formal/verus/sample_verus.rs")).unwrap();
        assert_eq!(prog, "verus");
        assert_eq!(
            args,
            vec![
                "--crate-type=lib",
                "--output-json",
                "formal/verus/sample_verus.rs"
            ]
        );

        fs::write(dir.join("Cargo.toml"), "[package]\nname=\"t\"\n").unwrap();
        let (kprog, kargs) = select_checker_command(&dir, "kani", Some("prove_bounds")).unwrap();
        assert_eq!(kprog, "cargo");
        assert_eq!(
            kargs,
            vec!["kani", "--output-format=terse", "--harness", "prove_bounds"]
        );

        assert!(select_checker_command(&dir, "verus", None).is_err());
        assert!(select_checker_command(&dir, "verus", Some("src/main.c")).is_err());
        assert!(
            select_checker_command(&dir, "verus", Some("formal/verus/missing_verus.rs")).is_err()
        );
        assert!(
            verify_probe_tool_spec()
                .parameters_json
                .contains("\"verus\"")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_probe_blocks_escape_hatches_before_invoking_sandbox_and_emits_verus_witness() {
        use hexcore_kernel::lease::LeaseState;
        use hexcore_kernel::ledger::{WorkItemId, WorkerId};
        use hexcore_ports::containment::{
            ConfinedOutput, ConfinementAttestation, GateDecision, PolicyGate, ResolvedArgs,
            SandboxError, SandboxPlatform,
        };

        struct CountingFakeSandbox {
            exec_calls: usize,
            exit_code: i32,
            stderr: String,
        }

        impl OsSandboxPort for CountingFakeSandbox {
            fn verify_confinement(&self) -> Result<ConfinementAttestation, SandboxError> {
                Ok(ConfinementAttestation {
                    platform: SandboxPlatform::LinuxBwrapLandlockSeccomp,
                    filesystem_restricted: true,
                    network_isolated: true,
                    syscall_filtered: true,
                    ptrace_disabled: true,
                    core_dumps_disabled: true,
                    env_secrets_scrubbed: true,
                })
            }

            fn spawn_confined(
                &mut self,
                _cmd: ConfinedCommand,
                _lease: &ActiveLeaseProof,
                _gate: RuntimeGatedProof,
                _confined: &SandboxConfinedProof,
            ) -> Result<ConfinedOutput, SandboxError> {
                self.exec_calls += 1;
                Ok(ConfinedOutput {
                    exit_code: self.exit_code,
                    stdout_preview: String::new(),
                    stderr_preview: self.stderr.clone(),
                    spilled_handle_id: None,
                })
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "hexcore-verus-probe-gate-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("formal/verus")).unwrap();
        fs::write(
            dir.join("formal/verus/spec_verus.rs"),
            "verus! {\n    pub fn f(x: u64) -> u64 { x }\n}\n",
        )
        .unwrap();

        let mut repos = BTreeMap::new();
        repos.insert(String::from("app"), dir.clone());
        let arena = StepArena::new(256 * 1024, true).unwrap();
        let mut spill = SessionSpillStore::new(256 * 1024).unwrap();
        let mut lease_state = LeaseState::new(WorkItemId(1));
        let guard = lease_state.claim_lease(WorkerId(1), 0).unwrap();

        // 1. Staged candidate containing `admit()` is rejected pre-solver (`exec_calls == 0`).
        let mut gate = PolicyGate::new();
        let GateDecision::Cleared { proof: gate_p1, .. } = gate.evaluate(ResolvedArgs {
            tool_name: String::from("verify_probe"),
            call_id: String::from("c1"),
            canonical_json: String::from("{}"),
        }) else {
            panic!("empty gate should clear");
        };
        let mut sbx = CountingFakeSandbox {
            exec_calls: 0,
            exit_code: 0,
            stderr: String::new(),
        };
        let cheat_args = r#"{"mode":"verus","target":"formal/verus/spec_verus.rs","hunks_by_file":[{"rel_path":"formal/verus/spec_verus.rs","hunks":[{"search":"pub fn f(x: u64) -> u64 { x }","replace":"pub fn f(x: u64) -> u64 { proof { admit(); } x }"}]}]}"#;
        let (cheat_json, cheat_ok, _) = exec_verify_probe(
            cheat_args,
            &repos,
            None,
            &arena,
            &mut spill,
            &mut sbx,
            guard.proof(),
            gate_p1,
        );
        assert!(!cheat_ok);
        assert_eq!(sbx.exec_calls, 0, "solver must never run on escaped diff");
        assert!(
            cheat_json.contains("anti-escape gate rejected"),
            "{cheat_json}"
        );

        // 2. Clean Verus failure emits structured `counterexample_witness` JSON.
        let GateDecision::Cleared { proof: gate_p2, .. } = gate.evaluate(ResolvedArgs {
            tool_name: String::from("verify_probe"),
            call_id: String::from("c2"),
            canonical_json: String::from("{}"),
        }) else {
            panic!("empty gate should clear");
        };
        let mut failing_sbx = CountingFakeSandbox {
            exec_calls: 0,
            exit_code: 1,
            stderr: String::from(
                "error: postcondition not satisfied\n  --> formal/verus/spec_verus.rs:2:5\nverification results:: 0 verified, 1 errors\n",
            ),
        };
        let clean_args = r#"{"mode":"verus","target":"formal/verus/spec_verus.rs"}"#;
        let (fail_json, fail_ok, _) = exec_verify_probe(
            clean_args,
            &repos,
            None,
            &arena,
            &mut spill,
            &mut failing_sbx,
            guard.proof(),
            gate_p2,
        );
        assert!(!fail_ok);
        assert_eq!(failing_sbx.exec_calls, 1);
        assert!(
            fail_json.contains("\"oracle_kind\":\"verus\""),
            "{fail_json}"
        );
        assert!(
            fail_json.contains("\"error_code\":\"VERUS_POSTCONDITION\""),
            "{fail_json}"
        );
        assert!(
            fail_json.contains("\"rel_path\":\"formal/verus/spec_verus.rs\""),
            "{fail_json}"
        );
        assert!(fail_json.contains("\"line_span\":[2,2]"), "{fail_json}");

        drop(guard);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_probe_verus_runs_inside_real_bwrap_sandbox_when_installed() {
        use crate::verify_tools::discover_verus_toolchain_dir;
        use hexcore_kernel::lease::LeaseState;
        use hexcore_kernel::ledger::{WorkItemId, WorkerId};
        use hexcore_ports::containment::{GateDecision, PolicyGate, ResolvedArgs};
        use hexcore_sandbox::LinuxOsSandbox;

        if discover_verus_toolchain_dir().is_none() {
            return;
        }
        let mut sbx = LinuxOsSandbox::default();
        if sbx.verify_confinement().is_err() {
            return;
        }
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root");
        if !repo_root
            .join("formal/verus/cloud_policy_verus.rs")
            .is_file()
        {
            return;
        }

        let mut repos = BTreeMap::new();
        repos.insert(String::from("hexcore"), repo_root);
        let arena = StepArena::new(256 * 1024, true).unwrap();
        let mut spill = SessionSpillStore::new(512 * 1024).unwrap();
        let mut lease_state = LeaseState::new(WorkItemId(42));
        let guard = lease_state.claim_lease(WorkerId(1), 0).unwrap();
        let mut gate = PolicyGate::new();
        let GateDecision::Cleared { proof: gate_p, .. } = gate.evaluate(ResolvedArgs {
            tool_name: String::from("verify_probe"),
            call_id: String::from("verus-bwrap-1"),
            canonical_json: String::from("{}"),
        }) else {
            panic!("empty gate should clear");
        };

        let args =
            r#"{"repo":"hexcore","mode":"verus","target":"formal/verus/cloud_policy_verus.rs"}"#;
        let (out_json, ok, is_input_err) = exec_verify_probe(
            args,
            &repos,
            None,
            &arena,
            &mut spill,
            &mut sbx,
            guard.proof(),
            gate_p,
        );
        assert!(!is_input_err, "unexpected input error: {out_json}");
        assert!(ok, "verus inside real bwrap sandbox failed: {out_json}");
        assert!(
            out_json.contains("25 verified, 0 errors"),
            "expected exact Verus obligation summary in verify_probe preview: {out_json}"
        );
    }

    #[test]
    fn verify_probe_kani_runs_inside_real_bwrap_sandbox_when_installed() {
        use hexcore_kernel::lease::LeaseState;
        use hexcore_kernel::ledger::{WorkItemId, WorkerId};
        use hexcore_ports::containment::{GateDecision, PolicyGate, ResolvedArgs};
        use hexcore_sandbox::LinuxOsSandbox;

        let has_kani = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".kani").is_dir())
            .unwrap_or(false);
        if !has_kani {
            return;
        }
        let mut sbx = LinuxOsSandbox::default();
        if sbx.verify_confinement().is_err() {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "hexcore-kani-bwrap-probe-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"mini_kani\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"mini_kani\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "#[cfg(kani)]\n#[kani::proof]\nfn prove_u8_bound() { let x: u8 = kani::any(); assert!(x <= u8::MAX); }\n",
        )
        .unwrap();

        let mut repos = BTreeMap::new();
        repos.insert(String::from("mini"), dir.clone());
        let arena = StepArena::new(256 * 1024, true).unwrap();
        let mut spill = SessionSpillStore::new(512 * 1024).unwrap();
        let mut lease_state = LeaseState::new(WorkItemId(44));
        let guard = lease_state.claim_lease(WorkerId(1), 0).unwrap();
        let mut gate = PolicyGate::new();
        let GateDecision::Cleared { proof: gate_p, .. } = gate.evaluate(ResolvedArgs {
            tool_name: String::from("verify_probe"),
            call_id: String::from("kani-bwrap-1"),
            canonical_json: String::from("{}"),
        }) else {
            panic!("empty gate should clear");
        };

        let args = r#"{"repo":"mini","mode":"kani","target":"prove_u8_bound"}"#;
        let (out_json, ok, is_input_err) = exec_verify_probe(
            args,
            &repos,
            None,
            &arena,
            &mut spill,
            &mut sbx,
            guard.proof(),
            gate_p,
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(!is_input_err, "unexpected input error: {out_json}");
        assert!(ok, "kani inside real bwrap sandbox failed: {out_json}");
        assert!(
            out_json.contains("VERIFICATION:- SUCCESSFUL"),
            "expected Kani verification success output: {out_json}"
        );
    }
}
