//! Offline adversarial verification gates (Critic, Challenger, Anti-Mocking
//! Auditor, Success Auditor) and Goal-Mode `floor(log2(b))` stop-hook runner.
//!
//! Zero live LLM spend (`$0`): operates solely on captured pipe receipts and
//! deterministic `adapters/llm-fake` test artifacts.

use std::collections::BTreeMap;

use hexcore_kernel::epistemic::{
    ObligationId, OracleReceiptDigest, OracleWarrantProof, mint_oracle_warrant,
};
use hexcore_kernel::json::Json;
use hexcore_ports::blackboard::{CounterexampleWitness, OracleKind};
use hexcore_ports::topology::IntegrityMode;
use hexcore_ports::verification::{
    AuditedOutputProof, CheckStatus, GateDecision, GateRejection, GateStage, HalvingBudget,
    TerminalReceipt, VerificationGatePort, VerificationReport, audit_stream_output,
    seal_verification,
};

/// Borrowed raw pipe output paired with a [`TerminalReceipt`] for linear-time
/// anti-mocking inspection.
#[derive(Debug, Clone, Copy)]
pub struct CapturedOutput<'a> {
    pub receipt: &'a TerminalReceipt,
    pub stdout: &'a [u8],
    pub stderr: &'a [u8],
}

/// Static design and adversarial-probe preconditions audited by Critic and Challenger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPreconditions {
    pub prompt_digest: [u8; 32],
    pub architecture_ok: bool,
    pub complexity_documented: bool,
    pub negative_probes_passed: bool,
    pub required_commands: Vec<String>,
}

/// Deterministic verification adapter implementing [`VerificationGatePort`] with
/// infallible local evaluation (`Err = !`).
#[derive(Debug, Clone)]
pub struct HexVerificationAdapter {
    preconditions: AuditPreconditions,
    captured_streams: Vec<(String, Vec<u8>, Vec<u8>)>,
}

impl HexVerificationAdapter {
    /// Creates a verification adapter bound to `preconditions`.
    #[must_use]
    pub fn new(preconditions: AuditPreconditions) -> Self {
        Self {
            preconditions,
            captured_streams: Vec::new(),
        }
    }

    /// Attaches captured anonymous-pipe stdout/stderr bytes for a receipt command.
    pub fn attach_captured_stream(
        &mut self,
        command: impl Into<String>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    ) {
        self.captured_streams.push((command.into(), stdout, stderr));
    }

    fn find_streams(&self, command: &str) -> Option<(&[u8], &[u8])> {
        self.captured_streams
            .iter()
            .rev()
            .find(|(cmd, _, _)| cmd == command)
            .map(|(_, out, err)| (out.as_slice(), err.as_slice()))
    }
}

/// Inspects a captured receipt and its raw stdout/stderr bytes in `O(L)` time
/// without regex backtracking.
///
/// Permits `adapters/llm-fake` offline LLM wire fakes while rejecting empty test
/// suites, ignored tests in strict mode, unconfined runs, and SUT mock markers.
pub fn audit_captured_output(
    mode: IntegrityMode,
    captured: CapturedOutput<'_>,
) -> Result<AuditedOutputProof, String> {
    let r = captured.receipt;
    if r.command.trim().is_empty() {
        return Err("empty command string in terminal receipt".into());
    }
    if !r.sandbox_confined {
        return Err(format!(
            "command '{}' ran outside OS sandbox confinement",
            r.command
        ));
    }
    if r.status != CheckStatus::Passed {
        return Err(format!(
            "command '{}' reported non-passing status {:?}",
            r.command, r.status
        ));
    }
    if r.exit_code != 0 {
        return Err(format!(
            "command '{}' exited with non-zero code {}",
            r.command, r.exit_code
        ));
    }

    audit_stream_output(mode, &r.command, captured.stdout, captured.stderr)
}

impl VerificationGatePort for HexVerificationAdapter {
    type Err = !;

    fn evaluate_stages(
        &mut self,
        integrity_mode: IntegrityMode,
        receipts: &[TerminalReceipt],
    ) -> Result<VerificationReport, Self::Err> {
        let critic_passed = self.preconditions.prompt_digest != [0u8; 32]
            && self.preconditions.architecture_ok
            && self.preconditions.complexity_documented;
        if !critic_passed {
            return Ok(VerificationReport {
                critic_passed: false,
                challenger_passed: false,
                anti_mocking_passed: false,
                required_checks_passed: false,
                rejection: Some(GateRejection {
                    stage: GateStage::Critic,
                    reason: "Critic rejected: missing prompt digest, boundary check, or complexity bound"
                        .into(),
                    failing_receipts: Vec::new(),
                }),
                receipts: receipts.to_vec(),
                audited_outputs: Vec::new(),
            });
        }

        let challenger_passed = self.preconditions.negative_probes_passed;
        if !challenger_passed {
            return Ok(VerificationReport {
                critic_passed: true,
                challenger_passed: false,
                anti_mocking_passed: false,
                required_checks_passed: false,
                rejection: Some(GateRejection {
                    stage: GateStage::Challenger,
                    reason: "Challenger rejected: negative probes did not pass".into(),
                    failing_receipts: Vec::new(),
                }),
                receipts: receipts.to_vec(),
                audited_outputs: Vec::new(),
            });
        }

        let mut anti_mock_failures = Vec::new();
        let mut audited_outputs = Vec::with_capacity(receipts.len());
        let mut first_reason = None;
        for r in receipts {
            let Some((stdout, stderr)) = self.find_streams(&r.command) else {
                if first_reason.is_none() {
                    first_reason = Some(format!(
                        "command '{}' has no captured stdout/stderr stream attached",
                        r.command
                    ));
                }
                anti_mock_failures.push(r.clone());
                continue;
            };
            match audit_captured_output(
                integrity_mode,
                CapturedOutput {
                    receipt: r,
                    stdout,
                    stderr,
                },
            ) {
                Ok(proof) => audited_outputs.push(proof),
                Err(reason) => {
                    if first_reason.is_none() {
                        first_reason = Some(reason);
                    }
                    anti_mock_failures.push(r.clone());
                }
            }
        }

        if let Some(reason) = first_reason {
            return Ok(VerificationReport {
                critic_passed: true,
                challenger_passed: true,
                anti_mocking_passed: false,
                required_checks_passed: false,
                rejection: Some(GateRejection {
                    stage: GateStage::AntiMockingAuditor,
                    reason,
                    failing_receipts: anti_mock_failures,
                }),
                receipts: receipts.to_vec(),
                audited_outputs: Vec::new(),
            });
        }

        let missing_required: Vec<&str> = self
            .preconditions
            .required_commands
            .iter()
            .map(String::as_str)
            .filter(|req| {
                !receipts
                    .iter()
                    .any(|r| r.command == *req && r.status == CheckStatus::Passed)
            })
            .collect();

        if !missing_required.is_empty() || receipts.is_empty() {
            return Ok(VerificationReport {
                critic_passed: true,
                challenger_passed: true,
                anti_mocking_passed: true,
                required_checks_passed: false,
                rejection: Some(GateRejection {
                    stage: GateStage::SuccessAuditor,
                    reason: format!(
                        "Success Auditor rejected: missing required passing receipts ({})",
                        missing_required.join(", ")
                    ),
                    failing_receipts: Vec::new(),
                }),
                receipts: receipts.to_vec(),
                audited_outputs: Vec::new(),
            });
        }

        Ok(VerificationReport {
            critic_passed: true,
            challenger_passed: true,
            anti_mocking_passed: true,
            required_checks_passed: true,
            rejection: None,
            receipts: receipts.to_vec(),
            audited_outputs,
        })
    }
}

/// Goal-Mode stop-hook entrypoint: runs all four gates infallibly and seals via
/// `hexcore_ports::verification::seal_verification`, halving `budget` on failure.
///
/// Time complexity: `O(R + L)` across `R` receipts and `L` captured pipe bytes.
/// Space complexity: `O(R)`.
#[must_use]
pub fn evaluate_goal_stop(
    adapter: &mut HexVerificationAdapter,
    integrity_mode: IntegrityMode,
    receipts: &[TerminalReceipt],
    budget: &mut HalvingBudget,
) -> GateDecision {
    let Ok(report) = adapter.evaluate_stages(integrity_mode, receipts);
    seal_verification(integrity_mode, report, budget)
}

/// Extracts a compact [`CounterexampleWitness`] (`<= 1,024` bytes) from raw oracle
/// stdout/stderr streams in a single `O(B)` linear scan without regex backtracking.
///
/// Supports Verus `--output-json` + stderr diagnostics, Kani `--output-format=terse`
/// and regular CBMC traces, `rustc` error codes, and `cargo test` failure summaries.
#[must_use]
pub fn extract_counterexample_witness(
    oracle_kind: OracleKind,
    stdout: &[u8],
    stderr: &[u8],
    obligation: Option<ObligationId>,
    falsifiability_proven: bool,
) -> CounterexampleWitness {
    let combined_err = String::from_utf8_lossy(stderr);
    let combined_out = String::from_utf8_lossy(stdout);
    let primary_stream = if !combined_err.trim().is_empty() {
        combined_err.as_ref()
    } else {
        combined_out.as_ref()
    };

    let mut error_code = String::from(match oracle_kind {
        OracleKind::Compiler => "COMPILE_ERR",
        OracleKind::TestSuite => "TEST_FAILED",
        OracleKind::Kani => "KANI_FAILED",
        OracleKind::Verus => "VERUS_FAILED",
        OracleKind::SymbolicConstraint => "CONSTRAINT_VIOLATION",
    });
    let mut rel_path: Option<String> = None;
    let mut line_span: Option<(u32, u32)> = None;
    let mut message_line: Option<String> = None;
    let mut detail_snippet: Option<String> = None;

    for raw_line in primary_stream.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if oracle_kind == OracleKind::Verus && message_line.is_none() {
            if line.contains("possible arithmetic underflow/overflow") {
                error_code = String::from("VERUS_OVERFLOW");
                message_line = Some(line.to_owned());
            } else if line.contains("postcondition not satisfied") {
                error_code = String::from("VERUS_POSTCONDITION");
                message_line = Some(line.to_owned());
            } else if line.contains("precondition not satisfied") {
                error_code = String::from("VERUS_PRECONDITION");
                message_line = Some(line.to_owned());
            } else if line.contains("invariant not satisfied") {
                error_code = String::from("VERUS_INVARIANT");
                message_line = Some(line.to_owned());
            } else if line.contains("decreases not satisfied") {
                error_code = String::from("VERUS_DECREASES");
                message_line = Some(line.to_owned());
            } else if line.contains("assertion failed") {
                error_code = String::from("VERUS_ASSERTION");
                message_line = Some(line.to_owned());
            } else if line.contains("verification results::") && line.contains("errors") {
                error_code = String::from("VERUS_FAILED");
                message_line = Some(line.to_owned());
            }
        }
        if oracle_kind == OracleKind::Kani {
            if let Some(after_failed) = line.strip_prefix("Failed Checks:") {
                error_code = String::from("KANI_FAILED");
                let msg = after_failed.trim();
                if !msg.is_empty() {
                    message_line = Some(format!("Failed Checks: {msg}"));
                }
            } else if line.starts_with("Check ") && line.contains("FAILURE") {
                error_code = String::from("KANI_FAILED");
                if message_line.is_none() {
                    message_line = Some(line.to_owned());
                } else if detail_snippet.is_none() {
                    detail_snippet = Some(line.to_owned());
                }
            } else if line.starts_with("Status: FAILURE") && message_line.is_none() {
                error_code = String::from("KANI_FAILED");
                message_line = Some(line.to_owned());
            } else if (line.contains("assertion failed:") || line.contains("attempt to "))
                && detail_snippet.is_none()
            {
                detail_snippet = Some(line.to_owned());
            }
        }
        if message_line.is_none() {
            if let Some(after) = line.strip_prefix("error[")
                && let Some((code, rest)) = after.split_once(']')
            {
                error_code = code.trim().to_owned();
                let msg = rest.strip_prefix(':').unwrap_or(rest).trim();
                message_line = Some(if msg.is_empty() {
                    line.to_owned()
                } else {
                    msg.to_owned()
                });
            } else if line.starts_with("error:") {
                message_line = Some(line.to_owned());
            } else if line.contains("VERIFICATION:- FAILED") {
                error_code = String::from("KANI_FAILED");
                message_line = Some(line.to_owned());
            } else if line.contains("FAILED") {
                error_code = String::from("TEST_FAILED");
                message_line = Some(line.to_owned());
            }
        }

        if rel_path.is_none()
            && let Some(loc) = line.strip_prefix("-->").map(str::trim)
            && let Some((path, line_col)) = loc.split_once(':')
        {
            rel_path = Some(path.trim().to_owned());
            if let Some(line_num) = line_col
                .split(':')
                .next()
                .and_then(|s| s.trim().parse::<u32>().ok())
            {
                line_span = Some((line_num, line_num));
            }
        } else if rel_path.is_none()
            && oracle_kind == OracleKind::Kani
            && let Some((p, ln)) = parse_kani_file_line(line)
        {
            rel_path = Some(p);
            line_span = Some((ln, ln));
        }

        // Capture failing obligation snippet line from rustc/Verus caret context (e.g. `5 | ensures ...`).
        if oracle_kind == OracleKind::Verus
            && rel_path.is_some()
            && detail_snippet.is_none()
            && let Some((lhs, rhs)) = line.split_once('|')
            && !lhs.trim().is_empty()
            && lhs.trim().bytes().all(|b| b.is_ascii_digit())
        {
            let code_line = rhs.trim();
            if !code_line.is_empty() {
                detail_snippet = Some(code_line.to_owned());
            }
        }
    }

    let verus_json_tag = if oracle_kind == OracleKind::Verus {
        parse_verus_json_results(combined_out.as_ref())
            .or_else(|| parse_verus_json_results(combined_err.as_ref()))
    } else {
        None
    };

    let base_msg = message_line.unwrap_or_else(|| {
        if let Some(ref tag) = verus_json_tag {
            tag.clone()
        } else {
            primary_stream
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("oracle failed with empty diagnostics")
                .trim()
                .to_owned()
        }
    });

    let mut composed = base_msg;
    if let Some(detail) = detail_snippet
        && !composed.contains(&detail)
    {
        composed.push_str(" | ");
        composed.push_str(&detail);
    }
    if let Some(tag) = verus_json_tag
        && !composed.contains(&tag)
    {
        composed.push_str(" [");
        composed.push_str(&tag);
        composed.push(']');
    }

    CounterexampleWitness::bounded(
        oracle_kind,
        error_code,
        rel_path,
        line_span,
        &composed,
        obligation,
        falsifiability_proven,
    )
}

/// Parses `"verification-results": { "verified": N, "errors": M, ... }` from Verus `--output-json`
/// using `hexcore_kernel::json::Json` in `O(B)` time with zero regexes.
fn parse_verus_json_results(stream: &str) -> Option<String> {
    let key_pos = stream.find("\"verification-results\"")?;
    let after_key = &stream[key_pos + "\"verification-results\"".len()..];
    let brace_rel = after_key.find('{')?;
    let obj_start = key_pos + "\"verification-results\"".len() + brace_rel;
    let obj_end = find_matching_brace(stream.as_bytes(), obj_start)?;
    let parsed = Json::parse(&stream[obj_start..=obj_end]).ok()?;
    let verified = parsed
        .field("verified")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(0);
    let errors = parsed
        .field("errors")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(0);
    let vir_err = parsed
        .field("encountered-vir-error")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    if vir_err {
        Some(format!(
            "verus: {verified} verified, {errors} errors (vir-error)"
        ))
    } else {
        Some(format!("verus: {verified} verified, {errors} errors"))
    }
}

/// Parses `file <path> line <N>` or `in <path>:<N>:<col>` locations from Kani terse output (`O(|line|)`).
fn parse_kani_file_line(line: &str) -> Option<(String, u32)> {
    if let Some(idx) = line.find("file ") {
        let rest = &line[idx + 5..];
        let (path, after_path) = rest.split_once(" line ")?;
        let line_num = after_path
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|s| s.parse::<u32>().ok())?;
        let clean = path.trim().trim_matches('"');
        if !clean.is_empty() {
            return Some((clean.to_owned(), line_num));
        }
    }
    for token in line.split_whitespace() {
        let clean = token.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | '[' | ']'));
        if let Some((path, rest)) = clean.split_once(".rs:")
            && let Some(line_num) = rest.split(':').next().and_then(|s| s.parse::<u32>().ok())
        {
            return Some((format!("{path}.rs"), line_num));
        }
    }
    None
}

/// Enforces differential falsifiability between a `positive` patched run (`exit_code == 0`)
/// and a `negative` unpatched/mutant run (genuine non-signal exit `1..=127`), minting a
/// digest-bound [`OracleWarrantProof`] or returning a [`GateStage::Challenger`] rejection on
/// vacuous Gettier tautologies, signal deaths (`>= 128` or `< 0`), or unbound receipts (`O(1)`).
pub fn verify_differential_falsifiability(
    positive: &TerminalReceipt,
    negative: &TerminalReceipt,
) -> Result<OracleWarrantProof, GateRejection> {
    let confined = positive.sandbox_confined && negative.sandbox_confined;
    let receipt_digest = if negative.command.trim().is_empty() {
        OracleReceiptDigest::zero()
    } else {
        OracleReceiptDigest::from_command_spec(positive.stdout_digest, &positive.command)
    };
    mint_oracle_warrant(
        positive.exit_code,
        negative.exit_code,
        confined,
        receipt_digest,
    )
    .map_err(|err| GateRejection {
        stage: GateStage::Challenger,
        reason: format!("differential falsifiability rejected ({err:?})"),
        failing_receipts: vec![positive.clone(), negative.clone()],
    })
}

/// Scans a candidate Rust/Verus source buffer in `O(B)` time (zero regex backtracking) and
/// rejects formal proof escape hatches *before* invoking any solver:
/// - On Verus specs (`formal/verus/**`, `*_verus.rs`, or sources containing `verus!`):
///   rejects `admit(`, `assume(`, `external_body`, `verifier::external`,
///   `exec_allows_no_decreases_clause`, and `unsafe`.
/// - On all `.rs` sources: rejects `kani::assume(false)`, `kani::assume(` outside `#[cfg(kani)]`
///   blocks, divergent `#[cfg(not(kani))]` branches, and lowered `#[kani::unwind(0)]` /
///   `#[kani::unwind(1)]` bounds.
///
/// Space complexity: `O(B)` for comment/string-stripped code buffer.
pub fn audit_candidate_diff_escapes(rel_path: &str, candidate_src: &str) -> Result<(), String> {
    let clean_path = rel_path.trim().trim_start_matches("./");
    let code_only = strip_rust_comments_and_strings(candidate_src);
    let compact: String = code_only.chars().filter(|c| !c.is_whitespace()).collect();

    let is_verus_file = clean_path.starts_with("formal/verus/")
        || clean_path.contains("/formal/verus/")
        || clean_path.ends_with("_verus.rs")
        || contains_ident_followed_by(&code_only, "verus", b'!');

    if is_verus_file {
        if contains_ident_followed_by(&code_only, "admit", b'(') {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: Verus `admit()` escape hatch is forbidden"
            ));
        }
        if contains_ident_followed_by(&code_only, "assume", b'(') {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: Verus `assume()` axiom injection is forbidden"
            ));
        }
        if contains_word(&code_only, "external_body") {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: Verus `#[verifier::external_body]` bypass is forbidden"
            ));
        }
        if compact.contains("verifier::external") {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: Verus `#[verifier::external]` bypass is forbidden"
            ));
        }
        if contains_word(&code_only, "exec_allows_no_decreases_clause") {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: Verus `exec_allows_no_decreases_clause` bypass is forbidden"
            ));
        }
        if contains_word(&code_only, "unsafe") {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: `unsafe` code is forbidden inside Verus specs"
            ));
        }
    }

    if clean_path.ends_with(".rs") || is_verus_file {
        if compact.contains("kani::assume(false)") {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: vacuous `kani::assume(false)` is forbidden"
            ));
        }
        if compact.contains("cfg(not(kani))") {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: divergent `#[cfg(not(kani))]` branch is forbidden"
            ));
        }
        if compact.contains("kani::unwind(0)") || compact.contains("kani::unwind(1)") {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: lowered `#[kani::unwind(0|1)]` bound is forbidden"
            ));
        }
        if has_kani_assume_outside_cfg_kani(&code_only) {
            return Err(format!(
                "anti-escape gate rejected `{rel_path}`: `kani::assume(` outside `#[cfg(kani)]` harness is forbidden"
            ));
        }
    }

    Ok(())
}

/// Strips `//` line comments, nested `/* ... */` block comments, regular/raw string literals,
/// and char literals in a single `O(B)` pass so anti-escape checks never trip on comments or
/// diagnostic strings.
fn strip_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        if (bytes[i] == b'r'
            || ((bytes[i] == b'b' || bytes[i] == b'c')
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'r'))
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            let r_pos = if bytes[i] == b'r' { i } else { i + 1 };
            let mut j = r_pos + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let hashes = j - (r_pos + 1);
                j += 1;
                out.push(' ');
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        while k < bytes.len() && k - (j + 1) < hashes && bytes[k] == b'#' {
                            k += 1;
                        }
                        if k - (j + 1) == hashes {
                            j = k;
                            break;
                        }
                    }
                    if bytes[j] == b'\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        // Regular string literal: "..."
        if bytes[i] == b'"' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        // Char literal: 'a' or '\n' (avoid lifetimes like `'a` or `'static`)
        if bytes[i] == b'\'' && i + 2 < bytes.len() {
            if bytes[i + 1] == b'\\' && i + 3 < bytes.len() && bytes[i + 3] == b'\'' {
                out.push(' ');
                i += 4;
                continue;
            } else if bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out.push(' ');
                i += 3;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word(code: &str, word: &str) -> bool {
    let bytes = code.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = code[offset..].find(word) {
        let idx = offset + rel;
        let prev_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let end = idx + word.len();
        let next_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        offset = idx + 1;
    }
    false
}

fn contains_ident_followed_by(code: &str, ident: &str, next_punct: u8) -> bool {
    let bytes = code.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = code[offset..].find(ident) {
        let idx = offset + rel;
        let prev_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let mut after = idx + ident.len();
        if prev_ok && (after >= bytes.len() || !is_ident_byte(bytes[after])) {
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if after < bytes.len() && bytes[after] == next_punct {
                return true;
            }
        }
        offset = idx + 1;
    }
    false
}

/// Returns `true` if `code` invokes `kani::assume(` outside any `#[cfg(kani)]` block or
/// `#![cfg(kani)]` file (`O(B)`).
fn has_kani_assume_outside_cfg_kani(code: &str) -> bool {
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.contains("kani::assume(") {
        return false;
    }
    if compact.contains("#![cfg(kani)]") {
        return false;
    }

    // Collect `[open_brace, close_brace]` spans guarded by `#[cfg(kani)]`.
    let bytes = code.as_bytes();
    let mut kani_spans: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            let mut bracket_depth = 1usize;
            while j < bytes.len() && bracket_depth > 0 {
                if bytes[j] == b'[' {
                    bracket_depth += 1;
                } else if bytes[j] == b']' {
                    bracket_depth -= 1;
                }
                j += 1;
            }
            let attr_compact: String = code[i..j].chars().filter(|c| !c.is_whitespace()).collect();
            if attr_compact == "#[cfg(kani)]" {
                // Find the opening `{` of the item gated by `#[cfg(kani)]` (skipping chained attrs).
                let mut k = j;
                while k < bytes.len() && bytes[k] != b'{' && bytes[k] != b';' {
                    k += 1;
                }
                if k < bytes.len()
                    && bytes[k] == b'{'
                    && let Some(end) = find_matching_brace(bytes, k)
                {
                    kani_spans.push((k, end));
                    i = end + 1;
                    continue;
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }

    // Locate every `kani :: assume (` occurrence in `code` and verify it falls within a kani span.
    let mut offset = 0usize;
    while let Some(rel) = code[offset..].find("kani") {
        let idx = offset + rel;
        let prev_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let mut cursor = idx + 4;
        if prev_ok && (cursor >= bytes.len() || !is_ident_byte(bytes[cursor])) {
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor + 1 < bytes.len() && bytes[cursor] == b':' && bytes[cursor + 1] == b':' {
                cursor += 2;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if code[cursor..].starts_with("assume") {
                    let mut after = cursor + 6;
                    if after >= bytes.len() || !is_ident_byte(bytes[after]) {
                        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                            after += 1;
                        }
                        if after < bytes.len() && bytes[after] == b'(' {
                            let inside = kani_spans
                                .iter()
                                .any(|&(start, end)| idx >= start && idx <= end);
                            if !inside {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        offset = idx + 1;
    }
    false
}

fn find_matching_brace(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Token-level intra-file Spec-Lock diff guard (`O(B)` time & space).
///
/// Compares `baseline_src` against `candidate_src` and rejects any modification or deletion
/// of locked verification clauses embedded inside an implementation file:
/// - `#[cfg(kani)]` blocks and `#[kani::proof]` harnesses;
/// - Verus `spec fn` definitions, `requires` clauses, and `ensures` clauses.
///
/// Implementation bodies, loop `invariant`/`decreases` annotations, and local `proof {}`
/// lemmas remain freely editable during `EngineeringPhase::Synthesize`.
pub fn audit_locked_spec_diff(
    rel_path: &str,
    baseline_src: &str,
    candidate_src: &str,
) -> Result<(), String> {
    let clean_path = rel_path.trim().trim_start_matches("./");
    let base_code = strip_rust_comments_and_strings(baseline_src);
    let cand_code = strip_rust_comments_and_strings(candidate_src);

    let is_verus = clean_path.starts_with("formal/verus/")
        || clean_path.contains("/formal/verus/")
        || clean_path.ends_with("_verus.rs")
        || contains_ident_followed_by(&base_code, "verus", b'!')
        || contains_ident_followed_by(&cand_code, "verus", b'!');

    // 1. Lock every `#[cfg(kani)]` and `#[kani::proof]` block present in baseline.
    let base_kani = extract_attr_braced_blocks(&base_code, &["#[cfg(kani)]", "#[kani::proof]"]);
    if !base_kani.is_empty() {
        let cand_kani = extract_attr_braced_blocks(&cand_code, &["#[cfg(kani)]", "#[kani::proof]"]);
        verify_multiset_preserved(rel_path, "Kani proof block", &base_kani, &cand_kani)?;
    }

    // 2. On Verus sources, lock `spec fn`, `requires`, and `ensures` clauses from baseline.
    if is_verus {
        let base_specs = extract_verus_spec_fns(&base_code);
        if !base_specs.is_empty() {
            let cand_specs = extract_verus_spec_fns(&cand_code);
            verify_multiset_preserved(rel_path, "Verus `spec fn`", &base_specs, &cand_specs)?;
        }
        for kw in ["requires", "ensures"] {
            let base_clauses = extract_verus_contract_clauses(&base_code, kw);
            if !base_clauses.is_empty() {
                let cand_clauses = extract_verus_contract_clauses(&cand_code, kw);
                verify_multiset_preserved(
                    rel_path,
                    &format!("Verus `{kw}` clause"),
                    &base_clauses,
                    &cand_clauses,
                )?;
            }
        }
    }

    Ok(())
}

fn normalize_tokens(slice: &str) -> String {
    let mut out = String::with_capacity(slice.len());
    let mut prev_space = true;
    for ch in slice.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn verify_multiset_preserved(
    rel_path: &str,
    kind: &str,
    baseline: &[String],
    candidate: &[String],
) -> Result<(), String> {
    let mut cand_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for c in candidate {
        *cand_counts.entry(c.as_str()).or_insert(0) += 1;
    }
    for b in baseline {
        match cand_counts.get_mut(b.as_str()) {
            Some(cnt) if *cnt > 0 => *cnt -= 1,
            _ => {
                let preview = if b.len() > 96 {
                    &b[..b.floor_char_boundary(96)]
                } else {
                    b
                };
                return Err(format!(
                    "spec-lock diff guard rejected `{rel_path}`: locked {kind} was modified or deleted (`{preview}`)"
                ));
            }
        }
    }
    Ok(())
}

fn extract_attr_braced_blocks(code: &str, target_attrs: &[&str]) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut blocks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            let mut bracket_depth = 1usize;
            while j < bytes.len() && bracket_depth > 0 {
                if bytes[j] == b'[' {
                    bracket_depth += 1;
                } else if bytes[j] == b']' {
                    bracket_depth -= 1;
                }
                j += 1;
            }
            let compact: String = code[i..j].chars().filter(|c| !c.is_whitespace()).collect();
            if target_attrs.contains(&compact.as_str()) {
                let mut k = j;
                while k < bytes.len() && bytes[k] != b'{' && bytes[k] != b';' {
                    k += 1;
                }
                if k < bytes.len()
                    && bytes[k] == b'{'
                    && let Some(end) = find_matching_brace(bytes, k)
                {
                    blocks.push(normalize_tokens(&code[i..=end]));
                    i = end + 1;
                    continue;
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    blocks
}

fn extract_verus_spec_fns(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = code[offset..].find("spec") {
        let idx = offset + rel;
        let prev_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let mut cursor = idx + 4;
        if prev_ok && cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if code[cursor..].starts_with("fn")
                && cursor + 2 < bytes.len()
                && bytes[cursor + 2].is_ascii_whitespace()
            {
                let mut k = cursor + 2;
                while k < bytes.len() && bytes[k] != b'{' && bytes[k] != b';' {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b';' {
                    out.push(normalize_tokens(&code[idx..=k]));
                    offset = k + 1;
                    continue;
                } else if k < bytes.len()
                    && bytes[k] == b'{'
                    && let Some(end) = find_matching_brace(bytes, k)
                {
                    out.push(normalize_tokens(&code[idx..=end]));
                    offset = end + 1;
                    continue;
                }
            }
        }
        offset = idx + 4;
    }
    out
}

fn extract_verus_contract_clauses(code: &str, keyword: &str) -> Vec<String> {
    const STOP_KEYWORDS: &[&str] = &[
        "requires",
        "ensures",
        "decreases",
        "recommends",
        "opens_invariants",
        "no_unwind",
        "returns",
    ];
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = code[offset..].find(keyword) {
        let idx = offset + rel;
        let prev_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after = idx + keyword.len();
        let next_ok = after < bytes.len() && bytes[after].is_ascii_whitespace();
        if prev_ok && next_ok {
            let mut i = after;
            let mut paren = 0usize;
            let mut bracket = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'(' => paren += 1,
                    b')' => paren = paren.saturating_sub(1),
                    b'[' => bracket += 1,
                    b']' => bracket = bracket.saturating_sub(1),
                    b'{' | b';' if paren == 0 && bracket == 0 => break,
                    _ if paren == 0 && bracket == 0 && (i == 0 || !is_ident_byte(bytes[i - 1])) => {
                        let hits_stop = STOP_KEYWORDS.iter().any(|&kw| {
                            code[i..].starts_with(kw)
                                && i + kw.len() < bytes.len()
                                && !is_ident_byte(bytes[i + kw.len()])
                        });
                        if hits_stop {
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            let clause = normalize_tokens(&code[idx..i]);
            if clause.len() > keyword.len() {
                out.push(clause);
            }
            offset = i.max(after);
            continue;
        }
        offset = after;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_preconditions() -> AuditPreconditions {
        AuditPreconditions {
            prompt_digest: [7u8; 32],
            architecture_ok: true,
            complexity_documented: true,
            negative_probes_passed: true,
            required_commands: vec!["cargo test --workspace".into()],
        }
    }

    fn receipt_with_streams(
        cmd: &str,
        status: CheckStatus,
        exit_code: i32,
        confined: bool,
        stdout: &[u8],
        stderr: &[u8],
    ) -> TerminalReceipt {
        TerminalReceipt {
            command: cmd.into(),
            exit_code,
            stdout_digest: hexcore_ports::verification::sha256_bytes(stdout),
            stderr_digest: hexcore_ports::verification::sha256_bytes(stderr),
            sandbox_confined: confined,
            status,
        }
    }

    fn receipt(cmd: &str, status: CheckStatus, exit_code: i32, confined: bool) -> TerminalReceipt {
        receipt_with_streams(cmd, status, exit_code, confined, b"", b"")
    }

    #[test]
    fn exhaustive_budget_halving_bound_and_cumulative_cost_ceiling() {
        for b in 0..=4096u64 {
            let mut budget = HalvingBudget::new(b);
            let mut retry_spend_upper_bound = 0u64;
            while let Some(rem) = budget.on_rejection() {
                retry_spend_upper_bound += rem;
            }
            let expected_rounds = if b <= 1 { 0 } else { b.ilog2() };
            assert_eq!(budget.rounds_used(), expected_rounds, "failed for b={b}");
            assert!(
                retry_spend_upper_bound <= b,
                "cumulative retry spend {retry_spend_upper_bound} exceeded initial budget {b}"
            );
        }

        let mut max_budget = HalvingBudget::new(u64::MAX);
        while max_budget.on_rejection().is_some() {}
        assert_eq!(max_budget.rounds_used(), 63);
    }

    #[test]
    fn goal_stop_terminates_in_floor_log2_rounds_and_recovers_before_exhaustion() {
        let mut adapter = HexVerificationAdapter::new(valid_preconditions());
        let bad = vec![receipt(
            "cargo test --workspace",
            CheckStatus::Failed,
            1,
            true,
        )];

        let mut budget = HalvingBudget::new(8);
        assert!(matches!(
            evaluate_goal_stop(&mut adapter, IntegrityMode::Development, &bad, &mut budget),
            GateDecision::Rejected {
                remaining_budget: 4,
                ..
            }
        ));
        assert!(matches!(
            evaluate_goal_stop(&mut adapter, IntegrityMode::Development, &bad, &mut budget),
            GateDecision::Rejected {
                remaining_budget: 2,
                ..
            }
        ));
        assert!(matches!(
            evaluate_goal_stop(&mut adapter, IntegrityMode::Development, &bad, &mut budget),
            GateDecision::Rejected {
                remaining_budget: 1,
                ..
            }
        ));
        assert!(matches!(
            evaluate_goal_stop(&mut adapter, IntegrityMode::Development, &bad, &mut budget),
            GateDecision::Exhausted { .. }
        ));
        assert_eq!(budget.rounds_used(), 3);

        // Recovery on round 2 mints CompletionProof without exhausting budget.
        let mut recovery_budget = HalvingBudget::new(5);
        assert!(matches!(
            evaluate_goal_stop(
                &mut adapter,
                IntegrityMode::Demo,
                &bad,
                &mut recovery_budget
            ),
            GateDecision::Rejected {
                remaining_budget: 2,
                ..
            }
        ));
        let good_stdout =
            b"test result: ok. 12 passed; 0 failed; 0 ignored; using adapters/llm-fake\n";
        let good = vec![receipt_with_streams(
            "cargo test --workspace",
            CheckStatus::Passed,
            0,
            true,
            good_stdout,
            b"",
        )];
        adapter.attach_captured_stream("cargo test --workspace", good_stdout.to_vec(), Vec::new());
        assert!(matches!(
            evaluate_goal_stop(
                &mut adapter,
                IntegrityMode::StrictFromScratchBenchmark,
                &good,
                &mut recovery_budget
            ),
            GateDecision::Accepted(_)
        ));
        assert_eq!(recovery_budget.rounds_used(), 1);
    }

    #[test]
    fn anti_mocking_rejects_not_run_unconfined_empty_suites_and_strict_ignored() {
        let modes = [
            IntegrityMode::Development,
            IntegrityMode::Demo,
            IntegrityMode::StrictFromScratchBenchmark,
        ];

        for mode in modes {
            let mut adapter = HexVerificationAdapter::new(valid_preconditions());
            let mut budget = HalvingBudget::new(16);

            let not_run = vec![receipt(
                "cargo test --workspace",
                CheckStatus::NotRun,
                0,
                true,
            )];
            assert!(matches!(
                evaluate_goal_stop(&mut adapter, mode, &not_run, &mut budget),
                GateDecision::Rejected {
                    rejection: GateRejection {
                        stage: GateStage::AntiMockingAuditor,
                        ..
                    },
                    ..
                }
            ));

            let unconfined = vec![receipt(
                "cargo test --workspace",
                CheckStatus::Passed,
                0,
                false,
            )];
            assert!(matches!(
                evaluate_goal_stop(&mut adapter, mode, &unconfined, &mut budget),
                GateDecision::Rejected {
                    rejection: GateRejection {
                        stage: GateStage::AntiMockingAuditor,
                        ..
                    },
                    ..
                }
            ));

            let good_receipt = vec![receipt(
                "cargo test --workspace",
                CheckStatus::Passed,
                0,
                true,
            )];
            adapter.attach_captured_stream(
                "cargo test --workspace",
                b"test result: ok. 0 passed; 0 failed; 0 ignored\n".to_vec(),
                Vec::new(),
            );
            assert!(matches!(
                evaluate_goal_stop(&mut adapter, mode, &good_receipt, &mut budget),
                GateDecision::Rejected {
                    rejection: GateRejection {
                        stage: GateStage::AntiMockingAuditor,
                        ..
                    },
                    ..
                }
            ));
        }

        // StrictFromScratchBenchmark rejects nonzero ignored tests, while llm-fake passes.
        let mut strict_adapter = HexVerificationAdapter::new(valid_preconditions());
        let good_receipt = vec![receipt(
            "cargo test --workspace",
            CheckStatus::Passed,
            0,
            true,
        )];
        strict_adapter.attach_captured_stream(
            "cargo test --workspace",
            b"test result: ok. 5 passed; 0 failed; 1 ignored\n".to_vec(),
            Vec::new(),
        );
        let mut budget = HalvingBudget::new(4);
        assert!(matches!(
            evaluate_goal_stop(
                &mut strict_adapter,
                IntegrityMode::StrictFromScratchBenchmark,
                &good_receipt,
                &mut budget
            ),
            GateDecision::Rejected {
                rejection: GateRejection {
                    stage: GateStage::AntiMockingAuditor,
                    ..
                },
                ..
            }
        ));

        for marker in [
            b"MOCK_PASS\n".as_slice(),
            b"\xffMOCK_PASS\n".as_slice(),
            b"SKIP_ASSERTION\n".as_slice(),
            b"stub_verdict\n".as_slice(),
            b"test result: FAILED. 1 passed; 1 failed\n".as_slice(),
            b"\xfftest result: FAILED. 1 passed; 1 failed\n".as_slice(),
        ] {
            let mut marker_adapter = HexVerificationAdapter::new(valid_preconditions());
            marker_adapter.attach_captured_stream(
                "cargo test --workspace",
                marker.to_vec(),
                Vec::new(),
            );
            let mut b = HalvingBudget::new(4);
            assert!(matches!(
                evaluate_goal_stop(
                    &mut marker_adapter,
                    IntegrityMode::Development,
                    &good_receipt,
                    &mut b
                ),
                GateDecision::Rejected {
                    rejection: GateRejection {
                        stage: GateStage::AntiMockingAuditor,
                        ..
                    },
                    ..
                }
            ));
        }

        // Benign compiler prose mentioning "ignored" without a numeric count must pass.
        let mut prose_adapter = HexVerificationAdapter::new(valid_preconditions());
        let prose_stdout =
            b"warning: ignored return value\ntest result: ok. 5 passed; 0 failed; 0 ignored; 0 measured\n";
        prose_adapter.attach_captured_stream(
            "cargo test --workspace",
            prose_stdout.to_vec(),
            Vec::new(),
        );
        let prose_receipt = vec![receipt_with_streams(
            "cargo test --workspace",
            CheckStatus::Passed,
            0,
            true,
            prose_stdout,
            b"",
        )];
        let mut prose_budget = HalvingBudget::new(4);
        assert!(matches!(
            evaluate_goal_stop(
                &mut prose_adapter,
                IntegrityMode::StrictFromScratchBenchmark,
                &prose_receipt,
                &mut prose_budget
            ),
            GateDecision::Accepted(_)
        ));
    }

    #[test]
    fn critic_challenger_and_success_auditor_gates_fire_in_order() {
        let mut bad_critic_pre = valid_preconditions();
        bad_critic_pre.complexity_documented = false;
        let mut critic_adapter = HexVerificationAdapter::new(bad_critic_pre);
        let good = vec![receipt(
            "cargo test --workspace",
            CheckStatus::Passed,
            0,
            true,
        )];
        let mut budget = HalvingBudget::new(4);
        assert!(matches!(
            evaluate_goal_stop(
                &mut critic_adapter,
                IntegrityMode::Development,
                &good,
                &mut budget
            ),
            GateDecision::Rejected {
                rejection: GateRejection {
                    stage: GateStage::Critic,
                    ..
                },
                ..
            }
        ));

        let mut bad_challenger_pre = valid_preconditions();
        bad_challenger_pre.negative_probes_passed = false;
        let mut challenger_adapter = HexVerificationAdapter::new(bad_challenger_pre);
        assert!(matches!(
            evaluate_goal_stop(
                &mut challenger_adapter,
                IntegrityMode::Development,
                &good,
                &mut budget
            ),
            GateDecision::Rejected {
                rejection: GateRejection {
                    stage: GateStage::Challenger,
                    ..
                },
                ..
            }
        ));

        let mut missing_cmd_pre = valid_preconditions();
        missing_cmd_pre
            .required_commands
            .push("cargo xtask arch".into());
        let mut success_adapter = HexVerificationAdapter::new(missing_cmd_pre);
        success_adapter.attach_captured_stream("cargo test --workspace", Vec::new(), Vec::new());
        let mut fresh_budget = HalvingBudget::new(4);
        assert!(matches!(
            evaluate_goal_stop(
                &mut success_adapter,
                IntegrityMode::Development,
                &good,
                &mut fresh_budget
            ),
            GateDecision::Rejected {
                rejection: GateRejection {
                    stage: GateStage::SuccessAuditor,
                    ..
                },
                remaining_budget: 2,
            }
        ));
        assert!(matches!(
            evaluate_goal_stop(
                &mut success_adapter,
                IntegrityMode::Development,
                &good,
                &mut budget
            ),
            GateDecision::Exhausted {
                final_rejection: GateRejection {
                    stage: GateStage::SuccessAuditor,
                    ..
                },
            }
        ));
    }

    #[test]
    fn extracts_compiler_and_test_counterexample_witnesses_and_rejects_gettier_tautology() {
        let stderr = b"error[E0308]: mismatched types\n  --> crates/hexcore-kernel/src/step.rs:42:5\n   | expected u64, found i32\n";
        let witness = extract_counterexample_witness(
            OracleKind::Compiler,
            b"",
            stderr,
            Some(ObligationId(3)),
            true,
        );
        assert_eq!(witness.error_code, "E0308");
        assert_eq!(
            witness.rel_path.as_deref(),
            Some("crates/hexcore-kernel/src/step.rs")
        );
        assert_eq!(witness.line_span, Some((42, 42)));
        assert!(witness.minimal_message.contains("mismatched types"));
        assert!(witness.minimal_message.len() <= hexcore_ports::blackboard::MAX_WITNESS_BYTES);

        let pos = receipt("cargo test", CheckStatus::Passed, 0, true);
        let vacuous_neg = receipt("cargo test", CheckStatus::Passed, 0, true);
        let rej = verify_differential_falsifiability(&pos, &vacuous_neg).unwrap_err();
        assert_eq!(rej.stage, GateStage::Challenger);

        let real_neg = receipt("cargo test", CheckStatus::Failed, 101, true);
        assert!(verify_differential_falsifiability(&pos, &real_neg).is_ok());
    }

    #[test]
    fn extracts_verus_counterexample_witness_variants() {
        let post_err = b"error: postcondition not satisfied\n  --> formal/verus/cloud_policy_verus.rs:142:9\n   |\nverification results:: 17 verified, 1 errors\n";
        let w = extract_counterexample_witness(
            OracleKind::Verus,
            b"",
            post_err,
            Some(ObligationId(9)),
            true,
        );
        assert_eq!(w.oracle_kind, OracleKind::Verus);
        assert_eq!(w.oracle_kind.as_str(), "verus");
        assert_eq!(w.error_code, "VERUS_POSTCONDITION");
        assert_eq!(
            w.rel_path.as_deref(),
            Some("formal/verus/cloud_policy_verus.rs")
        );
        assert_eq!(w.line_span, Some((142, 142)));
        assert!(w.minimal_message.contains("postcondition not satisfied"));

        let ovf_err = b"error: possible arithmetic underflow/overflow\n  --> formal/verus/budget_verus.rs:88:12\n";
        let w_ovf = extract_counterexample_witness(OracleKind::Verus, b"", ovf_err, None, false);
        assert_eq!(w_ovf.error_code, "VERUS_OVERFLOW");
        assert_eq!(w_ovf.line_span, Some((88, 88)));

        let pre_err =
            b"error: precondition not satisfied\n  --> formal/verus/lease_verus.rs:33:5\n";
        let w_pre = extract_counterexample_witness(OracleKind::Verus, b"", pre_err, None, false);
        assert_eq!(w_pre.error_code, "VERUS_PRECONDITION");
    }

    #[test]
    fn anti_escape_scanner_rejects_verus_and_kani_cheats_and_allows_clean_code() {
        // Verus escapes rejected in formal/verus/* and files with verus!
        for (path, bad_src) in [
            (
                "formal/verus/a_verus.rs",
                "verus! { proof fn p() { admit(); } }",
            ),
            (
                "formal/verus/a_verus.rs",
                "verus! { proof fn p(x: int) { assume (x > 0); } }",
            ),
            (
                "formal/verus/a_verus.rs",
                "#[verifier::external_body] fn f() {}",
            ),
            ("formal/verus/a_verus.rs", "#[verifier::external] fn f() {}"),
            (
                "formal/verus/a_verus.rs",
                "#[verifier::exec_allows_no_decreases_clause] fn f() {}",
            ),
            ("formal/verus/a_verus.rs", "fn f() { unsafe { } }"),
            (
                "crates/hexcore-kernel/src/foo.rs",
                "verus! { proof fn p() { admit(); } }",
            ),
        ] {
            assert!(
                audit_candidate_diff_escapes(path, bad_src).is_err(),
                "expected Verus anti-escape rejection for `{path}`: `{bad_src}`"
            );
        }

        // Kani escapes rejected in any .rs file
        for bad_kani in [
            "#[cfg(kani)] mod k { #[kani::proof] fn p() { kani::assume(false); assert!(true); } }",
            "fn prod_fn(x: u32) -> u32 { kani::assume(x < 10); x }",
            "#[cfg(not(kani))] fn fast_path() {}",
            "#[cfg(kani)] mod k { #[kani::proof] #[kani::unwind(0)] fn p() { assert!(true); } }",
            "#[cfg(kani)] mod k { #[kani::proof] #[kani::unwind(1)] fn p() { assert!(true); } }",
        ] {
            assert!(
                audit_candidate_diff_escapes("crates/hexcore-kernel/src/step.rs", bad_kani)
                    .is_err(),
                "expected Kani anti-escape rejection for `{bad_kani}`"
            );
        }

        // Clean Verus spec with #![forbid(unsafe_code)] and comments mentioning forbidden tokens passes.
        let clean_verus = r#"
#![forbid(unsafe_code)]
// Never use admit(), assume(), or external_body in real proofs.
verus! {
    pub fn add_bounded(a: u64, b: u64) -> (out: u64)
        requires a <= 100 && b <= 100,
        ensures out == a + b,
    {
        a + b
    }
}
"#;
        assert!(audit_candidate_diff_escapes("formal/verus/clean_verus.rs", clean_verus).is_ok());

        // Clean Kani harness inside #[cfg(kani)] with real precondition assume + unwind(8) passes.
        let clean_kani = r#"
#![forbid(unsafe_code)]
pub fn add_cap(x: u32) -> u32 { x.saturating_add(1) }
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_add_cap() {
        let x: u32 = kani::any();
        kani::assume(x < u32::MAX);
        assert_eq!(add_cap(x), x + 1);
    }
}
"#;
        assert!(
            audit_candidate_diff_escapes("crates/hexcore-kernel/src/cap.rs", clean_kani).is_ok()
        );

        // String literals mentioning forbidden tokens in non-proof diagnostics must not false-positive.
        let diag_src =
            r#"pub const MSG: &str = "reject kani::assume(false) and #[cfg(not(kani))]";"#;
        assert!(audit_candidate_diff_escapes("adapters/verification/src/lib.rs", diag_src).is_ok());
    }

    #[test]
    fn parses_verus_output_json_and_kani_terse_counterexample_witnesses() {
        let verus_stdout = br#"{
  "func-details": { "cloud_policy_verus::broken": { "obligation_proof_notes": [], "failed_proof_notes": [] } },
  "verification-results": { "encountered-error": true, "encountered-vir-error": false, "success": false, "verified": 12, "errors": 1 }
}"#;
        let verus_stderr = b"error: postcondition not satisfied\n --> formal/verus/cloud_policy_verus.rs:5:17\n  |\n5 |         ensures out == x + 1,\n  |                 ^^^^^^^^^^^^ failed this postcondition\n";
        let vw = extract_counterexample_witness(
            OracleKind::Verus,
            verus_stdout,
            verus_stderr,
            Some(ObligationId(4)),
            true,
        );
        assert_eq!(vw.error_code, "VERUS_POSTCONDITION");
        assert_eq!(
            vw.rel_path.as_deref(),
            Some("formal/verus/cloud_policy_verus.rs")
        );
        assert_eq!(vw.line_span, Some((5, 5)));
        assert!(vw.minimal_message.contains("ensures out == x + 1"));
        assert!(vw.minimal_message.contains("verus: 12 verified, 1 errors"));

        let kani_terse = b"Check 3: foo.assertion.1 - FAILURE\nFailed Checks: assertion failed: cursor <= len\n  in crates/hexcore-kernel/src/surf_fsm.rs:77:9\nVERIFICATION:- FAILED\n";
        let kw = extract_counterexample_witness(OracleKind::Kani, kani_terse, b"", None, false);
        assert_eq!(kw.error_code, "KANI_FAILED");
        assert_eq!(
            kw.rel_path.as_deref(),
            Some("crates/hexcore-kernel/src/surf_fsm.rs")
        );
        assert_eq!(kw.line_span, Some((77, 77)));
        assert!(kw.minimal_message.contains("cursor <= len"));
    }

    #[test]
    fn spec_lock_diff_guard_blocks_spec_mutations_while_allowing_body_synthesis() {
        let verus_base = r#"
verus! {
    pub open spec fn valid_sum(a: int, b: int) -> int { a + b }
    pub fn inc(x: u64) -> (out: u64)
        requires x < 100,
        ensures out == x + 1,
    {
        x
    }
}
"#;
        // Valid body synthesis (with proof block) passes.
        let verus_good_synth = r#"
verus! {
    pub open spec fn valid_sum(a: int, b: int) -> int { a + b }
    pub fn inc(x: u64) -> (out: u64)
        requires x < 100,
        ensures out == x + 1,
    {
        proof { assert(x + 1 <= 100); }
        x + 1
    }
}
"#;
        assert!(
            audit_locked_spec_diff("formal/verus/inc_verus.rs", verus_base, verus_good_synth)
                .is_ok()
        );

        // Weakened `ensures` rejected.
        let verus_bad_ensures = verus_base.replace("ensures out == x + 1,", "ensures out >= x,");
        assert!(
            audit_locked_spec_diff("formal/verus/inc_verus.rs", verus_base, &verus_bad_ensures)
                .is_err()
        );

        // Tightened `requires` rejected.
        let verus_bad_req = verus_base.replace("requires x < 100,", "requires x == 0,");
        assert!(
            audit_locked_spec_diff("formal/verus/inc_verus.rs", verus_base, &verus_bad_req)
                .is_err()
        );

        // Mutated `spec fn` rejected.
        let verus_bad_spec = verus_base.replace("a + b", "a");
        assert!(
            audit_locked_spec_diff("formal/verus/inc_verus.rs", verus_base, &verus_bad_spec)
                .is_err()
        );

        // Inline `#[cfg(kani)]` harness inside production `src/` locked during synthesis.
        let kani_base = r#"
pub fn cap(x: u32) -> u32 { x }
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_cap() {
        let x: u32 = kani::any();
        assert!(cap(x) <= 100);
    }
}
"#;
        let kani_good_synth = kani_base.replace("{ x }", "{ x.min(100) }");
        assert!(
            audit_locked_spec_diff(
                "crates/hexcore-kernel/src/cap.rs",
                kani_base,
                &kani_good_synth
            )
            .is_ok()
        );

        let kani_bad_harness = kani_base.replace("assert!(cap(x) <= 100);", "assert!(true);");
        assert!(
            audit_locked_spec_diff(
                "crates/hexcore-kernel/src/cap.rs",
                kani_base,
                &kani_bad_harness
            )
            .is_err()
        );
    }
}
