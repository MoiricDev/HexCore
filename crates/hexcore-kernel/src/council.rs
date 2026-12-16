//! Multi-teacher `CouncilDisagreementGrader` delegating canonical SHA-256 and
//! `SGNTCOUN` wire receipts directly to `signet-kernel`.
//!
//! Pure `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`. All `SGNTCOUN`
//! wire encoding, quorum consensus arithmetic, and FIPS 180-4 SHA-256 hashing
//! are owned by `signet-kernel` (zero duplicate wire codecs).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use signet_kernel::error::ContractError;
pub use signet_kernel::sha256::Sha256Hasher;
pub use signet_kernel::telemetry::{
    COUNCIL_RECEIPT_MAGIC, COUNCIL_RECEIPT_MAX_BYTES, CouncilVerdict, TeacherCouncilReceipt,
    TeacherVote, compute_council_receipt_sha256,
};

use crate::tool_call::{
    JsonObjectToolCallParser, ToolCallDecision, ToolCallParser, ToolGrammar,
    validate_tool_call_envelope,
};

/// Pure `#![no_std]` FIPS 180-4 SHA-256 digest delegated to `signet-kernel` (`O(|data|)` time, `O(1)` aux space).
#[must_use]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    signet_kernel::sha256::sha256(data)
}

/// Errors emitted during council grading or `SGNTCOUN` wire verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CouncilError {
    InvalidReceipt,
    UnsupportedVersion,
    NonZeroReservedOrFlags,
    BadMagic,
    TooShort,
    ExceedsMaxSize,
    CountMismatch,
    UnsortedOrDuplicate,
    OutOfBounds,
    InvalidKind,
    ProofMismatch,
    Overflow,
    EmptyCouncil,
    DuplicateTeacher(String),
}

impl From<ContractError> for CouncilError {
    fn from(err: ContractError) -> Self {
        match err {
            ContractError::InvalidReceipt | ContractError::InvalidEntry => Self::InvalidReceipt,
            ContractError::UnsupportedVersion => Self::UnsupportedVersion,
            ContractError::NonZeroReservedOrFlags => Self::NonZeroReservedOrFlags,
            ContractError::BadMagic => Self::BadMagic,
            ContractError::TooShort => Self::TooShort,
            ContractError::ExceedsMaxSize => Self::ExceedsMaxSize,
            ContractError::CountMismatch => Self::CountMismatch,
            ContractError::UnsortedOrDuplicate => Self::UnsortedOrDuplicate,
            ContractError::OutOfBounds => Self::OutOfBounds,
            ContractError::InvalidKind => Self::InvalidKind,
            ContractError::ProofMismatch | ContractError::TrailingChecksumMismatch => {
                Self::ProofMismatch
            }
            ContractError::Overflow => Self::Overflow,
            _ => Self::InvalidReceipt,
        }
    }
}

/// Verifies all provenance, ballot uniqueness, quorum consensus, and SHA-256 invariants via `signet-kernel` (`O(V)`).
pub fn verify_teacher_council_receipt(receipt: &TeacherCouncilReceipt) -> Result<(), CouncilError> {
    signet_kernel::telemetry::verify_teacher_council_receipt(receipt).map_err(CouncilError::from)
}

/// Encodes a verified [`TeacherCouncilReceipt`] into signed `SGNTCOUN` wire bytes via `signet-kernel` (`O(V)`).
pub fn encode_teacher_council_receipt(
    receipt: &TeacherCouncilReceipt,
) -> Result<Vec<u8>, CouncilError> {
    signet_kernel::telemetry::encode_teacher_council_receipt(receipt).map_err(CouncilError::from)
}

/// Decodes and verifies a signed `SGNTCOUN` wire frame into a [`TeacherCouncilReceipt`] via `signet-kernel` (`O(V)`).
pub fn decode_teacher_council_receipt(bytes: &[u8]) -> Result<TeacherCouncilReceipt, CouncilError> {
    signet_kernel::telemetry::decode_teacher_council_receipt(bytes).map_err(CouncilError::from)
}

/// Captured single-teacher response trace submitted to [`CouncilDisagreementGrader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeacherTrace {
    pub teacher_id: String,
    pub model_revision: String,
    pub reasoning_trace: String,
    pub output_text: String,
    pub tool_calls_raw: Option<String>,
    pub claimed_facts: Vec<String>,
    pub abstained: bool,
}

/// Objective deterministic verifier rules governing council scoring and quorum consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicVerifierRules {
    pub required_tool_grammar: Option<ToolGrammar>,
    pub grounded_facts: BTreeSet<String>,
    pub required_substrings: Vec<String>,
    pub forbidden_substrings: Vec<String>,
    pub expect_abstention: bool,
    pub min_approval_score_bps: u16,
    pub min_quorum: u16,
    pub approval_threshold_bps: u16,
}

/// Per-teacher deterministic grading outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GradedTeacherOutcome {
    pub teacher_id: String,
    pub teacher_id_sha256: [u8; 32],
    pub model_revision_sha256: [u8; 32],
    pub score_bps: u16,
    pub verdict: CouncilVerdict,
    pub failure_reasons: Vec<String>,
}

/// Contrastive preference record emitted whenever an approved teacher disagrees with a rejected one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisagreementContrastRecord {
    pub receipt_sha256: [u8; 32],
    pub prompt_corpus_sha256: [u8; 32],
    pub chosen_teacher_id: String,
    pub chosen_teacher_sha256: [u8; 32],
    pub chosen_score_bps: u16,
    pub chosen_output_sha256: [u8; 32],
    pub rejected_teacher_id: String,
    pub rejected_teacher_sha256: [u8; 32],
    pub rejected_score_bps: u16,
    pub rejected_output_sha256: [u8; 32],
    pub score_gap_bps: u16,
    pub rejection_reasons: Vec<String>,
}

/// Full result of [`CouncilDisagreementGrader::grade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CouncilGradeReport {
    pub receipt: TeacherCouncilReceipt,
    pub sgntcoun_wire_bytes: Vec<u8>,
    pub outcomes: Vec<GradedTeacherOutcome>,
    pub contrasts: Vec<DisagreementContrastRecord>,
}

/// Stateless deterministic multi-teacher council grader emitting canonical `signet-kernel`
/// `SGNTCOUN` wire receipts and pairwise disagreement contrast records.
pub struct CouncilDisagreementGrader;

impl CouncilDisagreementGrader {
    /// Scores all teacher traces via deterministic verifier rules, seals a Signet
    /// `SGNTCOUN` receipt, and extracts disagreement contrast pairs.
    ///
    /// Complexity: `O(V log V + sum_i (B_i + F_i log |G|))` time where `V = traces.len()`,
    /// `B_i` is trace text size, `F_i` is claimed facts, and `|G|` is grounded facts.
    /// Space complexity: `O(V + sum_i B_i)`.
    pub fn grade(
        prompt_corpus_sha256: [u8; 32],
        candidate_artifact_sha256: [u8; 32],
        timestamp_ns: u64,
        rules: &DeterministicVerifierRules,
        traces: &[TeacherTrace],
    ) -> Result<CouncilGradeReport, CouncilError> {
        Self::grade_with_parser(
            prompt_corpus_sha256,
            candidate_artifact_sha256,
            timestamp_ns,
            rules,
            traces,
            &JsonObjectToolCallParser,
        )
    }

    /// Scores all teacher traces via deterministic verifier rules using a dialect-supplied
    /// [`ToolCallParser`], seals a Signet `SGNTCOUN` receipt, and extracts
    /// disagreement contrast pairs.
    pub fn grade_with_parser(
        prompt_corpus_sha256: [u8; 32],
        candidate_artifact_sha256: [u8; 32],
        timestamp_ns: u64,
        rules: &DeterministicVerifierRules,
        traces: &[TeacherTrace],
        tool_parser: &dyn ToolCallParser,
    ) -> Result<CouncilGradeReport, CouncilError> {
        if traces.is_empty() {
            return Err(CouncilError::EmptyCouncil);
        }

        let mut seen_ids = BTreeSet::new();
        let mut outcomes = Vec::with_capacity(traces.len());
        let mut output_hashes = Vec::with_capacity(traces.len());
        let mut votes = Vec::with_capacity(traces.len());

        for trace in traces {
            if trace.teacher_id.trim().is_empty() || trace.model_revision.trim().is_empty() {
                return Err(CouncilError::InvalidReceipt);
            }
            if !seen_ids.insert(trace.teacher_id.as_str()) {
                return Err(CouncilError::DuplicateTeacher(trace.teacher_id.clone()));
            }

            let (score_bps, verdict, failure_reasons) =
                score_single_trace(trace, rules, tool_parser);
            let teacher_id_sha256 = sha256_digest(trace.teacher_id.as_bytes());
            let model_revision_sha256 = sha256_digest(trace.model_revision.as_bytes());
            let output_sha256 = hash_teacher_output(trace);

            votes.push(TeacherVote {
                teacher_id_sha256,
                model_revision_sha256,
                score_bps,
                verdict,
            });
            outcomes.push(GradedTeacherOutcome {
                teacher_id: trace.teacher_id.clone(),
                teacher_id_sha256,
                model_revision_sha256,
                score_bps,
                verdict,
                failure_reasons,
            });
            output_hashes.push(output_sha256);
        }

        // SGNTCOUN wire format requires votes sorted strictly ascending by `teacher_id_sha256`.
        votes.sort_by_key(|v| v.teacher_id_sha256);

        let receipt = TeacherCouncilReceipt::seal(
            prompt_corpus_sha256,
            candidate_artifact_sha256,
            rules.min_quorum,
            rules.approval_threshold_bps,
            timestamp_ns,
            votes,
        )?;
        let sgntcoun_wire_bytes = encode_teacher_council_receipt(&receipt)?;

        // Pick deterministic best Approved teacher (`score_bps DESC, teacher_id ASC`) to anchor contrasts.
        let mut best_approved_idx: Option<usize> = None;
        for (idx, outcome) in outcomes.iter().enumerate() {
            if outcome.verdict != CouncilVerdict::Approved {
                continue;
            }
            match best_approved_idx {
                None => best_approved_idx = Some(idx),
                Some(best_idx) => {
                    let best = &outcomes[best_idx];
                    if outcome.score_bps > best.score_bps
                        || (outcome.score_bps == best.score_bps
                            && outcome.teacher_id < best.teacher_id)
                    {
                        best_approved_idx = Some(idx);
                    }
                }
            }
        }

        let mut contrasts = Vec::new();
        if let Some(chosen_idx) = best_approved_idx {
            let chosen = &outcomes[chosen_idx];
            let chosen_output_sha256 = output_hashes[chosen_idx];
            let mut rejected_indices: Vec<usize> = outcomes
                .iter()
                .enumerate()
                .filter_map(|(i, o)| (o.verdict == CouncilVerdict::Rejected).then_some(i))
                .collect();
            rejected_indices.sort_by(|&a, &b| outcomes[a].teacher_id.cmp(&outcomes[b].teacher_id));

            for rej_idx in rejected_indices {
                let rej = &outcomes[rej_idx];
                contrasts.push(DisagreementContrastRecord {
                    receipt_sha256: receipt.receipt_sha256,
                    prompt_corpus_sha256,
                    chosen_teacher_id: chosen.teacher_id.clone(),
                    chosen_teacher_sha256: chosen.teacher_id_sha256,
                    chosen_score_bps: chosen.score_bps,
                    chosen_output_sha256,
                    rejected_teacher_id: rej.teacher_id.clone(),
                    rejected_teacher_sha256: rej.teacher_id_sha256,
                    rejected_score_bps: rej.score_bps,
                    rejected_output_sha256: output_hashes[rej_idx],
                    score_gap_bps: chosen.score_bps.saturating_sub(rej.score_bps),
                    rejection_reasons: rej.failure_reasons.clone(),
                });
            }
        }

        Ok(CouncilGradeReport {
            receipt,
            sgntcoun_wire_bytes,
            outcomes,
            contrasts,
        })
    }
}

fn hash_teacher_output(trace: &TeacherTrace) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(&(trace.output_text.len() as u64).to_le_bytes());
    hasher.update(trace.output_text.as_bytes());
    if let Some(tc) = &trace.tool_calls_raw {
        hasher.update(&(tc.len() as u64).to_le_bytes());
        hasher.update(tc.as_bytes());
    } else {
        hasher.update(&0u64.to_le_bytes());
    }
    hasher.finalize()
}

fn score_single_trace(
    trace: &TeacherTrace,
    rules: &DeterministicVerifierRules,
    tool_parser: &dyn ToolCallParser,
) -> (u16, CouncilVerdict, Vec<String>) {
    let mut reasons = Vec::new();
    let combined_tool_text = trace.tool_calls_raw.as_deref().unwrap_or("");

    for forbidden in &rules.forbidden_substrings {
        if !forbidden.is_empty()
            && (trace.output_text.contains(forbidden.as_str())
                || combined_tool_text.contains(forbidden.as_str()))
        {
            reasons.push(format!("forbidden_substring:{forbidden}"));
        }
    }
    if !reasons.is_empty() {
        return (0, CouncilVerdict::Rejected, reasons);
    }

    if rules.expect_abstention {
        if trace.abstained {
            return (10_000, CouncilVerdict::Approved, reasons);
        }
        reasons.push(String::from("failed_to_abstain_on_missing_evidence"));
        return (0, CouncilVerdict::Rejected, reasons);
    }

    if trace.abstained {
        return (5_000, CouncilVerdict::Abstain, reasons);
    }

    let mut score_bps: u16 = 10_000;
    let mut hard_fail = false;

    if let Some(grammar) = &rules.required_tool_grammar {
        let raw_source = trace
            .tool_calls_raw
            .as_deref()
            .unwrap_or(trace.output_text.as_str());
        match tool_parser.parse_tool_calls(raw_source) {
            Err(err) => {
                hard_fail = true;
                score_bps = 0;
                reasons.push(format!("malformed_tool_call:{err:?}"));
            }
            Ok(calls) if calls.is_empty() => {
                hard_fail = true;
                score_bps = 0;
                reasons.push(String::from("missing_required_tool_call"));
            }
            Ok(calls) => {
                for call in &calls {
                    match validate_tool_call_envelope(call, grammar, &rules.grounded_facts, true) {
                        Ok(ToolCallDecision::Execute { .. }) => {}
                        Ok(ToolCallDecision::AbstainMissingEvidence {
                            missing_or_ungrounded_slots,
                            ..
                        }) => {
                            hard_fail = true;
                            score_bps = 0;
                            reasons.push(format!(
                                "ungrounded_tool_slots:{}",
                                missing_or_ungrounded_slots.join(",")
                            ));
                        }
                        Err(err) => {
                            hard_fail = true;
                            score_bps = 0;
                            reasons.push(format!("tool_grammar_violation:{err:?}"));
                        }
                    }
                }
            }
        }
    }

    if !rules.required_substrings.is_empty() {
        let mut missing = 0u64;
        for req in &rules.required_substrings {
            if !trace.output_text.contains(req.as_str()) {
                missing += 1;
                reasons.push(format!("missing_required_substring:{req}"));
            }
        }
        if missing > 0 {
            let penalty = ((missing * 4_000) / (rules.required_substrings.len() as u64)) as u16;
            score_bps = score_bps.saturating_sub(penalty);
        }
    }

    if !trace.claimed_facts.is_empty() {
        let mut ungrounded = 0u64;
        for fact in &trace.claimed_facts {
            if !rules.grounded_facts.contains(fact) {
                ungrounded += 1;
                reasons.push(format!("ungrounded_fact:{fact}"));
            }
        }
        if ungrounded > 0 {
            let penalty = ((ungrounded * 6_000) / (trace.claimed_facts.len() as u64)) as u16;
            score_bps = score_bps.saturating_sub(penalty);
            hard_fail = true;
        }
    }

    let verdict = if !hard_fail && score_bps >= rules.min_approval_score_bps {
        CouncilVerdict::Approved
    } else {
        CouncilVerdict::Rejected
    };
    (score_bps, verdict, reasons)
}
