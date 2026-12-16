//! Multi-teacher `CouncilDisagreementGrader` and Signet `SGNTCOUN`-compatible
//! binary wire codec.
//!
//! Pure `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]` and zero external
//! dependencies. Wire layout, quorum consensus arithmetic, sorting invariants,
//! and SHA-256 framing match `signet-kernel::telemetry::council` byte-for-byte.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::tool_call::{
    JsonObjectToolCallParser, ToolCallDecision, ToolCallParser, ToolGrammar,
    validate_tool_call_envelope,
};

/// 8-byte magic header matching Signet's signed teacher council receipts.
pub const COUNCIL_RECEIPT_MAGIC: &[u8; 8] = b"SGNTCOUN";
/// Maximum permitted wire size of a teacher council receipt (`1 MiB`).
pub const COUNCIL_RECEIPT_MAX_BYTES: usize = 1_048_576;

const HEADER_LEN: usize = 104;
const VOTE_LEN: usize = 72;
const TRAILER_LEN: usize = 32;

/// Pure `#![no_std]` FIPS 180-4 SHA-256 digest (`O(|data|)` time, `O(|data|)` padded buffer).
#[must_use]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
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

/// Individual teacher vote or aggregated council consensus outcome (`SGNTCOUN` wire byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CouncilVerdict {
    Approved = 0,
    Rejected = 1,
    Abstain = 2,
}

impl TryFrom<u8> for CouncilVerdict {
    type Error = CouncilError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Approved),
            1 => Ok(Self::Rejected),
            2 => Ok(Self::Abstain),
            _ => Err(CouncilError::InvalidKind),
        }
    }
}

/// One immutable teacher ballot inside a [`TeacherCouncilReceipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeacherVote {
    pub teacher_id_sha256: [u8; 32],
    pub model_revision_sha256: [u8; 32],
    pub score_bps: u16,
    pub verdict: CouncilVerdict,
}

/// Cryptographically sealed multi-teacher provenance and quorum consensus receipt (`SGNTCOUN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeacherCouncilReceipt {
    pub version: u32,
    pub flags: u32,
    pub prompt_corpus_sha256: [u8; 32],
    pub candidate_artifact_sha256: [u8; 32],
    pub min_quorum: u16,
    pub approval_threshold_bps: u16,
    pub timestamp_ns: u64,
    pub votes: Vec<TeacherVote>,
    pub final_verdict: CouncilVerdict,
    pub receipt_sha256: [u8; 32],
}

fn is_zero_hash(h: &[u8; 32]) -> bool {
    *h == [0u8; 32]
}

fn evaluate_council_votes(
    votes: &[TeacherVote],
    min_quorum: u16,
    approval_threshold_bps: u16,
) -> Result<CouncilVerdict, CouncilError> {
    if min_quorum == 0 || approval_threshold_bps == 0 || approval_threshold_bps > 10_000 {
        return Err(CouncilError::InvalidReceipt);
    }
    let mut prev_teacher: Option<[u8; 32]> = None;
    let mut decisive: u64 = 0;
    let mut approved: u64 = 0;

    for vote in votes {
        if is_zero_hash(&vote.teacher_id_sha256) || is_zero_hash(&vote.model_revision_sha256) {
            return Err(CouncilError::InvalidReceipt);
        }
        if vote.score_bps > 10_000 {
            return Err(CouncilError::OutOfBounds);
        }
        if let Some(prev) = prev_teacher
            && vote.teacher_id_sha256 <= prev
        {
            return Err(CouncilError::UnsortedOrDuplicate);
        }
        prev_teacher = Some(vote.teacher_id_sha256);

        match vote.verdict {
            CouncilVerdict::Approved => {
                decisive += 1;
                approved += 1;
            }
            CouncilVerdict::Rejected => {
                decisive += 1;
            }
            CouncilVerdict::Abstain => {}
        }
    }

    if decisive < u64::from(min_quorum) {
        Ok(CouncilVerdict::Abstain)
    } else if approved * 10_000 >= decisive * u64::from(approval_threshold_bps) {
        Ok(CouncilVerdict::Approved)
    } else {
        Ok(CouncilVerdict::Rejected)
    }
}

fn write_council_body(
    receipt: &TeacherCouncilReceipt,
    out: &mut Vec<u8>,
) -> Result<(), CouncilError> {
    let vote_count = u32::try_from(receipt.votes.len()).map_err(|_| CouncilError::Overflow)?;
    out.extend_from_slice(COUNCIL_RECEIPT_MAGIC);
    out.extend_from_slice(&receipt.version.to_le_bytes());
    out.extend_from_slice(&receipt.flags.to_le_bytes());
    out.extend_from_slice(&receipt.prompt_corpus_sha256);
    out.extend_from_slice(&receipt.candidate_artifact_sha256);
    out.extend_from_slice(&receipt.min_quorum.to_le_bytes());
    out.extend_from_slice(&receipt.approval_threshold_bps.to_le_bytes());
    out.push(receipt.final_verdict as u8);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&receipt.timestamp_ns.to_le_bytes());
    out.extend_from_slice(&vote_count.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);

    for vote in &receipt.votes {
        out.extend_from_slice(&vote.teacher_id_sha256);
        out.extend_from_slice(&vote.model_revision_sha256);
        out.extend_from_slice(&vote.score_bps.to_le_bytes());
        out.push(vote.verdict as u8);
        out.extend_from_slice(&[0u8; 5]);
    }
    Ok(())
}

/// Computes the canonical 32-byte SHA-256 digest over a [`TeacherCouncilReceipt`].
///
/// Complexity: `O(V)` time and `O(V)` auxiliary space where `V = receipt.votes.len()`.
#[must_use]
pub fn compute_council_receipt_sha256(receipt: &TeacherCouncilReceipt) -> [u8; 32] {
    let mut body = Vec::with_capacity(HEADER_LEN + receipt.votes.len() * VOTE_LEN);
    let _ = write_council_body(receipt, &mut body);
    sha256_digest(&body)
}

impl TeacherCouncilReceipt {
    /// Validates provenance and votes, computes deterministic quorum consensus,
    /// and seals the receipt with its canonical 32-byte SHA-256 digest (`O(V)`).
    pub fn seal(
        prompt_corpus_sha256: [u8; 32],
        candidate_artifact_sha256: [u8; 32],
        min_quorum: u16,
        approval_threshold_bps: u16,
        timestamp_ns: u64,
        votes: Vec<TeacherVote>,
    ) -> Result<Self, CouncilError> {
        if is_zero_hash(&prompt_corpus_sha256)
            || is_zero_hash(&candidate_artifact_sha256)
            || timestamp_ns == 0
        {
            return Err(CouncilError::InvalidReceipt);
        }
        let final_verdict = evaluate_council_votes(&votes, min_quorum, approval_threshold_bps)?;
        let mut receipt = Self {
            version: 1,
            flags: 0,
            prompt_corpus_sha256,
            candidate_artifact_sha256,
            min_quorum,
            approval_threshold_bps,
            timestamp_ns,
            votes,
            final_verdict,
            receipt_sha256: [0u8; 32],
        };
        receipt.receipt_sha256 = compute_council_receipt_sha256(&receipt);
        Ok(receipt)
    }
}

/// Verifies all provenance, ballot uniqueness, quorum consensus, and SHA-256 invariants (`O(V)`).
pub fn verify_teacher_council_receipt(receipt: &TeacherCouncilReceipt) -> Result<(), CouncilError> {
    if receipt.version != 1 {
        return Err(CouncilError::UnsupportedVersion);
    }
    if receipt.flags != 0 {
        return Err(CouncilError::NonZeroReservedOrFlags);
    }
    if is_zero_hash(&receipt.prompt_corpus_sha256)
        || is_zero_hash(&receipt.candidate_artifact_sha256)
        || receipt.timestamp_ns == 0
    {
        return Err(CouncilError::InvalidReceipt);
    }
    let expected_verdict = evaluate_council_votes(
        &receipt.votes,
        receipt.min_quorum,
        receipt.approval_threshold_bps,
    )?;
    if receipt.final_verdict != expected_verdict {
        return Err(CouncilError::InvalidReceipt);
    }
    let expected_sha = compute_council_receipt_sha256(receipt);
    if !constant_time_eq_32(&receipt.receipt_sha256, &expected_sha) {
        return Err(CouncilError::ProofMismatch);
    }
    Ok(())
}

/// Encodes a verified [`TeacherCouncilReceipt`] into signed `SGNTCOUN` wire bytes (`O(V)`).
pub fn encode_teacher_council_receipt(
    receipt: &TeacherCouncilReceipt,
) -> Result<Vec<u8>, CouncilError> {
    verify_teacher_council_receipt(receipt)?;
    let total_len = HEADER_LEN
        .checked_add(
            receipt
                .votes
                .len()
                .checked_mul(VOTE_LEN)
                .ok_or(CouncilError::Overflow)?,
        )
        .and_then(|v| v.checked_add(TRAILER_LEN))
        .ok_or(CouncilError::Overflow)?;
    if total_len > COUNCIL_RECEIPT_MAX_BYTES {
        return Err(CouncilError::ExceedsMaxSize);
    }

    let mut buf = Vec::with_capacity(total_len);
    write_council_body(receipt, &mut buf)?;
    let digest = sha256_digest(&buf);
    buf.extend_from_slice(&digest);
    Ok(buf)
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, CouncilError> {
    let slice = bytes.get(off..off + 2).ok_or(CouncilError::TooShort)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, CouncilError> {
    let slice = bytes.get(off..off + 4).ok_or(CouncilError::TooShort)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, CouncilError> {
    let slice = bytes.get(off..off + 8).ok_or(CouncilError::TooShort)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_sha256(bytes: &[u8], off: usize) -> Result<[u8; 32], CouncilError> {
    let slice = bytes.get(off..off + 32).ok_or(CouncilError::TooShort)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Decodes and verifies a signed `SGNTCOUN` wire frame into a [`TeacherCouncilReceipt`] (`O(V)`).
pub fn decode_teacher_council_receipt(bytes: &[u8]) -> Result<TeacherCouncilReceipt, CouncilError> {
    if bytes.len() > COUNCIL_RECEIPT_MAX_BYTES {
        return Err(CouncilError::ExceedsMaxSize);
    }
    if bytes.len() < HEADER_LEN + TRAILER_LEN {
        return Err(CouncilError::TooShort);
    }
    if bytes.get(..8) != Some(COUNCIL_RECEIPT_MAGIC) {
        return Err(CouncilError::BadMagic);
    }
    let body_len = bytes.len() - TRAILER_LEN;
    let body = &bytes[..body_len];
    let receipt_sha256 = read_sha256(bytes, body_len)?;
    let expected_trailer = sha256_digest(body);
    if !constant_time_eq_32(&receipt_sha256, &expected_trailer) {
        return Err(CouncilError::ProofMismatch);
    }

    let version = read_u32_le(body, 8)?;
    let flags = read_u32_le(body, 12)?;
    let prompt_corpus_sha256 = read_sha256(body, 16)?;
    let candidate_artifact_sha256 = read_sha256(body, 48)?;
    let min_quorum = read_u16_le(body, 80)?;
    let approval_threshold_bps = read_u16_le(body, 82)?;
    let final_verdict = CouncilVerdict::try_from(body[84])?;
    if body[85..88] != [0, 0, 0] || body[100..104] != [0, 0, 0, 0] {
        return Err(CouncilError::NonZeroReservedOrFlags);
    }
    let timestamp_ns = read_u64_le(body, 88)?;
    let vote_count = read_u32_le(body, 96)? as usize;

    let expected_body_len = HEADER_LEN
        .checked_add(
            vote_count
                .checked_mul(VOTE_LEN)
                .ok_or(CouncilError::Overflow)?,
        )
        .ok_or(CouncilError::Overflow)?;
    if body.len() != expected_body_len {
        return Err(CouncilError::CountMismatch);
    }

    let mut votes = Vec::with_capacity(vote_count);
    for idx in 0..vote_count {
        let off = HEADER_LEN + idx * VOTE_LEN;
        if body[off + 67..off + 72] != [0, 0, 0, 0, 0] {
            return Err(CouncilError::NonZeroReservedOrFlags);
        }
        votes.push(TeacherVote {
            teacher_id_sha256: read_sha256(body, off)?,
            model_revision_sha256: read_sha256(body, off + 32)?,
            score_bps: read_u16_le(body, off + 64)?,
            verdict: CouncilVerdict::try_from(body[off + 66])?,
        });
    }

    let receipt = TeacherCouncilReceipt {
        version,
        flags,
        prompt_corpus_sha256,
        candidate_artifact_sha256,
        min_quorum,
        approval_threshold_bps,
        timestamp_ns,
        votes,
        final_verdict,
        receipt_sha256,
    };
    verify_teacher_council_receipt(&receipt)?;
    Ok(receipt)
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

/// Stateless deterministic multi-teacher council grader emitting `SGNTCOUN` wire receipts
/// and pairwise disagreement contrast records.
pub struct CouncilDisagreementGrader;

impl CouncilDisagreementGrader {
    /// Scores all teacher traces via deterministic verifier rules, seals a Signet-compatible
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
    /// [`ToolCallParser`], seals a Signet-compatible `SGNTCOUN` receipt, and extracts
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
    let mut buf = Vec::with_capacity(
        trace.output_text.len() + trace.tool_calls_raw.as_deref().map_or(0, str::len) + 16,
    );
    buf.extend_from_slice(&(trace.output_text.len() as u64).to_le_bytes());
    buf.extend_from_slice(trace.output_text.as_bytes());
    if let Some(tc) = &trace.tool_calls_raw {
        buf.extend_from_slice(&(tc.len() as u64).to_le_bytes());
        buf.extend_from_slice(tc.as_bytes());
    } else {
        buf.extend_from_slice(&0u64.to_le_bytes());
    }
    sha256_digest(&buf)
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
