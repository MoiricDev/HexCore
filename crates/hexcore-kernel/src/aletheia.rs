//! Neurosymbolic Aletheia Lattice: span-inclusion proofs, fixed-point `Q0.16`
//! Value-of-Computation external-probe gating, and paraconsistent bitemporal
//! claim resolution.
//!
//! Compiles strictly `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]` and
//! zero ambient I/O.
//!
//! Time complexity:
//! - [`verify_span_inclusion`]: `O(1)` relative to `doc_bytes.len()` (`O(byte_len)` quote slice check).
//! - [`evaluate_voc_net_gate`] / [`decide_voc_net_gate`]: `O(1)` integer `Q0.16` arithmetic.
//! - [`resolve_claims`] / [`resolve_claim_groups`]: `O(C log C)` for `C` candidate claims.
//!
//! Space complexity:
//! - `O(1)` for span verification and VoC gating.
//! - `O(C)` auxiliary space for bitemporal claim resolution.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::epistemic::{EpistemicStatus, Q16_ONE};

/// Default minimum net Value-of-Computation (`~0.125` in `Q0.16`) required to warrant
/// an external network knowledge probe when local Realms/blackboard cache misses or expires.
pub const DEFAULT_VOC_NET_THRESHOLD_Q16: u16 = 8_192;

/// Authority tier of a source in the Aletheia epistemic lattice (`Tier 1 > Tier 2 > Tier 3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceTier {
    /// Primary authority: official registries, vendor APIs, canonical releases, or specs (`Tier 1`).
    PrimaryAuthority = 1,
    /// Peer-reviewed literature: arXiv preprints, published papers, formal technical reports (`Tier 2`).
    PeerReviewed = 2,
    /// Secondary web pages, blogs, mirrors, or uncurated summaries (`Tier 3`).
    SecondaryWeb = 3,
}

impl SourceTier {
    /// Numeric lattice tier rank (`1` = highest authority, `3` = lowest; `O(1)`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::PrimaryAuthority => 1,
            Self::PeerReviewed => 2,
            Self::SecondaryWeb => 3,
        }
    }

    /// Canonical lowercase label (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryAuthority => "primary_authority",
            Self::PeerReviewed => "peer_reviewed",
            Self::SecondaryWeb => "secondary_web",
        }
    }

    /// Fixed-point `Q0.16` baseline authority prior (`O(1)`).
    #[must_use]
    pub const fn authority_weight_q16(self) -> u16 {
        match self {
            Self::PrimaryAuthority => Q16_ONE,
            Self::PeerReviewed => 49_152,
            Self::SecondaryWeb => 24_576,
        }
    }

    /// Returns `true` when `self` has strictly higher authority than `other` (`O(1)`).
    #[must_use]
    pub const fn dominates(self, other: Self) -> bool {
        self.rank() < other.rank()
    }
}

/// Subject-predicate-object factual triple anchored by [`SpanInclusionProof`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimTriple {
    pub subject: String,
    pub predicate: String,
    pub object: String,
}

impl ClaimTriple {
    /// Constructs a [`ClaimTriple`] (`O(1)`).
    #[must_use]
    pub fn new(
        subject: impl Into<String>,
        predicate: impl Into<String>,
        object: impl Into<String>,
    ) -> Self {
        Self {
            subject: subject.into(),
            predicate: predicate.into(),
            object: object.into(),
        }
    }

    /// Returns the functional `(subject, predicate)` conflict key (`O(1)`).
    #[must_use]
    pub fn conflict_key(&self) -> (&str, &str) {
        (self.subject.as_str(), self.predicate.as_str())
    }
}

/// Byte-exact cryptographic span inclusion proof tying a quote to a SHA-256 document digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpanInclusionProof {
    pub doc_sha256: [u8; 32],
    pub byte_offset: u32,
    pub byte_len: u32,
}

/// Verifies in `O(1)` relative to `doc_bytes.len()` (and `O(byte_len)` quote slice equality)
/// that `verbatim_quote` occurs at `proof.byte_offset..proof.byte_offset + proof.byte_len`
/// inside `doc_bytes` and that `proof.doc_sha256` matches `computed_sha256`.
///
/// Rejects empty quotes, zero-length spans, arithmetic overflow, out-of-bounds spans,
/// digest mismatches, and byte mismatches.
#[must_use]
pub fn verify_span_inclusion(
    doc_bytes: &[u8],
    verbatim_quote: &str,
    proof: &SpanInclusionProof,
    computed_sha256: [u8; 32],
) -> bool {
    if verbatim_quote.is_empty() || proof.byte_len == 0 {
        return false;
    }
    let mut diff = 0u8;
    let mut idx = 0usize;
    while idx < 32 {
        diff |= proof.doc_sha256[idx] ^ computed_sha256[idx];
        idx += 1;
    }
    if diff != 0 {
        return false;
    }
    let Ok(start) = usize::try_from(proof.byte_offset) else {
        return false;
    };
    let Ok(len) = usize::try_from(proof.byte_len) else {
        return false;
    };
    if len != verbatim_quote.len() {
        return false;
    }
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    if end > doc_bytes.len() {
        return false;
    }
    &doc_bytes[start..end] == verbatim_quote.as_bytes()
}

/// Fixed-point `Q0.16` input evaluated by the local-first Value-of-Computation gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VocNetGateInput {
    /// `true` when Realms or the epistemic blackboard holds a matching grounded entry.
    pub local_fresh_hit: bool,
    /// Age in seconds of the local entry when `local_fresh_hit` is `true`.
    pub local_age_s: u64,
    /// Freshness TTL in seconds (`local_age_s < local_ttl_s` counts as fresh).
    pub local_ttl_s: u64,
    /// Epistemic uncertainty (`0..=65_535` in `Q0.16`).
    pub epistemic_uncertainty_q16: u16,
    /// Expected decision utility of resolving the gap (`0..=65_535` in `Q0.16`).
    pub expected_utility_q16: u16,
    /// Normalized latency/network/token cost penalty (`0..=65_535` in `Q0.16`).
    pub probe_cost_q16: u16,
    /// Minimum net VoC threshold (`Q0.16`) required to warrant an external probe.
    pub min_voc_threshold_q16: u16,
    /// Whether policy and runtime configuration permit outbound network probes.
    pub network_permitted: bool,
}

impl Default for VocNetGateInput {
    fn default() -> Self {
        Self {
            local_fresh_hit: false,
            local_age_s: 0,
            local_ttl_s: 0,
            epistemic_uncertainty_q16: 0,
            expected_utility_q16: 0,
            probe_cost_q16: 0,
            min_voc_threshold_q16: DEFAULT_VOC_NET_THRESHOLD_Q16,
            network_permitted: false,
        }
    }
}

/// Action selected by the Value-of-Computation external-probe gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VocNetGateDecision {
    /// Fresh local Realms or blackboard entry satisfies the query with zero network I/O.
    LocalCacheHit,
    /// Local entry missed or expired and expected net VoC exceeds threshold under policy.
    ExternalProbeWarranted,
    /// Expected net VoC is below threshold or outbound probing is disallowed.
    AbstainLowVoc,
}

impl VocNetGateDecision {
    /// Canonical lowercase label (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalCacheHit => "local_cache_hit",
            Self::ExternalProbeWarranted => "external_probe_warranted",
            Self::AbstainLowVoc => "abstain_low_voc",
        }
    }
}

/// Full fixed-point outcome emitted by [`evaluate_voc_net_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VocNetGateOutcome {
    pub decision: VocNetGateDecision,
    pub evoi_q16: u16,
    pub net_voc_q16: u16,
    pub local_ttl_remaining_s: u64,
}

/// Evaluates the local-first `Q0.16` Value-of-Computation gate (`O(1)` time & space).
///
/// Local Realms/blackboard freshness (`local_fresh_hit && local_age_s < local_ttl_s`)
/// always short-circuits to [`VocNetGateDecision::LocalCacheHit`] before any external
/// VoC calculation.
#[must_use]
pub const fn evaluate_voc_net_gate(input: &VocNetGateInput) -> VocNetGateOutcome {
    if input.local_fresh_hit && input.local_age_s < input.local_ttl_s {
        return VocNetGateOutcome {
            decision: VocNetGateDecision::LocalCacheHit,
            evoi_q16: 0,
            net_voc_q16: 0,
            local_ttl_remaining_s: input.local_ttl_s - input.local_age_s,
        };
    }

    let evoi_u32 = (input.epistemic_uncertainty_q16 as u32)
        .saturating_mul(input.expected_utility_q16 as u32)
        / (Q16_ONE as u32);
    let evoi_q16 = if evoi_u32 > (Q16_ONE as u32) {
        Q16_ONE
    } else {
        evoi_u32 as u16
    };
    let net_voc_q16 = evoi_q16.saturating_sub(input.probe_cost_q16);

    let decision =
        if !input.network_permitted || net_voc_q16 == 0 || net_voc_q16 < input.min_voc_threshold_q16
        {
            VocNetGateDecision::AbstainLowVoc
        } else {
            VocNetGateDecision::ExternalProbeWarranted
        };

    VocNetGateOutcome {
        decision,
        evoi_q16,
        net_voc_q16,
        local_ttl_remaining_s: 0,
    }
}

/// Convenience wrapper returning only the [`VocNetGateDecision`] (`O(1)`).
#[must_use]
pub const fn decide_voc_net_gate(input: &VocNetGateInput) -> VocNetGateDecision {
    evaluate_voc_net_gate(input).decision
}

/// Span-verified claim candidate entering the bitemporal Aletheia lattice.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedClaimCandidate {
    pub triple: ClaimTriple,
    pub tier: SourceTier,
    /// Epoch timestamp (seconds) from which the asserted fact is valid in the domain.
    pub valid_from: u64,
    /// Optional inclusive upper valid-time bound (seconds); expired when `< now_epoch_s`.
    pub valid_to: Option<u64>,
    /// Epoch timestamp (seconds) when the runtime observed/fetched this evidence.
    pub observed_at: u64,
    pub source_id: String,
    pub verbatim_quote: String,
    pub span_proof: SpanInclusionProof,
    /// Explicit same-tier supersession marker (for example errata, retractions, or new releases).
    pub supersedes: bool,
}

impl VerifiedClaimCandidate {
    /// Verifies `self.span_proof` against `doc_bytes` and `computed_sha256` (`O(1)` relative
    /// to `doc_bytes.len()`), returning `Some(self)` only on exact byte inclusion.
    #[must_use]
    pub fn into_verified(
        self,
        doc_bytes: &[u8],
        computed_sha256: [u8; 32],
    ) -> Option<Self> {
        if verify_span_inclusion(
            doc_bytes,
            &self.verbatim_quote,
            &self.span_proof,
            computed_sha256,
        ) {
            Some(self)
        } else {
            None
        }
    }

    /// Returns `true` when the claim has a non-empty span anchor and is valid at `now_epoch_s` (`O(1)`).
    #[must_use]
    pub const fn is_active_at(&self, now_epoch_s: u64) -> bool {
        if self.verbatim_quote.is_empty() || self.span_proof.byte_len == 0 {
            return false;
        }
        if self.valid_from > now_epoch_s {
            return false;
        }
        match self.valid_to {
            Some(end) => now_epoch_s <= end,
            None => true,
        }
    }

    /// Returns `true` when the claim is unanchored or past its `valid_to` bound (`O(1)`).
    #[must_use]
    pub const fn is_expired_or_unanchored_at(&self, now_epoch_s: u64) -> bool {
        if self.verbatim_quote.is_empty() || self.span_proof.byte_len == 0 {
            return true;
        }
        match self.valid_to {
            Some(end) => now_epoch_s > end,
            None => false,
        }
    }
}

/// Witness record preserved in [`ResolutionOutcome`] for both warranted and invalidated/contested claims.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimWitness {
    pub triple: ClaimTriple,
    pub tier: SourceTier,
    pub valid_from: u64,
    pub valid_to: Option<u64>,
    pub observed_at: u64,
    pub source_id: String,
    pub verbatim_quote: String,
    pub span_proof: SpanInclusionProof,
    pub status: EpistemicStatus,
}

impl ClaimWitness {
    fn from_candidate(candidate: &VerifiedClaimCandidate, status: EpistemicStatus) -> Self {
        Self {
            triple: candidate.triple.clone(),
            tier: candidate.tier,
            valid_from: candidate.valid_from,
            valid_to: candidate.valid_to,
            observed_at: candidate.observed_at,
            source_id: candidate.source_id.clone(),
            verbatim_quote: candidate.verbatim_quote.clone(),
            span_proof: candidate.span_proof,
            status,
        }
    }
}

/// Warranted fact promoted by the Aletheia bitemporal lattice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarrantedFact {
    pub triple: ClaimTriple,
    pub tier: SourceTier,
    pub status: EpistemicStatus,
    pub valid_from: u64,
    pub valid_to: Option<u64>,
    pub observed_at: u64,
    pub source_id: String,
    pub verbatim_quote: String,
    pub span_proof: SpanInclusionProof,
    pub corroborating_count: usize,
    pub invalidated_witnesses: Vec<ClaimWitness>,
}

/// Deterministic outcome emitted by the paraconsistent bitemporal lattice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionOutcome {
    /// One surviving object value holds across active top-tier claims; lower-tier or
    /// explicitly superseded witnesses are preserved as [`EpistemicStatus::Invalidated`].
    Warranted(WarrantedFact),
    /// Two or more active top-tier claims disagree on `object` without mutual supersession.
    /// Witnesses are ordered canonically (`witness_a < witness_b`) for commutativity.
    Contested(ClaimWitness, ClaimWitness),
    /// Every supplied claim was expired or unanchored at `now_epoch_s`.
    Invalidated(Vec<ClaimWitness>),
    /// Input was empty, strictly future-dated, or mixed heterogeneous `(subject, predicate)` pairs.
    Indeterminate,
}

fn cmp_candidates(a: &VerifiedClaimCandidate, b: &VerifiedClaimCandidate) -> core::cmp::Ordering {
    a.tier
        .rank()
        .cmp(&b.tier.rank())
        .then_with(|| b.valid_from.cmp(&a.valid_from))
        .then_with(|| b.supersedes.cmp(&a.supersedes))
        .then_with(|| a.triple.cmp(&b.triple))
        .then_with(|| a.source_id.cmp(&b.source_id))
        .then_with(|| a.verbatim_quote.cmp(&b.verbatim_quote))
        .then_with(|| a.span_proof.cmp(&b.span_proof))
        .then_with(|| a.observed_at.cmp(&b.observed_at))
        .then_with(|| a.valid_to.cmp(&b.valid_to))
}

fn canonical_dedup_sort(claims: &[VerifiedClaimCandidate]) -> Vec<&VerifiedClaimCandidate> {
    let mut refs: Vec<&VerifiedClaimCandidate> = claims.iter().collect();
    refs.sort_unstable_by(|a, b| cmp_candidates(a, b));
    refs.dedup();
    refs
}

fn resolve_single_group(
    sorted_dedup: &[&VerifiedClaimCandidate],
    now_epoch_s: u64,
) -> ResolutionOutcome {
    if sorted_dedup.is_empty() {
        return ResolutionOutcome::Indeterminate;
    }

    let mut active: Vec<&VerifiedClaimCandidate> = Vec::with_capacity(sorted_dedup.len());
    let mut invalidated: Vec<ClaimWitness> = Vec::new();
    let mut saw_expired_or_unanchored = false;

    for &claim in sorted_dedup {
        if claim.is_active_at(now_epoch_s) {
            active.push(claim);
        } else if claim.is_expired_or_unanchored_at(now_epoch_s) {
            saw_expired_or_unanchored = true;
            invalidated.push(ClaimWitness::from_candidate(
                claim,
                EpistemicStatus::Invalidated,
            ));
        }
    }

    if active.is_empty() {
        return if saw_expired_or_unanchored {
            ResolutionOutcome::Invalidated(invalidated)
        } else {
            ResolutionOutcome::Indeterminate
        };
    }

    let best_rank = active
        .iter()
        .map(|c| c.tier.rank())
        .min()
        .unwrap_or(u8::MAX);

    let mut top_tier: Vec<&VerifiedClaimCandidate> = Vec::with_capacity(active.len());
    for &claim in &active {
        if claim.tier.rank() == best_rank {
            top_tier.push(claim);
        } else {
            invalidated.push(ClaimWitness::from_candidate(
                claim,
                EpistemicStatus::Invalidated,
            ));
        }
    }

    let max_superseding_valid_from = top_tier
        .iter()
        .filter(|c| c.supersedes)
        .map(|c| c.valid_from)
        .max();

    let mut surviving: Vec<&VerifiedClaimCandidate> = Vec::with_capacity(top_tier.len());
    for &claim in &top_tier {
        let superseded = match max_superseding_valid_from {
            Some(sup_from) => claim.valid_from < sup_from,
            None => false,
        };
        if superseded {
            invalidated.push(ClaimWitness::from_candidate(
                claim,
                EpistemicStatus::Invalidated,
            ));
        } else {
            surviving.push(claim);
        }
    }

    // Group surviving claims by distinct `object` in lexicographic order so
    // witness selection is 100% commutative and duplicate-invariant.
    let mut by_object: BTreeMap<&str, (&VerifiedClaimCandidate, usize)> = BTreeMap::new();
    for &claim in &surviving {
        by_object
            .entry(claim.triple.object.as_str())
            .and_modify(|(_, count)| *count += 1)
            .or_insert((claim, 1));
    }

    let mut iter = by_object.into_values();
    let Some((first_claim, first_count)) = iter.next() else {
        return ResolutionOutcome::Indeterminate;
    };

    if let Some((second_claim, _)) = iter.next() {
        let wa = ClaimWitness::from_candidate(first_claim, EpistemicStatus::Observed);
        let wb = ClaimWitness::from_candidate(second_claim, EpistemicStatus::Observed);
        return ResolutionOutcome::Contested(wa, wb);
    }

    // Canonicalize invalidated witness ordering for total order-independence.
    invalidated.sort_unstable();

    ResolutionOutcome::Warranted(WarrantedFact {
        triple: first_claim.triple.clone(),
        tier: first_claim.tier,
        status: EpistemicStatus::Verified,
        valid_from: first_claim.valid_from,
        valid_to: first_claim.valid_to,
        observed_at: first_claim.observed_at,
        source_id: first_claim.source_id.clone(),
        verbatim_quote: first_claim.verbatim_quote.clone(),
        span_proof: first_claim.span_proof,
        corroborating_count: first_count,
        invalidated_witnesses: invalidated,
    })
}

/// Resolves a slice of [`VerifiedClaimCandidate`]s for a single `(subject, predicate)`
/// through the paraconsistent bitemporal Aletheia lattice (`O(C log C)` time, `O(C)` space).
///
/// Guarantees:
/// - **Commutative**: invariant under arbitrary permutations of `claims`.
/// - **Idempotent**: invariant under duplicate insertions in `claims`.
/// - **Authority dominance**: higher [`SourceTier`] (`Tier 1`) supersedes lower active tiers (`Tier 3`),
///   marking superseded claims [`EpistemicStatus::Invalidated`].
/// - **Bitemporal supersession vs. paraconsistency**: within the same tier, a newer `valid_from`
///   with `supersedes == true` invalidates strictly older claims; otherwise same-tier disagreement
///   deterministically yields [`ResolutionOutcome::Contested`].
/// - Returns [`ResolutionOutcome::Indeterminate`] if active claims span multiple distinct
///   `(subject, predicate)` pairs (use [`resolve_claim_groups`] for multi-predicate batches).
#[must_use]
pub fn resolve_claims(
    claims: &[VerifiedClaimCandidate],
    now_epoch_s: u64,
) -> ResolutionOutcome {
    if claims.is_empty() {
        return ResolutionOutcome::Indeterminate;
    }
    let sorted_dedup = canonical_dedup_sort(claims);
    let first_key = sorted_dedup[0].triple.conflict_key();
    if sorted_dedup
        .iter()
        .any(|c| c.triple.conflict_key() != first_key)
    {
        return ResolutionOutcome::Indeterminate;
    }
    resolve_single_group(&sorted_dedup, now_epoch_s)
}

/// Partitions `claims` by `(subject, predicate)` in canonical lexicographic order and
/// resolves each functional group independently (`O(C log C)` time, `O(C)` space).
#[must_use]
pub fn resolve_claim_groups(
    claims: &[VerifiedClaimCandidate],
    now_epoch_s: u64,
) -> Vec<ResolutionOutcome> {
    if claims.is_empty() {
        return Vec::new();
    }
    let sorted_dedup = canonical_dedup_sort(claims);
    let mut groups: BTreeMap<(&str, &str), Vec<&VerifiedClaimCandidate>> = BTreeMap::new();
    for claim in sorted_dedup {
        groups
            .entry(claim.triple.conflict_key())
            .or_default()
            .push(claim);
    }
    groups
        .into_values()
        .map(|group| resolve_single_group(&group, now_epoch_s))
        .collect()
}
