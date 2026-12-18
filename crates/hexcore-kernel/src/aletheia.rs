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

    let decision = if !input.network_permitted
        || net_voc_q16 == 0
        || net_voc_q16 < input.min_voc_threshold_q16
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
    pub fn into_verified(self, doc_bytes: &[u8], computed_sha256: [u8; 32]) -> Option<Self> {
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

/// Four-valued paraconsistent outcome tag of the Aletheia bitemporal lattice (`O(1)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParaconsistentStatus {
    /// One surviving object holds across active top-tier claims.
    Warranted,
    /// Two or more active top-tier claims disagree on `object` without mutual supersession.
    Contested,
    /// No active claims survive, and at least one claim was expired or unanchored.
    Invalidated,
    /// Input was empty, strictly future-dated, or mixed heterogeneous conflict keys.
    Indeterminate,
}

/// Zero-allocation bitemporal and authority projection of a [`VerifiedClaimCandidate`] (`O(1)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClaimLatticeProjection {
    pub tier: SourceTier,
    pub valid_from: u64,
    pub valid_to: Option<u64>,
    pub anchored: bool,
    pub supersedes: bool,
}

impl ClaimLatticeProjection {
    /// Projects a [`VerifiedClaimCandidate`] onto its pure bitemporal/authority fields (`O(1)`).
    #[must_use]
    pub const fn from_candidate(candidate: &VerifiedClaimCandidate) -> Self {
        Self {
            tier: candidate.tier,
            valid_from: candidate.valid_from,
            valid_to: candidate.valid_to,
            anchored: !candidate.verbatim_quote.is_empty() && candidate.span_proof.byte_len > 0,
            supersedes: candidate.supersedes,
        }
    }

    /// Returns `true` iff this claim is anchored and valid at `now_epoch_s` (`O(1)`).
    #[must_use]
    pub const fn is_active_at(self, now_epoch_s: u64) -> bool {
        if !self.anchored || self.valid_from > now_epoch_s {
            return false;
        }
        match self.valid_to {
            Some(end) => now_epoch_s <= end,
            None => true,
        }
    }

    /// Returns `true` iff this claim is unanchored or past `valid_to` at `now_epoch_s` (`O(1)`).
    #[must_use]
    pub const fn is_expired_or_unanchored_at(self, now_epoch_s: u64) -> bool {
        if !self.anchored {
            return true;
        }
        match self.valid_to {
            Some(end) => now_epoch_s > end,
            None => false,
        }
    }
}

/// Pure `O(1)` zero-allocation join of two same-key claims in the four-valued
/// paraconsistent bitemporal lattice (`Warranted` / `Contested` / `Invalidated` / `Indeterminate`).
#[must_use]
pub const fn resolve_pair_status(
    a: ClaimLatticeProjection,
    b: ClaimLatticeProjection,
    same_object: bool,
    now_epoch_s: u64,
) -> ParaconsistentStatus {
    let a_active = a.is_active_at(now_epoch_s);
    let b_active = b.is_active_at(now_epoch_s);

    match (a_active, b_active) {
        (false, false) => {
            if a.is_expired_or_unanchored_at(now_epoch_s)
                || b.is_expired_or_unanchored_at(now_epoch_s)
            {
                ParaconsistentStatus::Invalidated
            } else {
                ParaconsistentStatus::Indeterminate
            }
        }
        (true, false) | (false, true) => ParaconsistentStatus::Warranted,
        (true, true) => {
            let a_superseded = b.supersedes && a.valid_from < b.valid_from;
            let b_superseded = a.supersedes && b.valid_from < a.valid_from;
            if a.tier.dominates(b.tier)
                || b.tier.dominates(a.tier)
                || same_object
                || a_superseded
                || b_superseded
            {
                ParaconsistentStatus::Warranted
            } else {
                ParaconsistentStatus::Contested
            }
        }
    }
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

impl ResolutionOutcome {
    /// Projects a full [`ResolutionOutcome`] onto its four-valued [`ParaconsistentStatus`] (`O(1)`).
    #[must_use]
    pub const fn status(&self) -> ParaconsistentStatus {
        match self {
            Self::Warranted(_) => ParaconsistentStatus::Warranted,
            Self::Contested(_, _) => ParaconsistentStatus::Contested,
            Self::Invalidated(_) => ParaconsistentStatus::Invalidated,
            Self::Indeterminate => ParaconsistentStatus::Indeterminate,
        }
    }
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
pub fn resolve_claims(claims: &[VerifiedClaimCandidate], now_epoch_s: u64) -> ResolutionOutcome {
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

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_source_tier() -> SourceTier {
        match kani::any::<u8>() % 3 {
            0 => SourceTier::PrimaryAuthority,
            1 => SourceTier::PeerReviewed,
            _ => SourceTier::SecondaryWeb,
        }
    }

    fn any_voc_input() -> VocNetGateInput {
        VocNetGateInput {
            local_fresh_hit: kani::any(),
            local_age_s: kani::any(),
            local_ttl_s: kani::any(),
            epistemic_uncertainty_q16: kani::any(),
            expected_utility_q16: kani::any(),
            probe_cost_q16: kani::any(),
            min_voc_threshold_q16: kani::any(),
            network_permitted: kani::any(),
        }
    }

    #[kani::proof]
    fn prove_voc_gate_no_overflow_and_fail_closed() {
        let input = any_voc_input();
        let outcome = evaluate_voc_net_gate(&input);
        assert_eq!(outcome.decision, decide_voc_net_gate(&input));

        if input.local_fresh_hit && input.local_age_s < input.local_ttl_s {
            assert_eq!(outcome.decision, VocNetGateDecision::LocalCacheHit);
            assert_eq!(outcome.evoi_q16, 0);
            assert_eq!(outcome.net_voc_q16, 0);
            assert_eq!(
                outcome.local_ttl_remaining_s,
                input.local_ttl_s - input.local_age_s
            );
            assert!(outcome.local_ttl_remaining_s > 0);
        } else {
            assert_eq!(outcome.local_ttl_remaining_s, 0);
            assert!(outcome.net_voc_q16 <= outcome.evoi_q16);
            if !input.network_permitted {
                assert_eq!(outcome.decision, VocNetGateDecision::AbstainLowVoc);
            }
            let warranted = input.network_permitted
                && outcome.net_voc_q16 > 0
                && outcome.net_voc_q16 >= input.min_voc_threshold_q16;
            assert_eq!(
                outcome.decision == VocNetGateDecision::ExternalProbeWarranted,
                warranted
            );
        }
    }

    #[kani::proof]
    fn prove_voc_gate_q16_monotone_in_cost_and_threshold() {
        let base = any_voc_input();
        kani::assume(!(base.local_fresh_hit && base.local_age_s < base.local_ttl_s));

        let mut higher_barrier = base;
        higher_barrier.probe_cost_q16 = kani::any();
        higher_barrier.min_voc_threshold_q16 = kani::any();
        kani::assume(higher_barrier.probe_cost_q16 >= base.probe_cost_q16);
        kani::assume(higher_barrier.min_voc_threshold_q16 >= base.min_voc_threshold_q16);

        let out_base = evaluate_voc_net_gate(&base);
        let out_barrier = evaluate_voc_net_gate(&higher_barrier);
        assert_eq!(out_barrier.evoi_q16, out_base.evoi_q16);
        assert!(out_barrier.net_voc_q16 <= out_base.net_voc_q16);
        if out_base.decision == VocNetGateDecision::AbstainLowVoc {
            assert_eq!(out_barrier.decision, VocNetGateDecision::AbstainLowVoc);
        }
    }

    #[kani::proof]
    fn prove_voc_gate_q16_monotone_in_uncertainty() {
        let mut base = any_voc_input();
        kani::assume(!(base.local_fresh_hit && base.local_age_s < base.local_ttl_s));
        // Bound bit-width for fast SAT bit-blasting while preserving full Q0.16 scaling structure.
        let u_low: u8 = kani::any();
        let u_high: u8 = kani::any();
        let util_hi: u8 = kani::any();
        kani::assume(u_low <= u_high);
        base.epistemic_uncertainty_q16 = (u_low as u16) << 8;
        base.expected_utility_q16 = (util_hi as u16) << 8;

        let mut higher_gain = base;
        higher_gain.epistemic_uncertainty_q16 = (u_high as u16) << 8;

        let out_base = evaluate_voc_net_gate(&base);
        let out_gain = evaluate_voc_net_gate(&higher_gain);
        assert!(out_gain.evoi_q16 >= out_base.evoi_q16);
        assert!(out_gain.net_voc_q16 >= out_base.net_voc_q16);
        if out_base.decision == VocNetGateDecision::ExternalProbeWarranted {
            assert_eq!(
                out_gain.decision,
                VocNetGateDecision::ExternalProbeWarranted
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn prove_span_inclusion_rejects_empty_oob_and_digest_mismatch() {
        let doc = b"abcd";
        let quote = "bc";
        let digest_byte: u8 = kani::any();
        let computed_byte: u8 = kani::any();
        let proof = SpanInclusionProof {
            doc_sha256: [digest_byte; 32],
            byte_offset: kani::any(),
            byte_len: kani::any(),
        };

        let ok = verify_span_inclusion(doc, quote, &proof, [computed_byte; 32]);
        let expected =
            digest_byte == computed_byte && proof.byte_offset == 1 && proof.byte_len == 2;
        assert_eq!(ok, expected);
        assert!(!verify_span_inclusion(doc, "", &proof, [digest_byte; 32]));
    }

    #[kani::proof]
    fn prove_source_tier_and_bitemporal_lattice_invariants() {
        let t1 = any_source_tier();
        let t2 = any_source_tier();
        let t3 = any_source_tier();

        // Strict total order on authority dominance and Q0.16 weights.
        assert!(!t1.dominates(t1));
        if t1.dominates(t2) {
            assert!(!t2.dominates(t1));
            assert!(t1.authority_weight_q16() > t2.authority_weight_q16());
        }
        if t1.dominates(t2) && t2.dominates(t3) {
            assert!(t1.dominates(t3));
        }

        // Active vs. expired/unanchored are strictly disjoint for any u64 timestamps.
        let now: u64 = kani::any();
        let proj = ClaimLatticeProjection {
            tier: t1,
            valid_from: kani::any(),
            valid_to: if kani::any() { Some(kani::any()) } else { None },
            anchored: kani::any(),
            supersedes: kani::any(),
        };

        let active = proj.is_active_at(now);
        let expired_or_unanchored = proj.is_expired_or_unanchored_at(now);
        assert!(!(active && expired_or_unanchored));
        if !proj.anchored {
            assert!(!active);
            assert!(expired_or_unanchored);
        }
    }

    #[kani::proof]
    fn prove_paraconsistent_status_lattice_invariants() {
        let now: u64 = kani::any();
        let a = ClaimLatticeProjection {
            tier: any_source_tier(),
            valid_from: kani::any(),
            valid_to: if kani::any() { Some(kani::any()) } else { None },
            anchored: kani::any(),
            supersedes: kani::any(),
        };
        let b = ClaimLatticeProjection {
            tier: any_source_tier(),
            valid_from: kani::any(),
            valid_to: if kani::any() { Some(kani::any()) } else { None },
            anchored: kani::any(),
            supersedes: kani::any(),
        };
        let same_object: bool = kani::any();

        let ab = resolve_pair_status(a, b, same_object, now);
        let ba = resolve_pair_status(b, a, same_object, now);
        // Commutativity across all symbolic tiers, u64 timestamps, and supersession flags.
        assert_eq!(ab, ba);

        // Idempotence on identical claim projection.
        let aa = resolve_pair_status(a, a, true, now);
        if a.is_active_at(now) {
            assert_eq!(aa, ParaconsistentStatus::Warranted);
        } else if a.is_expired_or_unanchored_at(now) {
            assert_eq!(aa, ParaconsistentStatus::Invalidated);
        } else {
            assert_eq!(aa, ParaconsistentStatus::Indeterminate);
        }

        // Exact 4-state paraconsistent classification.
        let a_active = a.is_active_at(now);
        let b_active = b.is_active_at(now);
        if a_active && b_active {
            if a.tier.dominates(b.tier) || b.tier.dominates(a.tier) || same_object {
                assert_eq!(ab, ParaconsistentStatus::Warranted);
            } else {
                let a_superseded = b.supersedes && a.valid_from < b.valid_from;
                let b_superseded = a.supersedes && b.valid_from < a.valid_from;
                if a_superseded || b_superseded {
                    assert_eq!(ab, ParaconsistentStatus::Warranted);
                } else {
                    assert_eq!(ab, ParaconsistentStatus::Contested);
                }
            }
        } else if a_active || b_active {
            assert_eq!(ab, ParaconsistentStatus::Warranted);
        } else if a.is_expired_or_unanchored_at(now) || b.is_expired_or_unanchored_at(now) {
            assert_eq!(ab, ParaconsistentStatus::Invalidated);
        } else {
            assert_eq!(ab, ParaconsistentStatus::Indeterminate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_pair_status_matches_resolve_claims_exhaustively() {
        let tiers = [
            SourceTier::PrimaryAuthority,
            SourceTier::PeerReviewed,
            SourceTier::SecondaryWeb,
        ];
        // Temporal scenarios relative to now = 100: active(50..=150), active(80..None),
        // expired(10..=90), future(120..None), unanchored.
        let scenarios: [(u64, Option<u64>, bool); 5] = [
            (50, Some(150), true),
            (80, None, true),
            (10, Some(90), true),
            (120, None, true),
            (50, None, false),
        ];
        let now = 100u64;

        for &tier_a in &tiers {
            for &tier_b in &tiers {
                for &(vf_a, vt_a, anch_a) in &scenarios {
                    for &(vf_b, vt_b, anch_b) in &scenarios {
                        for sup_a in [false, true] {
                            for sup_b in [false, true] {
                                for same_object in [false, true] {
                                    let claim_a = VerifiedClaimCandidate {
                                        triple: ClaimTriple::new("s", "p", "o1"),
                                        tier: tier_a,
                                        valid_from: vf_a,
                                        valid_to: vt_a,
                                        observed_at: 0,
                                        source_id: String::from("a"),
                                        verbatim_quote: if anch_a {
                                            String::from("q")
                                        } else {
                                            String::new()
                                        },
                                        span_proof: SpanInclusionProof {
                                            doc_sha256: [1u8; 32],
                                            byte_offset: 0,
                                            byte_len: u32::from(anch_a),
                                        },
                                        supersedes: sup_a,
                                    };
                                    let claim_b = VerifiedClaimCandidate {
                                        triple: ClaimTriple::new(
                                            "s",
                                            "p",
                                            if same_object { "o1" } else { "o2" },
                                        ),
                                        tier: tier_b,
                                        valid_from: vf_b,
                                        valid_to: vt_b,
                                        observed_at: 0,
                                        source_id: String::from("b"),
                                        verbatim_quote: if anch_b {
                                            String::from("q")
                                        } else {
                                            String::new()
                                        },
                                        span_proof: SpanInclusionProof {
                                            doc_sha256: [2u8; 32],
                                            byte_offset: 0,
                                            byte_len: u32::from(anch_b),
                                        },
                                        supersedes: sup_b,
                                    };
                                    let full =
                                        resolve_claims(&[claim_a.clone(), claim_b.clone()], now);
                                    let fast = resolve_pair_status(
                                        ClaimLatticeProjection::from_candidate(&claim_a),
                                        ClaimLatticeProjection::from_candidate(&claim_b),
                                        same_object,
                                        now,
                                    );
                                    assert_eq!(full.status(), fast);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
