// @verus-mirror: crates/hexcore-kernel/src/aletheia.rs sha256=dead6a8941e9636efec6357fe07927a01a3f6493560443fe446a3348b1c47e3b
//! Unbounded Verus SMT specification and anti-gaming proofs for `hexcore-kernel::aletheia`.
//!
//! # Exact Verification Command
//! ```text
//! verus --crate-type=lib formal/verus/aletheia_lattice_verus.rs
//! ```
//!
//! # Correspondence
//! Mirrors `crates/hexcore-kernel/src/aletheia.rs` (`evaluate_voc_net_gate` and
//! `resolve_pair_status`) 1:1 over unbounded mathematical integers (`int`) and exact
//! `u16`/`u32`/`u64` machine types.

use vstd::prelude::*;

verus! {

pub const Q16_ONE: u16 = 65_535;

/// Authority rank ordered from weakest to strongest (`0..=3`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SourceTier {
    UntrustedWeb,
    SecondarySummary,
    PeerReviewed,
    PrimaryAuthority,
}

impl SourceTier {
    pub open spec fn rank_spec(self) -> int {
        match self {
            SourceTier::UntrustedWeb => 0int,
            SourceTier::SecondarySummary => 1int,
            SourceTier::PeerReviewed => 2int,
            SourceTier::PrimaryAuthority => 3int,
        }
    }

    pub fn rank(self) -> (r: u8)
        ensures
            r as int == self.rank_spec(),
    {
        match self {
            SourceTier::UntrustedWeb => 0u8,
            SourceTier::SecondarySummary => 1u8,
            SourceTier::PeerReviewed => 2u8,
            SourceTier::PrimaryAuthority => 3u8,
        }
    }

    pub open spec fn dominates_spec(self, other: SourceTier) -> bool {
        self.rank_spec() > other.rank_spec()
    }

    pub fn dominates(self, other: SourceTier) -> (d: bool)
        ensures
            d == self.dominates_spec(other),
    {
        self.rank() > other.rank()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ParaconsistentStatus {
    Warranted,
    Contested,
    Invalidated,
    Indeterminate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClaimLatticeProjection {
    pub tier: SourceTier,
    pub anchored: bool,
    pub valid_from: u64,
    pub valid_until: Option<u64>,
    pub supersedes: bool,
}

impl ClaimLatticeProjection {
    pub open spec fn is_active_at_spec(self, now_epoch_s: u64) -> bool {
        self.anchored
            && now_epoch_s >= self.valid_from
            && match self.valid_until {
                Some(until) => now_epoch_s < until,
                None => true,
            }
    }

    pub fn is_active_at(self, now_epoch_s: u64) -> (active: bool)
        ensures
            active == self.is_active_at_spec(now_epoch_s),
    {
        if !self.anchored || now_epoch_s < self.valid_from {
            return false;
        }
        match self.valid_until {
            Some(until) => now_epoch_s < until,
            None => true,
        }
    }

    pub open spec fn is_expired_or_unanchored_at_spec(self, now_epoch_s: u64) -> bool {
        !self.anchored
            || match self.valid_until {
                Some(until) => now_epoch_s >= until,
                None => false,
            }
    }

    pub fn is_expired_or_unanchored_at(self, now_epoch_s: u64) -> (exp: bool)
        ensures
            exp == self.is_expired_or_unanchored_at_spec(now_epoch_s),
    {
        if !self.anchored {
            return true;
        }
        match self.valid_until {
            Some(until) => now_epoch_s >= until,
            None => false,
        }
    }
}

pub open spec fn resolve_pair_status_spec(
    a: ClaimLatticeProjection,
    b: ClaimLatticeProjection,
    same_object: bool,
    now_epoch_s: u64,
) -> ParaconsistentStatus {
    let a_active = a.is_active_at_spec(now_epoch_s);
    let b_active = b.is_active_at_spec(now_epoch_s);
    if !a_active && !b_active {
        if a.is_expired_or_unanchored_at_spec(now_epoch_s)
            || b.is_expired_or_unanchored_at_spec(now_epoch_s)
        {
            ParaconsistentStatus::Invalidated
        } else {
            ParaconsistentStatus::Indeterminate
        }
    } else if a_active && !b_active || !a_active && b_active {
        ParaconsistentStatus::Warranted
    } else {
        let a_superseded = b.supersedes && a.valid_from < b.valid_from;
        let b_superseded = a.supersedes && b.valid_from < a.valid_from;
        if a.tier.dominates_spec(b.tier)
            || b.tier.dominates_spec(a.tier)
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

/// Executable mirror of `hexcore_kernel::aletheia::resolve_pair_status`.
pub fn resolve_pair_status(
    a: ClaimLatticeProjection,
    b: ClaimLatticeProjection,
    same_object: bool,
    now_epoch_s: u64,
) -> (status: ParaconsistentStatus)
    ensures
        status == resolve_pair_status_spec(a, b, same_object, now_epoch_s),
{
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

/// Theorem 1 (Commutativity): claim ordering never alters paraconsistent lattice verdicts.
pub proof fn lemma_resolve_pair_commutative(
    a: ClaimLatticeProjection,
    b: ClaimLatticeProjection,
    same_object: bool,
    now_epoch_s: u64,
)
    ensures
        resolve_pair_status_spec(a, b, same_object, now_epoch_s)
            == resolve_pair_status_spec(b, a, same_object, now_epoch_s),
{
}

/// Theorem 2 (Idempotence): duplicating the same claim never fabricates a contradiction.
pub proof fn lemma_resolve_pair_idempotent(
    a: ClaimLatticeProjection,
    now_epoch_s: u64,
)
    ensures
        a.is_active_at_spec(now_epoch_s) ==> resolve_pair_status_spec(a, a, true, now_epoch_s)
            == ParaconsistentStatus::Warranted,
        (!a.is_active_at_spec(now_epoch_s) && a.is_expired_or_unanchored_at_spec(now_epoch_s))
            ==> resolve_pair_status_spec(a, a, true, now_epoch_s)
                == ParaconsistentStatus::Invalidated,
        (!a.is_active_at_spec(now_epoch_s) && !a.is_expired_or_unanchored_at_spec(now_epoch_s))
            ==> resolve_pair_status_spec(a, a, true, now_epoch_s)
                == ParaconsistentStatus::Indeterminate,
{
}

/// Theorem 3 (Anti-Gaming Contradiction Preservation): two active equal-tier claims with
/// distinct object values and no supersession ALWAYS resolve to `Contested` (never silently
/// overwritten to `Warranted`).
pub proof fn lemma_equal_tier_conflict_is_contested(
    a: ClaimLatticeProjection,
    b: ClaimLatticeProjection,
    now_epoch_s: u64,
)
    requires
        a.is_active_at_spec(now_epoch_s),
        b.is_active_at_spec(now_epoch_s),
        a.tier == b.tier,
        !a.supersedes,
        !b.supersedes,
    ensures
        resolve_pair_status_spec(a, b, false, now_epoch_s) == ParaconsistentStatus::Contested,
{
}

/// Theorem 4 (SourceTier Strict Partial Order): authority dominance is irreflexive,
/// asymmetric, and transitive.
pub proof fn lemma_source_tier_strict_order(x: SourceTier, y: SourceTier, z: SourceTier)
    ensures
        !x.dominates_spec(x),
        x.dominates_spec(y) ==> !y.dominates_spec(x),
        (x.dominates_spec(y) && y.dominates_spec(z)) ==> x.dominates_spec(z),
{
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VocNetGateInput {
    pub local_fresh_hit: bool,
    pub local_age_s: u64,
    pub local_ttl_s: u64,
    pub epistemic_uncertainty_q16: u16,
    pub expected_utility_q16: u16,
    pub probe_cost_q16: u16,
    pub min_voc_threshold_q16: u16,
    pub network_permitted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VocNetGateDecision {
    LocalCacheHit,
    ExternalProbeWarranted,
    AbstainLowVoc,
}

pub open spec fn evoi_q16_spec(uncertainty: u16, utility: u16) -> int {
    ((uncertainty as int) * (utility as int)) / (Q16_ONE as int)
}

pub open spec fn eval_voc_gate_spec(input: VocNetGateInput) -> VocNetGateDecision {
    if input.local_fresh_hit && input.local_age_s < input.local_ttl_s {
        VocNetGateDecision::LocalCacheHit
    } else {
        let evoi = evoi_q16_spec(input.epistemic_uncertainty_q16, input.expected_utility_q16);
        let net_voc = if evoi > (input.probe_cost_q16 as int) {
            evoi - (input.probe_cost_q16 as int)
        } else {
            0int
        };
        if input.network_permitted && net_voc >= (input.min_voc_threshold_q16 as int) {
            VocNetGateDecision::ExternalProbeWarranted
        } else {
            VocNetGateDecision::AbstainLowVoc
        }
    }
}

/// Executable mirror of `hexcore_kernel::aletheia::evaluate_voc_net_gate` verified
/// overflow-free for all `u16`/`u64` inputs.
pub fn evaluate_voc_net_gate(input: &VocNetGateInput) -> (decision: VocNetGateDecision)
    ensures
        decision == eval_voc_gate_spec(*input),
{
    if input.local_fresh_hit && input.local_age_s < input.local_ttl_s {
        return VocNetGateDecision::LocalCacheHit;
    }

    let u: u32 = input.epistemic_uncertainty_q16 as u32;
    let v: u32 = input.expected_utility_q16 as u32;
    proof {
        assert((u as int) * (v as int) <= (Q16_ONE as int) * (Q16_ONE as int)) by (nonlinear_arith)
            requires
                0 <= u <= Q16_ONE as u32,
                0 <= v <= Q16_ONE as u32,
        ;
        assert(((u as int) * (v as int)) / (Q16_ONE as int) <= Q16_ONE as int) by (nonlinear_arith)
            requires
                0 <= u <= Q16_ONE as u32,
                0 <= v <= Q16_ONE as u32,
        ;
    }
    let evoi_u32: u32 = (u * v) / (Q16_ONE as u32);
    let evoi_q16: u16 = evoi_u32 as u16;
    let net_voc_q16: u16 = if evoi_q16 > input.probe_cost_q16 {
        evoi_q16 - input.probe_cost_q16
    } else {
        0u16
    };
    if input.network_permitted && net_voc_q16 >= input.min_voc_threshold_q16 {
        VocNetGateDecision::ExternalProbeWarranted
    } else {
        VocNetGateDecision::AbstainLowVoc
    }
}

/// Theorem 5 (VoC Fail-Closed & Monotonicity): network-denied never probes; raising probe cost
/// or threshold can never turn Abstain into ExternalProbeWarranted.
pub proof fn lemma_voc_gate_fail_closed_and_monotone(
    a: VocNetGateInput,
    b: VocNetGateInput,
)
    requires
        !a.local_fresh_hit || a.local_age_s >= a.local_ttl_s,
        b.local_fresh_hit == a.local_fresh_hit,
        b.local_age_s == a.local_age_s,
        b.local_ttl_s == a.local_ttl_s,
        b.epistemic_uncertainty_q16 == a.epistemic_uncertainty_q16,
        b.expected_utility_q16 == a.expected_utility_q16,
        b.network_permitted == a.network_permitted,
        b.probe_cost_q16 >= a.probe_cost_q16,
        b.min_voc_threshold_q16 >= a.min_voc_threshold_q16,
    ensures
        !a.network_permitted ==> eval_voc_gate_spec(a) != VocNetGateDecision::ExternalProbeWarranted,
        eval_voc_gate_spec(b) == VocNetGateDecision::ExternalProbeWarranted
            ==> eval_voc_gate_spec(a) == VocNetGateDecision::ExternalProbeWarranted,
{
}

} // verus!
