// @verus-mirror: crates/hexcore-kernel/src/world_model_slice.rs sha256=01438b5dea5cc11b0a3a0712e371ab3ddbcd4034d56b4772a2b0262b9f870b73
//! Unbounded Verus SMT specification and anti-gaming proofs for `hexcore-kernel::world_model_slice`
//! falsifiers `F1` (`unknown_rate_bps`) and `F2` (`strong_accuracy_bps` vs `base_ok_rate_bps`).
//!
//! # Exact Verification Command
//! ```text
//! verus --crate-type=lib formal/verus/world_model_falsifier_verus.rs
//! ```
//!
//! # Correspondence
//! Mirrors `crates/hexcore-kernel/src/world_model_slice.rs` (`unknown_rate_bps`,
//! `strong_accuracy_bps`, `base_ok_rate_bps`, `f1_tripped`, `f2_tripped`) 1:1 over
//! unbounded mathematical integers (`int`) and exact `u64`/`u16` machine types.

use vstd::prelude::*;

verus! {

pub const BPS_SCALE: u128 = 10_000;
pub const F1_MIN_TRANSITIONS: u64 = 50;
pub const F1_MAX_UNKNOWN_BPS: u16 = 8_000;

/// Pure integer basis-point rate `(num * 10_000) / den` over mathematical integers.
pub open spec fn rate_bps_spec(num: u64, den: u64) -> int {
    if den == 0 {
        0int
    } else {
        ((num as int) * 10_000int) / (den as int)
    }
}

/// Helper lemma: when `0 <= num <= den` and `den > 0`, integer basis-point rate lies in `0..=10_000`.
proof fn lemma_rate_bps_bounded(num: int, den: int)
    requires
        0 <= num <= den,
        den > 0,
    ensures
        0 <= (num * 10_000int) / den <= 10_000int,
{
    assert(0 <= (num * 10_000int) / den <= 10_000int) by (nonlinear_arith)
        requires
            0 <= num <= den,
            den > 0,
    ;
}

/// Executable mirror of `WorldSliceState` integer basis-point computation, verified
/// overflow-free and bounded to `0..=10_000` for all `num <= den <= u64::MAX`.
pub fn compute_rate_bps(num: u64, den: u64) -> (bps: u16)
    requires
        num <= den,
    ensures
        bps as int == rate_bps_spec(num, den),
        bps <= 10_000u16,
{
    if den == 0 {
        return 0u16;
    }
    proof {
        assert((num as int) * 10_000int <= u128::MAX as int) by (nonlinear_arith)
            requires
                0 <= num <= u64::MAX,
        ;
        lemma_rate_bps_bounded(num as int, den as int);
    }
    let scaled: u128 = (num as u128) * BPS_SCALE;
    let raw: u128 = scaled / (den as u128);
    raw as u16
}

/// Snapshot of `WorldSliceState` falsifier counters.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FalsifierCounters {
    pub transitions_len: u64,
    pub total_ok: u64,
    pub predictions_total: u64,
    pub predictions_unknown: u64,
    pub strong_predictions_total: u64,
    pub strong_predictions_ok: u64,
}

impl FalsifierCounters {
    pub open spec fn well_formed(self) -> bool {
        self.total_ok <= self.transitions_len
            && self.predictions_unknown <= self.predictions_total
            && self.strong_predictions_ok <= self.strong_predictions_total
    }

    pub open spec fn f1_tripped_spec(self) -> bool {
        self.transitions_len >= F1_MIN_TRANSITIONS
            && rate_bps_spec(self.predictions_unknown, self.predictions_total)
                > (F1_MAX_UNKNOWN_BPS as int)
    }

    pub open spec fn f2_tripped_spec(self) -> bool {
        self.strong_predictions_total > 0
            && self.transitions_len > 0
            && rate_bps_spec(self.strong_predictions_ok, self.strong_predictions_total)
                < rate_bps_spec(self.total_ok, self.transitions_len)
    }
}

/// Executable mirror of `WorldSliceState::f1_tripped`.
pub fn f1_tripped(c: &FalsifierCounters) -> (tripped: bool)
    requires
        c.well_formed(),
    ensures
        tripped == c.f1_tripped_spec(),
{
    c.transitions_len >= F1_MIN_TRANSITIONS
        && compute_rate_bps(c.predictions_unknown, c.predictions_total) > F1_MAX_UNKNOWN_BPS
}

/// Executable mirror of `WorldSliceState::f2_tripped`.
pub fn f2_tripped(c: &FalsifierCounters) -> (tripped: bool)
    requires
        c.well_formed(),
    ensures
        tripped == c.f2_tripped_spec(),
{
    if c.strong_predictions_total == 0 || c.transitions_len == 0 {
        return false;
    }
    let strong_bps = compute_rate_bps(c.strong_predictions_ok, c.strong_predictions_total);
    let base_bps = compute_rate_bps(c.total_ok, c.transitions_len);
    strong_bps < base_bps
}

/// Theorem 1 (Cold-Store Honesty): before 50 stored transitions, `F1` never falsely trips.
pub proof fn lemma_f1_cold_store_honest(c: FalsifierCounters)
    requires
        c.well_formed(),
        c.transitions_len < F1_MIN_TRANSITIONS,
    ensures
        !c.f1_tripped_spec(),
{
}

/// Theorem 2 (Anti-Gaming Abstention Evasion): once `transitions_len >= 50`, a world model
/// that predicts `Unknown` on strictly more than 80% of evaluations (`unknown * 10_000 / total > 8_000`)
/// is ALWAYS caught by `F1`.
pub proof fn lemma_f1_catches_abstention_gaming(c: FalsifierCounters)
    requires
        c.well_formed(),
        c.transitions_len >= F1_MIN_TRANSITIONS,
        c.predictions_total > 0,
        ((c.predictions_unknown as int) * 10_000int) / (c.predictions_total as int) > 8_000int,
    ensures
        c.f1_tripped_spec(),
{
}

/// Theorem 3 (Anti-Gaming Noise-Strong Detection): any `Strong` prediction accuracy strictly
/// below the observed base `exited_ok` rate ALWAYS trips `F2`, and fail-closed on empty denominators.
pub proof fn lemma_f2_catches_below_base_rate(c: FalsifierCounters)
    requires
        c.well_formed(),
    ensures
        (c.strong_predictions_total == 0 || c.transitions_len == 0) ==> !c.f2_tripped_spec(),
        (c.strong_predictions_total > 0
            && c.transitions_len > 0
            && rate_bps_spec(c.strong_predictions_ok, c.strong_predictions_total)
                < rate_bps_spec(c.total_ok, c.transitions_len)) ==> c.f2_tripped_spec(),
{
}

/// Theorem 4 (Monotonicity in Strong Accuracy): increasing `strong_predictions_ok` on the same
/// denominator can never flip a passing `F2` (`false`) into a tripped `F2` (`true`).
pub proof fn lemma_f2_monotone_in_strong_ok(
    c_low: FalsifierCounters,
    c_high: FalsifierCounters,
)
    requires
        c_low.well_formed(),
        c_high.well_formed(),
        c_low.transitions_len == c_high.transitions_len,
        c_low.total_ok == c_high.total_ok,
        c_low.strong_predictions_total == c_high.strong_predictions_total,
        c_low.strong_predictions_ok <= c_high.strong_predictions_ok,
        !c_low.f2_tripped_spec(),
    ensures
        !c_high.f2_tripped_spec(),
{
    if c_high.strong_predictions_total > 0 && c_high.transitions_len > 0 {
        assert(
            ((c_low.strong_predictions_ok as int) * 10_000int)
                / (c_low.strong_predictions_total as int)
                <= ((c_high.strong_predictions_ok as int) * 10_000int)
                    / (c_high.strong_predictions_total as int)
        ) by (nonlinear_arith)
            requires
                0 <= c_low.strong_predictions_ok <= c_high.strong_predictions_ok,
                c_low.strong_predictions_total == c_high.strong_predictions_total,
                c_high.strong_predictions_total > 0,
        ;
    }
}

} // verus!
