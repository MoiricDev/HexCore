// @verus-mirror: crates/hexcore-kernel/src/cloud_policy.rs sha256=b8d2122dafc20843c929d5e4e4e0c63cf4233a2481a375e0ea22415542106c7d
//! Unbounded Verus SMT specification and anti-gaming proofs for `hexcore-kernel::cloud_policy`.
//!
//! Kept outside the root Cargo workspace (`Cargo.toml`) so routine offline Rust builds
//! (`cargo check`, `cargo test`, `cargo xtask arch`) remain dependency-free when the `verus`
//! binary is not installed in the host environment.
//!
//! # Exact Verification Command
//! ```text
//! verus formal/verus/cloud_policy_verus.rs
//! ```
//!
//! # Five-State Epistemic Reporting
//! - Report `passed` only after `verus formal/verus/cloud_policy_verus.rs` exits 0 with zero errors.
//! - Report `not_run` when the `verus` binary is absent from `PATH` (never claim `passed`).
//!
//! # Correspondence
//! Mirrors `crates/hexcore-kernel/src/cloud_policy.rs` (`evaluate_cloud_offload`) 1:1 over
//! unbounded mathematical integers (`int`) and exact `u64`/`u32` machine types.

use vstd::prelude::*;

verus! {

/// Immutable micro-USD (`uusd`) budget envelope mirroring `hexcore_kernel::cloud_policy`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CloudBudgetEnvelope {
    pub monthly_cap_uusd: u64,
    pub daily_cap_uusd: u64,
    pub fixed_overhead_uusd: u64,
}

/// Point-in-time budget and lease-hygiene snapshot supplied by a driven adapter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub today_spend_uusd: u64,
    pub month_spot_spend_uusd: u64,
    pub remaining_headroom_uusd: u64,
    pub day_of_month: u32,
    pub suspect_unreaped_count: u32,
}

/// Hard fail-closed denial reason blocking automatic or escalated cloud offload.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    UnreapedOrphans { count: u32 },
}

/// Budget-envelope trigger requiring explicit human approval before launch.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EscalationReason {
    DailyCapExceeded,
    MonthlyTrajectoryExceeded,
    HeadroomExceeded,
}

/// Deterministic fail-closed admission verdict for a candidate cloud offload job.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OffloadDecision {
    Allow,
    EscalateToHuman(EscalationReason),
    Deny(DenyReason),
}

/// Pure mathematical effective day (`day_of_month.max(1)`).
pub open spec fn effective_day_spec(day_of_month: u32) -> int {
    if day_of_month == 0 {
        1int
    } else {
        day_of_month as int
    }
}

/// Pure mathematical monthly trajectory projection over unbounded integers.
pub open spec fn projected_month_total_spec(
    envelope: CloudBudgetEnvelope,
    snapshot: BudgetSnapshot,
    job_worst_case_uusd: u64,
) -> int {
    let day = effective_day_spec(snapshot.day_of_month);
    let projected_spot =
        ((snapshot.month_spot_spend_uusd as int) + (job_worst_case_uusd as int)) * 30 / day;
    (envelope.fixed_overhead_uusd as int) + projected_spot
}

/// Complete fail-closed admission specification over mathematical integers.
pub open spec fn eval_cloud_offload_spec(
    envelope: CloudBudgetEnvelope,
    snapshot: BudgetSnapshot,
    job_worst_case_uusd: u64,
) -> OffloadDecision {
    if snapshot.suspect_unreaped_count > 0 {
        OffloadDecision::Deny(DenyReason::UnreapedOrphans {
            count: snapshot.suspect_unreaped_count,
        })
    } else if (snapshot.today_spend_uusd as int) + (job_worst_case_uusd as int)
        > (envelope.daily_cap_uusd as int)
    {
        OffloadDecision::EscalateToHuman(EscalationReason::DailyCapExceeded)
    } else if projected_month_total_spec(envelope, snapshot, job_worst_case_uusd)
        >= (envelope.monthly_cap_uusd as int)
    {
        OffloadDecision::EscalateToHuman(EscalationReason::MonthlyTrajectoryExceeded)
    } else if job_worst_case_uusd >= snapshot.remaining_headroom_uusd {
        OffloadDecision::EscalateToHuman(EscalationReason::HeadroomExceeded)
    } else {
        OffloadDecision::Allow
    }
}

/// Helper lemma: cross-multiplication equivalence for integer floor division (`s / d >= r <==> s >= r * d`).
proof fn lemma_div_ge_iff_mul_ge(s: int, r: int, d: int)
    requires
        s >= 0,
        r >= 0,
        d > 0,
    ensures
        (s / d >= r) <==> (s >= r * d),
{
    assert((s / d >= r) <==> (s >= r * d)) by (nonlinear_arith)
        requires
            s >= 0,
            r >= 0,
            d > 0,
    ;
}

/// Executable mirror of `hexcore_kernel::cloud_policy::evaluate_cloud_offload`,
/// verified to match the division-based `eval_cloud_offload_spec` with zero overflow
/// across all `u64`/`u32` inputs using division-free cross-multiplication.
pub fn evaluate_cloud_offload(
    envelope: &CloudBudgetEnvelope,
    snapshot: &BudgetSnapshot,
    job_worst_case_uusd: u64,
) -> (decision: OffloadDecision)
    ensures
        decision == eval_cloud_offload_spec(*envelope, *snapshot, job_worst_case_uusd),
{
    if snapshot.suspect_unreaped_count > 0 {
        return OffloadDecision::Deny(DenyReason::UnreapedOrphans {
            count: snapshot.suspect_unreaped_count,
        });
    }

    let projected_today: u128 =
        (snapshot.today_spend_uusd as u128) + (job_worst_case_uusd as u128);
    if projected_today > (envelope.daily_cap_uusd as u128) {
        return OffloadDecision::EscalateToHuman(EscalationReason::DailyCapExceeded);
    }

    let day: u128 = if snapshot.day_of_month == 0 {
        1u128
    } else {
        snapshot.day_of_month as u128
    };
    let monthly_exceeded = if envelope.fixed_overhead_uusd >= envelope.monthly_cap_uusd {
        true
    } else {
        let spot_scaled: u128 =
            ((snapshot.month_spot_spend_uusd as u128) + (job_worst_case_uusd as u128)) * 30u128;
        let rem_cap: u128 = (envelope.monthly_cap_uusd - envelope.fixed_overhead_uusd) as u128;
        proof {
            assert((rem_cap as int) * (day as int) <= u128::MAX as int) by (nonlinear_arith)
                requires
                    0 <= rem_cap <= u64::MAX as u128,
                    1 <= day <= u32::MAX as u128,
            ;
        }
        let allowed_spot: u128 = rem_cap * day;
        proof {
            lemma_div_ge_iff_mul_ge(spot_scaled as int, rem_cap as int, day as int);
        }
        spot_scaled >= allowed_spot
    };
    if monthly_exceeded {
        return OffloadDecision::EscalateToHuman(EscalationReason::MonthlyTrajectoryExceeded);
    }

    if job_worst_case_uusd >= snapshot.remaining_headroom_uusd {
        return OffloadDecision::EscalateToHuman(EscalationReason::HeadroomExceeded);
    }

    OffloadDecision::Allow
}

/// Theorem 1 (Orphan Hygiene Precedence): any unreaped orphan always denies offload.
pub proof fn lemma_orphans_always_deny(
    envelope: CloudBudgetEnvelope,
    snapshot: BudgetSnapshot,
    job_uusd: u64,
)
    requires
        snapshot.suspect_unreaped_count > 0,
    ensures
        eval_cloud_offload_spec(envelope, snapshot, job_uusd)
            == OffloadDecision::Deny(DenyReason::UnreapedOrphans {
                count: snapshot.suspect_unreaped_count,
            }),
        eval_cloud_offload_spec(envelope, snapshot, job_uusd) != OffloadDecision::Allow,
{
}

/// Theorem 2 (Daily Cap Fail-Closed): exceeding daily cap never allows launch.
pub proof fn lemma_daily_cap_never_allows(
    envelope: CloudBudgetEnvelope,
    snapshot: BudgetSnapshot,
    job_uusd: u64,
)
    requires
        (snapshot.today_spend_uusd as int) + (job_uusd as int) > (envelope.daily_cap_uusd as int),
    ensures
        eval_cloud_offload_spec(envelope, snapshot, job_uusd) != OffloadDecision::Allow,
{
}

/// Theorem 3 (Trajectory & Headroom Fail-Closed): reaching monthly projection or headroom never allows launch.
pub proof fn lemma_trajectory_or_headroom_never_allows(
    envelope: CloudBudgetEnvelope,
    snapshot: BudgetSnapshot,
    job_uusd: u64,
)
    requires
        projected_month_total_spec(envelope, snapshot, job_uusd)
            >= (envelope.monthly_cap_uusd as int)
            || job_uusd >= snapshot.remaining_headroom_uusd,
    ensures
        eval_cloud_offload_spec(envelope, snapshot, job_uusd) != OffloadDecision::Allow,
{
}

/// Helper lemma: non-negative integer division preserves `<=`.
proof fn lemma_div_monotone(a: int, b: int, d: int)
    requires
        0 <= a <= b,
        d > 0,
    ensures
        a / d <= b / d,
{
    assert(a / d <= b / d) by (nonlinear_arith)
        requires
            0 <= a <= b,
            d > 0,
    ;
}

/// Theorem 4 (Cost Monotonicity / Anti-Gaming): raising a job's worst-case cost
/// can never flip a non-Allow decision into Allow, and lowering cost preserves Allow.
pub proof fn lemma_monotone_in_job_cost(
    envelope: CloudBudgetEnvelope,
    snapshot: BudgetSnapshot,
    job_low: u64,
    job_high: u64,
)
    requires
        job_low <= job_high,
        eval_cloud_offload_spec(envelope, snapshot, job_high) == OffloadDecision::Allow,
    ensures
        eval_cloud_offload_spec(envelope, snapshot, job_low) == OffloadDecision::Allow,
{
    let day = effective_day_spec(snapshot.day_of_month);
    let num_low = ((snapshot.month_spot_spend_uusd as int) + (job_low as int)) * 30;
    let num_high = ((snapshot.month_spot_spend_uusd as int) + (job_high as int)) * 30;
    lemma_div_monotone(num_low, num_high, day);
}

/// Theorem 5 (Spend Monotonicity / Anti-Gaming): adding prior spend or shrinking
/// remaining headroom can never turn a non-Allow decision into Allow.
pub proof fn lemma_monotone_in_prior_spend(
    envelope: CloudBudgetEnvelope,
    s_tight: BudgetSnapshot,
    s_loose: BudgetSnapshot,
    job_uusd: u64,
)
    requires
        s_tight.day_of_month == s_loose.day_of_month,
        s_tight.suspect_unreaped_count >= s_loose.suspect_unreaped_count,
        s_tight.today_spend_uusd >= s_loose.today_spend_uusd,
        s_tight.month_spot_spend_uusd >= s_loose.month_spot_spend_uusd,
        s_tight.remaining_headroom_uusd <= s_loose.remaining_headroom_uusd,
        eval_cloud_offload_spec(envelope, s_tight, job_uusd) == OffloadDecision::Allow,
    ensures
        eval_cloud_offload_spec(envelope, s_loose, job_uusd) == OffloadDecision::Allow,
{
    let day = effective_day_spec(s_tight.day_of_month);
    let num_loose = ((s_loose.month_spot_spend_uusd as int) + (job_uusd as int)) * 30;
    let num_tight = ((s_tight.month_spot_spend_uusd as int) + (job_uusd as int)) * 30;
    lemma_div_monotone(num_loose, num_tight, day);
}

} // verus!
