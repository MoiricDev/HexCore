//! Pure Sans-I/O micro-USD (`uusd`) cloud-offload budget policy and formatting.
//!
//! Operates strictly in `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`,
//! zero floating-point arithmetic, and zero external dependencies.
//!
//! Time complexity: `O(1)` for policy evaluation and USD formatting.
//! Space complexity: `O(1)` (bounded decimal buffer for formatted USD strings).

use alloc::format;
use alloc::string::String;

/// Default monthly GCP Spot credit envelope (`$40.00/mo` = `40_000_000 uusd`).
pub const DEFAULT_MONTHLY_CAP_UUSD: u64 = 40_000_000;

/// Default daily reference cap (`$1.33/day` = `1_330_000 uusd`).
pub const DEFAULT_DAILY_CAP_UUSD: u64 = 1_330_000;

/// Default fixed monthly storage overhead (`$9.00/mo` = `9_000_000 uusd`).
pub const DEFAULT_FIXED_OVERHEAD_UUSD: u64 = 9_000_000;

/// Immutable micro-USD (`uusd`) budget envelope for cloud Spot offloading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloudBudgetEnvelope {
    pub monthly_cap_uusd: u64,
    pub daily_cap_uusd: u64,
    pub fixed_overhead_uusd: u64,
}

impl Default for CloudBudgetEnvelope {
    fn default() -> Self {
        Self {
            monthly_cap_uusd: DEFAULT_MONTHLY_CAP_UUSD,
            daily_cap_uusd: DEFAULT_DAILY_CAP_UUSD,
            fixed_overhead_uusd: DEFAULT_FIXED_OVERHEAD_UUSD,
        }
    }
}

/// Point-in-time budget and lease-hygiene snapshot supplied by a driven adapter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub today_spend_uusd: u64,
    pub month_spot_spend_uusd: u64,
    pub remaining_headroom_uusd: u64,
    pub day_of_month: u32,
    pub suspect_unreaped_count: u32,
}

/// Hard fail-closed denial reason blocking automatic or escalated cloud offload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// One or more unreaped Spot leases/VMs must be audited and reaped first.
    UnreapedOrphans { count: u32 },
}

/// Budget-envelope trigger requiring explicit human approval before launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscalationReason {
    /// `today_spend_uusd + job_worst_case_uusd > daily_cap_uusd`.
    DailyCapExceeded,
    /// `fixed_overhead + ((month_spot + job) * 30 / day_of_month.max(1)) >= monthly_cap`.
    MonthlyTrajectoryExceeded,
    /// `job_worst_case_uusd >= remaining_headroom_uusd`.
    HeadroomExceeded,
}

/// Deterministic fail-closed admission verdict for a candidate cloud offload job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffloadDecision {
    Allow,
    EscalateToHuman(EscalationReason),
    Deny(DenyReason),
}

impl OffloadDecision {
    /// Stable lowercase tag for structured JSON and audit logs (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::EscalateToHuman(EscalationReason::DailyCapExceeded) => {
                "escalate_daily_cap_exceeded"
            }
            Self::EscalateToHuman(EscalationReason::MonthlyTrajectoryExceeded) => {
                "escalate_monthly_trajectory_exceeded"
            }
            Self::EscalateToHuman(EscalationReason::HeadroomExceeded) => {
                "escalate_headroom_exceeded"
            }
            Self::Deny(DenyReason::UnreapedOrphans { .. }) => "deny_unreaped_orphans",
        }
    }
}

/// Evaluates whether a cloud offload job with `job_worst_case_uusd` may be admitted
/// within `envelope` given `snapshot` (`O(1)` time, `O(1)` space, zero floats).
///
/// Fail-closed precedence:
/// 1. `Deny(UnreapedOrphans { count })` if `suspect_unreaped_count > 0`
/// 2. `EscalateToHuman(DailyCapExceeded)` if `today + job > daily_cap`
/// 3. `EscalateToHuman(MonthlyTrajectoryExceeded)` if
///    `fixed_overhead + ((month_spot + job) * 30 / day_of_month.max(1)) >= monthly_cap`
/// 4. `EscalateToHuman(HeadroomExceeded)` if `job >= remaining_headroom`
/// 5. Otherwise `Allow`.
#[must_use]
pub const fn evaluate_cloud_offload(
    envelope: &CloudBudgetEnvelope,
    snapshot: &BudgetSnapshot,
    job_worst_case_uusd: u64,
) -> OffloadDecision {
    if snapshot.suspect_unreaped_count > 0 {
        return OffloadDecision::Deny(DenyReason::UnreapedOrphans {
            count: snapshot.suspect_unreaped_count,
        });
    }

    let projected_today = (snapshot.today_spend_uusd as u128) + (job_worst_case_uusd as u128);
    if projected_today > (envelope.daily_cap_uusd as u128) {
        return OffloadDecision::EscalateToHuman(EscalationReason::DailyCapExceeded);
    }

    let day = if snapshot.day_of_month == 0 {
        1u128
    } else {
        snapshot.day_of_month as u128
    };
    // Exact integer equivalence for positive `day`:
    //   fixed_overhead + floor(((month_spot + job) * 30) / day) >= monthly_cap
    // iff
    //   fixed_overhead >= monthly_cap
    //   || ((month_spot + job) * 30) >= (monthly_cap - fixed_overhead) * day.
    // Avoiding u128 division preserves bit-exact semantics with zero overflow (< 2^96).
    let monthly_exceeded = if envelope.fixed_overhead_uusd >= envelope.monthly_cap_uusd {
        true
    } else {
        let spot_scaled =
            ((snapshot.month_spot_spend_uusd as u128) + (job_worst_case_uusd as u128)) * 30;
        let allowed_spot =
            ((envelope.monthly_cap_uusd - envelope.fixed_overhead_uusd) as u128) * day;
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

/// Formats micro-USD (`1_000_000 uusd == $1.00`) deterministically without floats (`O(1)`).
///
/// Examples:
/// - `0` -> `"$0.00"`
/// - `1_330_000` -> `"$1.33"`
/// - `4_200` -> `"$0.0042"`
#[must_use]
pub fn format_usd_cents(uusd: u64) -> String {
    if uusd == 0 {
        return String::from("$0.00");
    }
    let dollars = uusd / 1_000_000;
    let rem = uusd % 1_000_000;
    if uusd < 10_000 {
        let ten_thousandths = rem / 100;
        if ten_thousandths == 0 {
            String::from("$0.00")
        } else {
            format!("$0.{ten_thousandths:04}")
        }
    } else {
        let cents = rem / 10_000;
        format!("${dollars}.{cents:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_snapshot() -> BudgetSnapshot {
        BudgetSnapshot {
            today_spend_uusd: 200_000,           // $0.20
            month_spot_spend_uusd: 4_000_000,    // $4.00
            remaining_headroom_uusd: 27_000_000, // $27.00
            day_of_month: 15,
            suspect_unreaped_count: 0,
        }
    }

    #[test]
    fn allow_path_within_envelope() {
        let env = CloudBudgetEnvelope::default();
        let snap = healthy_snapshot();
        // $0.40 job -> today $0.60 <= $1.33; trajectory $9 + ($4.40 * 30 / 15) = $17.80 < $40;
        // $0.40 < $27.00 headroom.
        assert_eq!(
            evaluate_cloud_offload(&env, &snap, 400_000),
            OffloadDecision::Allow
        );
    }

    #[test]
    fn deny_unreaped_orphans_takes_precedence() {
        let env = CloudBudgetEnvelope::default();
        let mut snap = healthy_snapshot();
        snap.suspect_unreaped_count = 2;
        assert_eq!(
            evaluate_cloud_offload(&env, &snap, 100_000),
            OffloadDecision::Deny(DenyReason::UnreapedOrphans { count: 2 })
        );
    }

    #[test]
    fn escalate_daily_cap_exceeded() {
        let env = CloudBudgetEnvelope::default();
        let mut snap = healthy_snapshot();
        snap.today_spend_uusd = 1_000_000; // $1.00
        // + $0.34 -> $1.34 > $1.33
        assert_eq!(
            evaluate_cloud_offload(&env, &snap, 340_000),
            OffloadDecision::EscalateToHuman(EscalationReason::DailyCapExceeded)
        );
    }

    #[test]
    fn escalate_monthly_trajectory_exceeded() {
        let env = CloudBudgetEnvelope::default();
        let snap = BudgetSnapshot {
            today_spend_uusd: 0,
            month_spot_spend_uusd: 15_000_000, // $15.00 by day 15 -> $30.00/mo spot
            remaining_headroom_uusd: 16_000_000,
            day_of_month: 15,
            suspect_unreaped_count: 0,
        };
        // + $0.60 -> ($15.60 * 30 / 15) = $31.20 + $9.00 = $40.20 >= $40.00
        assert_eq!(
            evaluate_cloud_offload(&env, &snap, 600_000),
            OffloadDecision::EscalateToHuman(EscalationReason::MonthlyTrajectoryExceeded)
        );
    }

    #[test]
    fn escalate_headroom_exceeded() {
        let env = CloudBudgetEnvelope::default();
        let snap = BudgetSnapshot {
            today_spend_uusd: 0,
            month_spot_spend_uusd: 1_000_000,
            remaining_headroom_uusd: 300_000, // $0.30 left
            day_of_month: 20,
            suspect_unreaped_count: 0,
        };
        assert_eq!(
            evaluate_cloud_offload(&env, &snap, 300_000),
            OffloadDecision::EscalateToHuman(EscalationReason::HeadroomExceeded)
        );
    }

    #[test]
    fn day_zero_clamps_to_one_without_panicking() {
        let env = CloudBudgetEnvelope::default();
        let snap = BudgetSnapshot {
            today_spend_uusd: 0,
            month_spot_spend_uusd: 1_000_000,
            remaining_headroom_uusd: 20_000_000,
            day_of_month: 0,
            suspect_unreaped_count: 0,
        };
        // $9 + ($1.10 * 30 / 1) = $42 >= $40
        assert_eq!(
            evaluate_cloud_offload(&env, &snap, 100_000),
            OffloadDecision::EscalateToHuman(EscalationReason::MonthlyTrajectoryExceeded)
        );
    }

    #[test]
    fn format_usd_cents_is_deterministic() {
        assert_eq!(format_usd_cents(0), "$0.00");
        assert_eq!(format_usd_cents(1_330_000), "$1.33");
        assert_eq!(format_usd_cents(40_000_000), "$40.00");
        assert_eq!(format_usd_cents(4_200), "$0.0042");
        assert_eq!(format_usd_cents(10_000), "$0.01");
        assert_eq!(format_usd_cents(50), "$0.00");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_envelope() -> CloudBudgetEnvelope {
        CloudBudgetEnvelope {
            monthly_cap_uusd: kani::any(),
            daily_cap_uusd: kani::any(),
            fixed_overhead_uusd: kani::any(),
        }
    }

    fn any_snapshot() -> BudgetSnapshot {
        BudgetSnapshot {
            today_spend_uusd: kani::any(),
            month_spot_spend_uusd: kani::any(),
            remaining_headroom_uusd: kani::any(),
            day_of_month: kani::any(),
            suspect_unreaped_count: kani::any(),
        }
    }

    #[kani::proof]
    fn prove_orphans_always_deny() {
        let envelope = any_envelope();
        let snapshot = any_snapshot();
        let job_uusd: u64 = kani::any();
        kani::assume(snapshot.suspect_unreaped_count > 0);

        let decision = evaluate_cloud_offload(&envelope, &snapshot, job_uusd);
        assert_eq!(
            decision,
            OffloadDecision::Deny(DenyReason::UnreapedOrphans {
                count: snapshot.suspect_unreaped_count,
            })
        );
        assert!(decision != OffloadDecision::Allow);
    }

    #[kani::proof]
    fn prove_daily_cap_never_allows() {
        let envelope = any_envelope();
        let snapshot = any_snapshot();
        let job_uusd: u64 = kani::any();
        let exact_exceeds = (snapshot.today_spend_uusd as u128) + (job_uusd as u128)
            > (envelope.daily_cap_uusd as u128);
        let saturating_exceeds =
            snapshot.today_spend_uusd.saturating_add(job_uusd) > envelope.daily_cap_uusd;
        kani::assume(exact_exceeds || saturating_exceeds);

        let decision = evaluate_cloud_offload(&envelope, &snapshot, job_uusd);
        assert!(decision != OffloadDecision::Allow);
        if snapshot.suspect_unreaped_count == 0 {
            assert_eq!(
                decision,
                OffloadDecision::EscalateToHuman(EscalationReason::DailyCapExceeded)
            );
        }
    }

    #[kani::proof]
    fn prove_headroom_and_monthly_trajectory_fail_closed() {
        let envelope = any_envelope();
        let snapshot = any_snapshot();
        let job_uusd: u64 = kani::any();

        let day: u128 = if snapshot.day_of_month == 0 {
            1
        } else {
            snapshot.day_of_month as u128
        };
        let monthly_exceeded = if envelope.fixed_overhead_uusd >= envelope.monthly_cap_uusd {
            true
        } else {
            let spot_scaled = ((snapshot.month_spot_spend_uusd as u128) + (job_uusd as u128)) * 30;
            let allowed_spot =
                ((envelope.monthly_cap_uusd - envelope.fixed_overhead_uusd) as u128) * day;
            spot_scaled >= allowed_spot
        };
        let headroom_exceeded = job_uusd >= snapshot.remaining_headroom_uusd;
        kani::assume(headroom_exceeded || monthly_exceeded);

        let decision = evaluate_cloud_offload(&envelope, &snapshot, job_uusd);
        assert!(decision != OffloadDecision::Allow);
    }

    #[kani::proof]
    fn prove_cloud_policy_no_panic_or_overflow() {
        let envelope = any_envelope();
        let snapshot = any_snapshot();
        let job_low: u64 = kani::any();
        let job_high: u64 = kani::any();

        let d_low = evaluate_cloud_offload(&envelope, &snapshot, job_low);
        let d_high = evaluate_cloud_offload(&envelope, &snapshot, job_high);
        if d_high == OffloadDecision::Allow {
            assert_eq!(snapshot.suspect_unreaped_count, 0);
            assert!(
                (snapshot.today_spend_uusd as u128) + (job_high as u128)
                    <= (envelope.daily_cap_uusd as u128)
            );
            assert!(job_high < snapshot.remaining_headroom_uusd);
            assert!(envelope.fixed_overhead_uusd < envelope.monthly_cap_uusd);
            // Monotonicity: lowering job cost never revokes Allow across all u64/u32 inputs.
            if job_low <= job_high {
                assert_eq!(d_low, OffloadDecision::Allow);
            }
        }
    }
}
