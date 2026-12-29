#![forbid(unsafe_code)]

//! Room-1 frozen oracle for Lag-1 anchored `LoopShiftFilter` + `eta = 0.002` (`2_000` / `1_000_000`)
//! wealth-floored `ConformalEProcessTracker` (`W_t >= 20` Ville alarm) wired into `profile_gate.rs`.

use std::collections::BTreeMap;

use hexcore_kernel::retrieval_funnel::{
    CONFORMAL_EPROCESS_ETA_BPS, CONFORMAL_EPROCESS_ETA_PPM, CONFORMAL_EPROCESS_PPM_SCALE,
    CONFORMAL_EPROCESS_VILLE_ALARM_Q16, ConformalEProcessTracker, DEFAULT_LOOP_SHIFT_THRESHOLD_Q16,
    LoopShiftFilter,
};
use hexcore_runtime::profile_gate::{
    GATE0_CONFORMAL_ETA_PPM, Gate0ConformalGuard, Gate0Decision, SideEffectVerificationGate,
};

/// Deterministic integer SplitMix64 PRNG for repeatable stationary calibration sweeps.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn lag1_loop_shift_filter_suppresses_single_step_spikes_and_amplifies_sustained_or_council_jsd_drift()
 {
    assert_eq!(CONFORMAL_EPROCESS_ETA_BPS, 20);
    assert_eq!(CONFORMAL_EPROCESS_ETA_PPM, 2_000);
    assert_eq!(CONFORMAL_EPROCESS_PPM_SCALE, 1_000_000);
    assert_eq!(GATE0_CONFORMAL_ETA_PPM, 2_000);
    assert_eq!(CONFORMAL_EPROCESS_VILLE_ALARM_Q16, 20 * 65_536);
    assert_eq!(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16, 16_384);

    let mut filter = LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16);

    // Step 1: low stationary KL shift (delta_kl_t = 2_048, delta_kl_t_minus_1 = 0).
    let s1 = filter.observe(2_048, None);
    assert_eq!(s1.delta_kl_t, 2_048);
    assert_eq!(s1.delta_kl_t_minus_1, 0);
    assert_eq!(s1.council_jsd_q16, None);
    assert_eq!(s1.exceeded_threshold, false);

    // Step 2: isolated 1-step transient spike (delta_kl_t = 40_000, lag-1 = 2_048, no council JSD)
    // is suppressed below threshold by Lag-1 anchoring.
    let s2 = filter.observe(40_000, None);
    assert_eq!(s2.delta_kl_t, 40_000);
    assert_eq!(s2.delta_kl_t_minus_1, 2_048);
    assert!(
        s2.filtered_shift_q16 < DEFAULT_LOOP_SHIFT_THRESHOLD_Q16,
        "isolated 1-step transient spike must stay below threshold: {}",
        s2.filtered_shift_q16
    );
    assert_eq!(s2.exceeded_threshold, false);

    // Step 3: immediate recovery (delta_kl_t = 2_048, lag-1 = 40_000) stays suppressed.
    let s3 = filter.observe(2_048, None);
    assert_eq!(s3.delta_kl_t, 2_048);
    assert_eq!(s3.delta_kl_t_minus_1, 40_000);
    assert_eq!(s3.exceeded_threshold, false);

    // Step 4: spike accompanied by cross-family council JSD disagreement breaks through immediately.
    let s4 = filter.observe(32_000, Some(24_000));
    assert_eq!(s4.council_jsd_q16, Some(24_000));
    assert!(
        s4.filtered_shift_q16 >= DEFAULT_LOOP_SHIFT_THRESHOLD_Q16,
        "council JSD disagreement must amplify loop shift above threshold: {}",
        s4.filtered_shift_q16
    );
    assert_eq!(s4.exceeded_threshold, true);

    // Step 5 & 6: sustained 2-step KL shift without council JSD also trips threshold cleanly.
    let mut filter_sustained = LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16);
    let _ = filter_sustained.observe(24_000, None);
    let s_sustained = filter_sustained.observe(26_000, None);
    assert_eq!(s_sustained.delta_kl_t, 26_000);
    assert_eq!(s_sustained.delta_kl_t_minus_1, 24_000);
    assert!(s_sustained.filtered_shift_q16 >= 24_000);
    assert_eq!(s_sustained.exceeded_threshold, true);
}

#[test]
fn stationary_calibration_sequences_maintain_fpr_at_or_below_five_percent() {
    const TRIALS: u32 = 200;
    const STEPS_PER_TRIAL: u32 = 120;

    // Regime A: stationary loop-KL calibration sequences with 5% isolated transient spikes
    // and small stationary council JSD noise fed through Gate0ConformalGuard::observe_loop_shift.
    let mut rng_a = 0x1010_C0DE_CAFE_BEEFu64;
    let mut alarms_a = 0u32;
    for _ in 0..TRIALS {
        let mut guard = Gate0ConformalGuard::new();
        let mut tripped = false;
        for _ in 0..STEPS_PER_TRIAL {
            let r = splitmix64(&mut rng_a);
            let is_transient_spike = (r % 10_000) < 500; // 5% raw transient spikes
            let delta_kl_t = if is_transient_spike {
                36_000u32
            } else {
                1_500 + ((r >> 16) as u32 % 3_000)
            };
            let council_jsd = Some(((r >> 32) as u32) % 2_000);
            let step = guard.observe_loop_shift(delta_kl_t, council_jsd);
            if step.conformal.ville_alarm {
                tripped = true;
            }
        }
        if tripped {
            alarms_a += 1;
        }
    }
    assert!(
        alarms_a * 100 <= TRIALS * 5,
        "stationary loop-shift FPR exceeded 5%: {alarms_a}/{TRIALS}"
    );

    // Regime B: direct boundary calibration (exact 5% post-filter non-warranted rate at p_hat = 9_500 bps)
    // inside eta = 0.002 (2_000 / 1_000_000) wealth-floored ConformalEProcessTracker.
    let mut rng_b = 0x2026_1229_DEAD_BEEFu64;
    let mut alarms_b = 0u32;
    let mut peak_wealth_q16 = 0u64;
    for _ in 0..TRIALS {
        let mut tracker = ConformalEProcessTracker::new();
        let mut tripped = false;
        for _ in 0..STEPS_PER_TRIAL {
            let draw = splitmix64(&mut rng_b) % 10_000;
            let warranted = draw >= 500; // P(warranted) = 0.95 matching p_hat_bps = 9_500
            let out = tracker.observe(9_500, warranted);
            if out.wealth_q16 > peak_wealth_q16 {
                peak_wealth_q16 = out.wealth_q16;
            }
            if out.ville_alarm {
                tripped = true;
            }
        }
        if tripped {
            alarms_b += 1;
        }
    }
    assert!(peak_wealth_q16 > 65_536);
    assert!(
        alarms_b * 100 <= TRIALS * 5,
        "Ville boundary calibration FPR exceeded 5%: {alarms_b}/{TRIALS}"
    );
}

#[test]
fn profile_gate_triggers_mandatory_one_hop_span_and_arbiter_verification_on_side_effecting_turns() {
    let repos = BTreeMap::new();
    let mut guard = Gate0ConformalGuard::new();

    // Before Ville alarm, neither read-only nor side-effecting turns force 1-hop emergency arbiter.
    assert_eq!(
        guard.evaluate_side_effect_turn(false),
        SideEffectVerificationGate::StandardExecution
    );
    assert_eq!(
        guard.evaluate_side_effect_turn(true),
        SideEffectVerificationGate::StandardExecution
    );
    assert_eq!(
        guard.evaluate("summarize the architecture", 512, Some("synthesis"), &repos),
        Gate0Decision::BypassDecider
    );

    // Feed sustained loop-shift + council JSD drift until Ville alarm (W_t >= 20.0) trips.
    let mut steps_to_alarm = 0u32;
    let mut latest = None;
    for step_idx in 1..=16u32 {
        let out = guard.observe_loop_shift(32_768, Some(16_384));
        latest = Some(out);
        if out.conformal.ville_alarm {
            steps_to_alarm = step_idx;
            break;
        }
    }
    assert!(
        steps_to_alarm >= 2 && steps_to_alarm <= 12,
        "sustained loop shift must trip Ville alarm within 2..=12 steps, got {steps_to_alarm}"
    );
    let alarmed = latest.expect("recorded loop shift step");
    assert_eq!(guard.is_escalated(), true);
    assert!(alarmed.conformal.wealth_q16 >= CONFORMAL_EPROCESS_VILLE_ALARM_Q16);

    // Gate-0 decider bypass is immediately disabled once Ville alarm is active.
    assert_eq!(
        guard.evaluate("summarize the architecture", 512, Some("synthesis"), &repos),
        Gate0Decision::EscalateConformalAlarm {
            wealth_q16: alarmed.conformal.wealth_q16,
            brier_err_bps: alarmed.conformal.brier_err_bps,
        }
    );

    // Read-only turns remain StandardExecution on side-effect gate, whereas side-effecting turns
    // MUST trigger mandatory 1-hop span/arbiter verification (`verification_hops == 1`).
    assert_eq!(
        guard.evaluate_side_effect_turn(false),
        SideEffectVerificationGate::StandardExecution
    );
    assert_eq!(
        guard.evaluate_prompt_side_effect_gate("explain how LoopShiftFilter works", false),
        SideEffectVerificationGate::StandardExecution
    );

    let expected_gate = SideEffectVerificationGate::RequireOneHopSpanAndArbiter {
        wealth_q16: alarmed.conformal.wealth_q16,
        filtered_shift_q16: alarmed.filter.filtered_shift_q16,
        council_jsd_q16: Some(16_384),
        verification_hops: 1,
    };
    assert_eq!(guard.evaluate_side_effect_turn(true), expected_gate);
    assert_eq!(
        guard.evaluate_prompt_side_effect_gate(
            "patch crates/hexcore-runtime/src/profile_gate.rs",
            false
        ),
        expected_gate
    );
}
