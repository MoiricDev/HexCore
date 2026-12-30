#![forbid(unsafe_code)]

//! Room-1 frozen oracle for Lag-1 anchored `LoopShiftFilter` + `eta = 0.002` (`2_000` / `1_000_000`)
//! wealth-floored `ConformalEProcessTracker` (`W_t >= 20` Ville alarm) wired into `profile_gate.rs`
//! and persona-free `SubstrateBackendPool`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

use hexcore_app::CustodyMode;
use hexcore_kernel::json::Json;
use hexcore_kernel::retrieval_funnel::{
    CONFORMAL_EPROCESS_ETA_BPS, CONFORMAL_EPROCESS_ETA_PPM, CONFORMAL_EPROCESS_PPM_SCALE,
    CONFORMAL_EPROCESS_VILLE_ALARM_Q16, ConformalEProcessTracker, DEFAULT_LOOP_SHIFT_THRESHOLD_Q16,
    LoopShiftFilter,
};
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::plane_tools::exec_realms_query_with_bin;
use hexcore_runtime::profile_gate::{
    GATE0_CONFORMAL_ETA_PPM, GATE0_ESCALATED_P_HAT_BPS, GATE0_FAST_PATH_P_HAT_BPS,
    Gate0ConformalGuard, Gate0Decision, SIDE_EFFECT_ONE_HOP_VERIFICATION_HOPS,
    SideEffectVerificationGate, is_turn_outcome_warranted, should_observe_gate0_turn,
};
use hexcore_runtime::{
    PersistentSession, SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SessionConfig, SubstrateBackendPool,
    SubstrateEndpointMetrics,
};
use hexcore_sandbox::LinuxOsSandbox;
use llm_fake::{FakeLlmAdapter, FakeTurnScript};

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
    assert_eq!(GATE0_FAST_PATH_P_HAT_BPS, 9_500);
    assert_eq!(GATE0_ESCALATED_P_HAT_BPS, 9_000);
    assert_eq!(CONFORMAL_EPROCESS_VILLE_ALARM_Q16, 20 * 65_536);
    assert_eq!(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16, 16_384);

    let mut filter = LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16);

    let s1 = filter.observe(2_048, None);
    assert_eq!(s1.delta_kl_t, 2_048);
    assert_eq!(s1.delta_kl_t_minus_1, 0);
    assert_eq!(s1.council_jsd_q16, None);
    assert!(!s1.exceeded_threshold);

    let s2 = filter.observe(40_000, None);
    assert_eq!(s2.delta_kl_t, 40_000);
    assert_eq!(s2.delta_kl_t_minus_1, 2_048);
    assert!(s2.filtered_shift_q16 < DEFAULT_LOOP_SHIFT_THRESHOLD_Q16);
    assert!(!s2.exceeded_threshold);

    let s3 = filter.observe(2_048, None);
    assert_eq!(s3.delta_kl_t, 2_048);
    assert_eq!(s3.delta_kl_t_minus_1, 40_000);
    assert!(!s3.exceeded_threshold);

    let s4 = filter.observe(32_000, Some(24_000));
    assert_eq!(s4.council_jsd_q16, Some(24_000));
    assert!(s4.filtered_shift_q16 >= DEFAULT_LOOP_SHIFT_THRESHOLD_Q16);
    assert!(s4.exceeded_threshold);

    let mut filter_sustained = LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16);
    let _ = filter_sustained.observe(24_000, None);
    let s_sustained = filter_sustained.observe(26_000, None);
    assert_eq!(s_sustained.delta_kl_t, 26_000);
    assert_eq!(s_sustained.delta_kl_t_minus_1, 24_000);
    assert!(s_sustained.filtered_shift_q16 >= 24_000);
    assert!(s_sustained.exceeded_threshold);
}

#[test]
fn stationary_calibration_sequences_maintain_fpr_below_five_percent_and_45_pct_failure_trips_ville()
{
    const TRIALS: u32 = 200;
    const STEPS_PER_TRIAL: u32 = 120;

    // Regime A: stationary loop-KL calibration sequences with 5% isolated transient spikes.
    let mut rng_a = 0x1010_C0DE_CAFE_BEEFu64;
    let mut alarms_a = 0u32;
    for _ in 0..TRIALS {
        let mut guard = Gate0ConformalGuard::new();
        let mut tripped = false;
        for _ in 0..STEPS_PER_TRIAL {
            let r = splitmix64(&mut rng_a);
            let is_transient_spike = (r % 10_000) < 500;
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

    // Regime B: direct boundary calibration (5% failure rate at GATE0_FAST_PATH_P_HAT_BPS = 9_500).
    let mut rng_b = 0x2026_1229_DEAD_BEEFu64;
    let mut alarms_b = 0u32;
    let mut peak_wealth_q16 = 0u64;
    for _ in 0..TRIALS {
        let mut tracker = ConformalEProcessTracker::new();
        let mut tripped = false;
        for _ in 0..STEPS_PER_TRIAL {
            let draw = splitmix64(&mut rng_b) % 10_000;
            let warranted = draw >= 500;
            let out = tracker.observe(GATE0_FAST_PATH_P_HAT_BPS, warranted);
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

    // Regime C (#163 §2.1): 45% failure rate on escalated turns (`GATE0_ESCALATED_P_HAT_BPS = 9_000`)
    // MUST trip Ville's `W_t >= 20` alarm within 40 turns (whereas defective `p_hat = 5_000` decayed!).
    let mut escalated_tracker = ConformalEProcessTracker::new();
    let mut tripped_at = None;
    for step in 0..40u32 {
        // Exactly 9 failures (`warranted == false`) and 11 successes per 20-step cycle (45% failure rate).
        let warranted = (step % 20) >= 9;
        let out = escalated_tracker.observe(GATE0_ESCALATED_P_HAT_BPS, warranted);
        if out.ville_alarm {
            tripped_at = Some(step + 1);
            break;
        }
    }
    assert!(
        tripped_at.is_some_and(|s| s <= 40),
        "45% failure rate under GATE0_ESCALATED_P_HAT_BPS=9000 must trip Ville W_t >= 20 within 40 steps, got {tripped_at:?}"
    );
}

#[test]
fn profile_gate_triggers_mandatory_one_hop_verification_from_typed_schema_slots_without_keywords() {
    let mut guard = Gate0ConformalGuard::new();
    let optional_only = [ToolSlotSpec {
        name: "filter",
        requirement: SlotRequirement::Optional,
    }];
    let required_slot = [ToolSlotSpec {
        name: "rel_path",
        requirement: SlotRequirement::Required,
    }];

    assert_eq!(
        guard.evaluate_side_effect_turn(false),
        SideEffectVerificationGate::StandardExecution
    );
    assert_eq!(
        guard.evaluate_side_effect_turn(true),
        SideEffectVerificationGate::StandardExecution
    );
    assert_eq!(
        guard.evaluate_query("summarize the architecture"),
        Gate0Decision::FastPathDirect
    );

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
        (2..=12).contains(&steps_to_alarm),
        "sustained loop shift must trip Ville alarm within 2..=12 steps, got {steps_to_alarm}"
    );
    let alarmed = latest.expect("recorded loop shift step");
    assert!(guard.is_escalated());
    assert!(alarmed.conformal.wealth_q16 >= CONFORMAL_EPROCESS_VILLE_ALARM_Q16);

    assert_eq!(
        guard.evaluate_query("summarize the architecture"),
        Gate0Decision::EscalateConformalAlarm {
            wealth_q16: alarmed.conformal.wealth_q16,
            brier_err_bps: alarmed.conformal.brier_err_bps,
        }
    );

    assert_eq!(
        guard.evaluate_side_effect_turn(false),
        SideEffectVerificationGate::StandardExecution
    );
    assert_eq!(
        guard.evaluate_schema_effect_gate(&optional_only, false),
        SideEffectVerificationGate::StandardExecution
    );

    let expected_gate = SideEffectVerificationGate::RequireOneHopVerification {
        wealth_q16: alarmed.conformal.wealth_q16,
        filtered_shift_q16: alarmed.filter.filtered_shift_q16,
        council_jsd_q16: Some(16_384),
        verification_hops: SIDE_EFFECT_ONE_HOP_VERIFICATION_HOPS,
    };
    assert_eq!(guard.evaluate_side_effect_turn(true), expected_gate);
    assert_eq!(
        guard.evaluate_schema_effect_gate(&required_slot, false),
        expected_gate
    );
    assert_eq!(guard.evaluate_schema_effect_gate(&[], true), expected_gate);
}

#[test]
fn turn_warrant_truth_table_live_substrate_pool_conformal_updates_and_fhs_bin_resolution() {
    assert_eq!(Gate0ConformalGuard::default(), Gate0ConformalGuard::new());
    assert_eq!(SIDE_EFFECT_ONE_HOP_VERIFICATION_HOPS, 1);

    assert!(should_observe_gate0_turn("hello"));
    assert!(should_observe_gate0_turn("  inspect src/lib.rs  "));
    assert!(!should_observe_gate0_turn(""));
    assert!(!should_observe_gate0_turn("   \t\n  "));
    assert!(!should_observe_gate0_turn("/help"));
    assert!(!should_observe_gate0_turn("  /status"));

    assert!(is_turn_outcome_warranted(false, "ok", false));
    assert!(!is_turn_outcome_warranted(true, "ok", false));
    assert!(!is_turn_outcome_warranted(false, "error", false));
    assert!(!is_turn_outcome_warranted(false, "ok", true));
    assert!(!is_turn_outcome_warranted(true, "error", false));
    assert!(!is_turn_outcome_warranted(true, "ok", true));
    assert!(!is_turn_outcome_warranted(false, "error", true));
    assert!(!is_turn_outcome_warranted(true, "error", true));

    let root = if Path::new("/data/tmp").is_dir() {
        PathBuf::from("/data/tmp")
    } else {
        std::env::temp_dir()
    };
    let scratch = root.join(format!("hx-r101-substrate-mut-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    let repo_dir = scratch.join("repo");
    let wal_dir = scratch.join("wal");
    let wal_ok_dir = scratch.join("wal-ok");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&wal_dir).expect("mkdir wal");
    fs::create_dir_all(&wal_ok_dir).expect("mkdir wal-ok");

    let mut repos = BTreeMap::new();
    repos.insert(
        String::from("demo"),
        fs::canonicalize(&repo_dir).expect("canon repo"),
    );
    let mut cfg = SessionConfig::new(
        "r101-substrate-mut",
        "Answer concisely.",
        "",
        "fake",
        "fake-delib",
        4,
        1024,
        repos,
        false,
        true,
    );
    cfg.wal_dir = Some(wal_dir);
    cfg.work_item_id = 1;
    cfg.interactive_confirm = false;

    let mut cfg_ok = cfg.clone();
    cfg_ok.run_id = String::from("r101-substrate-mut-ok");
    cfg_ok.wal_dir = Some(wal_ok_dir);

    let delib_fail = FakeLlmAdapter::new(32);
    let mut decider_fail = FakeLlmAdapter::new(32);
    for _ in 0..24 {
        decider_fail.push_script(FakeTurnScript::text(
            r#"{"intent":"chat","target_files":[],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
        ));
    }
    let mut pool = SubstrateBackendPool::new(CustodyMode::EgressPermitted)
        .with_endpoint(
            "ep-delib",
            "fake-delib",
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(delib_fail),
        )
        .with_endpoint(
            "ep-decision",
            "fake-decision",
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_STRUCTURED_DECISION | SUBSTRATE_CAP_COMPRESSOR,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(decider_fail),
        );
    let mut session = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg, &rr, None).expect("open session")
    };
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;
    let mut sandbox = LinuxOsSandbox::default();

    for ignored_prompt in ["   ", "/help"] {
        for _ in 0..18 {
            let _ = pool.run_user_turn_direct(
                &mut session,
                ignored_prompt,
                &spent,
                &telemetry,
                &mut sandbox,
            );
        }
    }
    assert!(!pool.gate0_conformal_escalated());

    for _ in 0..18 {
        let (out, _) =
            pool.run_user_turn_direct(&mut session, "hello", &spent, &telemetry, &mut sandbox);
        assert_ne!(out.status, "ok");
    }
    assert!(pool.gate0_conformal_escalated());

    let mut delib_ok = FakeLlmAdapter::new(32);
    for _ in 0..18 {
        delib_ok.push_script(FakeTurnScript::text("hello warranted response"));
    }
    let mut pool_ok =
        SubstrateBackendPool::single("ep-delib", "fake-delib", false, Box::new(delib_ok));
    let mut session_ok = {
        let rr = pool_ok.primary_router().expect("primary router ok");
        PersistentSession::open(cfg_ok, &rr, None).expect("open session ok")
    };
    for _ in 0..18 {
        let (out_ok, _) = pool_ok.run_user_turn_direct(
            &mut session_ok,
            "hello",
            &spent,
            &telemetry,
            &mut sandbox,
        );
        assert_eq!(out_ok.status, "ok");
    }
    assert!(!pool_ok.gate0_conformal_escalated());

    let empty_repos = BTreeMap::new();
    let (usr_out, usr_ok, _) = exec_realms_query_with_bin(
        Some(Path::new("/usr/bin/echo")),
        r#"{"query":"r101"}"#,
        &empty_repos,
    );
    assert!(usr_ok);
    assert_eq!(
        Json::parse(&usr_out)
            .expect("json")
            .field("source")
            .and_then(Json::as_str),
        Some("realms-cli")
    );

    let (miss_out, miss_ok, _) = exec_realms_query_with_bin(
        Some(Path::new("/nonexistent_fhs_dir/echo")),
        r#"{"query":"r101"}"#,
        &empty_repos,
    );
    assert!(miss_ok);
    assert_eq!(
        Json::parse(&miss_out)
            .expect("json")
            .field("source")
            .and_then(Json::as_str),
        Some("confined-vault")
    );

    let script_path = scratch.join("echo_realms.sh");
    fs::write(&script_path, "#!/bin/sh\necho \"$*\"\n").expect("write script");
    let mut perms = fs::metadata(&script_path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).expect("chmod");
    let (scr_out, scr_ok, _) =
        exec_realms_query_with_bin(Some(&script_path), r#"{"query":"r101"}"#, &empty_repos);
    assert!(scr_ok);
    assert_eq!(
        Json::parse(&scr_out)
            .expect("json")
            .field("source")
            .and_then(Json::as_str),
        Some("realms-cli")
    );

    let _ = fs::remove_dir_all(&scratch);
}
