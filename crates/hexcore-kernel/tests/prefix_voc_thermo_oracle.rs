#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 9 `PrefixSlotTable`, calibrated VSA cycle
//! halting, and `EpistemicThermodynamicBudgeter` / `VocThermodynamicMonitor`.

use hexcore_kernel::prefix_slot::{
    PREFIX_SLOT_CAPACITY, PrefixRestorePlan, PrefixSlotKey, PrefixSlotTable,
};
use hexcore_kernel::voc::{
    CALIBRATED_VSA_CYCLE_HAMMING_HALT_Q16, EpistemicStepFrame, EpistemicThermodynamicBudgeter,
    StepEnergySample, ThermodynamicAction, ThermodynamicBudgetConfig, VocAction, VocHaltConfig,
    VocThermodynamicMonitor, VocThinkMonitor, calibrate_cycle_hamming_q16,
};

fn slot_key(tag: u8) -> PrefixSlotKey {
    PrefixSlotKey::new([tag; 32], [tag.wrapping_add(0x5A); 32])
}

fn step_frame(entropy: u32, dispersion: u32, hamming: u16) -> EpistemicStepFrame {
    EpistemicStepFrame {
        top32_entropy_micronats: entropy,
        moe_router_dispersion_ppm: dispersion,
        think_cycle_hamming_q16: hamming,
        tier_hits: [2, 4, 1],
        active_lora_epoch: 3,
        d8_step_hash: 0xABCD_EF01_2345_6789,
        flags: 0,
    }
}

#[test]
fn prefix_slot_table_lifecycle_reassignment_lru_and_invalidation() {
    assert_eq!(PREFIX_SLOT_CAPACITY, 8);
    let mut table = PrefixSlotTable::new();
    assert!(table.is_empty());
    assert_eq!(table.len(), 0);

    // 1. Cold miss -> record_commit -> hit RestoreSlot
    let k1 = slot_key(1);
    assert_eq!(table.plan_restore(k1), PrefixRestorePlan::FullPrefill);
    let entry1 = table.record_commit(k1, 2, 11, 256);
    assert_eq!(entry1.slot_id, 2);
    assert_eq!(entry1.kv_epoch, 11);
    assert_eq!(entry1.cached_prefix_tokens, 256);
    assert_eq!(table.len(), 1);
    assert_eq!(
        table.plan_restore(k1),
        PrefixRestorePlan::RestoreSlot {
            slot_id: 2,
            kv_epoch: 11,
            cached_prefix_tokens: 256,
        }
    );

    // 2. Physical slot_id reassignment evicts prior key
    let k2 = slot_key(2);
    table.record_commit(k2, 2, 12, 512);
    assert_eq!(table.len(), 1);
    assert_eq!(table.plan_restore(k1), PrefixRestorePlan::FullPrefill);
    assert_eq!(
        table.plan_restore(k2),
        PrefixRestorePlan::RestoreSlot {
            slot_id: 2,
            kv_epoch: 12,
            cached_prefix_tokens: 512,
        }
    );

    // 3. LRU eviction at PREFIX_SLOT_CAPACITY == 8
    table.clear();
    assert!(table.is_empty());
    for i in 0..PREFIX_SLOT_CAPACITY {
        let tag = (i as u8) + 10;
        table.record_commit(slot_key(tag), i as u32, (i as u64) + 1, 64);
    }
    assert_eq!(table.len(), PREFIX_SLOT_CAPACITY);

    // Touch slot_key(10) so slot_key(11) becomes the LRU victim.
    assert_eq!(
        table.plan_restore(slot_key(10)),
        PrefixRestorePlan::RestoreSlot {
            slot_id: 0,
            kv_epoch: 1,
            cached_prefix_tokens: 64,
        }
    );
    table.record_commit(slot_key(99), 99, 100, 128);
    assert_eq!(table.len(), PREFIX_SLOT_CAPACITY);
    assert_eq!(
        table.plan_restore(slot_key(11)),
        PrefixRestorePlan::FullPrefill
    );
    assert!(table.get_by_key(slot_key(10)).is_some());
    assert!(table.get_by_key(slot_key(99)).is_some());

    // 4. invalidate_slot & invalidate_key
    assert!(table.invalidate_slot(99));
    assert!(!table.invalidate_slot(99));
    assert_eq!(
        table.plan_restore(slot_key(99)),
        PrefixRestorePlan::FullPrefill
    );
    assert_eq!(table.len(), PREFIX_SLOT_CAPACITY - 1);

    assert!(table.invalidate_key(slot_key(10)));
    assert!(!table.invalidate_key(slot_key(10)));
    assert_eq!(
        table.plan_restore(slot_key(10)),
        PrefixRestorePlan::FullPrefill
    );
    assert_eq!(table.len(), PREFIX_SLOT_CAPACITY - 2);
}

#[test]
fn calibrated_vsa_hamming_threshold_catches_noisy_loops_without_orthogonal_false_halts() {
    assert_eq!(CALIBRATED_VSA_CYCLE_HAMMING_HALT_Q16, 11_796);
    let default_cfg = VocHaltConfig::default();
    assert_eq!(
        default_cfg.cycle_hamming_halt_q16,
        CALIBRATED_VSA_CYCLE_HAMMING_HALT_Q16
    );

    let small_dim = calibrate_cycle_hamming_q16(256, 12 * 256, 11_796);
    let large_dim = calibrate_cycle_hamming_q16(8192, 16 * 256, 11_796);
    assert!(
        small_dim < large_dim,
        "expected smaller VSA dim ({small_dim}) to tighten below D=8192 ({large_dim})"
    );

    // Noisy repetition loop at hamming = 10_500 (< 11_796) halts after min_cycle_streak (3).
    let mut loop_mon = VocThinkMonitor::new(default_cfg);
    let noisy_loop = step_frame(2_000_000, 400_000, 10_500);
    assert_eq!(loop_mon.step(&noisy_loop).action, VocAction::ContinueThink);
    assert_eq!(loop_mon.step(&noisy_loop).action, VocAction::ContinueThink);
    let third = loop_mon.step(&noisy_loop);
    assert_eq!(third.action, VocAction::HaltRepetitiveCycle);
    assert!(!third.prior_floor_active);

    // Orthogonal transitions at hamming = 32_768 never false-halt.
    let mut ortho_mon = VocThinkMonitor::new(default_cfg);
    let ortho = step_frame(2_000_000, 400_000, 32_768);
    for step_idx in 1..=12 {
        let d = ortho_mon.step(&ortho);
        assert_eq!(
            d.action,
            VocAction::ContinueThink,
            "unexpected halt at orthogonal step {step_idx}"
        );
    }
}

#[test]
fn step_energy_sample_exact_integer_math_and_saturation() {
    let sample = StepEnergySample {
        gpu_power_mw: 42_500,
        cpu_power_mw: 17_500,
        step_duration_us: 25_000,
    };
    // (42_500 + 17_500) * 25_000 / 1_000 = 60_000 * 25 = 1_500_000 uJ
    assert_eq!(sample.energy_uj(), 1_500_000);

    let zero = StepEnergySample::default();
    assert_eq!(zero.energy_uj(), 0);

    let extreme = StepEnergySample {
        gpu_power_mw: u32::MAX,
        cpu_power_mw: u32::MAX,
        step_duration_us: u64::MAX,
    };
    assert_eq!(extreme.energy_uj(), u64::MAX);
}

#[test]
fn thermodynamic_budgeter_enforces_turn_and_session_caps_and_prior_floor_window() {
    // 1. Per-turn energy cap
    let mut turn_cap_mon = VocThermodynamicMonitor::new(
        VocHaltConfig::default(),
        ThermodynamicBudgetConfig {
            max_turn_energy_uj: 10_000_000,
            max_session_energy_uj: 0,
            min_voc_per_joule_q16: 0,
            low_efficiency_halt_streak: 0,
        },
    );
    let step_5j = StepEnergySample {
        gpu_power_mw: 50_000,
        cpu_power_mw: 0,
        step_duration_us: 100_000,
    };
    assert_eq!(step_5j.energy_uj(), 5_000_000);
    let rich_frame = step_frame(2_000_000, 400_000, 32_768);
    assert_eq!(
        turn_cap_mon.step_with_energy(&rich_frame, step_5j).action,
        ThermodynamicAction::ContinueThink
    );
    let cap_dec = turn_cap_mon.step_with_energy(&rich_frame, step_5j);
    assert_eq!(cap_dec.action, ThermodynamicAction::HaltEnergyCapExceeded);
    assert_eq!(cap_dec.turn_energy_uj, 10_000_000);

    // 2. Session cap across multiple turns
    let mut session_cap_mon = VocThermodynamicMonitor::new(
        VocHaltConfig::default(),
        ThermodynamicBudgetConfig {
            max_turn_energy_uj: 50_000_000,
            max_session_energy_uj: 12_000_000,
            min_voc_per_joule_q16: 0,
            low_efficiency_halt_streak: 0,
        },
    );
    assert_eq!(
        session_cap_mon
            .step_with_energy(&rich_frame, step_5j)
            .action,
        ThermodynamicAction::ContinueThink
    );
    session_cap_mon.finish_turn(true);
    assert_eq!(
        session_cap_mon
            .step_with_energy(&rich_frame, step_5j)
            .action,
        ThermodynamicAction::ContinueThink
    );
    let sess_dec = session_cap_mon.step_with_energy(&rich_frame, step_5j);
    assert_eq!(sess_dec.action, ThermodynamicAction::HaltEnergyCapExceeded);
    assert_eq!(session_cap_mon.budgeter().total_energy_uj(), 15_000_000);

    // 3. Diminishing VoC/Joule only triggers AFTER prior-floor closes (never inside prior-floor!)
    let mut eff_mon = VocThermodynamicMonitor::new(
        VocHaltConfig {
            prior_floor_min_steps: 3,
            ..VocHaltConfig::default()
        },
        ThermodynamicBudgetConfig {
            max_turn_energy_uj: 100_000_000,
            max_session_energy_uj: 0,
            min_voc_per_joule_q16: 100_000,
            low_efficiency_halt_streak: 2,
        },
    );
    let mid_frame = step_frame(600_000, 120_000, 32_768);
    for _ in 0..3 {
        let d = eff_mon.step_with_energy(&mid_frame, step_5j);
        assert!(d.prior_floor_active);
        assert_eq!(d.action, ThermodynamicAction::ContinueThink);
    }
    let post1 = eff_mon.step_with_energy(&mid_frame, step_5j);
    assert!(!post1.prior_floor_active);
    assert_eq!(post1.action, ThermodynamicAction::ContinueThink);
    let post2 = eff_mon.step_with_energy(&mid_frame, step_5j);
    assert!(!post2.prior_floor_active);
    assert_eq!(
        post2.action,
        ThermodynamicAction::HaltDiminishingVocPerJoule
    );
}

#[test]
fn budgeter_joules_per_warranted_answer_tracks_warranted_and_unwarranted_turns() {
    let mut budgeter = EpistemicThermodynamicBudgeter::new(ThermodynamicBudgetConfig::default());
    assert_eq!(budgeter.joules_per_warranted_answer_uj(), None);

    let mut voc = VocThinkMonitor::new(VocHaltConfig::default());
    let frame = step_frame(2_000_000, 400_000, 32_768);

    // Turn 1: unwarranted (6_000_000 uJ)
    let d1 = voc.step(&frame);
    assert_eq!(
        budgeter.observe_step(d1, 6_000_000).action,
        ThermodynamicAction::ContinueThink
    );
    budgeter.record_answer_verdict(false);
    voc.reset();
    assert_eq!(budgeter.unwarranted_answers(), 1);
    assert_eq!(budgeter.warranted_answers(), 0);
    assert_eq!(budgeter.joules_per_warranted_answer_uj(), None);

    // Turn 2: warranted (4_000_000 uJ) -> total 10_000_000 / 1 = 10_000_000
    let d2 = voc.step(&frame);
    assert_eq!(
        budgeter.observe_step(d2, 4_000_000).action,
        ThermodynamicAction::ContinueThink
    );
    budgeter.record_answer_verdict(true);
    voc.reset();
    assert_eq!(budgeter.warranted_answers(), 1);
    assert_eq!(budgeter.joules_per_warranted_answer_uj(), Some(10_000_000));

    // Turn 3: warranted (8_000_000 uJ) -> total 18_000_000 / 2 = 9_000_000
    let d3 = voc.step(&frame);
    assert_eq!(
        budgeter.observe_step(d3, 8_000_000).action,
        ThermodynamicAction::ContinueThink
    );
    budgeter.record_answer_verdict(true);
    assert_eq!(budgeter.warranted_answers(), 2);
    assert_eq!(budgeter.total_energy_uj(), 18_000_000);
    assert_eq!(budgeter.joules_per_warranted_answer_uj(), Some(9_000_000));
}
