#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 8 `hexcore_kernel::warrant` and `hexcore_kernel::voc`.

use std::collections::BTreeSet;

use hexcore_kernel::voc::{
    EPISTEMIC_STEP_FRAME_BYTES, EpistemicStepFrame, VocAction, VocHaltConfig, VocThinkMonitor,
};
use hexcore_kernel::warrant::{
    SlotRequirement, SlotWarrantClass, ToolArgBinding, ToolSlotSpec, assess_slot_warrants,
};

fn slot<'a>(name: &'a str, requirement: SlotRequirement) -> ToolSlotSpec<'a> {
    ToolSlotSpec { name, requirement }
}

fn binding<'a>(name: &'a str, value: &'a str) -> ToolArgBinding<'a> {
    ToolArgBinding { name, value }
}

fn grounded_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| String::from(*s)).collect()
}

fn low_entropy_frame(hamming_q16: u16, step_hash: u64) -> EpistemicStepFrame {
    EpistemicStepFrame {
        top32_entropy_micronats: 1_000,
        moe_router_dispersion_ppm: 5_000,
        think_cycle_hamming_q16: hamming_q16,
        tier_hits: [1, 2, 3],
        active_lora_epoch: 7,
        d8_step_hash: step_hash,
        flags: 0,
    }
}

#[test]
fn warrant_all_grounded_is_warranted() {
    let specs = [
        slot("path", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let args = [binding("path", "src/lib.rs"), binding("filter", "fn main")];
    let facts = grounded_set(&["src/lib.rs", "fn main"]);
    let verdict = assess_slot_warrants(&specs, &args, &facts);
    assert_eq!(verdict.overall, SlotWarrantClass::Warranted);
    assert!(verdict.stripped_optional_slots.is_empty());
    assert!(verdict.indeterminate_slots.is_empty());
}

#[test]
fn warrant_ungrounded_optional_strips_optional_only() {
    let specs = [
        slot("path", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let args = [
        binding("path", "src/lib.rs"),
        binding("filter", "guessed_pattern"),
    ];
    let facts = grounded_set(&["src/lib.rs"]);
    let verdict = assess_slot_warrants(&specs, &args, &facts);
    assert_eq!(verdict.overall, SlotWarrantClass::UnwarrantedOptional);
    assert_eq!(
        verdict.stripped_optional_slots,
        vec![String::from("filter")]
    );
    assert!(verdict.indeterminate_slots.is_empty());
}

#[test]
fn warrant_ungrounded_or_missing_required_is_indeterminate_premise() {
    let specs = [
        slot("path", SlotRequirement::Required),
        slot("line", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let args = [
        binding("path", "guessed/file.rs"),
        binding("filter", "guessed_pattern"),
    ];
    let facts = grounded_set(&["src/lib.rs"]);
    let verdict = assess_slot_warrants(&specs, &args, &facts);
    assert_eq!(verdict.overall, SlotWarrantClass::IndeterminatePremise);
    assert_eq!(
        verdict.indeterminate_slots,
        vec![String::from("path"), String::from("line")]
    );
}

#[test]
fn epistemic_step_frame_exact_32_byte_le_roundtrip() {
    assert_eq!(EPISTEMIC_STEP_FRAME_BYTES, 32);
    let frame = EpistemicStepFrame {
        top32_entropy_micronats: 0x0102_0304,
        moe_router_dispersion_ppm: 0x1112_1314,
        think_cycle_hamming_q16: 0x2122,
        tier_hits: [0x3130, 0x3332, 0x3534],
        active_lora_epoch: 0x4142_4344,
        d8_step_hash: 0x5152_5354_5556_5758,
        flags: 0x6162_6364,
    };
    let bytes = frame.to_le_bytes();
    assert_eq!(bytes.len(), 32);
    assert_eq!(&bytes[0..4], &0x0102_0304u32.to_le_bytes());
    assert_eq!(&bytes[4..8], &0x1112_1314u32.to_le_bytes());
    assert_eq!(&bytes[8..10], &0x2122u16.to_le_bytes());
    assert_eq!(&bytes[10..12], &0x3130u16.to_le_bytes());
    assert_eq!(&bytes[12..14], &0x3332u16.to_le_bytes());
    assert_eq!(&bytes[14..16], &0x3534u16.to_le_bytes());
    assert_eq!(&bytes[16..20], &0x4142_4344u32.to_le_bytes());
    assert_eq!(&bytes[20..28], &0x5152_5354_5556_5758u64.to_le_bytes());
    assert_eq!(&bytes[28..32], &0x6162_6364u32.to_le_bytes());

    let decoded = EpistemicStepFrame::from_le_bytes(&bytes);
    assert_eq!(decoded, frame);
}

#[test]
fn voc_e3_prior_floor_prevents_zero_positive_collapse_then_halts_converged() {
    let cfg = VocHaltConfig {
        prior_floor_min_steps: 3,
        prior_continue_floor_q16: 16_384,
        max_think_steps: 10,
        ..VocHaltConfig::default()
    };
    let mut monitor = VocThinkMonitor::new(cfg);

    for step_idx in 1..=3u64 {
        let frame = low_entropy_frame(u16::MAX, step_idx);
        let decision = monitor.step(&frame);
        assert_eq!(decision.action, VocAction::ContinueThink);
        assert!(decision.prior_floor_active);
        assert!(decision.voc_score_q16 >= cfg.prior_continue_floor_q16);
    }

    let mut halted = false;
    for step_idx in 4..=8u64 {
        let frame = low_entropy_frame(u16::MAX, step_idx);
        let decision = monitor.step(&frame);
        if decision.action == VocAction::HaltConverged {
            assert!(!decision.prior_floor_active);
            halted = true;
            break;
        }
    }
    assert!(halted, "expected HaltConverged after prior-floor window");
}

#[test]
fn voc_repetitive_cycle_halts_even_inside_prior_floor_window() {
    let cfg = VocHaltConfig {
        prior_floor_min_steps: 8,
        cycle_hamming_halt_q16: 512,
        min_cycle_streak: 2,
        max_think_steps: 16,
        ..VocHaltConfig::default()
    };
    let mut monitor = VocThinkMonitor::new(cfg);

    let d1 = monitor.step(&low_entropy_frame(128, 1));
    assert_eq!(d1.action, VocAction::ContinueThink);
    let d2 = monitor.step(&low_entropy_frame(128, 1));
    assert_eq!(d2.action, VocAction::HaltRepetitiveCycle);
}

#[test]
fn voc_max_think_steps_exhausts_budget() {
    let cfg = VocHaltConfig {
        prior_floor_min_steps: 2,
        max_think_steps: 4,
        ..VocHaltConfig::default()
    };
    let mut monitor = VocThinkMonitor::new(cfg);

    for step_idx in 1..=3u64 {
        let high_entropy = EpistemicStepFrame {
            top32_entropy_micronats: 2_500_000,
            moe_router_dispersion_ppm: 750_000,
            think_cycle_hamming_q16: u16::MAX,
            tier_hits: [0; 3],
            active_lora_epoch: 1,
            d8_step_hash: step_idx,
            flags: 0,
        };
        let decision = monitor.step(&high_entropy);
        assert_eq!(decision.action, VocAction::ContinueThink);
    }

    let final_frame = EpistemicStepFrame {
        top32_entropy_micronats: 2_500_000,
        moe_router_dispersion_ppm: 750_000,
        think_cycle_hamming_q16: u16::MAX,
        tier_hits: [0; 3],
        active_lora_epoch: 1,
        d8_step_hash: 4,
        flags: 0,
    };
    let final_decision = monitor.step(&final_frame);
    assert_eq!(final_decision.action, VocAction::HaltBudgetExhausted);
}
