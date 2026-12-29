#![forbid(unsafe_code)]

//! Room-1 frozen `hexcore-kernel` unit-crate oracle for Contract C `ExecutionEvidence`,
//! Lag-1 `LoopShiftFilter`, PPM `ConformalEProcessTracker`, and `VerifiedSpanGrounding`.

use std::collections::BTreeSet;

use hexcore_kernel::aletheia::SpanInclusionProof;
use hexcore_kernel::council::sha256_digest;
use hexcore_kernel::epistemic::{
    EpistemicError, ExecutionEvidence, OracleReceiptDigest, compute_oracle_warrant_digest,
    mint_oracle_warrant,
};
use hexcore_kernel::retrieval_funnel::{
    CONFORMAL_EPROCESS_ETA_PPM, CONFORMAL_EPROCESS_PPM_SCALE, ConformalEProcessTracker,
    DEFAULT_LOOP_SHIFT_THRESHOLD_Q16, LOOP_SHIFT_CALIBRATION_P_HAT_BPS, LoopShiftFilter,
    LoopShiftObservation,
};
use hexcore_kernel::warrant::{
    SlotRequirement, SlotWarrantClass, SpanGroundingEvidence, ToolArgBinding, ToolSlotSpec,
    VerifiedSpanGrounding, assess_slot_warrants,
};

#[test]
fn kernel_execution_evidence_validate_enforces_all_contract_c_invariants() {
    let stdout_a = sha256_digest(b"kernel-oracle-stdout-a");
    let stdout_b = sha256_digest(b"kernel-oracle-stdout-b");
    let cmd_a = sha256_digest(b"cargo test -p hexcore-kernel");
    let cmd_b = sha256_digest(b"cargo test -p hexcore-memory");
    let receipt_a = OracleReceiptDigest::new(stdout_a, cmd_a);

    assert_eq!(
        ExecutionEvidence::mint(0, 1, false, receipt_a),
        Err(EpistemicError::UnconfinedOracle)
    );

    let minted = ExecutionEvidence::mint(0, 127, true, receipt_a).expect("valid mint at neg=127");
    assert_eq!(minted.exit_code, 0);
    assert_eq!(minted.negative_exit_code, 127);
    assert_eq!(minted.receipt, receipt_a);
    let expected_digest = compute_oracle_warrant_digest(receipt_a);
    assert_ne!(expected_digest, [0u8; 32]);
    assert_ne!(expected_digest, [1u8; 32]);
    assert_eq!(minted.validate(), Ok(expected_digest));

    // Signal deaths on exit_code (< 0 or >= 128).
    for sig in [-15, -1, 128, 137] {
        let ev = ExecutionEvidence {
            warrant: mint_oracle_warrant(0, 1, true, receipt_a).expect("warrant"),
            receipt: receipt_a,
            exit_code: sig,
            negative_exit_code: 1,
        };
        assert_eq!(ev.validate(), Err(EpistemicError::SignalTerminated(sig)));
    }

    // Non-zero non-signal positive exit_code (1..=127).
    for code in [1, 101, 127] {
        let ev = ExecutionEvidence {
            warrant: mint_oracle_warrant(0, 1, true, receipt_a).expect("warrant"),
            receipt: receipt_a,
            exit_code: code,
            negative_exit_code: 1,
        };
        assert_eq!(
            ev.validate(),
            Err(EpistemicError::PositiveCheckFailed(code))
        );
    }

    // Vacuous negative_exit_code == 0.
    let vacuous = ExecutionEvidence {
        warrant: mint_oracle_warrant(0, 1, true, receipt_a).expect("warrant"),
        receipt: receipt_a,
        exit_code: 0,
        negative_exit_code: 0,
    };
    assert_eq!(
        vacuous.validate(),
        Err(EpistemicError::VacuousFalsifiabilityCheck)
    );

    // Signal deaths on negative_exit_code (< 0 or >= 128).
    for sig in [-9, -1, 128, 139] {
        let ev = ExecutionEvidence {
            warrant: mint_oracle_warrant(0, 1, true, receipt_a).expect("warrant"),
            receipt: receipt_a,
            exit_code: 0,
            negative_exit_code: sig,
        };
        assert_eq!(ev.validate(), Err(EpistemicError::SignalTerminated(sig)));
    }

    // Unbound (zero) receipt digests.
    for unbound in [
        OracleReceiptDigest::zero(),
        OracleReceiptDigest::new([0u8; 32], cmd_a),
        OracleReceiptDigest::new(stdout_a, [0u8; 32]),
    ] {
        let ev = ExecutionEvidence {
            warrant: mint_oracle_warrant(0, 1, true, receipt_a).expect("warrant"),
            receipt: unbound,
            exit_code: 0,
            negative_exit_code: 1,
        };
        assert_eq!(ev.validate(), Err(EpistemicError::UnboundReceiptDigest));
    }

    // Receipt mismatch on stdout_sha256 or command_spec_digest vs warrant commitment.
    for mismatched in [
        OracleReceiptDigest::new(stdout_b, cmd_a),
        OracleReceiptDigest::new(stdout_a, cmd_b),
    ] {
        let ev = ExecutionEvidence {
            warrant: mint_oracle_warrant(0, 1, true, receipt_a).expect("warrant"),
            receipt: mismatched,
            exit_code: 0,
            negative_exit_code: 1,
        };
        assert_eq!(ev.validate(), Err(EpistemicError::UnboundReceiptDigest));
    }
}

#[test]
fn kernel_loop_shift_filter_and_ppm_conformal_tracker_exact_arithmetic() {
    assert_eq!(CONFORMAL_EPROCESS_ETA_PPM, 2_000);
    assert_eq!(CONFORMAL_EPROCESS_PPM_SCALE, 1_000_000);
    assert_eq!(LOOP_SHIFT_CALIBRATION_P_HAT_BPS, 9_500);

    let mut filter = LoopShiftFilter::default();
    assert_eq!(
        filter,
        LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16)
    );
    assert_eq!(filter.threshold_q16(), 16_384);
    assert_eq!(filter.prev_delta_kl_q16(), 0);

    let s1 = filter.observe(2_048, None);
    assert_eq!(
        s1,
        LoopShiftObservation {
            delta_kl_t: 2_048,
            delta_kl_t_minus_1: 0,
            council_jsd_q16: None,
            filtered_shift_q16: 512,
            exceeded_threshold: false,
        }
    );
    assert_eq!(filter.prev_delta_kl_q16(), 2_048);

    let s2 = filter.observe(40_000, None);
    assert_eq!(
        s2,
        LoopShiftObservation {
            delta_kl_t: 40_000,
            delta_kl_t_minus_1: 2_048,
            council_jsd_q16: None,
            filtered_shift_q16: 11_536,
            exceeded_threshold: false,
        }
    );
    assert_eq!(filter.prev_delta_kl_q16(), 40_000);

    let s3 = filter.observe(40_000, Some(20_000));
    assert_eq!(
        s3,
        LoopShiftObservation {
            delta_kl_t: 40_000,
            delta_kl_t_minus_1: 40_000,
            council_jsd_q16: Some(20_000),
            filtered_shift_q16: 55_000,
            exceeded_threshold: true,
        }
    );

    // Exact threshold equality (`==` trips `exceeded_threshold`, `<` does not).
    let mut exact_eq = LoopShiftFilter::new(10_000);
    assert_eq!(exact_eq.threshold_q16(), 10_000);
    let _ = exact_eq.observe(10_000, None);
    let eq_out = exact_eq.observe(10_000, None);
    assert_eq!(eq_out.filtered_shift_q16, 10_000);
    assert!(eq_out.exceeded_threshold);

    let mut just_below = LoopShiftFilter::new(10_001);
    let _ = just_below.observe(10_000, None);
    let below_out = just_below.observe(10_000, None);
    assert_eq!(below_out.filtered_shift_q16, 10_000);
    assert!(!below_out.exceeded_threshold);

    // Saturating u32::MAX overflow resilience.
    let mut sat = LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16);
    let _ = sat.observe(u32::MAX, Some(u32::MAX));
    let sat_out = sat.observe(u32::MAX, Some(u32::MAX));
    assert_eq!(sat_out.filtered_shift_q16, u32::MAX);
    assert!(sat_out.exceeded_threshold);

    // Exact PPM floor arithmetic on ConformalEProcessTracker.
    let mut up = ConformalEProcessTracker::new();
    let up_step = up.observe(9_500, false);
    assert_eq!(up_step.wealth_q16, 96_602);

    let mut down = ConformalEProcessTracker::new();
    let down_step = down.observe(9_500, true);
    assert_eq!(down_step.wealth_q16, 63_900);
}

#[test]
fn kernel_verified_span_grounding_optional_facts_and_span_arms() {
    let doc = b"optional_span_token";
    let doc_sha = sha256_digest(doc);
    let span = SpanGroundingEvidence {
        doc_bytes: doc,
        proof: SpanInclusionProof {
            doc_sha256: doc_sha,
            byte_offset: 0,
            byte_len: doc.len() as u32,
        },
    };
    let specs = [ToolSlotSpec {
        name: "opt",
        requirement: SlotRequirement::Optional,
    }];
    let facts = BTreeSet::from([String::from("fact_only_token")]);

    let by_span = assess_slot_warrants(
        &specs,
        &[ToolArgBinding {
            name: "opt",
            value: "optional_span_token",
        }],
        &VerifiedSpanGrounding::new(&[span], None),
    );
    assert_eq!(by_span.overall, SlotWarrantClass::Warranted);

    let by_fact = assess_slot_warrants(
        &specs,
        &[ToolArgBinding {
            name: "opt",
            value: "fact_only_token",
        }],
        &VerifiedSpanGrounding::new(&[], Some(&facts)),
    );
    assert_eq!(by_fact.overall, SlotWarrantClass::Warranted);

    let ungrounded = assess_slot_warrants(
        &specs,
        &[ToolArgBinding {
            name: "opt",
            value: "missing_token",
        }],
        &VerifiedSpanGrounding::new(&[span], Some(&facts)),
    );
    assert_eq!(ungrounded.overall, SlotWarrantClass::UnwarrantedOptional);
}
