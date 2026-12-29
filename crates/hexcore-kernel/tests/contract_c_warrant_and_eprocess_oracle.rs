#![forbid(unsafe_code)]

//! Room-1 verifier oracles for Moirai Growth Wave A Contract C (`hexcore-kernel`):
//! - (a) `OracleWarrantProof` signal-death rejection (`exit_code >= 128` or `< 0`) and
//!   cryptographic binding to `OracleReceiptDigest` (`stdout_sha256` + `command_spec_digest`).
//! - (b) `assess_slot_warrants` enforcing byte-verified `SpanInclusionProof`
//!   (`verify_span_inclusion` from `aletheia.rs`) for `SlotRequirement::Required` bindings.
//! - (c) `CONFORMAL_EPROCESS_ETA_BPS == 20` (`eta = 0.002`) arithmetic and Ville alarm lock.

use std::collections::BTreeSet;

use hexcore_kernel::agenda::{AgendaEffect, BranchPolicy, KernelAgenda, KernelEvent};
use hexcore_kernel::aletheia::{SpanInclusionProof, verify_span_inclusion};
use hexcore_kernel::council::sha256_digest;
use hexcore_kernel::epistemic::{
    EpistemicError, ObligationId, ObligationState, OracleReceiptDigest,
    compute_oracle_warrant_digest, is_signal_termination, mint_oracle_warrant,
};
use hexcore_kernel::ledger::EventId;
use hexcore_kernel::retrieval_funnel::{
    CONFORMAL_EPROCESS_ETA_BPS, CONFORMAL_EPROCESS_MAX_WEALTH_Q16,
    CONFORMAL_EPROCESS_VILLE_ALARM_Q16, ConformalEProcessTracker,
};
use hexcore_kernel::warrant::{
    SlotRequirement, SlotWarrantClass, SpanGroundingEvidence, ToolArgBinding, ToolSlotSpec,
    VerifiedSpanGrounding, assess_slot_warrants, assess_slot_warrants_with_spans,
};

fn valid_receipt_digest() -> OracleReceiptDigest {
    OracleReceiptDigest::from_command_spec(
        sha256_digest(b"test result: ok. 12 passed; 0 failed"),
        "cargo test -p hexcore-kernel --lib",
    )
}

#[test]
fn oracle_warrant_rejects_signal_deaths_on_positive_and_negative_probes() {
    let receipt = valid_receipt_digest();

    for sig_code in [128, 129, 137, 139, 143, 255, -1, -9, -11, -15] {
        assert_eq!(is_signal_termination(sig_code), true);
        assert_eq!(
            mint_oracle_warrant(sig_code, 1, true, receipt),
            Err(EpistemicError::SignalTerminated(sig_code))
        );
        assert_eq!(
            mint_oracle_warrant(0, sig_code, true, receipt),
            Err(EpistemicError::SignalTerminated(sig_code))
        );
    }

    for normal_code in [0, 1, 2, 101, 124, 127] {
        assert_eq!(is_signal_termination(normal_code), false);
    }

    assert_eq!(
        mint_oracle_warrant(101, 1, true, receipt),
        Err(EpistemicError::PositiveCheckFailed(101))
    );
    assert_eq!(
        mint_oracle_warrant(0, 0, true, receipt),
        Err(EpistemicError::VacuousFalsifiabilityCheck)
    );
    assert_eq!(
        mint_oracle_warrant(0, 1, false, receipt),
        Err(EpistemicError::UnconfinedOracle)
    );
}

#[test]
fn oracle_warrant_binds_cryptographically_to_stdout_and_command_spec_digest() {
    let stdout_a = sha256_digest(b"stdout-run-a");
    let stdout_b = sha256_digest(b"stdout-run-b");
    let cmd_a = sha256_digest(b"cargo test -p hexcore-kernel");
    let cmd_b = sha256_digest(b"cargo test -p hexcore-runtime");

    // Zero stdout digest, zero command digest, or whitespace-only command must fail closed.
    assert_eq!(
        mint_oracle_warrant(0, 1, true, OracleReceiptDigest::new([0u8; 32], cmd_a)),
        Err(EpistemicError::UnboundReceiptDigest)
    );
    assert_eq!(
        mint_oracle_warrant(0, 1, true, OracleReceiptDigest::new(stdout_a, [0u8; 32])),
        Err(EpistemicError::UnboundReceiptDigest)
    );
    assert_eq!(
        mint_oracle_warrant(
            0,
            1,
            true,
            OracleReceiptDigest::from_command_spec(stdout_a, "   ")
        ),
        Err(EpistemicError::UnboundReceiptDigest)
    );

    let receipt_a = OracleReceiptDigest::new(stdout_a, cmd_a);
    let proof_a =
        mint_oracle_warrant(0, 101, true, receipt_a).expect("valid receipt mints warrant");
    assert_eq!(proof_a.stdout_sha256(), stdout_a);
    assert_eq!(proof_a.command_spec_digest(), cmd_a);
    assert_eq!(proof_a.receipt_digest(), receipt_a);
    assert_eq!(
        proof_a.attested_digest(),
        compute_oracle_warrant_digest(receipt_a)
    );
    assert_ne!(proof_a.attested_digest(), [0u8; 32]);

    // Mutating either stdout digest or command spec digest changes the attested digest.
    let proof_diff_stdout =
        mint_oracle_warrant(0, 101, true, OracleReceiptDigest::new(stdout_b, cmd_a))
            .expect("valid receipt with different stdout");
    let proof_diff_cmd =
        mint_oracle_warrant(0, 101, true, OracleReceiptDigest::new(stdout_a, cmd_b))
            .expect("valid receipt with different cmd");

    assert_ne!(
        proof_a.attested_digest(),
        proof_diff_stdout.attested_digest()
    );
    assert_ne!(proof_a.attested_digest(), proof_diff_cmd.attested_digest());
    assert_ne!(
        proof_diff_stdout.attested_digest(),
        proof_diff_cmd.attested_digest()
    );
}

#[test]
fn agenda_rejects_signal_killed_and_unbound_oracle_settlements() {
    let mut agenda = KernelAgenda::new(BranchPolicy::LinearDfs, Some(EventId(1)));
    let _ = agenda
        .ingest(KernelEvent::ObligationOpened {
            id: ObligationId(7),
            branch_head: EventId(1),
            initial_budget: 8,
        })
        .expect("open obligation");

    // 1. Signal-killed negative probe (SIGKILL = 137) must NOT discharge.
    let eff_sig = agenda
        .ingest(KernelEvent::OracleSettled {
            obligation_id: ObligationId(7),
            exit_code: 0,
            negative_exit_code: 137,
            sandbox_confined: true,
            witness_hash: Some([0xAB; 32]),
            receipt_digest: Some(valid_receipt_digest()),
        })
        .expect("settle signal death");
    assert_eq!(
        eff_sig,
        vec![AgendaEffect::DispatchNeuralStep {
            obligation_id: ObligationId(7),
            branch_head: EventId(1),
        }]
    );
    let rec_after_sig = agenda
        .obligation(ObligationId(7))
        .expect("obligation exists");
    assert_eq!(rec_after_sig.state, ObligationState::Open);
    assert_eq!(rec_after_sig.remaining_budget, 4);

    // 2. Missing receipt_digest must NOT discharge even with exit_code=0 / negative_exit_code=1.
    let eff_unbound = agenda
        .ingest(KernelEvent::OracleSettled {
            obligation_id: ObligationId(7),
            exit_code: 0,
            negative_exit_code: 1,
            sandbox_confined: true,
            witness_hash: None,
            receipt_digest: None,
        })
        .expect("settle unbound");
    assert_eq!(
        eff_unbound,
        vec![AgendaEffect::DispatchNeuralStep {
            obligation_id: ObligationId(7),
            branch_head: EventId(1),
        }]
    );
    let rec_after_unbound = agenda
        .obligation(ObligationId(7))
        .expect("obligation exists");
    assert_eq!(rec_after_unbound.state, ObligationState::Open);
    assert_eq!(rec_after_unbound.remaining_budget, 2);

    // 3. Confined, non-signal, digest-bound settlement discharges and seals.
    let eff_ok = agenda
        .ingest(KernelEvent::OracleSettled {
            obligation_id: ObligationId(7),
            exit_code: 0,
            negative_exit_code: 101,
            sandbox_confined: true,
            witness_hash: None,
            receipt_digest: Some(valid_receipt_digest()),
        })
        .expect("settle valid");
    assert_eq!(eff_ok, vec![AgendaEffect::SealTurnWithWarrant]);
    assert_eq!(
        agenda.obligation(ObligationId(7)).expect("exists").state,
        ObligationState::Discharged
    );
}

#[test]
fn assess_slot_warrants_enforces_span_inclusion_proof_on_required_slots() {
    let doc = b"module=crates/hexcore-kernel/src/warrant.rs;symbol=assess_slot_warrants;";
    let doc_sha = sha256_digest(doc);
    let quote = "crates/hexcore-kernel/src/warrant.rs";
    let offset = doc
        .windows(quote.len())
        .position(|w| w == quote.as_bytes())
        .expect("quote present in doc") as u32;
    let valid_proof = SpanInclusionProof {
        doc_sha256: doc_sha,
        byte_offset: offset,
        byte_len: quote.len() as u32,
    };
    assert_eq!(
        verify_span_inclusion(doc, quote, &valid_proof, doc_sha),
        true
    );

    let specs = [
        ToolSlotSpec {
            name: "path",
            requirement: SlotRequirement::Required,
        },
        ToolSlotSpec {
            name: "hint",
            requirement: SlotRequirement::Optional,
        },
    ];
    let args = [
        ToolArgBinding {
            name: "path",
            value: quote,
        },
        ToolArgBinding {
            name: "hint",
            value: "unproven_hint",
        },
    ];
    let string_facts = BTreeSet::from([String::from(quote), String::from("optional_string_only")]);

    // 1. String set alone (zero SpanInclusionProof) MUST reject Required binding.
    let no_span_report = assess_slot_warrants(
        &specs,
        &args,
        &VerifiedSpanGrounding::new(&[], Some(&string_facts)),
    );
    assert_eq!(
        no_span_report.overall,
        SlotWarrantClass::IndeterminatePremise
    );
    assert_eq!(
        no_span_report.indeterminate_slots,
        vec![String::from("path")]
    );
    assert_eq!(
        no_span_report.stripped_optional_slots,
        vec![String::from("hint")]
    );

    // 2. Tampered digest in SpanInclusionProof MUST reject Required binding.
    let mut bad_sha = doc_sha;
    bad_sha[0] ^= 0xFF;
    let tampered_sha_span = [SpanGroundingEvidence {
        doc_bytes: doc,
        proof: SpanInclusionProof {
            doc_sha256: bad_sha,
            byte_offset: offset,
            byte_len: quote.len() as u32,
        },
    }];
    let tampered_report =
        assess_slot_warrants_with_spans(&specs, &args, &string_facts, &tampered_sha_span);
    assert_eq!(
        tampered_report.overall,
        SlotWarrantClass::IndeterminatePremise
    );
    assert_eq!(
        tampered_report.indeterminate_slots,
        vec![String::from("path")]
    );

    // 3. Shifted byte_offset in SpanInclusionProof MUST reject Required binding.
    let shifted_span = [SpanGroundingEvidence {
        doc_bytes: doc,
        proof: SpanInclusionProof {
            doc_sha256: doc_sha,
            byte_offset: offset + 1,
            byte_len: quote.len() as u32,
        },
    }];
    let shifted_report =
        assess_slot_warrants_with_spans(&specs, &args, &string_facts, &shifted_span);
    assert_eq!(
        shifted_report.overall,
        SlotWarrantClass::IndeterminatePremise
    );
    assert_eq!(
        shifted_report.indeterminate_slots,
        vec![String::from("path")]
    );

    // 4. Authentic SpanInclusionProof warrants Required binding while stripping ungrounded Optional.
    let valid_span = [SpanGroundingEvidence {
        doc_bytes: doc,
        proof: valid_proof,
    }];
    let stripped_opt_report =
        assess_slot_warrants_with_spans(&specs, &args, &string_facts, &valid_span);
    assert_eq!(
        stripped_opt_report.overall,
        SlotWarrantClass::UnwarrantedOptional
    );
    assert_eq!(
        stripped_opt_report.indeterminate_slots,
        Vec::<String>::new()
    );
    assert_eq!(
        stripped_opt_report.stripped_optional_slots,
        vec![String::from("hint")]
    );

    // 5. Authentic Required span + string-grounded Optional yields Warranted.
    let all_grounded_args = [
        ToolArgBinding {
            name: "path",
            value: quote,
        },
        ToolArgBinding {
            name: "hint",
            value: "optional_string_only",
        },
    ];
    let ok_report = assess_slot_warrants(
        &specs,
        &all_grounded_args,
        &VerifiedSpanGrounding::new(&valid_span, Some(&string_facts)),
    );
    assert_eq!(ok_report.overall, SlotWarrantClass::Warranted);
    assert_eq!(ok_report.indeterminate_slots, Vec::<String>::new());
    assert_eq!(ok_report.stripped_optional_slots, Vec::<String>::new());
}

#[test]
fn conformal_eprocess_eta_bps_is_locked_at_20_and_enforces_exact_floor_mixing() {
    assert_eq!(CONFORMAL_EPROCESS_ETA_BPS, 20);
    assert_eq!(CONFORMAL_EPROCESS_VILLE_ALARM_Q16, 20 * 65_536);

    // Step 1 exact formula check with p_hat = 9_000 (0.90), warranted = false:
    // bet_term = (5000 * 9000) / 10000 = 4500 -> e_bps = 14500
    // raw_next = (65536 * 14500) / 10000 = 95027
    // floored(eta=20) = (9980 * 95027 + 20 * 65536) / 10000 = 94968
    // (Whereas eta=100 would yield 94732 — exact equality locks eta = 0.002!)
    let mut tracker = ConformalEProcessTracker::new();
    let step1 = tracker.observe(9_000, false);
    assert_eq!(step1.wealth_q16, 94_968);
    assert_eq!(step1.brier_err_bps, 8_100);
    assert_eq!(step1.ville_alarm, false);
    assert_eq!(tracker.wealth_q16(), 94_968);
    assert_eq!(tracker.observations(), 1);
    assert_eq!(tracker.is_ville_alarm(), false);

    // Continued overconfident failures trip Ville alarm and clamp safely.
    let mut alarm_step = None;
    for step in 2..=20u32 {
        let out = tracker.observe(9_000, false);
        if out.ville_alarm && alarm_step.is_none() {
            alarm_step = Some(step);
        }
    }
    assert_eq!(alarm_step, Some(9));
    assert_eq!(tracker.is_ville_alarm(), true);
    assert_eq!(
        tracker.wealth_q16() <= CONFORMAL_EPROCESS_MAX_WEALTH_Q16,
        true
    );
}
