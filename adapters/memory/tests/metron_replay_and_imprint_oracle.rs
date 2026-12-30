#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 8 Metron bitemporal replay, noisy-do, and Imprint export.

use hexcore_kernel::epistemic::{
    EpistemicStatus, HypothesisId, LocusId, mint_epistemic_gain_warrant,
};
use hexcore_kernel::json::Json;
use hexcore_kernel::lease::{CuriosityLease, LeaseState};
use hexcore_kernel::ledger::{
    EventId, EventVisibility, SessionEvent, SessionEventRecord, SessionLedger, WorkItemId, WorkerId,
};
use hexcore_memory::bitemporal_replay::{
    BiTemporalReplayJournal, ObservationRevisionEvent, ReplayError,
};
use hexcore_memory::noisy_do::{
    CausalStructure, NoisyDoDisambiguator, NoisyDoError, NoisyInterventionReceipt,
};
use hexcore_memory::world_model::{CausalRuleHypothesis, LocusProbeSpec};
use hexcore_memory::{ImprintExportError, WakeSleepWorldModel};
use hexcore_ports::verification::sha256_bytes;
use hexcore_ports::world_model::{GroundedCanary, ObservationRef, WorldModelPort};

#[test]
fn bitemporal_replay_invalidates_dependents_and_is_idempotent() {
    let mut journal = BiTemporalReplayJournal::new();
    let r1 = journal
        .apply_revision(ObservationRevisionEvent {
            event_id: 1,
            entity: String::from("part"),
            attribute: String::from("eta"),
            source: String::from("erp"),
            source_revision: 1,
            value: String::from("2026-12-03"),
            effective_epoch: 100,
        })
        .expect("apply rev 1");
    assert!(!r1.idempotent_replay);
    assert!(r1.invalidated_dependent_ids.is_empty());

    let dep_id = journal
        .register_dependent(r1.premise_id, "commit-ship-date", 100)
        .expect("register dependent commitment");
    assert_eq!(
        journal.get(dep_id).map(|e| e.status),
        Some(EpistemicStatus::Derived)
    );

    let r2 = journal
        .apply_revision(ObservationRevisionEvent {
            event_id: 2,
            entity: String::from("part"),
            attribute: String::from("eta"),
            source: String::from("erp"),
            source_revision: 2,
            value: String::from("2026-12-07"),
            effective_epoch: 200,
        })
        .expect("apply rev 2");
    assert!(!r2.idempotent_replay);
    assert_eq!(r2.invalidated_dependent_ids, vec![dep_id]);
    assert_eq!(
        journal.get(dep_id).map(|e| e.status),
        Some(EpistemicStatus::Invalidated)
    );

    let rev1 = journal.get(r1.premise_id).expect("rev 1 present");
    assert_eq!(rev1.valid_to, Some(200));
    let rev2 = journal.get(r2.premise_id).expect("rev 2 present");
    assert_eq!(rev2.valid_to, None);

    let idem = journal
        .apply_revision(ObservationRevisionEvent {
            event_id: 2,
            entity: String::from("part"),
            attribute: String::from("eta"),
            source: String::from("erp"),
            source_revision: 2,
            value: String::from("2026-12-07"),
            effective_epoch: 200,
        })
        .expect("idempotent replay");
    assert!(idem.idempotent_replay);

    let conflict = journal.apply_revision(ObservationRevisionEvent {
        event_id: 2,
        entity: String::from("part"),
        attribute: String::from("eta"),
        source: String::from("erp"),
        source_revision: 2,
        value: String::from("2026-12-09"),
        effective_epoch: 200,
    });
    assert!(matches!(
        conflict,
        Err(ReplayError::ConflictingEventId { .. })
    ));

    let replayed_digest = journal.replay_offline().expect("offline replay");
    assert_eq!(replayed_digest, journal.state_digest());
}

#[test]
fn noisy_do_disambiguator_separates_causal_from_confounded_under_15pct_noise() {
    let mut passive = NoisyDoDisambiguator::new();
    assert_eq!(passive.posterior_causal_q16(), 32_768);
    for idx in 1..=6u64 {
        passive
            .observe(NoisyInterventionReceipt {
                receipt_id: idx,
                intervened_x: false,
                do_x_value: idx % 2 == 0,
                observed_y: idx % 2 == 0,
                sensor_noise_ppm: 150_000,
            })
            .expect("passive observation");
    }
    assert_eq!(passive.posterior_causal_q16(), 32_768);

    let mut causal = NoisyDoDisambiguator::new();
    for idx in 1..=10u64 {
        let val = idx % 2 == 0;
        causal
            .observe(NoisyInterventionReceipt {
                receipt_id: idx,
                intervened_x: true,
                do_x_value: val,
                observed_y: val,
                sensor_noise_ppm: 150_000,
            })
            .expect("causal do(X)");
    }
    assert!(causal.posterior_causal_q16() > 50_000);
    assert_eq!(causal.map_structure(), Some(CausalStructure::CausalXToY));

    let mut confounded = NoisyDoDisambiguator::new();
    for idx in 1..=12u64 {
        confounded
            .observe(NoisyInterventionReceipt {
                receipt_id: idx,
                intervened_x: true,
                do_x_value: true,
                observed_y: idx % 2 == 0,
                sensor_noise_ppm: 150_000,
            })
            .expect("uncorrelated do(X)");
    }
    assert!(confounded.posterior_causal_q16() < 20_000);
    assert_eq!(
        confounded.map_structure(),
        Some(CausalStructure::ConfoundedCommonCause)
    );

    let bad_noise = causal.observe(NoisyInterventionReceipt {
        receipt_id: 99,
        intervened_x: true,
        do_x_value: true,
        observed_y: true,
        sensor_noise_ppm: 500_000,
    });
    assert!(matches!(bad_noise, Err(NoisyDoError::InvalidNoisePpm(_))));

    let conflict = causal.observe(NoisyInterventionReceipt {
        receipt_id: 1,
        intervened_x: true,
        do_x_value: true,
        observed_y: false,
        sensor_noise_ppm: 150_000,
    });
    assert!(matches!(
        conflict,
        Err(NoisyDoError::ConflictingReceiptId(_))
    ));
}

#[test]
fn imprint_export_emits_only_active_grounded_triples_and_fails_closed_on_canary() {
    let mut ws = WakeSleepWorldModel::in_memory();
    let sa = sha256_bytes(b"valve:open");
    let obs_ok = sha256_bytes(b"flow:steady");
    ws.register_locus(
        LocusProbeSpec {
            locus_id: LocusId(1),
            action_name: String::from("epistemic_probe"),
            args_json: String::from("{}"),
            state_action_digest: sa,
            est_tokens: 32,
        },
        vec![CausalRuleHypothesis::new(HypothesisId(1), LocusId(1), "h1")],
    );

    let mut lease = LeaseState::new(WorkItemId(42));
    let guard = lease.claim_lease(WorkerId(1), 0).unwrap();
    let mut ledger = SessionLedger::new(WorkItemId(42));
    ledger
        .append_with_proof(
            SessionEventRecord {
                id: EventId(1),
                parent_id: None,
                seq: 0,
                turn_id: None,
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::AuditOnly,
                kind: SessionEvent::SessionHeader {
                    work_item_id: WorkItemId(42),
                    schema_version: 1,
                },
            },
            guard.proof(),
        )
        .unwrap();
    let (_, env) = ws
        .next_epistemic_probe(CuriosityLease::new(4, 500, 1))
        .unwrap();
    let (_, sealed) = ledger
        .seal_prediction(None, None, &env, guard.proof())
        .unwrap();
    let obs = ObservationRef {
        locus_id: LocusId(1),
        state_action_digest: sa,
        observation_digest: obs_ok,
        summary: String::from("flow:steady"),
        status: EpistemicStatus::Observed,
    };
    let outcome = ws.evaluate_observation(&env, &obs);
    let (gain, class) = ws.record_locus_observation(LocusId(1), sa, &outcome);
    let warrant = mint_epistemic_gain_warrant(sealed, obs.status, &outcome, gain, class).unwrap();
    ws.consolidate(warrant, &obs).unwrap();
    guard.commit(&mut lease).unwrap();

    let s1 = ws
        .memory
        .append_episodic(
            "s",
            1,
            "assistant",
            "service port",
            EpistemicStatus::Observed,
        )
        .unwrap();
    ws.memory
        .stage_triple(
            "service",
            "port",
            "8080",
            1,
            EpistemicStatus::Observed,
            60_000,
            s1,
        )
        .unwrap();
    ws.memory
        .stage_triple(
            "service",
            "port",
            "9090",
            2,
            EpistemicStatus::Observed,
            62_000,
            s1,
        )
        .unwrap();

    let passing_canaries = [GroundedCanary {
        locus_id: LocusId(1),
        state_action_digest: sa,
        expected_observation_digest: obs_ok,
    }];
    ws.run_sleep_consolidation(10, 5, &passing_canaries)
        .unwrap();

    let ev = hexcore_kernel::epistemic::ExecutionEvidence::mint(
        0,
        11,
        true,
        hexcore_kernel::epistemic::OracleReceiptDigest::new([0x11; 32], [0x22; 32]),
    )
    .unwrap();
    ws.memory
        .stage_verified_triple(("oracle", "proof", "verified-fact"), 11, 65_000, s1, &ev)
        .unwrap();
    ws.memory
        .stage_triple(
            "speculation",
            "is",
            "conjectured-fact",
            11,
            EpistemicStatus::Conjectured,
            5_000,
            s1,
        )
        .unwrap();

    let base_sha = "a".repeat(64);
    let tier_sha = "b".repeat(64);
    let batch = ws
        .export_imprint_batch(&base_sha, &tier_sha, &passing_canaries)
        .expect("export_imprint_batch succeeds on passing canaries");

    assert_eq!(batch.jsonl_lines.len(), 2);
    for line in &batch.jsonl_lines {
        assert!(!line.contains("8080"), "closed triple must be excluded");
        assert!(
            !line.contains("conjectured-fact"),
            "Conjectured must be excluded"
        );
        let parsed = Json::parse(line).expect("parse JSONL line");
        assert_eq!(
            parsed.field("schema").and_then(Json::as_str),
            Some("sleep_distill_batch.v1")
        );
        let status = parsed
            .field("epistemic_status")
            .and_then(Json::as_str)
            .unwrap();
        assert!(status == "Observed" || status == "Verified");
        assert_eq!(parsed.field("valid_to"), Some(&Json::Null));
        let digest = parsed
            .field("warrant_digest_sha256")
            .and_then(Json::as_str)
            .unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            parsed.field("base_tensor_sha256").and_then(Json::as_str),
            Some(base_sha.as_str())
        );
        assert_eq!(
            parsed.field("tier_manifest_sha256").and_then(Json::as_str),
            Some(tier_sha.as_str())
        );
    }

    let manifest =
        Json::parse(&batch.canary_manifest.manifest_json).expect("valid canary manifest");
    assert!(manifest.as_object().is_some_and(|m| !m.is_empty()));

    let failing_canaries = [GroundedCanary {
        locus_id: LocusId(1),
        state_action_digest: sa,
        expected_observation_digest: sha256_bytes(b"flow:broken"),
    }];
    let err = ws.export_imprint_batch(&base_sha, &tier_sha, &failing_canaries);
    assert!(matches!(err, Err(ImprintExportError::CanaryRegressed(_))));
}
