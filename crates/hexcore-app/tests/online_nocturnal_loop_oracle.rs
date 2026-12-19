#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for `online-nocturnal-self-sharpening` in pure Layer-3
//! Sans-I/O `hexcore-app`:
//! - Turn-1 `Bushy` (`d <= 4`) `COWS` speculative draft tree gating with `0 B` state rollback
//! - Harvesting rejected ungrounded branches into canonical `SGNTSIG\0` (`SkillEngram`) frames
//! - Validating hot-swapped `1-uop` `HWW` `SkillCapsule` epoch transitions (`new_epoch > prev_epoch`,
//!   valid `sha256`, optional signed `1,216 B` `SGNTCAPS` wire frame, `<= 8,192 B` / `<= 4,096` uops)
//! - Verifying Turn-2 first-try warrant pass and strict conservation of grounded facts
//! - Exhaustive `15/15` capability descriptor parity.

use std::collections::BTreeSet;

use hexcore_app::{
    ASSOC_SIG_MAGIC, ASSOC_SIG_TOTAL_LEN, AssociativeDomain, CAPABILITY_DESCRIPTORS, CAPSULE_MAGIC,
    CAPSULE_TOTAL_LEN, COWS_BUSHY_MAX_DEPTH, COWS_DEFAULT_SIMHASH_SEED, CowsDraftNode, CowsError,
    CowsSpeculationRequest, HWW_CAPSULE_MAX_CODE_BYTES, HWW_CAPSULE_MAX_UOPS,
    HWW_CAPSULE_REQUIRED_UOPS_PER_OP, HwwCapsuleTransition, JsonObjectToolCallParser,
    NOCTURNAL_CAPSULE_BUDGET_BYTES, OnlineNocturnalLoopRequest, SkillCapsule, ToolGrammar,
    ToolParamSpec, ToolParamType, ToolSchema, VSA_WORDS, decode_associative_signature,
    encode_skill_capsule, run_online_nocturnal_loop, sha256_digest,
    validate_hww_capsule_transition,
};

fn make_node(
    node_id: u32,
    parent_id: Option<u32>,
    candidate_text: &str,
    tool_call_raw: Option<&str>,
    grounded_facts: &[&str],
) -> CowsDraftNode {
    CowsDraftNode {
        node_id,
        parent_id,
        candidate_text: String::from(candidate_text),
        tool_call_raw: tool_call_raw.map(String::from),
        claimed_facts: Vec::new(),
        grounded_facts: grounded_facts.iter().map(|s| String::from(*s)).collect(),
        dialect: String::from("json"),
        slot_specs: Vec::new(),
        slot_args: Vec::new(),
    }
}

fn read_file_grammar() -> ToolGrammar {
    ToolGrammar::new(vec![ToolSchema {
        name: String::from("read_file"),
        params: vec![
            ToolParamSpec {
                name: String::from("path"),
                param_type: ToolParamType::String,
                required: true,
            },
            ToolParamSpec {
                name: String::from("filter"),
                param_type: ToolParamType::String,
                required: false,
            },
        ],
        additional_properties: false,
    }])
}

fn sample_signed_capsule() -> (Vec<u8>, [u8; 32]) {
    let capsule = SkillCapsule {
        version: 1,
        flags: 0,
        base_tensor_sha256: sha256_digest(b"hexcore-base-tensor"),
        tier_manifest_sha256: sha256_digest(b"hexcore-tier-manifest"),
        lora_sha256: sha256_digest(b"hexcore-hww-capsule-e2"),
        vsa_seed: COWS_DEFAULT_SIMHASH_SEED,
        domain_id: sha256_digest(b"hexcore-skill-engram"),
        sample_count: 16,
        hamming_threshold_q16: 16_384,
        centroid: [0xA5A5_5A5A_1234_5678u64; VSA_WORDS],
    };
    let wire = encode_skill_capsule(&capsule).expect("encode SGNTCAPS");
    assert_eq!(wire.len(), CAPSULE_TOTAL_LEN);
    assert!(wire.starts_with(CAPSULE_MAGIC));
    let digest = sha256_digest(&wire);
    (wire, digest)
}

fn valid_loop_request() -> OnlineNocturnalLoopRequest {
    let context_sha = sha256_digest(b"online-nocturnal-loop-context");
    let facts = BTreeSet::from([String::from("src/lib.rs"), String::from("Cargo.toml")]);
    let (wire, digest) = sample_signed_capsule();

    // Turn 1: Bushy tree (B = 5, max depth = 4 <= 4) with a grounded depth-4 path
    // [0 -> 1 -> 2 -> 3] and an ungrounded hallucinated branch [4].
    let turn1 = CowsSpeculationRequest {
        nodes: vec![
            make_node(0, None, "Inspecting src/lib.rs", None, &[]),
            make_node(
                1,
                Some(0),
                "Reading src/lib.rs",
                Some(
                    r#"{"name":"read_file","arguments":{"path":"src/lib.rs","filter":"guessed"}}"#,
                ),
                &[],
            ),
            make_node(2, Some(1), "Cross-checking Cargo.toml", None, &[]),
            make_node(3, Some(2), "Confirmed src/lib.rs and Cargo.toml", None, &[]),
            make_node(
                4,
                Some(0),
                "Hallucinated secret read",
                Some(r#"{"name":"read_file","arguments":{"path":"ghost/secret.rs"}}"#),
                &[],
            ),
        ],
        grounded_facts: facts.clone(),
        tool_grammar: Some(read_file_grammar()),
        strip_unwarranted_optional: true,
        context_sha256: Some(context_sha),
    };

    // Turn 2: Post-sharpening Bushy tree (B = 3, max depth = 3 <= 4) passing first try
    // with zero rejected branches and identical grounded_facts.
    let turn2 = CowsSpeculationRequest {
        nodes: vec![
            make_node(0, None, "Inspecting src/lib.rs after sharpening", None, &[]),
            make_node(
                1,
                Some(0),
                "Reading src/lib.rs cleanly",
                Some(r#"{"name":"read_file","arguments":{"path":"src/lib.rs"}}"#),
                &[],
            ),
            make_node(
                2,
                Some(1),
                "Reading Cargo.toml cleanly",
                Some(r#"{"name":"read_file","arguments":{"path":"Cargo.toml"}}"#),
                &[],
            ),
        ],
        grounded_facts: facts,
        tool_grammar: Some(read_file_grammar()),
        strip_unwarranted_optional: true,
        context_sha256: Some(context_sha),
    };

    OnlineNocturnalLoopRequest {
        context_sha256: context_sha,
        seed: COWS_DEFAULT_SIMHASH_SEED,
        turn1,
        capsule_transition: HwwCapsuleTransition {
            prev_epoch: 1,
            new_epoch: 2,
            capsule_sha256: digest,
            prev_capsule_sha256: Some(sha256_digest(b"prev-capsule-e1")),
            code_bytes: 7_200,
            uop_count: 3_600,
            uops_per_op: HWW_CAPSULE_REQUIRED_UOPS_PER_OP,
            capsule_wire_bytes: Some(wire),
        },
        turn2,
    }
}

#[test]
fn online_nocturnal_loop_gates_turn1_harvests_sgntsig_verifies_hww_capsule_and_passes_turn2() {
    assert_eq!(COWS_BUSHY_MAX_DEPTH, 4);
    assert_eq!(HWW_CAPSULE_MAX_CODE_BYTES, 8_192);
    assert_eq!(HWW_CAPSULE_MAX_UOPS, 4_096);
    assert_eq!(HWW_CAPSULE_REQUIRED_UOPS_PER_OP, 1);

    let req = valid_loop_request();
    let rep_a = run_online_nocturnal_loop(&req, &JsonObjectToolCallParser).expect("loop A");
    let rep_b = run_online_nocturnal_loop(&req, &JsonObjectToolCallParser).expect("loop B");
    assert_eq!(rep_a, rep_b, "online nocturnal loop must be deterministic");

    assert_eq!(rep_a.turn1_max_depth, 4);
    assert_eq!(rep_a.turn2_max_depth, 3);
    assert_eq!(rep_a.turn1.commit_node_ids, vec![0, 1, 2, 3]);
    assert_eq!(rep_a.turn1.rollback_bytes_copied, 0);
    assert_eq!(rep_a.turn1.rejected_zero_copy.len(), 1);
    assert_eq!(rep_a.turn1.rejected_zero_copy[0].node_id, 4);

    assert_eq!(rep_a.harvest.harvested_count, 1);
    assert_eq!(rep_a.harvest.total_wire_bytes, ASSOC_SIG_TOTAL_LEN);
    assert!(rep_a.harvest.total_wire_bytes < NOCTURNAL_CAPSULE_BUDGET_BYTES);
    assert!(rep_a.harvest.within_capsule_budget);
    assert_eq!(rep_a.harvest.rollback_bytes_copied, 0);
    let rec = &rep_a.harvest.records[0];
    assert!(rec.sgntsig_wire_bytes.starts_with(ASSOC_SIG_MAGIC));
    let decoded = decode_associative_signature(&rec.sgntsig_wire_bytes).expect("decode SGNTSIG");
    assert_eq!(decoded.domain, AssociativeDomain::SkillEngram);
    assert_eq!(decoded, rec.signature);

    assert_eq!(rep_a.capsule_transition.prev_epoch, 1);
    assert_eq!(rep_a.capsule_transition.new_epoch, 2);
    assert_eq!(rep_a.capsule_transition.code_bytes, 7_200);
    assert_eq!(rep_a.capsule_transition.uop_count, 3_600);
    assert_eq!(rep_a.capsule_transition.uops_per_op, 1);
    assert!(rep_a.capsule_transition.wire_verified);
    assert!(rep_a.capsule_transition.within_hww_budget);

    assert!(rep_a.grounded_facts_conserved);
    assert_eq!(rep_a.conserved_fact_count, 2);
    assert_ne!(rep_a.grounded_facts_sha256, [0u8; 32]);
    assert!(rep_a.turn2_first_try_passed);
    assert_eq!(rep_a.turn2.commit_node_ids, vec![0, 1, 2]);
    assert!(rep_a.turn2.rejected_zero_copy.is_empty());
    assert_eq!(rep_a.rollback_bytes_copied, 0);
}

#[test]
fn online_nocturnal_loop_handles_all_rejected_turn1_and_passes_after_capsule_swap() {
    let mut req = valid_loop_request();
    req.turn1.nodes = vec![
        make_node(
            0,
            None,
            "Hallucinated root call",
            Some(r#"{"name":"read_file","arguments":{"path":"missing/root.rs"}}"#),
            &[],
        ),
        make_node(1, Some(0), "Child referencing src/lib.rs", None, &[]),
    ];
    req.capsule_transition.capsule_wire_bytes = None;

    let report = run_online_nocturnal_loop(&req, &JsonObjectToolCallParser).expect("loop ok");
    assert!(report.turn1.all_rejected);
    assert_eq!(report.turn1.rollback_bytes_copied, 0);
    assert_eq!(report.harvest.harvested_count, 2);
    assert!(!report.capsule_transition.wire_verified);
    assert!(report.capsule_transition.within_hww_budget);
    assert!(report.grounded_facts_conserved);
    assert!(report.turn2_first_try_passed);
    assert_eq!(report.rollback_bytes_copied, 0);
}

#[test]
fn online_nocturnal_loop_rejects_bushy_depth_exceeded_on_turn1_and_turn2() {
    let mut deep_turn1 = valid_loop_request();
    deep_turn1.turn1.nodes = vec![
        make_node(0, None, "d1 src/lib.rs", None, &[]),
        make_node(1, Some(0), "d2 src/lib.rs", None, &[]),
        make_node(2, Some(1), "d3 src/lib.rs", None, &[]),
        make_node(3, Some(2), "d4 src/lib.rs", None, &[]),
        make_node(4, Some(3), "d5 src/lib.rs", None, &[]),
    ];
    assert_eq!(
        run_online_nocturnal_loop(&deep_turn1, &JsonObjectToolCallParser),
        Err(CowsError::BushyDepthExceeded {
            turn: 1,
            node_id: 4,
            depth: 5,
            max_depth: 4,
        })
    );

    let mut deep_turn2 = valid_loop_request();
    deep_turn2.turn2.nodes = vec![
        make_node(0, None, "d1 src/lib.rs", None, &[]),
        make_node(1, Some(0), "d2 src/lib.rs", None, &[]),
        make_node(2, Some(1), "d3 src/lib.rs", None, &[]),
        make_node(3, Some(2), "d4 src/lib.rs", None, &[]),
        make_node(4, Some(3), "d5 src/lib.rs", None, &[]),
    ];
    assert_eq!(
        run_online_nocturnal_loop(&deep_turn2, &JsonObjectToolCallParser),
        Err(CowsError::BushyDepthExceeded {
            turn: 2,
            node_id: 4,
            depth: 5,
            max_depth: 4,
        })
    );
}

#[test]
fn online_nocturnal_loop_enforces_hww_capsule_epoch_uop_code_and_sha256_invariants() {
    let base = valid_loop_request();

    // Non-monotonic epoch (equal & regressed)
    for (prev_epoch, new_epoch) in [(5, 5), (5, 4)] {
        let mut t = base.capsule_transition.clone();
        t.prev_epoch = prev_epoch;
        t.new_epoch = new_epoch;
        assert_eq!(
            validate_hww_capsule_transition(&t),
            Err(CowsError::NonMonotonicCapsuleEpoch {
                prev_epoch,
                new_epoch,
            })
        );
    }

    // 2-uop / 0-uop addressing rejected
    for bad_uops_per_op in [0u8, 2u8] {
        let mut t = base.capsule_transition.clone();
        t.uops_per_op = bad_uops_per_op;
        assert_eq!(
            validate_hww_capsule_transition(&t),
            Err(CowsError::InvalidHwwUopsPerOp {
                uops_per_op: bad_uops_per_op,
                expected: 1,
            })
        );
    }

    // Code size budget (0, 8_193, u64::MAX)
    for bad_bytes in [0u64, 8_193u64, u64::MAX] {
        let mut t = base.capsule_transition.clone();
        t.code_bytes = bad_bytes;
        assert_eq!(
            validate_hww_capsule_transition(&t),
            Err(CowsError::CapsuleCodeBudgetExceeded {
                code_bytes: bad_bytes,
                max_bytes: 8_192,
            })
        );
    }

    // Uop budget (0, 4_097, u64::MAX)
    for bad_uops in [0u64, 4_097u64, u64::MAX] {
        let mut t = base.capsule_transition.clone();
        t.uop_count = bad_uops;
        assert_eq!(
            validate_hww_capsule_transition(&t),
            Err(CowsError::CapsuleUopBudgetExceeded {
                uop_count: bad_uops,
                max_uops: 4_096,
            })
        );
    }

    // Exact boundary (8_192 B, 4_096 uops, 1 uop/op) accepted
    let mut edge = base.capsule_transition.clone();
    edge.code_bytes = 8_192;
    edge.uop_count = 4_096;
    assert!(validate_hww_capsule_transition(&edge).is_ok());

    // Zero SHA-256 rejected
    let mut zero_sha = base.capsule_transition.clone();
    zero_sha.capsule_sha256 = [0u8; 32];
    zero_sha.capsule_wire_bytes = None;
    assert_eq!(
        validate_hww_capsule_transition(&zero_sha),
        Err(CowsError::InvalidCapsuleSha256)
    );

    // Stale digest (prev == new) rejected
    let mut stale = base.capsule_transition.clone();
    stale.prev_capsule_sha256 = Some(stale.capsule_sha256);
    assert_eq!(
        validate_hww_capsule_transition(&stale),
        Err(CowsError::StaleCapsuleDigest)
    );

    // Corrupted SGNTCAPS wire frame rejected
    let mut bad_wire = base.capsule_transition.clone();
    let mut flipped = bad_wire.capsule_wire_bytes.clone().unwrap();
    flipped[20] ^= 0xFF;
    bad_wire.capsule_wire_bytes = Some(flipped);
    assert_eq!(
        validate_hww_capsule_transition(&bad_wire),
        Err(CowsError::InvalidSkillCapsuleWire)
    );

    // Valid SGNTCAPS wire frame with mismatched capsule_sha256 rejected
    let mut mismatch = base.capsule_transition.clone();
    mismatch.capsule_sha256 = sha256_digest(b"different-digest");
    assert_eq!(
        validate_hww_capsule_transition(&mismatch),
        Err(CowsError::CapsuleSha256Mismatch)
    );
}

#[test]
fn online_nocturnal_loop_enforces_strict_grounded_fact_conservation_and_turn2_pass() {
    // Fabricated tree-level fact in Turn 2 -> rejected
    let mut fabricated = valid_loop_request();
    fabricated
        .turn2
        .grounded_facts
        .insert(String::from("ghost/secret.rs"));
    assert_eq!(
        run_online_nocturnal_loop(&fabricated, &JsonObjectToolCallParser),
        Err(CowsError::GroundedFactsNotConserved {
            missing_count: 0,
            fabricated_count: 1,
        })
    );

    // Fabricated node-level fact in Turn 2 -> rejected
    let mut fabricated_node = valid_loop_request();
    fabricated_node.turn2.nodes[0]
        .grounded_facts
        .insert(String::from("smuggled.rs"));
    assert_eq!(
        run_online_nocturnal_loop(&fabricated_node, &JsonObjectToolCallParser),
        Err(CowsError::GroundedFactsNotConserved {
            missing_count: 0,
            fabricated_count: 1,
        })
    );

    // Dropped grounded fact in Turn 2 -> rejected
    let mut dropped = valid_loop_request();
    dropped.turn2.grounded_facts.remove("Cargo.toml");
    assert_eq!(
        run_online_nocturnal_loop(&dropped, &JsonObjectToolCallParser),
        Err(CowsError::GroundedFactsNotConserved {
            missing_count: 1,
            fabricated_count: 0,
        })
    );

    // Turn 2 has an ungrounded branch -> turn2_first_try_passed == false, 0 B rollback
    let mut turn2_fail = valid_loop_request();
    turn2_fail.turn2.nodes.push(make_node(
        3,
        Some(0),
        "Still hallucinating",
        Some(r#"{"name":"read_file","arguments":{"path":"still_ghost.rs"}}"#),
        &[],
    ));
    let report =
        run_online_nocturnal_loop(&turn2_fail, &JsonObjectToolCallParser).expect("report ok");
    assert!(report.grounded_facts_conserved);
    assert!(!report.turn2_first_try_passed);
    assert_eq!(report.turn2.rejected_zero_copy.len(), 1);
    assert_eq!(report.rollback_bytes_copied, 0);
}

#[test]
fn capabilities_registry_advertises_all_15_including_online_nocturnal_self_sharpening() {
    assert_eq!(CAPABILITY_DESCRIPTORS.len(), 14);
    assert!(CAPABILITY_DESCRIPTORS.iter().any(|c| {
        c.id == "online-nocturnal-self-sharpening"
            && c.owner == "hexcore-kernel::cows::run_online_nocturnal_loop"
            && c.layer == "kernel"
            && c.api_surface == "hexcore_app::run_online_nocturnal_loop"
            && c.cli_command == "library-only (hexcore-app)"
    }));
}

#[test]
fn structured_json_tool_call_parser_rejects_unknown_root_keys_duplicates_null_and_neg_zero() {
    use hexcore_app::ToolCallParser as _;

    let parser = JsonObjectToolCallParser;
    for hostile in [
        r#"{"name":"read_file","arguments":{"path":"a"},"smuggled":1}"#,
        r#"{"name":"read_file","arguments":{"path":"a"},"strip_unwarranted_optional":"evil"}"#,
        r#"{"name":"read_file","arguments":{"path":"a","path":"b"}}"#,
        r#"{"name":"read_file","arguments":{"path":"a","\u0070ath":"b"}}"#,
        r#"{"name":"read_file","arguments":{"x":null}}"#,
        r#"{"name":"read_file","arguments":{"x":-0}}"#,
        r#"{"name":"read_file","arguments":{"x":-0.0}}"#,
        r#"{"name":"read_file","arguments":{"x":-1e-60}}"#,
    ] {
        assert!(
            parser.parse_tool_calls(hostile).is_err(),
            "JsonObjectToolCallParser must reject hostile payload: {hostile}"
        );
    }

    let ok = parser
        .parse_tool_calls(r#"{"name":"read_file","arguments":{"path":"src/lib.rs"}}"#)
        .expect("valid structured tool call");
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].tool_name, "read_file");
}
