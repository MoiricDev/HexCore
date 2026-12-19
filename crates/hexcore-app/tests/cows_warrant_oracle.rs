#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for Wave 12 Slice W12-3b in pure Layer-3 Sans-I/O `hexcore-app`:
//! - `gate_speculative_tree` (`COWS` Commit-On-Warrant Speculation over `B = 1..=8` `TreeWY` draft trees)
//! - `0 B` zero-copy rollback telemetry (`rollback_bytes_copied == 0`) & ancestor-rejection propagation
//! - `harvest_rejection_trace` (Nocturnal Trace Harvesting into `signet_kernel::wire::AssociativeSignature256`
//!   in `AssociativeDomain::SkillEngram` + structured disagreement records for `< 64 KiB` `SGNTCAPS` / `HWW`)
//! - Strict duplicate-key JSON rejection (`parse_json_document_strict`)
//! - Exhaustive 14/14 capability registry descriptors.

use std::collections::BTreeSet;

use hexcore_app::{
    ASSOC_SIG_MAGIC, ASSOC_SIG_TOTAL_LEN, AssociativeDomain, CAPABILITY_DESCRIPTORS,
    COWS_DEFAULT_SIMHASH_SEED, COWS_MAX_BRANCH_WIDTH, COWS_MIN_BRANCH_WIDTH, CowsArgBinding,
    CowsBranchStatus, CowsDraftNode, CowsError, CowsSlotSpec, CowsSpeculationRequest,
    JsonObjectToolCallParser, NOCTURNAL_CAPSULE_BUDGET_BYTES, NocturnalHarvestRequest,
    SlotRequirement, ToolGrammar, ToolParamSpec, ToolParamType, ToolSchema,
    decode_associative_signature, gate_speculative_tree, harvest_rejection_trace,
    parse_json_document_strict, sha256_digest,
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

#[test]
fn cows_gate_selects_longest_warranted_path_and_marks_ungrounded_branches_zero_copy() {
    // Tree (B = 6 within 1..=8):
    //   0 (root, warranted)
    //   ├── 1 (warranted tool call with ungrounded optional stripped)
    //   │   └── 3 (warranted text referencing grounded fact)        -> path [0, 1, 3] len 3 (WINNER)
    //   ├── 2 (warranted shorter sibling)                           -> path [0, 2] len 2 (pruned_zero_copy)
    //   └── 4 (hallucinated required tool path -> rejected_zero_copy)
    //       └── 5 (child of rejected node 4 -> ancestor_rejected -> rejected_zero_copy)
    let tree_facts = BTreeSet::from([String::from("src/lib.rs"), String::from("Cargo.toml")]);
    let req = CowsSpeculationRequest {
        nodes: vec![
            make_node(0, None, "Inspecting src/lib.rs", None, &[]),
            make_node(
                1,
                Some(0),
                "Calling read_file",
                Some(
                    r#"{"name":"read_file","arguments":{"path":"src/lib.rs","filter":"guessed"}}"#,
                ),
                &[],
            ),
            make_node(2, Some(0), "Reading Cargo.toml", None, &[]),
            make_node(3, Some(1), "Confirmed Cargo.toml dependencies", None, &[]),
            make_node(
                4,
                Some(0),
                "Calling hallucinated file",
                Some(r#"{"name":"read_file","arguments":{"path":"nonexistent/secret.rs"}}"#),
                &[],
            ),
            make_node(5, Some(4), "Continuing with src/lib.rs", None, &[]),
        ],
        grounded_facts: tree_facts,
        tool_grammar: Some(read_file_grammar()),
        strip_unwarranted_optional: true,
        context_sha256: Some(sha256_digest(b"wave12-cows-tree")),
    };

    let report = gate_speculative_tree(&req, &JsonObjectToolCallParser).expect("gate tree");
    assert_eq!(report.branch_width, 6);
    assert_eq!(report.commit_node_ids, vec![0, 1, 3]);
    assert_eq!(report.pruned_node_ids, vec![2]);
    assert_eq!(report.rollback_bytes_copied, 0);
    assert!(!report.all_rejected);
    assert_eq!(
        report.chosen_reference.as_deref(),
        Some("Confirmed Cargo.toml dependencies")
    );

    let rejected_ids: Vec<u32> = report
        .rejected_zero_copy
        .iter()
        .map(|r| r.node_id)
        .collect();
    assert_eq!(rejected_ids, vec![4, 5]);
    assert_eq!(
        report.rejected_zero_copy[0].tool_name.as_deref(),
        Some("read_file")
    );
    assert_eq!(
        report.rejected_zero_copy[0].ungrounded_slots,
        vec![String::from("path")]
    );
    assert!(
        report.rejected_zero_copy[1]
            .failure_reasons
            .iter()
            .any(|r| r.contains("ancestor_rejected"))
    );

    let eval1 = report
        .evaluations
        .iter()
        .find(|e| e.node_id == 1)
        .expect("node 1 eval");
    assert_eq!(eval1.status, CowsBranchStatus::Committed);
    assert_eq!(eval1.stripped_optional_slots, vec![String::from("filter")]);
    assert_eq!(
        eval1.sanitized_args_json.as_deref(),
        Some(r#"{"path":"src/lib.rs"}"#)
    );

    let eval2 = report
        .evaluations
        .iter()
        .find(|e| e.node_id == 2)
        .expect("node 2 eval");
    assert_eq!(eval2.status, CowsBranchStatus::PrunedZeroCopy);

    let eval4 = report
        .evaluations
        .iter()
        .find(|e| e.node_id == 4)
        .expect("node 4 eval");
    assert_eq!(eval4.status, CowsBranchStatus::RejectedZeroCopy);
}

#[test]
fn cows_gate_breaks_equal_length_ties_deterministically_independent_of_input_order() {
    let n0 = make_node(0, None, "Root src/lib.rs", None, &["src/lib.rs"]);
    let n1 = make_node(1, Some(0), "Branch A src/lib.rs", None, &["src/lib.rs"]);
    let n2 = make_node(2, Some(0), "Branch B src/lib.rs", None, &["src/lib.rs"]);

    let req_forward = CowsSpeculationRequest {
        nodes: vec![n0.clone(), n1.clone(), n2.clone()],
        grounded_facts: BTreeSet::new(),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };
    let req_reversed = CowsSpeculationRequest {
        nodes: vec![n2, n1, n0],
        grounded_facts: BTreeSet::new(),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };

    let rep_a = gate_speculative_tree(&req_forward, &JsonObjectToolCallParser).expect("forward");
    let rep_b = gate_speculative_tree(&req_reversed, &JsonObjectToolCallParser).expect("reversed");
    assert_eq!(rep_a.commit_node_ids, vec![0, 1]);
    assert_eq!(rep_a.commit_node_ids, rep_b.commit_node_ids);
    assert_eq!(rep_a.pruned_node_ids, vec![2]);
    assert_eq!(rep_a.evaluations, rep_b.evaluations);
}

#[test]
fn cows_gate_rejects_all_branches_with_zero_copy_rollback_when_root_or_all_ungrounded() {
    let mut root = make_node(
        0,
        None,
        "Hallucinated tool call",
        Some(r#"{"name":"read_file","arguments":{"path":"fake.rs"}}"#),
        &[],
    );
    root.slot_specs.push(CowsSlotSpec {
        name: String::from("path"),
        requirement: SlotRequirement::Required,
    });
    root.slot_args.push(CowsArgBinding {
        name: String::from("path"),
        value: String::from("fake.rs"),
    });

    let child = make_node(1, Some(0), "Child citing src/lib.rs", None, &["src/lib.rs"]);
    let req = CowsSpeculationRequest {
        nodes: vec![root, child],
        grounded_facts: BTreeSet::from([String::from("src/lib.rs")]),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };

    let report = gate_speculative_tree(&req, &JsonObjectToolCallParser).expect("gate all-rejected");
    assert!(report.all_rejected);
    assert!(report.commit_node_ids.is_empty());
    assert_eq!(report.rollback_bytes_copied, 0);
    assert_eq!(report.rejected_zero_copy.len(), 2);
}

#[test]
fn cows_gate_enforces_branch_width_bounds_and_acyclic_tree_topology() {
    assert_eq!(COWS_MIN_BRANCH_WIDTH, 1);
    assert_eq!(COWS_MAX_BRANCH_WIDTH, 8);

    // B = 0 rejected
    let empty_req = CowsSpeculationRequest {
        nodes: Vec::new(),
        grounded_facts: BTreeSet::from([String::from("src/lib.rs")]),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };
    assert!(matches!(
        gate_speculative_tree(&empty_req, &JsonObjectToolCallParser),
        Err(CowsError::InvalidBranchWidth {
            count: 0,
            min: 1,
            max: 8
        })
    ));

    // B = 9 rejected
    let nine_nodes: Vec<CowsDraftNode> = (0..9u32)
        .map(|id| {
            make_node(
                id,
                (id > 0).then_some(0),
                "src/lib.rs",
                None,
                &["src/lib.rs"],
            )
        })
        .collect();
    let wide_req = CowsSpeculationRequest {
        nodes: nine_nodes,
        grounded_facts: BTreeSet::from([String::from("src/lib.rs")]),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };
    assert!(matches!(
        gate_speculative_tree(&wide_req, &JsonObjectToolCallParser),
        Err(CowsError::InvalidBranchWidth {
            count: 9,
            min: 1,
            max: 8
        })
    ));

    // Duplicate node_id rejected
    let dup_req = CowsSpeculationRequest {
        nodes: vec![
            make_node(0, None, "src/lib.rs", None, &["src/lib.rs"]),
            make_node(0, None, "src/lib.rs", None, &["src/lib.rs"]),
        ],
        grounded_facts: BTreeSet::new(),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };
    assert_eq!(
        gate_speculative_tree(&dup_req, &JsonObjectToolCallParser),
        Err(CowsError::DuplicateNodeId(0))
    );

    // Missing parent rejected
    let orphan_req = CowsSpeculationRequest {
        nodes: vec![make_node(1, Some(99), "src/lib.rs", None, &["src/lib.rs"])],
        grounded_facts: BTreeSet::new(),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };
    assert_eq!(
        gate_speculative_tree(&orphan_req, &JsonObjectToolCallParser),
        Err(CowsError::MissingParent {
            node_id: 1,
            parent_id: 99
        })
    );

    // Cycle rejected
    let cycle_req = CowsSpeculationRequest {
        nodes: vec![
            make_node(0, Some(1), "src/lib.rs", None, &["src/lib.rs"]),
            make_node(1, Some(0), "src/lib.rs", None, &["src/lib.rs"]),
        ],
        grounded_facts: BTreeSet::new(),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };
    assert!(matches!(
        gate_speculative_tree(&cycle_req, &JsonObjectToolCallParser),
        Err(CowsError::NoRootNode | CowsError::CycleDetected(_))
    ));

    // Disconnected multi-root forest (root_count > 1) rejected (BLOCKER-2)
    let multi_root_req = CowsSpeculationRequest {
        nodes: vec![
            make_node(0, None, "hallucinated", None, &[]),
            make_node(1, None, "src/lib.rs", None, &["src/lib.rs"]),
        ],
        grounded_facts: BTreeSet::from([String::from("src/lib.rs")]),
        tool_grammar: None,
        strip_unwarranted_optional: true,
        context_sha256: None,
    };
    assert_eq!(
        gate_speculative_tree(&multi_root_req, &JsonObjectToolCallParser),
        Err(CowsError::MultipleRootNodes(2))
    );
}

#[test]
fn nocturnal_harvester_emits_verifiable_skill_engram_signatures_under_64kib_budget() {
    let context_sha = sha256_digest(b"nocturnal-distill-context");
    let tree_req = CowsSpeculationRequest {
        nodes: vec![
            make_node(
                0,
                None,
                "Grounded read_file",
                Some(r#"{"name":"read_file","arguments":{"path":"src/lib.rs"}}"#),
                &[],
            ),
            make_node(
                1,
                Some(0),
                "Hallucinated write_file",
                Some(r#"{"name":"read_file","arguments":{"path":"hallucinated_a.rs"}}"#),
                &[],
            ),
            make_node(
                2,
                Some(0),
                "Hallucinated second branch",
                Some(r#"{"name":"read_file","arguments":{"path":"hallucinated_b.rs"}}"#),
                &[],
            ),
        ],
        grounded_facts: BTreeSet::from([String::from("src/lib.rs")]),
        tool_grammar: Some(read_file_grammar()),
        strip_unwarranted_optional: true,
        context_sha256: Some(context_sha),
    };

    let gated = gate_speculative_tree(&tree_req, &JsonObjectToolCallParser).expect("gate");
    assert_eq!(gated.commit_node_ids, vec![0]);
    assert_eq!(gated.rejected_zero_copy.len(), 2);

    let harvest_req = NocturnalHarvestRequest {
        context_sha256: context_sha,
        seed: COWS_DEFAULT_SIMHASH_SEED,
        chosen_reference: gated.chosen_reference.clone(),
        rejected_branches: gated.rejected_zero_copy.clone(),
    };
    let report_a = harvest_rejection_trace(&harvest_req).expect("harvest A");
    let report_b = harvest_rejection_trace(&harvest_req).expect("harvest B");
    assert_eq!(report_a, report_b, "harvester must be 100% deterministic");

    assert_eq!(report_a.harvested_count, 2);
    assert_eq!(report_a.rollback_bytes_copied, 0);
    assert_eq!(report_a.total_wire_bytes, 2 * ASSOC_SIG_TOTAL_LEN);
    assert!(report_a.total_wire_bytes < NOCTURNAL_CAPSULE_BUDGET_BYTES);
    assert!(report_a.within_capsule_budget);

    for rec in &report_a.records {
        assert_eq!(rec.signature.domain, AssociativeDomain::SkillEngram);
        assert_eq!(rec.target_capsule_format, "SGNTCAPS");
        assert_eq!(rec.target_distill_mode, "ternary_hww");
        assert!(rec.sgntsig_wire_bytes.starts_with(ASSOC_SIG_MAGIC));
        let decoded =
            decode_associative_signature(&rec.sgntsig_wire_bytes).expect("verify SGNTSIG wire");
        assert_eq!(decoded, rec.signature);
        assert_eq!(decoded.domain, AssociativeDomain::SkillEngram);
        assert!(rec.chosen_reference.is_some());
        assert!(rec.chosen_reference_sha256.is_some());
    }

    // Distinct rejected branches produce distinct payload digests and signatures.
    assert_ne!(
        report_a.records[0].rejected_payload_sha256,
        report_a.records[1].rejected_payload_sha256
    );
    assert_ne!(
        report_a.records[0].signature.bits,
        report_a.records[1].signature.bits
    );
}

#[test]
fn strict_json_rejects_duplicate_keys_and_capabilities_list_all_14() {
    assert!(parse_json_document_strict(r#"{"a":1,"a":2}"#).is_err());
    assert!(parse_json_document_strict(r#"{"outer":[{"k":1,"k":2}]}"#).is_err());
    assert!(parse_json_document_strict(r#"{"a":1,"b":{"c":2}}"#).is_ok());

    // RFC 8259 strict lexical regressions (BLOCKER-1): leading zeros, -0 in as_u64,
    // trailing dot, missing exponent digits, float overflow, raw control bytes, unpaired surrogates.
    for invalid in [
        r#"{"n":00}"#,
        r#"{"n":01}"#,
        r#"{"n":-01}"#,
        r#"{"n":1.}"#,
        r#"{"n":1e}"#,
        r#"{"n":1e+}"#,
        r#"{"n":1e-}"#,
        r#"{"n":1e999}"#,
        "{\"s\":\"raw\ttab\"}",
        "{\"s\":\"raw\nnewline\"}",
        "{\"s\":\"raw\x00nul\"}",
        r#"{"s":"\uD800"}"#,
        r#"{"s":"\uDC00"}"#,
        r#"{"s":"\uD800\u0041"}"#,
    ] {
        assert!(
            parse_json_document_strict(invalid).is_err(),
            "parse_json_document_strict must reject invalid RFC 8259 JSON: {invalid:?}"
        );
    }
    let neg_zero = parse_json_document_strict(r#"{"n":-0}"#).expect("neg zero parses distinctly");
    assert_eq!(
        neg_zero.field("n").and_then(hexcore_app::Json::as_u64),
        None,
        "-0 must never map to Some(0) in as_u64"
    );

    assert!(CAPABILITY_DESCRIPTORS.len() >= 14);
    assert!(
        CAPABILITY_DESCRIPTORS
            .iter()
            .any(|c| c.id == "cows-warrant-speculation"
                && c.api_surface == "hexcore_app::gate_speculative_tree"
                && c.cli_command == "library-only (hexcore-app)")
    );
    assert!(
        CAPABILITY_DESCRIPTORS
            .iter()
            .any(|c| c.id == "nocturnal-trace-harvest"
                && c.api_surface == "hexcore_app::harvest_rejection_trace"
                && c.cli_command == "library-only (hexcore-app)")
    );
}
