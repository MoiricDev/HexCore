#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for pure Layer-3 Sans-I/O `hexcore-app` workflows,
//! `DialectRegistry`, `signet-kernel` `SGNTCOUN` + `EnergyJoules` + `Sha256Hasher`
//! integration, and exhaustive capability descriptors.

use std::collections::BTreeSet;

use hexcore_app::{
    CAPABILITY_DESCRIPTORS, COUNCIL_RECEIPT_MAGIC, CoreInput, CoreState, CouncilVerdict,
    DeterministicVerifierRules, DialectRegistry, EnergyJoules, EpistemicStepFrame,
    JsonObjectToolCallParser, ModelDialectAdapterPort, PrefixOpOutcome, PrefixRestorePlan,
    PrefixSlotKey, PrefixSlotOperation, ReasoningBudgetConfig, ReasoningEffort,
    ReasoningTurnSignal, RequestId, ServingCustody, Sha256Hasher, SlotRequirement,
    SlotWarrantClass, StepEnergySample, StepPhase, StepStatus, TeacherTrace, ThermodynamicAction,
    ThermodynamicBudgetConfig, ToolArgBinding, ToolCallDecision, ToolCallParser, ToolGrammar,
    ToolParamSpec, ToolParamType, ToolSchema, ToolSlotSpec, TurnId, VocHaltConfig, WeightFidelity,
    WorkItemId, assess_warrants, decode_teacher_council_receipt, evaluate_voc,
    grade_council_disagreement, parse_json_document, parse_tool_envelope, plan_prefix_slots,
    sha256_digest, step_kernel_session, step_reasoning_budget, verify_teacher_council_receipt,
};
use hexcore_app::{
    ConvergencePolicy, ModelDialect, ReasoningWireMode, SignatureDomain, ToolCallPrior,
};

struct SyntheticAppAdapter {
    parser: JsonObjectToolCallParser,
}

impl ModelDialectAdapterPort for SyntheticAppAdapter {
    fn family_id(&self) -> &'static str {
        "synthetic-app"
    }

    fn matches_model(&self, model_id: &str) -> bool {
        model_id.to_ascii_lowercase().contains("synthetic-app")
    }

    fn resolve_dialect(
        &self,
        custody: ServingCustody,
        fidelity: WeightFidelity,
        _model_id: &str,
    ) -> ModelDialect {
        ModelDialect {
            family_id: "synthetic-app",
            signature_domain: SignatureDomain::None,
            custody,
            fidelity,
            reasoning_wire_mode: ReasoningWireMode::SeparateField("reasoning_content"),
            user_msg_folds_prior_reasoning: true,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            tool_call_prior: ToolCallPrior::NativeParallel,
            require_sticky_session_affinity: true,
            omit_temperature_when_thinking: false,
            system_role_name: "system",
            honors_tool_choice_none: true,
            tool_choice_mutates_prefix: false,
            supports_toolless_synthesis_turn: true,
            execution: hexcore_ports::dialect::ExecutionProfile::standard(),
        }
    }

    fn usable_input_tokens(&self, _model_id: &str) -> u64 {
        262_144
    }

    fn format_reasoning_effort(&self, effort: ReasoningEffort) -> &'static str {
        effort.as_str()
    }

    fn format_think_block(&self, effort: ReasoningEffort, think_budget: u32) -> String {
        format!("effort={} budget={think_budget}", effort.as_str())
    }

    fn tool_call_parser(&self) -> &dyn ToolCallParser {
        &self.parser
    }
}

#[test]
fn app_dialect_registry_and_signet_sha256_energy_interop() {
    let mut reg = DialectRegistry::new();
    assert!(reg.is_empty());
    reg.register(Box::new(SyntheticAppAdapter {
        parser: JsonObjectToolCallParser,
    }));
    assert_eq!(reg.len(), 1);
    assert_eq!(reg.family_ids(), vec!["synthetic-app"]);

    let dialect = reg.resolve_dialect("acumen-uds", "org/synthetic-app-7b");
    assert_eq!(dialect.family_id, "synthetic-app");
    assert_eq!(reg.usable_input_tokens("org/synthetic-app-7b"), 262_144);

    // Streaming Sha256Hasher from signet-kernel matches one-shot sha256_digest byte-for-byte.
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"hexcore-");
    hasher.update(b"signet-interop");
    assert_eq!(hasher.finalize(), sha256_digest(b"hexcore-signet-interop"));

    // EnergyJoules arithmetic from signet-kernel integrates with StepEnergySample.
    let sample = StepEnergySample {
        gpu_power_mw: 40_000,
        cpu_power_mw: 10_000,
        step_duration_us: 100_000,
    };
    assert_eq!(sample.energy(), EnergyJoules::from_microjoules(5_000_000));
}

#[test]
fn app_workflows_cover_warrants_voc_reasoning_tools_council_prefix_and_step() {
    // 1. JSON codec workflow
    let parsed = parse_json_document(r#"{"k":42,"ok":true}"#).expect("valid JSON");
    assert_eq!(
        parsed.field("k").and_then(hexcore_app::Json::as_u64),
        Some(42)
    );
    assert!(parse_json_document(r#"{"k":42} trailing"#).is_err());

    // 2. Warrant assessment workflow
    let specs = [
        ToolSlotSpec {
            name: "path",
            requirement: SlotRequirement::Required,
        },
        ToolSlotSpec {
            name: "filter",
            requirement: SlotRequirement::Optional,
        },
    ];
    let args = [
        ToolArgBinding {
            name: "path",
            value: "src/lib.rs",
        },
        ToolArgBinding {
            name: "filter",
            value: "ungrounded",
        },
    ];
    let facts = BTreeSet::from([String::from("src/lib.rs")]);
    let w_report = assess_warrants(&specs, &args, &facts);
    assert_eq!(w_report.overall, SlotWarrantClass::UnwarrantedOptional);
    assert_eq!(
        w_report.stripped_optional_slots,
        vec![String::from("filter")]
    );

    // 3. VoC thermodynamic workflow
    let frame = EpistemicStepFrame {
        top32_entropy_micronats: 500_000,
        moe_router_dispersion_ppm: 100_000,
        think_cycle_hamming_q16: 32_768,
        tier_hits: [1, 0, 0],
        active_lora_epoch: 1,
        d8_step_hash: 0xAA55,
        flags: 0,
    };
    let sample = StepEnergySample {
        gpu_power_mw: 35_000,
        cpu_power_mw: 15_000,
        step_duration_us: 100_000,
    };
    let voc_rep = evaluate_voc(
        VocHaltConfig {
            prior_floor_min_steps: 1,
            ..VocHaltConfig::default()
        },
        ThermodynamicBudgetConfig {
            max_turn_energy_uj: 50_000_000,
            max_session_energy_uj: 0,
            min_voc_per_joule_q16: 8_192,
            low_efficiency_halt_streak: 2,
        },
        &[(frame, sample), (frame, sample), (frame, sample)],
        Some(true),
    );
    assert_eq!(
        voc_rep.final_action,
        ThermodynamicAction::HaltDiminishingVocPerJoule
    );
    assert!(voc_rep.halted);
    assert_eq!(
        voc_rep.total_energy,
        EnergyJoules::from_microjoules(15_000_000)
    );
    assert_eq!(voc_rep.joules_per_warranted_answer_uj, Some(15_000_000));

    // 4. Reasoning budget workflow
    let r_rep = step_reasoning_budget(
        ReasoningBudgetConfig::default(),
        &[
            ReasoningTurnSignal::VerifierRejected { severe: false },
            ReasoningTurnSignal::VerifierPassed { routine: true },
            ReasoningTurnSignal::VerifierPassed { routine: true },
        ],
    );
    assert_eq!(r_rep.current_effort, ReasoningEffort::Medium);
    assert_eq!(r_rep.total_escalations, 1);
    assert_eq!(r_rep.total_deescalations, 1);

    // 5. Tool envelope workflow
    let grammar = ToolGrammar::new(vec![ToolSchema {
        name: String::from("read_file"),
        params: vec![ToolParamSpec {
            name: String::from("path"),
            param_type: ToolParamType::String,
            required: true,
        }],
        additional_properties: false,
    }]);
    let tool_rep = parse_tool_envelope(
        r#"{"name":"read_file","arguments":{"path":"src/lib.rs"}}"#,
        &JsonObjectToolCallParser,
        Some(&grammar),
        Some(&facts),
        true,
    )
    .expect("parse + validate tool envelope");
    assert_eq!(tool_rep.envelopes.len(), 1);
    assert!(matches!(
        tool_rep.decisions.as_slice(),
        [ToolCallDecision::Execute { tool_name, .. }] if tool_name == "read_file"
    ));

    // 6. Council disagreement grader workflow (real signet-kernel SGNTCOUN wire bytes)
    let rules = DeterministicVerifierRules {
        required_tool_grammar: Some(grammar),
        grounded_facts: facts,
        required_substrings: vec![String::from("src/lib.rs")],
        forbidden_substrings: vec![String::from("/tmp/")],
        expect_abstention: false,
        min_approval_score_bps: 7_000,
        min_quorum: 2,
        approval_threshold_bps: 6_666,
    };
    let traces = vec![
        TeacherTrace {
            teacher_id: String::from("t1"),
            model_revision: String::from("t1@r1"),
            reasoning_trace: String::from("ok"),
            output_text: String::from("Reading src/lib.rs"),
            tool_calls_raw: Some(String::from(
                r#"{"name":"read_file","arguments":{"path":"src/lib.rs"}}"#,
            )),
            claimed_facts: vec![String::from("src/lib.rs")],
            abstained: false,
        },
        TeacherTrace {
            teacher_id: String::from("t2"),
            model_revision: String::from("t2@r1"),
            reasoning_trace: String::from("ok"),
            output_text: String::from("Inspecting src/lib.rs"),
            tool_calls_raw: Some(String::from(
                r#"{"name":"read_file","arguments":{"path":"src/lib.rs"}}"#,
            )),
            claimed_facts: vec![String::from("src/lib.rs")],
            abstained: false,
        },
    ];
    let c_rep = grade_council_disagreement(
        sha256_digest(b"corpus"),
        sha256_digest(b"artifact"),
        1_770_000_000_000_000_001,
        &rules,
        &traces,
        &JsonObjectToolCallParser,
    )
    .expect("grade council");
    assert_eq!(c_rep.receipt.final_verdict, CouncilVerdict::Approved);
    assert_eq!(&c_rep.sgntcoun_wire_bytes[..8], COUNCIL_RECEIPT_MAGIC);
    let decoded = decode_teacher_council_receipt(&c_rep.sgntcoun_wire_bytes).expect("decode");
    verify_teacher_council_receipt(&decoded).expect("verify");
    assert_eq!(decoded, c_rep.receipt);

    // 7. Prefix slot planner workflow
    let key = PrefixSlotKey::new(sha256_digest(b"z1"), sha256_digest(b"z2"));
    let p_rep = plan_prefix_slots(&[
        PrefixSlotOperation::PlanRestore { key },
        PrefixSlotOperation::Commit {
            key,
            slot_id: 2,
            kv_epoch: 9,
            cached_prefix_tokens: 1024,
        },
        PrefixSlotOperation::PlanRestore { key },
        PrefixSlotOperation::InvalidateSlot { slot_id: 2 },
        PrefixSlotOperation::PlanRestore { key },
    ]);
    assert_eq!(p_rep.occupied_slots, 0);
    assert!(matches!(
        p_rep.outcomes[0],
        PrefixOpOutcome::Plan(PrefixRestorePlan::FullPrefill)
    ));
    assert!(matches!(
        p_rep.outcomes[2],
        PrefixOpOutcome::Plan(PrefixRestorePlan::RestoreSlot {
            slot_id: 2,
            kv_epoch: 9,
            cached_prefix_tokens: 1024
        })
    ));
    assert!(matches!(
        p_rep.outcomes[4],
        PrefixOpOutcome::Plan(PrefixRestorePlan::FullPrefill)
    ));

    // 8. Kernel step session workflow
    let mut state = CoreState::new(WorkItemId(7), 8);
    let out = step_kernel_session(
        &mut state,
        CoreInput::Submit {
            request_id: RequestId(1),
            turn_id: TurnId(1),
            text: String::from("hello"),
        },
    )
    .expect("step submit");
    assert_eq!(out.next_phase, StepPhase::Phase2AuditTokenPressure);
    assert_eq!(out.status, StepStatus::AwaitingEffect);

    // 9. Exhaustive capability descriptors present
    assert!(CAPABILITY_DESCRIPTORS.len() >= 12);
}

#[test]
fn app_custody_mode_lineage_pruning_and_substrate_reexports_verify() {
    use hexcore_app::{
        ComputeTopology, CustodyMode, HexCoreStageTimingsUs, SUBSTRATE_CAP_STRUCTURED_DECISION,
        is_language_chat_model, is_topology_compatible, prune_healthy_chat_models,
    };

    assert_eq!(CustodyMode::default(), CustodyMode::EgressPermitted);
    assert_eq!(CustodyMode::LocalOnly.as_str(), "local-only");
    assert_eq!(CustodyMode::EgressPermitted.as_str(), "egress-permitted");
    assert!(!CustodyMode::LocalOnly.allows_egress());
    assert!(CustodyMode::EgressPermitted.allows_egress());
    assert_eq!(
        CustodyMode::parse("local-only"),
        Some(CustodyMode::LocalOnly)
    );
    assert_eq!(
        CustodyMode::parse("local_only"),
        Some(CustodyMode::LocalOnly)
    );
    assert_eq!(
        CustodyMode::parse("egress-permitted"),
        Some(CustodyMode::EgressPermitted)
    );
    assert_eq!(
        CustodyMode::parse("egress_permitted"),
        Some(CustodyMode::EgressPermitted)
    );
    assert_eq!(CustodyMode::parse("tandem"), None);
    assert_eq!(CustodyMode::parse("arbiter"), None);
    assert_eq!(CustodyMode::parse("runner"), None);

    assert!(!is_topology_compatible(
        CustodyMode::LocalOnly,
        ComputeTopology::CloudOnly
    ));
    assert!(is_topology_compatible(
        CustodyMode::LocalOnly,
        ComputeTopology::SingleNode6G
    ));
    assert!(is_topology_compatible(
        CustodyMode::EgressPermitted,
        ComputeTopology::CloudOnly
    ));

    assert!(is_language_chat_model(
        "accounts/fireworks/models/deepseek-v4p1-flash-1214"
    ));
    assert!(!is_language_chat_model(
        "accounts/fireworks/models/nomic-embed-text-v1.5"
    ));
    assert!(!is_language_chat_model(
        "accounts/fireworks/models/whisper-v3-turbo"
    ));
    assert!(!is_language_chat_model(
        "accounts/fireworks/models/flux-1-schnell-fp8"
    ));

    let raw = vec![
        String::from("accounts/fireworks/models/deepseek-v4p1-flash-1017"),
        String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        String::from("accounts/fireworks/models/nomic-embed-text-v1.5"),
        String::from("accounts/fireworks/models/accounts-router-health-probe"),
    ];
    assert_eq!(
        prune_healthy_chat_models(&raw),
        vec![String::from(
            "accounts/fireworks/models/deepseek-v4p1-flash-1214"
        )]
    );

    assert_eq!(SUBSTRATE_CAP_STRUCTURED_DECISION, 0x0000_0002);
    let timings = HexCoreStageTimingsUs {
        anchor_detect_us: 12,
        warrant_verify_us: 8,
        ..HexCoreStageTimingsUs::default()
    };
    assert_eq!(timings.total_hexcore_overhead_us(), 20);
    assert!(timings.within_gate0_fast_path_budget());
}
