#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for model-agnostic `DialectRegistry` adapter
//! dispatch and atomic `SGNTCOUN` receipt persistence outside `/tmp`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hexcore_ports::dialect::{
    CouncilDisagreementGrader, DeterministicVerifierRules, JsonObjectToolCallParser,
    ModelDialectAdapterPort, ReasoningEffort, TeacherTrace, ToolCallParser,
};
use hexcore_ports::model::{
    ConvergencePolicy, ModelDialect, ReasoningWireMode, ServingCustody, SignatureDomain,
    ToolCallPrior, WeightFidelity,
};
use hexcore_ports::verification::sha256_bytes;
use hexcore_runtime::SessionConfig;
use hexcore_runtime::dialect_registry::{
    DialectRegistry, read_and_verify_council_receipt, write_council_receipt_atomic,
};

fn sovereign_test_dir() -> PathBuf {
    let preferred = std::path::Path::new("/data/tmp");
    if preferred.is_dir() {
        return preferred.to_path_buf();
    }
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().expect("cwd"));
    let dir = base.join(".hx-ci-socks");
    std::fs::create_dir_all(&dir).expect("create sovereign test socket dir");
    dir
}

struct SyntheticFamilyAdapter {
    parser: JsonObjectToolCallParser,
}

impl ModelDialectAdapterPort for SyntheticFamilyAdapter {
    fn family_id(&self) -> &'static str {
        "synthetic-hybrid"
    }

    fn matches_model(&self, model_id: &str) -> bool {
        model_id.to_ascii_lowercase().contains("synthetic-hybrid")
    }

    fn resolve_dialect(
        &self,
        custody: ServingCustody,
        fidelity: WeightFidelity,
        _model_id: &str,
    ) -> ModelDialect {
        ModelDialect {
            family_id: "synthetic-hybrid",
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
            tool_choice_mutates_prefix: true,
            supports_toolless_synthesis_turn: true,
            execution: hexcore_ports::dialect::ExecutionProfile::standard(),
        }
    }

    fn usable_input_tokens(&self, _model_id: &str) -> u64 {
        524_288
    }

    fn format_reasoning_effort(&self, effort: ReasoningEffort) -> &'static str {
        effort.as_str()
    }

    fn format_think_block(&self, effort: ReasoningEffort, think_budget: u32) -> String {
        format!(
            "reasoning_effort={} max_think_tokens={}",
            effort.as_str(),
            think_budget
        )
    }

    fn tool_call_parser(&self) -> &dyn ToolCallParser {
        &self.parser
    }
}

#[test]
fn dialect_registry_dispatches_outer_adapter_and_persists_sgntcoun_outside_tmp() {
    let mut registry = DialectRegistry::new();
    registry.register(Box::new(SyntheticFamilyAdapter {
        parser: JsonObjectToolCallParser,
    }));

    let dialect = registry.resolve_dialect("local-acumen", "org/synthetic-hybrid-32b");
    assert_eq!(dialect.family_id, "synthetic-hybrid");
    assert_eq!(
        registry.usable_input_tokens("org/synthetic-hybrid-32b"),
        524_288
    );

    let extracted = registry
        .extract_tool_args(
            "org/synthetic-hybrid-32b",
            r#"{"name":"budget_check","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3"}}"#,
            "db_path",
        )
        .expect("extract via registered adapter");
    assert!(extracted.contains("/var/lib/nomos/offload.sqlite3"));

    // Persist and verify SGNTCOUN receipt atomically inside sovereign_test_dir().
    let prompt_sha = sha256_bytes(b"registry-prompt");
    let candidate_sha = sha256_bytes(b"registry-candidate");
    let rules = DeterministicVerifierRules {
        required_tool_grammar: None,
        grounded_facts: BTreeSet::new(),
        required_substrings: vec![],
        forbidden_substrings: vec![],
        expect_abstention: true,
        min_approval_score_bps: 8_000,
        min_quorum: 2,
        approval_threshold_bps: 6_000,
    };
    let traces = vec![
        TeacherTrace {
            teacher_id: String::from("teacher-1"),
            model_revision: String::from("teacher-1@v1"),
            reasoning_trace: String::from("Missing target."),
            output_text: String::from("Abstaining."),
            tool_calls_raw: None,
            claimed_facts: vec![],
            abstained: true,
        },
        TeacherTrace {
            teacher_id: String::from("teacher-2"),
            model_revision: String::from("teacher-2@v1"),
            reasoning_trace: String::from("Missing target."),
            output_text: String::from("Abstaining."),
            tool_calls_raw: None,
            claimed_facts: vec![],
            abstained: true,
        },
    ];
    let report = CouncilDisagreementGrader::grade(
        prompt_sha,
        candidate_sha,
        1_770_000_000_000_000_123,
        &rules,
        &traces,
    )
    .expect("grade abstention council");

    let dir = sovereign_test_dir().join(format!("hexcore-w10-reg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create sovereign test dir");
    let receipt_path = dir.join("council.sgntcoun");
    write_council_receipt_atomic(&receipt_path, &report).expect("write receipt");
    let reloaded = read_and_verify_council_receipt(&receipt_path).expect("reload receipt");
    assert_eq!(reloaded, report.receipt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_config_apply_dialect_registry_overrides_dialect_and_context_budget() {
    let mut registry = DialectRegistry::new();
    registry.register(Box::new(SyntheticFamilyAdapter {
        parser: JsonObjectToolCallParser,
    }));

    let mut cfg = SessionConfig::new(
        "oracle-session",
        "system",
        "user",
        "acumen-uds",
        "org/synthetic-hybrid-32b",
        4,
        512,
        BTreeMap::new(),
        false,
        false,
    );
    // Before applying registered outer adapter, runtime defaults to generic.
    assert_eq!(cfg.dialect.family_id, "generic");
    assert_eq!(cfg.usable_input_tokens, 229_376);

    cfg.apply_dialect_registry(&registry);
    assert_eq!(cfg.dialect.family_id, "synthetic-hybrid");
    assert_eq!(
        cfg.dialect.reasoning_wire_mode,
        ReasoningWireMode::SeparateField("reasoning_content")
    );
    assert_eq!(cfg.usable_input_tokens, 524_288);

    // Unregistered models remain on generic catalog defaults.
    let mut unregistered = SessionConfig::new(
        "oracle-fallback",
        "system",
        "user",
        "acumen-uds",
        "unregistered-model",
        4,
        512,
        BTreeMap::new(),
        false,
        false,
    );
    unregistered.apply_dialect_registry(&registry);
    assert_eq!(unregistered.dialect.family_id, "generic");
    assert_eq!(unregistered.usable_input_tokens, 229_376);
}
