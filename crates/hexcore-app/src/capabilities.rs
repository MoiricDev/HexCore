//! Exhaustive 1:1 capability metadata matching `docs/architecture/capabilities.toml`
//! and pure RFC 8259 JSON parsing entrypoint.

use alloc::string::String;

use hexcore_kernel::json::Json;

/// Machine-readable self-description of one active HexCore capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityDescriptor {
    pub id: &'static str,
    pub owner: &'static str,
    pub layer: &'static str,
    pub status: &'static str,
    pub api_surface: &'static str,
    pub cli_command: &'static str,
    pub input_schema: &'static str,
    pub output_schema: &'static str,
    pub complexity: &'static str,
}

/// Canonical active capability registry advertised 1:1 by `hexcore capabilities --format json`.
pub const CAPABILITY_DESCRIPTORS: &[CapabilityDescriptor] = &[
    CapabilityDescriptor {
        id: "json-codec",
        owner: "hexcore-kernel::json::Json",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::parse_json_document",
        cli_command: "hexcore capabilities --format json",
        input_schema: "UTF-8 RFC 8259 JSON document (&str)",
        output_schema: "Result<Json, String>",
        complexity: "O(B) time, O(B + D) space (D <= 64)",
    },
    CapabilityDescriptor {
        id: "slot-warrant-verifier",
        owner: "hexcore-kernel::warrant::assess_slot_warrants",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::assess_warrants",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(&[ToolSlotSpec], &Json, &BTreeSet<String>)",
        output_schema: "SlotWarrantAssessment",
        complexity: "O(P * (log P + log |F|)) time, O(P) space",
    },
    CapabilityDescriptor {
        id: "voc-thermodynamic-budgeter",
        owner: "hexcore-kernel::voc::VocThermodynamicMonitor",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::evaluate_voc",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(VocThinkConfig, ThermodynamicBudgetConfig, &[StepEnergyInput], bool)",
        output_schema: "VocWorkflowReport",
        complexity: "O(S) time, O(S) space (O(1) per step)",
    },
    CapabilityDescriptor {
        id: "reasoning-budget-controller",
        owner: "hexcore-kernel::reasoning_budget::ReasoningBudgetController",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::step_reasoning_budget",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(ReasoningBudgetConfig, &[ReasoningTurnSignal])",
        output_schema: "Vec<ReasoningBudgetDecision>",
        complexity: "O(T) time, O(T) space (O(1) per turn)",
    },
    CapabilityDescriptor {
        id: "tool-call-envelope",
        owner: "hexcore-kernel::tool_call::ToolCallParser",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::parse_tool_envelope",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(&dyn ToolCallParser, &str, Option<&ToolOutputGrammar>, &BTreeSet<String>)",
        output_schema: "Result<ToolEnvelopeOutcome, ToolCallParseError>",
        complexity: "O(B + P * (log P + log |F|)) time, O(B + P) space",
    },
    CapabilityDescriptor {
        id: "council-disagreement-grader",
        owner: "hexcore-kernel::council::CouncilDisagreementGrader",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::grade_council_disagreement",
        cli_command: "library-only (hexcore-app)",
        input_schema: "([u8; 32], [u8; 32], u64, &[CouncilRule], &[VoterTrace])",
        output_schema: "Result<CouncilGradeOutcome, CouncilError>",
        complexity: "O(V log V + sum_i (B_i + F_i log |G|)) time, O(V + sum_i B_i) space",
    },
    CapabilityDescriptor {
        id: "prefix-slot-planner",
        owner: "hexcore-kernel::prefix_slot::PrefixSlotTable",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::plan_prefix_slots",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(usize, &[PrefixPlanOp])",
        output_schema: "Vec<PrefixOpOutcome>",
        complexity: "O(N) time, O(N) space (O(1) per operation)",
    },
    CapabilityDescriptor {
        id: "kernel-step-machine",
        owner: "hexcore-kernel::step::step",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::step_kernel_session",
        cli_command: "hexcore run",
        input_schema: "(&mut CoreState, CoreInput) or CLI prompt",
        output_schema: "StepOutcome with declarative EffectCommands",
        complexity: "O(H + K + B) per step, O(D + W + B) space",
    },
    CapabilityDescriptor {
        id: "model-dialect-adapter-port",
        owner: "hexcore-ports::dialect::ModelDialectAdapterPort",
        layer: "ports",
        status: "active",
        api_surface: "hexcore_app::DialectRegistry::resolve_dialect",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(&DialectRegistry, provider: &str, model_id: &str)",
        output_schema: "ModelDialect + usable_input_tokens",
        complexity: "O(A * |model_id|) time, O(|model_id|) space",
    },
    CapabilityDescriptor {
        id: "confined-fs-port",
        owner: "hexcore-ports::containment::ConfinedFsPort",
        layer: "ports",
        status: "active",
        api_surface: "hexcore_ports::containment::ConfinedFsPort",
        cli_command: "hexcore context status",
        input_schema: "Confined workspace directory path",
        output_schema: "Confinement-verified context hierarchy status",
        complexity: "O(P + B) time, O(B) space",
    },
    CapabilityDescriptor {
        id: "dialect-registry",
        owner: "hexcore-app::dialect_registry::DialectRegistry",
        layer: "app",
        status: "active",
        api_surface: "hexcore_app::DialectRegistry",
        cli_command: "library-only (hexcore-app)",
        input_schema: "Registered Box<dyn ModelDialectAdapterPort> table",
        output_schema: "Vec<DialectAdapterSummary>",
        complexity: "O(A) time, O(A) space",
    },
    CapabilityDescriptor {
        id: "cows-warrant-speculation",
        owner: "hexcore-kernel::cows::gate_speculative_tree",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::gate_speculative_tree",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(&[CowsDraftNode], &dyn ToolCallParser, Option<&ToolOutputGrammar>, &BTreeSet<String>, bool)",
        output_schema: "Result<CowsGateReport, CowsError>",
        complexity: "O(B^2 + sum_i (L_i + P_i * (log P_i + log |F_i|))) time, O(B + sum_i (L_i + P_i)) space",
    },
    CapabilityDescriptor {
        id: "nocturnal-trace-harvest",
        owner: "hexcore-kernel::cows::harvest_rejection_trace",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::harvest_rejection_trace",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(&[NocturnalDisagreementRecord], [u8; 32], u64)",
        output_schema: "Result<NocturnalHarvestReport, CowsError>",
        complexity: "O(R log R + sum_j L_j) time, O(R + sum_j L_j) space (R <= 256)",
    },
    CapabilityDescriptor {
        id: "online-nocturnal-self-sharpening",
        owner: "hexcore-kernel::cows::run_online_nocturnal_loop",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::run_online_nocturnal_loop",
        cli_command: "library-only (hexcore-app)",
        input_schema: "(&OnlineNocturnalLoopRequest, &dyn ToolCallParser)",
        output_schema: "Result<OnlineNocturnalLoopReport, CowsError>",
        complexity: "O(B^2 + R log R + sum_i (L_i + P_i * (log P_i + log |F_i|))) time, O(B + R + sum_i (L_i + P_i)) space",
    },
];

/// Parses a complete UTF-8 RFC 8259 JSON document via `hexcore-kernel::json::Json` (`O(B)`).
pub fn parse_json_document(raw: &str) -> Result<Json, String> {
    Json::parse(raw)
}

/// Parses a complete UTF-8 RFC 8259 JSON document while rejecting duplicate object keys at any depth (`O(B)`).
pub fn parse_json_document_strict(raw: &str) -> Result<Json, String> {
    Json::parse_strict(raw)
}
