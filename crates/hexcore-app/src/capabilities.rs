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
        input_schema: "UTF-8 RFC 8259 JSON document",
        output_schema: "Json AST or deterministic parse error",
        complexity: "O(B) time, O(B + D) space (D <= 64)",
    },
    CapabilityDescriptor {
        id: "slot-warrant-verifier",
        owner: "hexcore-kernel::warrant::assess_slot_warrants",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::assess_warrants",
        cli_command: "hexcore warrant assess",
        input_schema: "JSON {specs, args, grounded_facts}",
        output_schema: "JSON SlotWarrantReport (exit 0 warranted, exit 3 indeterminate)",
        complexity: "O(P * (log P + log |F|)) time, O(P) space",
    },
    CapabilityDescriptor {
        id: "voc-thermodynamic-budgeter",
        owner: "hexcore-kernel::voc::VocThermodynamicMonitor",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::evaluate_voc",
        cli_command: "hexcore voc evaluate",
        input_schema: "JSON {voc_config?, thermo_config?, steps, warranted?}",
        output_schema: "JSON VocEvaluationReport with EnergyJoules totals",
        complexity: "O(S) time, O(S) space (O(1) per step)",
    },
    CapabilityDescriptor {
        id: "reasoning-budget-controller",
        owner: "hexcore-kernel::reasoning_budget::ReasoningBudgetController",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::step_reasoning_budget",
        cli_command: "hexcore reasoning step",
        input_schema: "JSON {config?, signals}",
        output_schema: "JSON ReasoningBudgetReport",
        complexity: "O(T) time, O(T) space (O(1) per turn)",
    },
    CapabilityDescriptor {
        id: "tool-call-envelope",
        owner: "hexcore-kernel::tool_call::ToolCallParser",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::parse_tool_envelope",
        cli_command: "hexcore dialect parse-tools",
        input_schema: "Raw model output or JSON {raw, grammar?, grounded_facts?}",
        output_schema: "JSON ToolEnvelopeReport (exit 3 on syntax/grammar rejection)",
        complexity: "O(B + P * (log P + log |F|)) time, O(B + P) space",
    },
    CapabilityDescriptor {
        id: "council-disagreement-grader",
        owner: "hexcore-kernel::council::CouncilDisagreementGrader",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::grade_council_disagreement",
        cli_command: "hexcore council grade",
        input_schema: "JSON {prompt_corpus(_sha256), candidate_artifact(_sha256), timestamp_ns, rules, traces}",
        output_schema: "Raw SGNTCOUN wire bytes (--binary-sgnt) or JSON CouncilGradeReport",
        complexity: "O(V log V + sum_i (B_i + F_i log |G|)) time, O(V + sum_i B_i) space",
    },
    CapabilityDescriptor {
        id: "prefix-slot-planner",
        owner: "hexcore-kernel::prefix_slot::PrefixSlotTable",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::plan_prefix_slots",
        cli_command: "hexcore prefix plan",
        input_schema: "JSON {operations: [commit|plan_restore|invalidate_slot|invalidate_key]}",
        output_schema: "JSON PrefixPlanReport",
        complexity: "O(N) time, O(N) space (O(1) per operation)",
    },
    CapabilityDescriptor {
        id: "kernel-step-machine",
        owner: "hexcore-kernel::step::step",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::step_kernel_session",
        cli_command: "hexcore run",
        input_schema: "CoreState + CoreInput (or CLI session prompt)",
        output_schema: "StepOutcome with declarative EffectCommands",
        complexity: "O(H + K + B) per step, O(D + W + B) space",
    },
    CapabilityDescriptor {
        id: "model-dialect-adapter-port",
        owner: "hexcore-ports::dialect::ModelDialectAdapterPort",
        layer: "ports",
        status: "active",
        api_surface: "hexcore_app::DialectRegistry::resolve_dialect",
        cli_command: "hexcore dialect resolve",
        input_schema: "--model <id> [--provider <p>] or JSON {provider?, model}",
        output_schema: "JSON resolved ModelDialect + usable_input_tokens",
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
        cli_command: "hexcore dialect list",
        input_schema: "None (--format json|ndjson|text)",
        output_schema: "JSON list of registered outer model-dialect adapters",
        complexity: "O(A) time, O(A) space",
    },
    CapabilityDescriptor {
        id: "eval-harness",
        owner: "hexcore-runtime::eval_harness::run_eval_harness",
        layer: "runtime",
        status: "active",
        api_surface: "hexcore_runtime::eval_harness::run_eval_harness",
        cli_command: "hexcore eval",
        input_schema: "EvalHarnessConfig (--exp s1|s2|s3 ...)",
        output_schema: "JSON evaluation receipt",
        complexity: "O(C * T) over C cases and T turns",
    },
    CapabilityDescriptor {
        id: "cows-warrant-speculation",
        owner: "hexcore-kernel::cows::gate_speculative_tree",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::gate_speculative_tree",
        cli_command: "hexcore cows gate",
        input_schema: "Strict JSON {nodes[1..=8], grounded_facts?, dialect?, grammar?, strip_unwarranted_optional?}",
        output_schema: "JSON CowsGateReport with commit_node_ids & 0 B rollback_bytes_copied (exit 3 if all ungrounded)",
        complexity: "O(B^2 + sum_i (L_i + P_i * (log P_i + log |F_i|))) time, O(B + sum_i (L_i + P_i)) space",
    },
    CapabilityDescriptor {
        id: "nocturnal-trace-harvest",
        owner: "hexcore-kernel::cows::harvest_rejection_trace",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::harvest_rejection_trace",
        cli_command: "hexcore cows harvest",
        input_schema: "Strict JSON CowsGateReport or {rejected_zero_copy, context_sha256|prompt_corpus?, seed?}",
        output_schema: "JSON NocturnalHarvestReport with SkillEngram SGNTSIG frames (< 64 KiB SGNTCAPS/HWW)",
        complexity: "O(R log R + sum_j L_j) time, O(R + sum_j L_j) space (R <= 256)",
    },
    CapabilityDescriptor {
        id: "online-nocturnal-self-sharpening",
        owner: "hexcore-kernel::cows::run_online_nocturnal_loop",
        layer: "kernel",
        status: "active",
        api_surface: "hexcore_app::run_online_nocturnal_loop",
        cli_command: "hexcore cows online-loop",
        input_schema: "Strict JSON {turn1, capsule_transition, turn2, dialect?, seed?, context_sha256|prompt_corpus?}",
        output_schema: "JSON OnlineNocturnalLoopReport with SGNTSIG harvest, 1-uop HWW capsule receipt, and Turn-2 warrant pass (exit 3 on rejection)",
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
