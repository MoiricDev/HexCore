//! Composition-root library wiring adapters, ports, and `hexcore-kernel`.
//!
//! Every CLI and batch evaluation workflow executes through [`SessionDriver`]
//! and [`ModelRouter`] over `CoreState` and `SessionLedger` so outer surfaces
//! never maintain parallel conversation state or invoke model ports outside
//! the 9-phase Sans-I/O kernel lifecycle.

pub mod agent_home;
pub mod catalog;
pub mod cloud_tools;
pub mod composite;
pub mod config;
pub mod credentials;
pub mod dialect_registry;
pub mod eval_harness;
pub mod fs_tools;
pub mod github_tools;
pub mod hierarchy;
mod home_path_guard;
pub mod knowledge_tools;
pub mod plane_tools;
pub mod platonic;
pub mod pricing;
pub mod probes;
pub mod session;
pub mod shell_tools;
pub mod surface_driver;
pub mod transducer;
pub mod verify_tools;
pub mod visual_tools;
pub mod warrant_gate;
pub mod workspace_tools;
mod write_tools;

pub use agent_home::{
    AgentHomeInfo, CANONICAL_AGENT_HOME, collect_confined_files, is_forbidden_operator_path,
    render_declarative_bootstrap_spec, resolve_or_bootstrap_agent_home,
};
pub use composite::{CompositeOutcome, CompositeRunner, CompositeStatus};
pub use config::{
    ProfileConfig, ResolvedUserConfig, UserConfig, default_config_path, load_config, save_config,
    validate_profile_name,
};
pub use credentials::{
    ZeroizingString, clear_provider_key, default_store_path, load_provider_secret, load_store,
    resolve_api_key_noninteractive, store_provider_key, zeroize_string,
};
pub use dialect_registry::{
    DialectRegistry, read_and_verify_council_receipt, write_council_receipt_atomic,
};
pub use github_tools::{exec_github_tool_gated, exec_github_tool_with_port, github_tool_specs};
pub use hexcore_app::{
    CAPABILITY_DESCRIPTORS, CapabilityDescriptor, assess_warrants, assess_warrants_owned,
    evaluate_voc, grade_council_disagreement, parse_json_document, parse_tool_envelope,
    plan_prefix_slots, step_kernel_session, step_reasoning_budget,
};
pub use hexcore_kernel::context::{ConvergencePolicy, ModelDialect};
pub use hexcore_memory::WalLedgerStore;
pub use hierarchy::{
    ContextHierarchy, MAX_HANDOFF_WORDS, MAX_MISSION_BYTES, MilestoneItem,
    build_deterministic_handoff, enforce_handoff_word_limit, scaffold_context_dir,
    verify_milestone_tool_spec, write_handoff_atomic,
};
pub use llm_acumen::{
    AcumenClient, AcumenConfig, AcumenEdgeMetadata, AcumenEdgeStatusReport, AcumenTransportMode,
};
pub use platonic::{
    OperatingPosture, PlatonicHandoffAssessment, PlatonicWarrantStatus, assess_platonic_handoff,
    mode_system_prompt, mode_system_prompt_for_profile,
};
pub use pricing::{PricingSchedule, reconcile_budget_nusd, try_reserve_budget_nusd};
pub use probes::{profile_probe_tool_spec, verify_probe_tool_spec};
pub use session::{
    ExtraToolHandler, ExtraToolOutput, ModelRouter, NeurosymbolicArm, PersistentSession,
    SessionConfig, SessionDriver, SessionOutcome, ToolExecTrace, TurnTrace,
};
pub use shell_tools::{ExecutionReceipt, PersistentShellState};
pub use surface_driver::{InteractiveSurfaceDriver, SessionSupervisor, SurfaceChannel};
pub use transducer::{
    CegisReportOutcome, ClaimEpistemicStatus, GroundedClaim, GroundedReport,
    MAX_CEGIS_REPORT_REPAIR_STEPS, QueryPlan, TransducerIntent, detect_output_integrity_fault,
    resolve_observed_symbol_matches, synthesize_grounded_report_with_cegis_repair,
};
pub use visual_tools::{default_diagrams_dir, exec_emit_visual_graph_in_dir, visual_tool_specs};
pub use warrant_gate::{
    CegisSlotRepairOutcome, MAX_CEGIS_SLOT_REPAIR_STEPS, ToolSlotEnforcement,
    build_tool_slot_repair_schema, enforce_and_repair_tool_slot_warrants,
    enforce_tool_slot_warrants,
};
pub use workspace_tools::{
    ArenaSpillBridge, EngineeringPhase, ToolbeltProfile, build_workspace_policy_gate,
    build_workspace_policy_gate_session, build_workspace_policy_gate_with_phase,
    canonicalize_repos, is_safe_rel_path, is_verification_spec_path, plane_and_legacy_tool_specs,
    process_engineering_phase, resolve_confined_path, set_process_engineering_phase,
    verify_citations, verify_grounded_citations, workspace_tool_specs,
    workspace_tool_specs_with_profile,
};

#[cfg(feature = "cloud-openai")]
pub use llm_openai_compat;
