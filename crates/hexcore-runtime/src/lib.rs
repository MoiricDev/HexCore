//! Composition-root library wiring adapters, ports, and `hexcore-kernel`.

pub mod agent_home;
pub(crate) mod arbiter_verdict;
pub mod catalog;
pub mod cloud_tools;
mod composite_lanes;
mod composite_pipeline;
pub mod config;
pub mod credentials;
pub mod dialect_registry;
pub mod fs_tools;
pub mod github_tools;
pub mod hierarchy;
mod home_path_guard;
mod knowledge_match;
mod knowledge_rank;
mod knowledge_render;
pub mod knowledge_tools;
mod lane_economics;
pub mod ops_tools;
pub mod perf_telemetry;
pub mod plane_tools;
pub mod platonic;
mod posture;
pub mod pre_ground;
pub mod pricing;
pub mod probes;
mod profile_arbiter;
mod profile_control;
pub mod profile_driver;
pub mod profile_gate;
pub(crate) mod profile_park;
pub mod profile_router;
mod profile_sidecar;
pub mod protocol_uds;
mod rustc_diag;
pub mod session;
pub mod shell_tools;
pub mod surface_driver;
pub mod toolbelt_profile;
pub mod transducer;
mod verify_diag;
pub mod verify_tools;
pub mod visual_tool;
pub mod warrant_gate;
pub mod workspace_tools;
mod write_tools;

pub use agent_home::{
    AgentHomeInfo, CANONICAL_AGENT_HOME, collect_confined_files, is_forbidden_operator_path,
    render_declarative_bootstrap_spec, resolve_or_bootstrap_agent_home,
};
pub use composite_lanes::{
    AstChunkMeta, CodeIndexPort, CompositeOrchestrator, ComputeTopology, DrexGateConfig,
    MIN_TURN2_CACHE_HIT_RATIO, PureCodeIndex, RoutePolicy, chunk_rust_source,
    lane_session_affinity_key,
};
pub use composite_pipeline::{
    CompositeRetrievalPipeline, FunnelServices, RetrievalTurnReceipt,
    query_has_concrete_code_anchors,
};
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
    CAPABILITY_DESCRIPTORS, CapabilityDescriptor, ModelLineageKey, SpecialistRole, SystemProfileId,
    assess_warrants, assess_warrants_owned, evaluate_voc, grade_council_disagreement,
    parse_json_document, parse_model_increment, parse_tool_envelope, plan_prefix_slots,
    prune_superseded_increments, resolve_latest_for_role, resolve_model_dialect,
    step_kernel_session, step_reasoning_budget,
};
pub use hexcore_kernel::context::{ConvergencePolicy, ModelDialect};
pub use hexcore_memory::WalLedgerStore;
pub use hierarchy::{
    ContextHierarchy, MAX_HANDOFF_WORDS, MAX_MISSION_BYTES, MilestoneItem,
    build_deterministic_handoff, enforce_handoff_word_limit, scaffold_context_dir,
    verify_milestone_tool_spec, write_handoff_atomic,
};
pub use lane_economics::{LaneEconomics, ParkedTurnContext};
pub use llm_acumen::{
    AcumenClient, AcumenConfig, AcumenEdgeMetadata, AcumenEdgeStatusReport, AcumenRaggedClient,
    AcumenTransportMode,
};
#[cfg(feature = "cloud-openai")]
pub use llm_openai_compat;
pub use platonic::{
    OperatingPosture, PlatonicHandoffAssessment, PlatonicWarrantStatus, assess_platonic_handoff,
    mode_system_prompt, mode_system_prompt_for_profile,
};
pub use pricing::{PricingSchedule, reconcile_budget_nusd, try_reserve_budget_nusd};
pub use probes::{profile_probe_tool_spec, verify_probe_tool_spec};
pub use profile_driver::{run_profile_pool_loop, run_profile_pool_loop_with_sandbox};
pub use profile_router::{
    MAX_ARBITER_BLACKBOARD_BYTES, MAX_ARBITER_BLACKBOARD_TOKENS, ProfilePoolRouter,
    ResolvedLaneModels, RouteReceipt, turn_is_clean_synthesis_seam,
};
pub use protocol_uds::{
    FIREWORKS_GLM_ARBITER_MODEL, FIREWORKS_GLM_FLASH_MODEL, FIREWORKS_MINIMAX_MODEL,
    LaneTierFallback, ModelHealthProbe, ModelHealthRegistry, ResolvedLaneTiers,
    configured_model_ids, resolve_all_lane_tiers, resolve_lane_tier_with_fallback,
};
pub use rustc_diag::{RustcDiagnosticSpan, has_error_diagnostics, parse_rustc_json_diagnostics};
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
pub use visual_tool::{
    emit_v1_visual_evidence, emit_visual_tool_spec, exec_emit_visual, extract_visual_evidence,
};
pub use warrant_gate::{
    CegisSlotRepairOutcome, MAX_CEGIS_SLOT_REPAIR_STEPS, ToolSlotEnforcement,
    build_tool_slot_repair_schema, enforce_and_repair_tool_slot_warrants,
    enforce_tool_slot_warrants, enforce_tool_slot_warrants_with_spans,
};
pub use workspace_tools::{
    ArenaSpillBridge, EngineeringPhase, ToolbeltProfile, build_workspace_policy_gate,
    build_workspace_policy_gate_session, build_workspace_policy_gate_with_phase,
    canonicalize_repos, canonicalize_repos_with_posture, is_safe_rel_path,
    is_verification_spec_path, process_engineering_phase, resolve_confined_path,
    set_process_engineering_phase, verify_citations, verify_grounded_citations,
    workspace_tool_specs, workspace_tool_specs_with_profile,
};
