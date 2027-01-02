//! Composition-root library wiring adapters, ports, and `hexcore-kernel`.

pub mod agent_home;
pub mod catalog;
pub mod cloud_tools;
mod composite_lanes;
mod composite_pipeline;
pub mod config;
mod config_codec;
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
pub mod profile_gate;
pub mod protocol_uds;
mod rustc_diag;
pub mod session;
mod shell_receipt;
pub mod shell_tools;
mod substrate_control;
pub mod substrate_driver;
mod substrate_park;
pub mod substrate_pool;
mod substrate_turn;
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
pub use catalog::{
    is_custom_account_adapter, prune_healthy_chat_models, prune_superseded_increments,
    resolve_model_dialect,
};
pub use composite_lanes::{
    AstChunkMeta, CodeIndexPort, CompositeOrchestrator, ComputeTopology, CustodyMode,
    DrexGateConfig, MIN_TURN2_CACHE_HIT_RATIO, PureCodeIndex, RoutePolicy, chunk_rust_source,
    is_topology_compatible, lane_session_affinity_key, query_has_concrete_code_anchors,
};
pub use composite_pipeline::{CompositeRetrievalPipeline, FunnelServices, RetrievalTurnReceipt};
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
    CAPABILITY_DESCRIPTORS, CapabilityDescriptor, DeterministicRelationVerdict,
    DeterministicStateTable, DirectedFactEdge, HEXCORE_FAST_PATH_BUDGET_US, HexCoreStageTimingsUs,
    MAX_PREGROUND_REGISTERS, ModelLineageKey, RegisterOp, RegisterSlot, RegisterTransition,
    SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE, SUBSTRATE_CAP_EMBED,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SUBSTRATE_CAP_VERIFY, StateDeltaError,
    SubstrateEndpointMetrics, assess_warrants, assess_warrants_owned, compute_net_voc_q16,
    evaluate_voc, grade_council_disagreement, is_language_chat_model, parse_json_document,
    parse_model_increment, parse_tool_envelope, plan_prefix_slots,
    project_deterministic_state_delta, select_substrate_endpoint_index, step_kernel_session,
    step_reasoning_budget, verify_directed_relation_against_facts,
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
pub use protocol_uds::{
    LaneTierFallback, ModelHealthProbe, ModelHealthRegistry, configured_model_ids,
    filter_new_lane_tier_warnings, resolve_lane_tier_with_fallback,
};
pub use rustc_diag::{RustcDiagnosticSpan, has_error_diagnostics, parse_rustc_json_diagnostics};
pub use session::{
    ExtraToolHandler, ExtraToolOutput, ModelRouter, NeurosymbolicArm, PersistentSession,
    SessionConfig, SessionDriver, SessionOutcome, ToolExecTrace, TurnTrace,
};
pub use shell_tools::{ExecutionReceipt, PersistentShellState};
pub use substrate_driver::{run_substrate_pool_loop, run_substrate_pool_loop_with_sandbox};
pub use substrate_pool::{
    RegisteredEndpoint, SubstrateBackendPool, SubstrateRouteReceipt, format_failed_tool_witness,
};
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
