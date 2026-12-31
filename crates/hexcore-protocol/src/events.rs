use alloc::string::String;
use alloc::vec::Vec;

use crate::event_enums::{
    EvidenceAdmission, EvidenceExit, SoftInterruptSource, StopReason, TurnDoneStatus,
    TurnStopReason, WorkflowStepStatus,
};
use crate::types::ControlCommand;

/// Monotonically sequenced v1 event envelope (§8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedEvent {
    pub seq: u64,
    pub work_item_id: u128,
    pub payload: EventPayload,
}

/// Opaque spill handle metadata when tool output is truncated (§8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutputTruncated {
    pub spilled_ref: String,
    pub omitted_bytes: u64,
}

/// Digest-bound approval details attached to [`EventPayload::TurnParked`] (§8.2, §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPayload {
    pub tool_name: String,
    pub rule_id: String,
    pub canonical_args_json: String,
    pub confirm_prompt: String,
    pub target_path: Option<String>,
    pub unified_diff: Option<String>,
    pub command_preview: Option<String>,
    pub digest: String,
}

/// Per-session card count reported by [`EventPayload::ControlApplied`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCardCount {
    pub name: String,
    pub cards: u64,
}

/// Protocol v1 sequenced event payloads (§8.2–§8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventPayload {
    TurnStarted {
        turn_id: u64,
    },
    ReasoningDelta {
        turn_id: u64,
        delta: String,
    },
    TextDelta {
        turn_id: u64,
        delta: String,
    },
    ToolProgress {
        tool_call_id: u64,
        preview: String,
    },
    ToolCallCard {
        turn_id: u64,
        running: bool,
        call_id: String,
        tool_name: String,
        args_preview: String,
        exit_code: Option<i32>,
        duration_ms: Option<u64>,
        stdout_sha256: Option<String>,
        diff_preview: Option<String>,
        output_preview: String,
        truncated: Option<ToolOutputTruncated>,
    },
    WorkflowProgress {
        turn_id: u64,
        workflow: String,
        label: String,
        completed_steps: u32,
        total_steps: u32,
        steps: Vec<WorkflowStepStatus>,
    },
    EvidencePublished {
        turn_id: u64,
        title: String,
        summary: String,
        artifact_ref: Option<String>,
        admission: EvidenceAdmission,
        exit: Option<EvidenceExit>,
    },
    RuntimeTelemetry {
        turn_id: u64,
        total_tokens: u64,
        input_tokens: u64,
        cached_tokens: u64,
        output_tokens: u64,
        tokens_per_sec: u64,
        kv_z1_pct: u8,
        kv_z2_pct: u8,
        kv_z3_pct: u8,
        kv_total_pct: u8,
        zone2_ctx_pct: u8,
        turn_cost_uusd: Option<u64>,
    },
    TurnParked {
        turn_id: u64,
        reason_summary: String,
        expires_ms: Option<u64>,
        approval: ApprovalPayload,
    },
    ControlApplied {
        ok: bool,
        command: ControlCommand,
        active_session: String,
        sessions: Vec<String>,
        session_cards: Vec<SessionCardCount>,
        summary: String,
        zone2_pct: Option<u8>,
        reasoning_effort: Option<String>,
        active_work_item_id: u128,
    },
    BackpressureNotice {
        dropped_or_lagged: u64,
    },
    Retract {
        turn_id: u64,
        to_seq: u64,
    },
    TurnStopped {
        turn_id: u64,
        reason: StopReason,
    },
    TurnDone {
        turn_id: u64,
        success: bool,
        stop_reason: TurnStopReason,
        pending_soft_interrupts: u32,
        status: TurnDoneStatus,
    },
    SoftInterrupt {
        source: SoftInterruptSource,
        client_id: Option<String>,
        note: String,
    },
    LatentMemory {
        gdn_state_bytes: u64,
        hola_active_slots: u32,
        hlpt_shared_kv_bytes: u64,
        loop_dedup_pruned_tokens: u64,
        engram_hit_bps: u16,
        conformal_wealth_q16: u64,
        ville_alarm: bool,
        loop_kl_shift_q16: Option<u32>,
        council_jsd_q16: Option<u32>,
    },
    Gated,
}
