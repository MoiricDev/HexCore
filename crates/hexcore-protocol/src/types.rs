use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::WireError;
use crate::events::SequencedEvent;
use crate::records::{
    DeviceInfo, InFlightTurn, ModelInfo, SessionInfo, TurnLifecycleStatus, VisibleRecord,
};

/// Top-level bidirectional v1 wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    Request(RequestEnvelope),
    Response(ResponseEnvelope),
}

/// Request envelope (`{"v":1,"id":...,"op":...}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestEnvelope {
    pub id: u64,
    pub op: RequestOp,
}

/// Client-to-daemon v1 request operations (§5–§7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestOp {
    Hello {
        major: u16,
        minor: u16,
        client_kind: String,
        caps: Vec<String>,
    },
    ListSessions,
    SessionInfo {
        work_item_id: u128,
    },
    ListModels,
    PollDeltas {
        work_item_id: u128,
        since_seq: u64,
        stream_epoch: String,
        max_batch: u32,
        wait_ms: Option<u64>,
    },
    Snapshot {
        work_item_id: u128,
    },
    Submit {
        submission: Submission,
    },
    MintPair,
    ListDevices,
    RevokeDevice {
        subject: String,
    },
}

/// Response envelope (`{"v":1,"id":<u64|null>,"ok":...}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseEnvelope {
    pub id: Option<u64>,
    pub body: ResponseBody,
}

/// Response body (`"ok":true` result or `"ok":false` error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseBody {
    Ok(ResponseResult),
    Err(WireError),
}

/// Successful daemon-to-client v1 response payloads (§5–§7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseResult {
    Hello {
        client_id: String,
        server_major: u16,
        server_minor: u16,
        stream_epoch: String,
        server_caps: Vec<String>,
        active_work_item_id: u128,
        head_seq: BTreeMap<u128, u64>,
    },
    ListSessions {
        sessions: Vec<SessionInfo>,
    },
    SessionInfo {
        session: SessionInfo,
    },
    ListModels {
        models: Vec<ModelInfo>,
        active_model_id: String,
    },
    PollDeltasEvents {
        head_seq: u64,
        events: Vec<SequencedEvent>,
    },
    PollDeltasSnapshotRequired {
        earliest_retained_seq: u64,
        head_seq: u64,
    },
    Snapshot {
        snapshot_seq: u64,
        stream_epoch: String,
        work_item_id: u128,
        turn_status: TurnLifecycleStatus,
        active_head: Option<u64>,
        visible_records: Vec<VisibleRecord>,
        in_flight: Option<InFlightTurn>,
        parked: Option<SequencedEvent>,
    },
    Submit {
        request_id: u128,
        accepted_seq: u64,
        lane: Lane,
    },
    MintPair {
        code: String,
        expires_ms: u64,
    },
    ListDevices {
        devices: Vec<DeviceInfo>,
    },
    RevokeDevice {
        revoked: bool,
    },
}

/// Idempotent client submission envelope (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    pub request_id: u128,
    pub work_item_id: u128,
    pub kind: SubmissionKind,
}

/// Submission variants (§7.1–§7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionKind {
    NewTurn {
        text: String,
        workflow: Option<WorkflowKind>,
    },
    Steer {
        text: String,
    },
    Followup {
        text: String,
    },
    AbortTurn {
        turn_id: u64,
    },
    ForkSession {
        from_event: u64,
    },
    Control {
        command: ControlCommand,
    },
    ResolvePark {
        turn_id: u64,
        expected_seq: u64,
        approved: bool,
        approved_digest: Option<String>,
        scope: Option<ApprovalScope>,
        note: Option<String>,
    },
}

/// Canonical workflow selector values (`new_turn.workflow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowKind {
    Generalist,
    Planning,
    Research,
    Engineering,
    BoundedRsi,
}

impl WorkflowKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generalist => "generalist",
            Self::Planning => "planning",
            Self::Research => "research",
            Self::Engineering => "engineering",
            Self::BoundedRsi => "bounded_rsi",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "generalist" => Some(Self::Generalist),
            "planning" => Some(Self::Planning),
            "research" => Some(Self::Research),
            "engineering" => Some(Self::Engineering),
            "bounded_rsi" => Some(Self::BoundedRsi),
            _ => None,
        }
    }
}

/// Explicit approval scope replacing v0's free-text `note` channel (§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalScope {
    Once,
    SessionWrites,
    SessionNet,
}

impl ApprovalScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::SessionWrites => "session_writes",
            Self::SessionNet => "session_net",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "once" => Some(Self::Once),
            "session_writes" => Some(Self::SessionWrites),
            "session_net" => Some(Self::SessionNet),
            _ => None,
        }
    }
}

/// Bounded submission inbox lane (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Immediate,
    Steer,
    Followup,
    Control,
}

impl Lane {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::Steer => "steer",
            Self::Followup => "followup",
            Self::Control => "control",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "immediate" => Some(Self::Immediate),
            "steer" => Some(Self::Steer),
            "followup" => Some(Self::Followup),
            "control" => Some(Self::Control),
            _ => None,
        }
    }
}

/// Canonical containment posture strings (§7.2, rejecting aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditPosture {
    ReadOnly,
    AskEdits,
    AutoWorkspace,
    NoBars,
}

impl EditPosture {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::AskEdits => "ask-edits",
            Self::AutoWorkspace => "auto-workspace",
            Self::NoBars => "no-bars",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read-only" => Some(Self::ReadOnly),
            "ask-edits" => Some(Self::AskEdits),
            "auto-workspace" => Some(Self::AutoWorkspace),
            "no-bars" => Some(Self::NoBars),
            _ => None,
        }
    }
}

/// Control commands submitted via `submission.kind.type = "control"` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommand {
    SessionNew {
        name: String,
    },
    SessionSwitch {
        name: String,
    },
    SessionFork {
        name: String,
        from_event: Option<u64>,
    },
    CompactZone2 {
        target_pct: u8,
    },
    SwitchModel {
        model_id: String,
    },
    SetReasoning {
        effort: String,
    },
    SetPosture {
        posture: EditPosture,
        confirmed_nobars: bool,
    },
    SetPhase {
        phase: String,
    },
    PinFact {
        pin_kind: String,
        value: String,
    },
    UndoTurn,
    PinLatentPacket {
        packet_id: String,
    },
    EvictLatentPacket {
        packet_id: String,
    },
    ForceColdSearch,
}
