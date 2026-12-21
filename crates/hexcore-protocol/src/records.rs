use alloc::string::String;

/// Lifecycle state of a work item's turn (§6.1, §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnLifecycleStatus {
    Idle,
    Active,
    Parked,
    Sealed,
    Interrupted,
}

impl TurnLifecycleStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Active => "active",
            Self::Parked => "parked",
            Self::Sealed => "sealed",
            Self::Interrupted => "interrupted",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "idle" => Some(Self::Idle),
            "active" => Some(Self::Active),
            "parked" => Some(Self::Parked),
            "sealed" => Some(Self::Sealed),
            "interrupted" => Some(Self::Interrupted),
            _ => None,
        }
    }
}

/// Session summary returned by `list_sessions` and `session_info` (§6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub work_item_id: u128,
    pub name: String,
    pub model_id: String,
    pub active: bool,
    pub turn_status: TurnLifecycleStatus,
    pub created_ms: u64,
    pub last_activity_ms: u64,
    pub parked_seq: Option<u64>,
}

/// Model descriptor returned by `list_models` (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelInfo {
    pub model_id: String,
    pub display_name: String,
    pub context_window: u64,
}

/// Paired device descriptor returned by `list_devices` (§7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub subject: String,
    pub label: String,
}

/// Accumulated provisional text for an active or parked turn in `snapshot` (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightTurn {
    pub turn_id: u64,
    pub text: String,
    pub reasoning: Option<String>,
}

/// Visible ledger record returned in `snapshot.visible_records` (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleRecord {
    pub id: u64,
    pub seq: u64,
    pub parent_id: Option<u64>,
    pub turn_id: Option<u64>,
    pub payload: VisibleRecordKind,
}

/// Surface-visible ledger record payloads (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisibleRecordKind {
    UserMessage {
        content: String,
    },
    SteerInjected {
        request_id: u128,
        content: String,
    },
    AssistantMessage {
        visible_text: String,
        reasoning_content: Option<String>,
        interrupted: bool,
    },
    ToolCallProposed {
        tool_call_id: u64,
        tool_name: String,
        concrete_args_json: String,
    },
    ToolCallSettled {
        tool_call_id: u64,
        inline_preview: String,
        handle_ref: Option<String>,
        is_error: bool,
    },
    CompactionSummary {
        summary_text: String,
        covered_through_event: u64,
    },
}
