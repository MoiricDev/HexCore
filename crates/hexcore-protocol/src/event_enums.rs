use alloc::string::String;

/// Stage execution state inside [`crate::EventPayload::WorkflowProgress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowStepState {
    Done,
    Active,
    Queued,
}

impl WorkflowStepState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Active => "active",
            Self::Queued => "queued",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "done" => Some(Self::Done),
            "active" => Some(Self::Active),
            "queued" => Some(Self::Queued),
            _ => None,
        }
    }
}

/// Individual step status inside [`crate::EventPayload::WorkflowProgress`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowStepStatus {
    pub label: String,
    pub state: WorkflowStepState,
}

/// Epistemic admission tier for published verification evidence (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceAdmission {
    Checked,
    Assumed,
    TrustedFromCache,
    External,
}

impl EvidenceAdmission {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Assumed => "assumed",
            Self::TrustedFromCache => "trusted_from_cache",
            Self::External => "external",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "checked" => Some(Self::Checked),
            "assumed" => Some(Self::Assumed),
            "trusted_from_cache" => Some(Self::TrustedFromCache),
            "external" => Some(Self::External),
            _ => None,
        }
    }
}

/// Process exit outcome for published evidence (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceExit {
    Code(i32),
    Signal(i32),
}

/// Non-normal turn stop reason carried by [`crate::EventPayload::TurnStopped`] (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Aborted,
    Error,
    Budget,
    Shutdown,
    ParkExpired,
}

impl StopReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aborted => "aborted",
            Self::Error => "error",
            Self::Budget => "budget",
            Self::Shutdown => "shutdown",
            Self::ParkExpired => "park_expired",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "aborted" => Some(Self::Aborted),
            "error" => Some(Self::Error),
            "budget" => Some(Self::Budget),
            "shutdown" => Some(Self::Shutdown),
            "park_expired" => Some(Self::ParkExpired),
            _ => None,
        }
    }
}

/// Terminal stop reason carried by [`crate::EventPayload::TurnDone`] (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnStopReason {
    Completed,
    Aborted,
    Error,
    Budget,
    Shutdown,
    ParkRejected,
    ParkExpired,
}

impl TurnStopReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Aborted => "aborted",
            Self::Error => "error",
            Self::Budget => "budget",
            Self::Shutdown => "shutdown",
            Self::ParkRejected => "park_rejected",
            Self::ParkExpired => "park_expired",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "completed" => Some(Self::Completed),
            "aborted" => Some(Self::Aborted),
            "error" => Some(Self::Error),
            "budget" => Some(Self::Budget),
            "shutdown" => Some(Self::Shutdown),
            "park_rejected" => Some(Self::ParkRejected),
            "park_expired" => Some(Self::ParkExpired),
            _ => None,
        }
    }

    #[must_use]
    pub const fn expected_status(self) -> TurnDoneStatus {
        match self {
            Self::Completed | Self::ParkRejected => TurnDoneStatus::Sealed,
            Self::Aborted | Self::Error | Self::Budget | Self::Shutdown | Self::ParkExpired => {
                TurnDoneStatus::Interrupted
            }
        }
    }
}

/// Final turn lifecycle status carried by [`crate::EventPayload::TurnDone`] (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnDoneStatus {
    Sealed,
    Interrupted,
}

impl TurnDoneStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Interrupted => "interrupted",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sealed" => Some(Self::Sealed),
            "interrupted" => Some(Self::Interrupted),
            _ => None,
        }
    }
}

/// Origin of a capability-gated [`crate::EventPayload::SoftInterrupt`] (§8.2, §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftInterruptSource {
    UserSteer,
    FileActivity,
    Budget,
}

impl SoftInterruptSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserSteer => "user_steer",
            Self::FileActivity => "file_activity",
            Self::Budget => "budget",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user_steer" => Some(Self::UserSteer),
            "file_activity" => Some(Self::FileActivity),
            "budget" => Some(Self::Budget),
            _ => None,
        }
    }
}
