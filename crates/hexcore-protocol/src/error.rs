use alloc::string::String;
use core::fmt;

use crate::types::Lane;

/// Closed set of HexCore Protocol v1 wire error codes (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
    BadJson,
    BadRequest,
    UnknownOp,
    UnsupportedVersion,
    LineTooLong,
    UnknownWorkItem,
    InactiveWorkItem,
    InvalidCursor,
    StreamEpochChanged,
    QueueFull,
    TurnInProgress,
    NoActiveTurn,
    EmptyPayload,
    NotParked,
    StalePark,
    ParkExpired,
    DigestMismatch,
    Internal,
}

impl ErrorCode {
    /// Returns the canonical lowercase snake_case wire string for this error code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadJson => "bad_json",
            Self::BadRequest => "bad_request",
            Self::UnknownOp => "unknown_op",
            Self::UnsupportedVersion => "unsupported_version",
            Self::LineTooLong => "line_too_long",
            Self::UnknownWorkItem => "unknown_work_item",
            Self::InactiveWorkItem => "inactive_work_item",
            Self::InvalidCursor => "invalid_cursor",
            Self::StreamEpochChanged => "stream_epoch_changed",
            Self::QueueFull => "queue_full",
            Self::TurnInProgress => "turn_in_progress",
            Self::NoActiveTurn => "no_active_turn",
            Self::EmptyPayload => "empty_payload",
            Self::NotParked => "not_parked",
            Self::StalePark => "stale_park",
            Self::ParkExpired => "park_expired",
            Self::DigestMismatch => "digest_mismatch",
            Self::Internal => "internal",
        }
    }

    /// Parses a canonical wire error code string into [`ErrorCode`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "bad_json" => Some(Self::BadJson),
            "bad_request" => Some(Self::BadRequest),
            "unknown_op" => Some(Self::UnknownOp),
            "unsupported_version" => Some(Self::UnsupportedVersion),
            "line_too_long" => Some(Self::LineTooLong),
            "unknown_work_item" => Some(Self::UnknownWorkItem),
            "inactive_work_item" => Some(Self::InactiveWorkItem),
            "invalid_cursor" => Some(Self::InvalidCursor),
            "stream_epoch_changed" => Some(Self::StreamEpochChanged),
            "queue_full" => Some(Self::QueueFull),
            "turn_in_progress" => Some(Self::TurnInProgress),
            "no_active_turn" => Some(Self::NoActiveTurn),
            "empty_payload" => Some(Self::EmptyPayload),
            "not_parked" => Some(Self::NotParked),
            "stale_park" => Some(Self::StalePark),
            "park_expired" => Some(Self::ParkExpired),
            "digest_mismatch" => Some(Self::DigestMismatch),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Error produced when decoding or validating a v1 protocol frame or event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError {
    pub code: ErrorCode,
    pub id: Option<u64>,
    pub server_major: Option<u16>,
    pub detail: String,
}

impl CodecError {
    pub(crate) fn bad_json(detail: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::BadJson,
            id: None,
            server_major: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn bad_request(detail: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::BadRequest,
            id: None,
            server_major: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn with_id(mut self, id: Option<u64>) -> Self {
        self.id = id;
        self
    }

    pub(crate) fn unsupported_version(id: Option<u64>, detail: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::UnsupportedVersion,
            id,
            server_major: Some(crate::PROTOCOL_MAJOR),
            detail: detail.into(),
        }
    }

    pub(crate) fn unknown_op(id: Option<u64>, detail: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::UnknownOp,
            id,
            server_major: None,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

/// Structured error payload carried inside an error response envelope (`"ok":false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    pub detail: Option<String>,
    pub kind: WireErrorKind,
}

impl WireError {
    /// Returns the closed-set [`ErrorCode`] corresponding to `self.kind`.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match &self.kind {
            WireErrorKind::BadJson => ErrorCode::BadJson,
            WireErrorKind::BadRequest => ErrorCode::BadRequest,
            WireErrorKind::UnknownOp => ErrorCode::UnknownOp,
            WireErrorKind::UnsupportedVersion { .. } => ErrorCode::UnsupportedVersion,
            WireErrorKind::LineTooLong => ErrorCode::LineTooLong,
            WireErrorKind::UnknownWorkItem => ErrorCode::UnknownWorkItem,
            WireErrorKind::InactiveWorkItem { .. } => ErrorCode::InactiveWorkItem,
            WireErrorKind::InvalidCursor { .. } => ErrorCode::InvalidCursor,
            WireErrorKind::StreamEpochChanged { .. } => ErrorCode::StreamEpochChanged,
            WireErrorKind::QueueFull { .. } => ErrorCode::QueueFull,
            WireErrorKind::TurnInProgress => ErrorCode::TurnInProgress,
            WireErrorKind::NoActiveTurn => ErrorCode::NoActiveTurn,
            WireErrorKind::EmptyPayload => ErrorCode::EmptyPayload,
            WireErrorKind::NotParked => ErrorCode::NotParked,
            WireErrorKind::StalePark { .. } => ErrorCode::StalePark,
            WireErrorKind::ParkExpired => ErrorCode::ParkExpired,
            WireErrorKind::DigestMismatch => ErrorCode::DigestMismatch,
            WireErrorKind::Internal => ErrorCode::Internal,
        }
    }
}

/// Structured fields carried by a [`WireError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireErrorKind {
    BadJson,
    BadRequest,
    UnknownOp,
    UnsupportedVersion { server_major: u16 },
    LineTooLong,
    UnknownWorkItem,
    InactiveWorkItem { active_work_item_id: u128 },
    InvalidCursor { head_seq: u64 },
    StreamEpochChanged { stream_epoch: String },
    QueueFull { lane: Lane, capacity: u32 },
    TurnInProgress,
    NoActiveTurn,
    EmptyPayload,
    NotParked,
    StalePark { current_park_seq: Option<u64> },
    ParkExpired,
    DigestMismatch,
    Internal,
}
