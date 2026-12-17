#![forbid(unsafe_code)]

//! Driven port types for Wave 15 MoE-native `E_ext -> DeepSeek-1214` escalation
//! (`W15-H4`, SSE `event: moe_escalate`).
//!
//! Compiles `#![no_std]` + `alloc` with zero external dependencies.
//! Time complexity: `O(1)` per parse/label operation.
//! Space complexity: `O(M)` in `recommended_model` string length.

use alloc::string::String;

/// Configurable escalation posture governing how `HexCore` handles `event: moe_escalate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MoeEscalationPosture {
    /// Immediate `< 35 ms` prefill handoff to `recommended_model` when score >= `tau_high`.
    #[default]
    AutoEscalate,
    /// Prompt operator/policy confirmation before dispatching escalated span to cloud model.
    ConfirmEscalate,
    /// Local below `tau_low`, immediate escalation >= `tau_high`, local draft + warrant in between.
    TwoBandHysteresis,
}

impl MoeEscalationPosture {
    /// Canonical lowercase wire slug (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoEscalate => "auto_escalate",
            Self::ConfirmEscalate => "confirm_escalate",
            Self::TwoBandHysteresis => "two_band_hysteresis",
        }
    }

    /// Parses canonical wire posture string (`O(1)`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "auto_escalate" => Some(Self::AutoEscalate),
            "confirm_escalate" => Some(Self::ConfirmEscalate),
            "two_band_hysteresis" => Some(Self::TwoBandHysteresis),
            _ => None,
        }
    }
}

/// Discrete confidence band emitted by the `257th` virtual frontier expert (`E_ext`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MoeEscalationBand {
    #[default]
    Low,
    Mid,
    High,
}

impl MoeEscalationBand {
    /// Canonical lowercase wire slug (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Mid => "mid",
            Self::High => "high",
        }
    }

    /// Parses canonical wire band string (`O(1)`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "low" => Some(Self::Low),
            "mid" | "medium" | "uncertain" => Some(Self::Mid),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// Structured payload decoded from an `Acumen` SSE `event: moe_escalate` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoeEscalationSignal {
    pub layer: u16,
    pub score_bps: u16,
    pub band: MoeEscalationBand,
    pub posture: MoeEscalationPosture,
    pub recommended_model: String,
}

/// Pure policy decision produced by evaluating a [`MoeEscalationSignal`] under a posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoeEscalationAction {
    /// Keep inference on the local `g15-01` edge model (`$0` cloud spend).
    StayLocal,
    /// Hand off immediately to `target_model` (`DeepSeek-1214`).
    EscalateImmediate { target_model: String },
    /// Park turn for operator confirmation before dispatching to `target_model`.
    RequireConfirmation { target_model: String },
    /// Run a bounded local draft + warrant check, escalating to `target_model` only on reject.
    LocalDraftWithWarrantFallback { target_model: String },
}

/// Counterfactual `1214-spot` teacher capture record emitted after an escalated resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeacherCaptureHookRecord {
    pub prompt_digest: [u8; 32],
    pub layer: u16,
    pub score_bps: u16,
    pub teacher_model: String,
    pub local_failed: bool,
    pub teacher_passed: bool,
}
