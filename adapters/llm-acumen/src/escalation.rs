#![forbid(unsafe_code)]

//! MoE `E_ext -> DeepSeek-1214` escalation policy evaluator, SSE `event: moe_escalate`
//! decoder, and `1214-spot` teacher capture hook (`W15-H4`).
//!
//! Time complexity: `O(1)` per signal evaluation and `O(B)` in JSON payload length.
//! Space complexity: `O(M)` in `recommended_model` string length.

use hexcore_ports::escalation::{
    MoeEscalationAction, MoeEscalationBand, MoeEscalationPosture, MoeEscalationSignal,
    TeacherCaptureHookRecord,
};
use hexcore_ports::json::Json;

/// Default frontier teacher model used when `recommended_model` is omitted on wire.
pub const DEFAULT_FRONTIER_TEACHER_MODEL: &str =
    "accounts/fireworks/models/deepseek-v4p1-flash-1214";

/// Configurable client-side escalation policy over all 3 `W15-H4` postures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscalationPolicyConfig {
    pub posture: MoeEscalationPosture,
    /// Lower hysteresis threshold in basis points (`0..=10_000`).
    pub tau_low_bps: u16,
    /// Upper escalation threshold in basis points (`tau_low_bps..=10_000`).
    pub tau_high_bps: u16,
    /// When `true`, verified escalated resolutions emit a `1214-spot` teacher capture record.
    pub teacher_capture_spot: bool,
}

impl Default for EscalationPolicyConfig {
    fn default() -> Self {
        Self {
            posture: MoeEscalationPosture::AutoEscalate,
            tau_low_bps: 4_500,
            tau_high_bps: 7_500,
            teacher_capture_spot: true,
        }
    }
}

/// Decodes a JSON payload from an `Acumen` SSE `event: moe_escalate` frame (`O(B)`).
#[must_use]
pub fn parse_moe_escalate_json(json: &Json) -> Option<MoeEscalationSignal> {
    let layer = json
        .field("layer")
        .and_then(Json::as_u64)
        .and_then(|v| u16::try_from(v).ok())?;
    let score_bps = json
        .field("score_bps")
        .and_then(Json::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .map(|v| v.min(10_000))?;
    let band = json
        .field("band")
        .and_then(Json::as_str)
        .and_then(MoeEscalationBand::parse)
        .unwrap_or(if score_bps >= 7_500 {
            MoeEscalationBand::High
        } else if score_bps >= 4_500 {
            MoeEscalationBand::Mid
        } else {
            MoeEscalationBand::Low
        });
    let posture = json
        .field("posture")
        .and_then(Json::as_str)
        .and_then(MoeEscalationPosture::parse)
        .unwrap_or(MoeEscalationPosture::AutoEscalate);
    let recommended_model = json
        .field("recommended_model")
        .and_then(Json::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_FRONTIER_TEACHER_MODEL)
        .to_owned();

    Some(MoeEscalationSignal {
        layer,
        score_bps,
        band,
        posture,
        recommended_model,
    })
}

/// Evaluates a [`MoeEscalationSignal`] under `cfg` across all 3 `W15-H4` postures (`O(1)`).
#[must_use]
pub fn evaluate_moe_escalation(
    cfg: &EscalationPolicyConfig,
    signal: &MoeEscalationSignal,
) -> MoeEscalationAction {
    let high = cfg.tau_high_bps.max(cfg.tau_low_bps);
    match cfg.posture {
        MoeEscalationPosture::AutoEscalate => {
            if signal.score_bps >= high || signal.band == MoeEscalationBand::High {
                MoeEscalationAction::EscalateImmediate {
                    target_model: signal.recommended_model.clone(),
                }
            } else {
                MoeEscalationAction::StayLocal
            }
        }
        MoeEscalationPosture::ConfirmEscalate => {
            if signal.score_bps >= high || signal.band == MoeEscalationBand::High {
                MoeEscalationAction::RequireConfirmation {
                    target_model: signal.recommended_model.clone(),
                }
            } else {
                MoeEscalationAction::StayLocal
            }
        }
        MoeEscalationPosture::TwoBandHysteresis => {
            if signal.score_bps >= high || signal.band == MoeEscalationBand::High {
                MoeEscalationAction::EscalateImmediate {
                    target_model: signal.recommended_model.clone(),
                }
            } else if signal.score_bps >= cfg.tau_low_bps || signal.band == MoeEscalationBand::Mid {
                MoeEscalationAction::LocalDraftWithWarrantFallback {
                    target_model: signal.recommended_model.clone(),
                }
            } else {
                MoeEscalationAction::StayLocal
            }
        }
    }
}

/// Emits a `1214-spot` teacher capture record when `cfg.teacher_capture_spot` is enabled (`O(1)`).
#[must_use]
pub fn build_teacher_capture_record(
    cfg: &EscalationPolicyConfig,
    signal: &MoeEscalationSignal,
    prompt_digest: [u8; 32],
    local_failed: bool,
    teacher_passed: bool,
) -> Option<TeacherCaptureHookRecord> {
    if !cfg.teacher_capture_spot {
        return None;
    }
    Some(TeacherCaptureHookRecord {
        prompt_digest,
        layer: signal.layer,
        score_bps: signal.score_bps,
        teacher_model: signal.recommended_model.clone(),
        local_failed,
        teacher_passed,
    })
}
