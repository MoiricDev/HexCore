use hexcore_kernel::ledger::{EventId, TurnId};
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::{
    ControlCommand as PortControlCommand, SubmissionError, SurfaceEvent,
    WorkflowKind as PortWorkflowKind,
};
use hexcore_protocol::{ControlCommand, EditPosture, Lane, WireError, WireErrorKind, WorkflowKind};

pub struct DeltaStageCtx {
    pub wi: u128,
    pub turn_id: TurnId,
    pub workflow: PortWorkflowKind,
    pub stage_count: usize,
    pub build_wf: fn(TurnId, PortWorkflowKind, usize, bool) -> SurfaceEvent,
    pub classify_stage: fn(PortWorkflowKind, &str, usize) -> usize,
}

pub struct ParkAction {
    pub turn_id: TurnId,
    pub approved: bool,
    pub approved_digest: Option<[u8; 32]>,
    pub active_workflow: PortWorkflowKind,
}

#[must_use]
pub fn wire_err(kind: WireErrorKind, detail: impl Into<String>) -> WireError {
    WireError {
        detail: Some(detail.into()),
        kind,
    }
}

#[must_use]
pub fn bad_request(detail: impl Into<String>) -> WireError {
    wire_err(WireErrorKind::BadRequest, detail)
}

#[must_use]
pub fn map_submission_err(err: SubmissionError) -> WireError {
    match err {
        SubmissionError::QueueFull { lane, capacity } => wire_err(
            WireErrorKind::QueueFull {
                lane: match lane {
                    hexcore_ports::surface::InboxLane::ImmediateTurn => Lane::Immediate,
                    hexcore_ports::surface::InboxLane::Steer => Lane::Steer,
                    hexcore_ports::surface::InboxLane::FollowUp => Lane::Followup,
                    hexcore_ports::surface::InboxLane::Control => Lane::Control,
                },
                capacity: capacity as u32,
            },
            "inbox queue full",
        ),
        SubmissionError::TurnInProgress { .. } => {
            wire_err(WireErrorKind::TurnInProgress, "turn already in progress")
        }
        SubmissionError::NoActiveTurnForSteer => {
            wire_err(WireErrorKind::NoActiveTurn, "no active turn")
        }
        SubmissionError::EmptyPayload => wire_err(WireErrorKind::EmptyPayload, "empty payload"),
        SubmissionError::InvalidParkResolution { .. } => {
            wire_err(WireErrorKind::NotParked, "turn is not parked")
        }
        SubmissionError::Transport(detail) => wire_err(WireErrorKind::Internal, detail),
    }
}

#[must_use]
pub fn parse_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    let b = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[must_use]
pub fn to_port_workflow(w: WorkflowKind) -> PortWorkflowKind {
    match w {
        WorkflowKind::Generalist => PortWorkflowKind::Generalist,
        WorkflowKind::Planning => PortWorkflowKind::Planning,
        WorkflowKind::Research => PortWorkflowKind::Research,
        WorkflowKind::Engineering => PortWorkflowKind::Engineering,
        WorkflowKind::BoundedRsi => PortWorkflowKind::BoundedRsi,
    }
}

pub fn validate_and_convert_control(cmd: &ControlCommand) -> Result<PortControlCommand, WireError> {
    match cmd {
        ControlCommand::SessionNew { name } => {
            if name.trim().is_empty() {
                return Err(bad_request("session_new requires non-empty `name`"));
            }
            Ok(PortControlCommand::SessionNew { name: name.clone() })
        }
        ControlCommand::SessionSwitch { name } => {
            if name.trim().is_empty() {
                return Err(bad_request("session_switch requires non-empty `name`"));
            }
            Ok(PortControlCommand::SessionSwitch { name: name.clone() })
        }
        ControlCommand::SessionFork { name, from_event } => {
            if name.trim().is_empty() {
                return Err(bad_request("session_fork requires non-empty `name`"));
            }
            Ok(PortControlCommand::SessionFork {
                name: name.clone(),
                from_event: from_event.map(EventId),
            })
        }
        ControlCommand::CompactZone2 { target_pct } => {
            if !(1..=100).contains(target_pct) {
                return Err(bad_request("compact_zone2 target_pct must be in 1..=100"));
            }
            Ok(PortControlCommand::CompactZone2 {
                target_pct: *target_pct,
            })
        }
        ControlCommand::SwitchModel { model_id } => {
            if model_id.trim().is_empty() {
                return Err(bad_request("switch_model requires non-empty `model_id`"));
            }
            Ok(PortControlCommand::SwitchModel {
                model_id: model_id.clone(),
            })
        }
        ControlCommand::SetReasoning { effort } => {
            if ReasoningEffort::parse(effort).is_err() {
                return Err(bad_request(format!(
                    "unsupported reasoning effort `{effort}`"
                )));
            }
            Ok(PortControlCommand::SetReasoning {
                effort: effort.clone(),
            })
        }
        ControlCommand::SetPosture {
            posture,
            confirmed_nobars,
        } => Ok(PortControlCommand::SetPosture {
            posture: String::from(posture.as_str()),
            confirmed_nobars: *confirmed_nobars,
        }),
        ControlCommand::SetPhase { phase } => {
            if crate::workspace_tools::EngineeringPhase::parse(phase).is_err() {
                return Err(bad_request(format!("unsupported phase `{phase}`")));
            }
            Ok(PortControlCommand::SetPhase {
                phase: phase.clone(),
            })
        }
        ControlCommand::PinFact { pin_kind, value } => {
            if pin_kind.trim().is_empty() || value.trim().is_empty() {
                return Err(bad_request(
                    "pin_fact requires non-empty `pin_kind` and `value`",
                ));
            }
            Ok(PortControlCommand::PinFact {
                kind: pin_kind.clone(),
                value: value.clone(),
            })
        }
        ControlCommand::UndoTurn => Ok(PortControlCommand::UndoTurn),
        ControlCommand::PinLatentPacket { .. }
        | ControlCommand::EvictLatentPacket { .. }
        | ControlCommand::ForceColdSearch => Err(bad_request(
            "latent_memory control commands require a latent_memory-capable runtime handler",
        )),
    }
}

#[must_use]
pub fn from_port_control(cmd: &PortControlCommand) -> ControlCommand {
    match cmd {
        PortControlCommand::SessionNew { name } => {
            ControlCommand::SessionNew { name: name.clone() }
        }
        PortControlCommand::SessionSwitch { name } => {
            ControlCommand::SessionSwitch { name: name.clone() }
        }
        PortControlCommand::SessionFork { name, from_event } => ControlCommand::SessionFork {
            name: name.clone(),
            from_event: from_event.map(|e| e.0),
        },
        PortControlCommand::CompactZone2 { target_pct } => ControlCommand::CompactZone2 {
            target_pct: *target_pct,
        },
        PortControlCommand::SwitchModel { model_id } => ControlCommand::SwitchModel {
            model_id: model_id.clone(),
        },
        PortControlCommand::SetReasoning { effort } => ControlCommand::SetReasoning {
            effort: effort.clone(),
        },
        PortControlCommand::SetPosture {
            posture,
            confirmed_nobars,
        } => ControlCommand::SetPosture {
            posture: EditPosture::parse(posture).unwrap_or(EditPosture::ReadOnly),
            confirmed_nobars: *confirmed_nobars,
        },
        PortControlCommand::SetPhase { phase } => ControlCommand::SetPhase {
            phase: phase.clone(),
        },
        PortControlCommand::PinFact { kind, value } => ControlCommand::PinFact {
            pin_kind: kind.clone(),
            value: value.clone(),
        },
        PortControlCommand::UndoTurn => ControlCommand::UndoTurn,
    }
}

#[must_use]
pub fn lifecycle_from_turn_status(
    ts: hexcore_kernel::ledger::TurnStatus,
) -> hexcore_protocol::TurnLifecycleStatus {
    match ts {
        hexcore_kernel::ledger::TurnStatus::Idle => hexcore_protocol::TurnLifecycleStatus::Idle,
        hexcore_kernel::ledger::TurnStatus::Active => hexcore_protocol::TurnLifecycleStatus::Active,
        hexcore_kernel::ledger::TurnStatus::Parked => hexcore_protocol::TurnLifecycleStatus::Parked,
        hexcore_kernel::ledger::TurnStatus::Sealed => hexcore_protocol::TurnLifecycleStatus::Sealed,
        hexcore_kernel::ledger::TurnStatus::Interrupted => {
            hexcore_protocol::TurnLifecycleStatus::Interrupted
        }
    }
}
