#![forbid(unsafe_code)]

//! Submission, control, and error conversions between `hexcore-protocol` v1 and `hexcore-ports`.

use hexcore_kernel::ledger::{EventId, RequestId, TurnId, WorkItemId};
use hexcore_ports::surface::{
    ControlCommand as PortControl, InboxLane, StreamError, Submission as PortSubmission,
    SubmissionError, SubmissionKind as PortSubKind, SubmissionReceipt,
    WorkflowKind as PortWorkflow,
};
use hexcore_protocol::{
    ApprovalScope, ControlCommand as V1Control, EditPosture as V1Posture, Lane, ResponseResult,
    Submission as V1Submission, SubmissionKind as V1SubKind, WireError, WireErrorKind,
    WorkflowKind as V1Workflow, hex_encode_lower,
};

pub(crate) fn tool_session_scope(tool_name: &str) -> ApprovalScope {
    match tool_name {
        "web_verify_fact" | "web_fetch_external" => ApprovalScope::SessionNet,
        "patch_apply" | "edit_file" | "write_file" | "exec_command" | "profile_probe"
        | "shell_exec" => ApprovalScope::SessionWrites,
        _ => ApprovalScope::Once,
    }
}

fn port_workflow_to_v1(w: PortWorkflow) -> V1Workflow {
    match w {
        PortWorkflow::Generalist => V1Workflow::Generalist,
        PortWorkflow::Planning => V1Workflow::Planning,
        PortWorkflow::Research => V1Workflow::Research,
        PortWorkflow::Engineering => V1Workflow::Engineering,
        PortWorkflow::BoundedRsi => V1Workflow::BoundedRsi,
    }
}

fn port_control_to_v1(cmd: &PortControl) -> Result<V1Control, String> {
    Ok(match cmd {
        PortControl::SessionNew { name } => V1Control::SessionNew { name: name.clone() },
        PortControl::SessionSwitch { name } => V1Control::SessionSwitch { name: name.clone() },
        PortControl::SessionFork { name, from_event } => V1Control::SessionFork {
            name: name.clone(),
            from_event: from_event.map(|e| e.0),
        },
        PortControl::CompactZone2 { target_pct } => V1Control::CompactZone2 {
            target_pct: *target_pct,
        },
        PortControl::SwitchModel { model_id } => V1Control::SwitchModel {
            model_id: model_id.clone(),
        },
        PortControl::SetReasoning { effort } => V1Control::SetReasoning {
            effort: effort.clone(),
        },
        PortControl::SetPosture {
            posture,
            confirmed_nobars,
        } => V1Control::SetPosture {
            posture: V1Posture::parse(posture)
                .ok_or_else(|| format!("non-canonical posture `{posture}`"))?,
            confirmed_nobars: *confirmed_nobars,
        },
        PortControl::SetPhase { phase } => V1Control::SetPhase {
            phase: phase.clone(),
        },
        PortControl::PinFact { kind, value } => V1Control::PinFact {
            pin_kind: kind.clone(),
            value: value.clone(),
        },
        PortControl::UndoTurn => V1Control::UndoTurn,
    })
}

pub(crate) fn v1_control_to_port(cmd: &V1Control) -> PortControl {
    match cmd {
        V1Control::SessionNew { name } => PortControl::SessionNew { name: name.clone() },
        V1Control::SessionSwitch { name } => PortControl::SessionSwitch { name: name.clone() },
        V1Control::SessionFork { name, from_event } => PortControl::SessionFork {
            name: name.clone(),
            from_event: from_event.map(EventId),
        },
        V1Control::CompactZone2 { target_pct } => PortControl::CompactZone2 {
            target_pct: *target_pct,
        },
        V1Control::SwitchModel { model_id } => PortControl::SwitchModel {
            model_id: model_id.clone(),
        },
        V1Control::SetReasoning { effort } => PortControl::SetReasoning {
            effort: effort.clone(),
        },
        V1Control::SetPosture {
            posture,
            confirmed_nobars,
        } => PortControl::SetPosture {
            posture: String::from(posture.as_str()),
            confirmed_nobars: *confirmed_nobars,
        },
        V1Control::SetPhase { phase } => PortControl::SetPhase {
            phase: phase.clone(),
        },
        V1Control::PinFact { pin_kind, value } => PortControl::PinFact {
            kind: pin_kind.clone(),
            value: value.clone(),
        },
        V1Control::UndoTurn => PortControl::UndoTurn,
    }
}

pub(crate) fn port_sub_to_v1(
    sub: &PortSubmission,
    expected_seq: u64,
    parked_tool: Option<&str>,
    allow_note_session: bool,
) -> Result<V1Submission, String> {
    let kind = match &sub.kind {
        PortSubKind::NewTurn { text, workflow } => V1SubKind::NewTurn {
            text: text.clone(),
            workflow: workflow.map(port_workflow_to_v1),
        },
        PortSubKind::Steer { text } => V1SubKind::Steer { text: text.clone() },
        PortSubKind::FollowUp { text } => V1SubKind::Followup { text: text.clone() },
        PortSubKind::AbortTurn { turn_id } => V1SubKind::AbortTurn { turn_id: turn_id.0 },
        PortSubKind::ForkSession { from_event } => V1SubKind::ForkSession {
            from_event: from_event.0,
        },
        PortSubKind::Control(cmd) => V1SubKind::Control {
            command: port_control_to_v1(cmd)?,
        },
        PortSubKind::ResolvePark {
            turn_id,
            approved,
            approved_digest,
            note,
        } => {
            let scope = if *approved {
                let use_session = allow_note_session
                    && note
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case("session"));
                Some(if use_session {
                    tool_session_scope(parked_tool.unwrap_or(""))
                } else {
                    ApprovalScope::Once
                })
            } else {
                None
            };
            V1SubKind::ResolvePark {
                turn_id: turn_id.0,
                expected_seq,
                approved: *approved,
                approved_digest: approved_digest.map(|d| hex_encode_lower(&d)),
                scope,
                note: note.clone(),
            }
        }
    };
    Ok(V1Submission {
        request_id: sub.request_id.0,
        work_item_id: sub.work_item_id.0,
        kind,
    })
}

pub(crate) fn lane_to_port(lane: Lane) -> InboxLane {
    match lane {
        Lane::Immediate => InboxLane::ImmediateTurn,
        Lane::Steer => InboxLane::Steer,
        Lane::Followup => InboxLane::FollowUp,
        Lane::Control => InboxLane::Control,
    }
}

pub(crate) fn v1_submit_res_to_port(
    res: ResponseResult,
) -> Result<SubmissionReceipt, SubmissionError> {
    match res {
        ResponseResult::Submit {
            request_id,
            accepted_seq,
            lane,
        } => Ok(SubmissionReceipt {
            request_id: RequestId(request_id),
            accepted_seq,
            lane: lane_to_port(lane),
        }),
        other => Err(SubmissionError::Transport(format!(
            "unexpected response to submit: {other:?}"
        ))),
    }
}

pub(crate) fn v1_wire_err_to_sub_err(err: WireError) -> SubmissionError {
    let code = err.code().as_str();
    match err.kind {
        WireErrorKind::QueueFull { lane, capacity } => SubmissionError::QueueFull {
            lane: lane_to_port(lane),
            capacity: capacity as usize,
        },
        WireErrorKind::TurnInProgress => SubmissionError::TurnInProgress {
            active_turn: TurnId(0),
        },
        WireErrorKind::NoActiveTurn => SubmissionError::NoActiveTurnForSteer,
        WireErrorKind::EmptyPayload => SubmissionError::EmptyPayload,
        WireErrorKind::NotParked => SubmissionError::InvalidParkResolution { turn_id: TurnId(0) },
        _ => SubmissionError::Transport(match err.detail {
            Some(msg) => format!("{code}: {msg}"),
            None => String::from(code),
        }),
    }
}

pub(crate) fn v1_wire_err_to_stream_err(wid: WorkItemId, err: WireError) -> StreamError {
    let code = err.code().as_str();
    match err.kind {
        WireErrorKind::UnknownWorkItem => StreamError::UnknownWorkItem(wid),
        WireErrorKind::InvalidCursor { head_seq } => StreamError::InvalidCursor {
            requested_seq: 0,
            head_seq,
        },
        _ => StreamError::Transport(match err.detail {
            Some(d) => format!("{code}: {d}"),
            None => String::from(code),
        }),
    }
}
