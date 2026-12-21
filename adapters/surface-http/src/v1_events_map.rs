#![forbid(unsafe_code)]

//! Event and snapshot conversions between `hexcore-protocol` v1 and `hexcore-ports::surface`.

use hexcore_kernel::ledger::{
    EventId, EventVisibility, RequestId, SessionEvent, SessionEventRecord, ToolCallId, TurnId,
    TurnStatus, WorkItemId,
};
use hexcore_ports::surface::{
    ApprovalPayload as PortApprovalPayload, SequencedEvent as PortSequencedEvent, StreamError,
    SurfaceEvent, SurfaceSnapshot, WorkflowKind as PortWorkflow, WorkflowStepSnapshot,
    WorkflowStepState,
};
use hexcore_protocol::{
    EventPayload, ResponseResult, SequencedEvent as V1SequencedEvent, TurnDoneStatus,
    TurnLifecycleStatus, VisibleRecord, VisibleRecordKind, WorkflowStepState as V1StepState,
    decode_hex_32,
};

use crate::v1_map::v1_control_to_port;

fn lifecycle_to_turn_status(s: TurnLifecycleStatus) -> TurnStatus {
    match s {
        TurnLifecycleStatus::Idle => TurnStatus::Idle,
        TurnLifecycleStatus::Active => TurnStatus::Active,
        TurnLifecycleStatus::Parked => TurnStatus::Parked,
        TurnLifecycleStatus::Sealed => TurnStatus::Sealed,
        TurnLifecycleStatus::Interrupted => TurnStatus::Interrupted,
    }
}

fn visible_record_to_kernel(r: &VisibleRecord) -> SessionEventRecord {
    let kind = match &r.payload {
        VisibleRecordKind::UserMessage { content } => SessionEvent::UserMessage {
            content: content.clone(),
        },
        VisibleRecordKind::SteerInjected {
            request_id,
            content,
        } => SessionEvent::SteerInjected {
            request_id: RequestId(*request_id),
            content: content.clone(),
        },
        VisibleRecordKind::AssistantMessage {
            visible_text,
            reasoning_content,
            interrupted,
        } => SessionEvent::AssistantMessage {
            visible_text: visible_text.clone(),
            reasoning_content: reasoning_content.clone(),
            interrupted: *interrupted,
        },
        VisibleRecordKind::ToolCallProposed {
            tool_call_id,
            tool_name,
            concrete_args_json,
        } => SessionEvent::ToolCallProposed {
            tool_call_id: ToolCallId(*tool_call_id),
            tool_name: tool_name.clone(),
            concrete_args_json: concrete_args_json.clone(),
        },
        VisibleRecordKind::ToolCallSettled {
            tool_call_id,
            inline_preview,
            handle_ref,
            is_error,
        } => SessionEvent::ToolCallSettled {
            tool_call_id: ToolCallId(*tool_call_id),
            inline_preview: inline_preview.clone(),
            handle_ref: handle_ref.clone(),
            is_error: *is_error,
        },
        VisibleRecordKind::CompactionSummary {
            summary_text,
            covered_through_event,
        } => SessionEvent::CompactionSummary {
            summary_text: summary_text.clone(),
            covered_through_event: EventId(*covered_through_event),
        },
    };
    SessionEventRecord {
        id: EventId(r.id),
        parent_id: r.parent_id.map(EventId),
        seq: r.seq,
        turn_id: r.turn_id.map(TurnId),
        step_id: None,
        composite_id: None,
        visibility: EventVisibility::Surface,
        kind,
    }
}

pub(crate) fn extract_park_meta(ev: &V1SequencedEvent) -> Option<(u64, u64, String)> {
    match &ev.payload {
        EventPayload::TurnParked {
            turn_id, approval, ..
        } => Some((*turn_id, ev.seq, approval.tool_name.clone())),
        _ => None,
    }
}

pub(crate) struct V1SnapshotOut {
    pub(crate) snap: SurfaceSnapshot,
    pub(crate) stream_epoch: String,
    pub(crate) park_meta: Option<(u64, u64, String)>,
}

pub(crate) fn v1_snapshot_to_port(res: ResponseResult) -> Result<V1SnapshotOut, StreamError> {
    let ResponseResult::Snapshot {
        snapshot_seq,
        stream_epoch,
        work_item_id,
        turn_status,
        active_head,
        visible_records,
        parked,
        ..
    } = res
    else {
        return Err(StreamError::Transport(String::from(
            "unexpected response to snapshot",
        )));
    };
    let park_meta = parked.as_ref().and_then(extract_park_meta);
    let snap = SurfaceSnapshot {
        snapshot_seq,
        work_item_id: WorkItemId(work_item_id),
        turn_status: lifecycle_to_turn_status(turn_status),
        active_head: active_head.map(EventId),
        visible_records: visible_records
            .iter()
            .map(visible_record_to_kernel)
            .collect(),
    };
    Ok(V1SnapshotOut {
        snap,
        stream_epoch,
        park_meta,
    })
}

pub(crate) fn v1_event_to_port(ev: &V1SequencedEvent) -> Option<PortSequencedEvent> {
    let payload = match &ev.payload {
        EventPayload::TurnStarted { turn_id } => SurfaceEvent::TurnStarted {
            turn_id: TurnId(*turn_id),
        },
        EventPayload::ReasoningDelta { turn_id, delta } => SurfaceEvent::ReasoningDelta {
            turn_id: TurnId(*turn_id),
            delta: delta.clone(),
        },
        EventPayload::TextDelta { turn_id, delta } => SurfaceEvent::TextDelta {
            turn_id: TurnId(*turn_id),
            delta: delta.clone(),
        },
        EventPayload::ToolProgress {
            tool_call_id,
            preview,
        } => SurfaceEvent::ToolProgress {
            tool_call_id: ToolCallId(*tool_call_id),
            preview: preview.clone(),
        },
        EventPayload::ToolCallCard {
            turn_id,
            running,
            call_id,
            tool_name,
            args_preview,
            exit_code,
            duration_ms,
            stdout_sha256,
            diff_preview,
            output_preview,
            ..
        } => SurfaceEvent::ToolCallCard {
            turn_id: TurnId(*turn_id),
            call_id: call_id.clone(),
            tool_name: tool_name.clone(),
            args_preview: args_preview.clone(),
            running: *running,
            exit_code: *exit_code,
            duration_ms: *duration_ms,
            stdout_sha256: stdout_sha256.clone(),
            diff_preview: diff_preview.clone(),
            output_preview: output_preview.clone(),
        },
        EventPayload::WorkflowProgress {
            turn_id,
            workflow,
            label,
            completed_steps,
            total_steps,
            steps,
        } => SurfaceEvent::WorkflowProgress {
            turn_id: TurnId(*turn_id),
            workflow: PortWorkflow::parse(workflow).unwrap_or(PortWorkflow::Generalist),
            label: label.clone(),
            completed_steps: (*completed_steps).min(u32::from(u8::MAX)) as u8,
            total_steps: (*total_steps).min(u32::from(u8::MAX)) as u8,
            steps: steps
                .iter()
                .map(|s| WorkflowStepSnapshot {
                    label: s.label.clone(),
                    state: match s.state {
                        V1StepState::Done => WorkflowStepState::Done,
                        V1StepState::Active => WorkflowStepState::Active,
                        V1StepState::Queued => WorkflowStepState::Queued,
                    },
                })
                .collect(),
        },
        EventPayload::EvidencePublished {
            turn_id,
            title,
            summary,
            artifact_ref,
            ..
        } => SurfaceEvent::EvidencePublished {
            turn_id: TurnId(*turn_id),
            title: title.clone(),
            summary: summary.clone(),
            artifact_ref: artifact_ref.clone(),
        },
        EventPayload::RuntimeTelemetry {
            turn_id,
            total_tokens,
            input_tokens,
            cached_tokens,
            output_tokens,
            tokens_per_sec,
            kv_z1_pct,
            kv_z2_pct,
            kv_z3_pct,
            kv_total_pct,
            zone2_ctx_pct,
            turn_cost_uusd,
        } => {
            let mut cost = 0u64;
            if let Some(c) = *turn_cost_uusd {
                cost = c;
            }
            SurfaceEvent::RuntimeTelemetry {
                turn_id: TurnId(*turn_id),
                total_tokens: *total_tokens,
                input_tokens: *input_tokens,
                cached_tokens: *cached_tokens,
                output_tokens: *output_tokens,
                tokens_per_sec: (*tokens_per_sec).min(u64::from(u32::MAX)) as u32,
                kv_z1_pct: *kv_z1_pct,
                kv_z2_pct: *kv_z2_pct,
                kv_z3_pct: *kv_z3_pct,
                kv_total_pct: *kv_total_pct,
                zone2_ctx_pct: *zone2_ctx_pct,
                turn_cost_uusd: cost,
            }
        }
        EventPayload::TurnParked {
            turn_id,
            reason_summary,
            approval,
            ..
        } => SurfaceEvent::TurnParked {
            turn_id: TurnId(*turn_id),
            reason_summary: reason_summary.clone(),
            prompt_digest: decode_hex_32(&approval.digest).ok(),
            approval: Some(PortApprovalPayload {
                tool_name: approval.tool_name.clone(),
                target_path: approval.target_path.clone(),
                unified_diff: approval.unified_diff.clone(),
                command_preview: approval.command_preview.clone(),
            }),
        },
        EventPayload::ControlApplied {
            ok,
            command,
            active_session,
            sessions,
            session_cards,
            summary,
            zone2_pct,
            reasoning_effort,
            ..
        } => SurfaceEvent::ControlApplied {
            command: v1_control_to_port(command),
            ok: *ok,
            active_session: active_session.clone(),
            sessions: sessions.clone(),
            session_cards: session_cards
                .iter()
                .map(|c| (c.name.clone(), c.cards as usize))
                .collect(),
            summary: summary.clone(),
            zone2_pct: *zone2_pct,
            reasoning_effort: reasoning_effort.clone(),
        },
        EventPayload::BackpressureNotice { dropped_or_lagged } => {
            SurfaceEvent::BackpressureNotice {
                dropped_or_lagged: *dropped_or_lagged,
            }
        }
        EventPayload::TurnDone {
            turn_id, status, ..
        } => SurfaceEvent::TurnFinished {
            turn_id: TurnId(*turn_id),
            status: match status {
                TurnDoneStatus::Sealed => TurnStatus::Sealed,
                TurnDoneStatus::Interrupted => TurnStatus::Interrupted,
            },
        },
        EventPayload::Retract { .. }
        | EventPayload::TurnStopped { .. }
        | EventPayload::SoftInterrupt { .. }
        | EventPayload::Gated => return None,
    };
    Some(PortSequencedEvent {
        seq: ev.seq,
        work_item_id: WorkItemId(ev.work_item_id),
        payload,
    })
}
