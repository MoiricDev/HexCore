use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::ledger::{ToolCallId, TurnStatus};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::ModelStreamDelta;
use hexcore_ports::surface::{SubmissionKind, SurfaceEvent, WorkflowKind};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_protocol::{ApprovalScope, EventPayload, TurnStopReason};

use crate::session::park_resume::V1ParkResolutionRequest;
use crate::session::wal_sync::v1_now_ms;
use crate::surface_driver::{
    SessionSupervisor, SurfaceChannel, build_workflow_progress, classify_tool_workflow_stage,
    workflow_stage_labels,
};
use crate::{ModelRouter, SessionOutcome};

use super::emit::{
    emit_v1_event, emit_v1_parked, emit_v1_turn_error, emit_v1_turn_terminal,
    emit_v1_workflow_progress, record_v1_parked_workflow,
};
use super::helpers::{DeltaStageCtx, ParkAction};
use super::reconcile::handle_attempt_event;
pub use super::reconcile::{
    clear_park_in_v1_on_abort, drain_pending_steer_into_v1, handle_idle_v1_ticks,
};
use super::telemetry::emit_v1_telemetry_and_evidence;

pub fn emit_recovered_park_if_any(
    channel: &SurfaceChannel,
    session: &crate::session::PersistentSession,
    turn_counter: &mut u64,
) {
    let st = session.core_state();
    if st.turn_status == TurnStatus::Parked || session.parked_checkpoint().is_some() {
        let tid = st
            .active_turn
            .unwrap_or_else(|| hexcore_kernel::ledger::TurnId((*turn_counter).max(1)));
        *turn_counter = (*turn_counter).max(tid.0);
        let reason = "Approval required for recovered parked turn";
        crate::surface_driver::emit_parked_turn(channel, session, tid, ("Apply", "action"), reason);
        emit_v1_parked(channel.v1_state(), session, ("Apply", "action"), reason);
    }
}

pub fn notify_sync_waiter(channel: &SurfaceChannel, req_id: u128) {
    let waiter = {
        let mut st = channel
            .v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.sync_waiters.remove(&req_id)
    };
    if let Some(w) = waiter {
        let mut done = w.0.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        w.1.notify_all();
    }
}

pub fn forward_model_delta(
    channel: &SurfaceChannel,
    ctx: &DeltaStageCtx,
    delta: &ModelStreamDelta,
    tool_seq: &mut u64,
    active_stage_idx: &mut usize,
) -> Result<(), String> {
    if channel.take_abort() || channel.is_shutdown() {
        return Err(String::from("aborted by user"));
    }
    let (v1, wi, turn_id) = (channel.v1_state(), ctx.wi, ctx.turn_id);
    match delta {
        ModelStreamDelta::ReasoningDelta(r) => {
            channel.push_event(SurfaceEvent::ReasoningDelta {
                turn_id,
                delta: r.clone(),
            });
            emit_v1_event(
                v1,
                wi,
                EventPayload::ReasoningDelta {
                    turn_id: turn_id.0,
                    delta: r.clone(),
                },
            );
        }
        ModelStreamDelta::VisibleTextDelta(v) => {
            channel.push_event(SurfaceEvent::TextDelta {
                turn_id,
                delta: v.clone(),
            });
            emit_v1_event(
                v1,
                wi,
                EventPayload::TextDelta {
                    turn_id: turn_id.0,
                    delta: v.clone(),
                },
            );
        }
        ModelStreamDelta::ToolCallFragment { tool_name, .. } if !tool_name.is_empty() => {
            *tool_seq = tool_seq.saturating_add(1);
            let preview = format!("tool_call: {tool_name}");
            channel.push_event(SurfaceEvent::ToolProgress {
                tool_call_id: ToolCallId(*tool_seq),
                preview: preview.clone(),
            });
            emit_v1_event(
                v1,
                wi,
                EventPayload::ToolProgress {
                    tool_call_id: *tool_seq,
                    preview,
                },
            );
            if ctx.workflow != WorkflowKind::Generalist && ctx.stage_count > 1 {
                let next_idx = (ctx.classify_stage)(ctx.workflow, tool_name, *active_stage_idx);
                if next_idx != *active_stage_idx {
                    *active_stage_idx = next_idx;
                    let ev = (ctx.build_wf)(turn_id, ctx.workflow, *active_stage_idx, false);
                    emit_v1_workflow_progress(v1, wi, &ev);
                    channel.push_event(ev);
                }
            }
        }
        ModelStreamDelta::StreamTiming {
            stream_ns,
            sse_frames,
            ..
        } if *stream_ns >= 10_000_000_000 => {
            let preview = format!(
                "heartbeat: {:.1}s ({sse_frames} frames)",
                *stream_ns as f64 / 1_000_000_000.0
            );
            channel.push_event(SurfaceEvent::ToolProgress {
                tool_call_id: ToolCallId(0),
                preview: preview.clone(),
            });
            emit_v1_event(
                v1,
                wi,
                EventPayload::ToolProgress {
                    tool_call_id: 0,
                    preview,
                },
            );
        }
        _ => {}
    }
    Ok(())
}

#[must_use]
pub fn stop_reason_from_outcome(
    channel: &SurfaceChannel,
    aborted: bool,
    outcome: &SessionOutcome,
) -> TurnStopReason {
    if channel.is_shutdown() {
        TurnStopReason::Shutdown
    } else if aborted {
        TurnStopReason::Aborted
    } else if outcome.error.as_deref() == Some("budget_ceiling_reached") {
        TurnStopReason::Budget
    } else if outcome.error.is_some() {
        TurnStopReason::Error
    } else {
        TurnStopReason::Completed
    }
}

pub fn handle_resolve_park_worker<S: OsSandboxPort>(
    channel: &SurfaceChannel,
    supervisor: &mut SessionSupervisor,
    action: ParkAction,
    router: &mut ModelRouter<'_>,
    spent_nusd: &AtomicU64,
    telemetry: &dyn TelemetryPort,
    sandbox: &mut S,
) -> Option<(String, WorkflowKind)> {
    let ParkAction {
        turn_id,
        approved,
        approved_digest,
        active_workflow,
    } = action;
    let t0 = Instant::now();
    let usable_in = supervisor.usable_input_tokens();
    let session = supervisor.active_mut();
    let wi = session.config().work_item_id;
    let (scope, workflow) = {
        let mut st = channel
            .v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut sess = st.sessions.get_mut(&wi);
        let sc = sess
            .as_deref_mut()
            .and_then(|s| s.pending_park_scopes.remove(&turn_id.0))
            .unwrap_or(ApprovalScope::Once);
        let wf = sess
            .and_then(|s| s.parked_workflow)
            .unwrap_or(active_workflow);
        (sc, wf)
    };
    let (mut aborted, mut tool_seq, mut stage_idx) = (false, 0u64, 0usize);
    let now_ms = v1_now_ms(session.config());
    let stage_count = workflow_stage_labels(workflow).len();
    let delta_ctx = DeltaStageCtx {
        wi,
        turn_id,
        workflow,
        stage_count,
        build_wf: build_workflow_progress,
        classify_stage: classify_tool_workflow_stage,
    };
    let outcome = session.resume_parked_turn_and_continue(
        V1ParkResolutionRequest {
            approved,
            approved_digest,
            scope,
            now_ms,
            extra_tools: None,
        },
        router,
        spent_nusd,
        telemetry,
        Some(&mut |ev| {
            let res = handle_attempt_event(channel, &delta_ctx, ev, &mut tool_seq, &mut stage_idx);
            if res.is_err() {
                aborted = true;
            }
            res
        }),
        sandbox,
    );
    if !outcome.final_visible.is_empty() && !approved {
        channel.push_event(SurfaceEvent::TextDelta {
            turn_id,
            delta: outcome.final_visible.clone(),
        });
        emit_v1_event(
            channel.v1_state(),
            wi,
            EventPayload::TextDelta {
                turn_id: turn_id.0,
                delta: outcome.final_visible.clone(),
            },
        );
    }
    if let Some(ref err) = outcome.error
        && !aborted
    {
        emit_v1_turn_error(channel, wi, turn_id, err);
    }
    super::super::surface_driver::emit_turn_telemetry_and_evidence_bridge(
        channel,
        turn_id,
        &outcome,
        usable_in,
        t0.elapsed(),
    );
    emit_v1_telemetry_and_evidence(
        channel.v1_state(),
        wi,
        turn_id.0,
        &outcome,
        usable_in,
        t0.elapsed(),
        session.config().pricing.is_known,
    );
    if session.parked_checkpoint().is_some() {
        let ledger = &session.core_state().ledger;
        channel.sync_turn_state(TurnStatus::Parked, Some(turn_id), ledger);
        record_v1_parked_workflow(channel.v1_state(), wi, workflow);
        emit_v1_parked(
            channel.v1_state(),
            session,
            ("Confirm", "execution"),
            "Confirm pending action?",
        );
        channel.push_event(SurfaceEvent::TurnParked {
            turn_id,
            reason_summary: session
                .parked_checkpoint()
                .and_then(|cp| cp.pending_tool.as_ref())
                .map_or_else(
                    || String::from("Confirm pending action?"),
                    |t| format!("Confirm `{}` execution?", t.tool_name),
                ),
            prompt_digest: session.parked_confirm_digest(),
            approval: session.build_parked_approval_payload(),
        });
        return None;
    }
    if workflow != WorkflowKind::Generalist && !aborted && approved && outcome.error.is_none() {
        let wf_ev = build_workflow_progress(turn_id, workflow, stage_count, true);
        emit_v1_workflow_progress(channel.v1_state(), wi, &wf_ev);
        channel.push_event(wf_ev);
    }
    let stop_reason = if !approved {
        TurnStopReason::ParkRejected
    } else {
        stop_reason_from_outcome(channel, aborted, &outcome)
    };
    let final_status = match stop_reason {
        TurnStopReason::Completed | TurnStopReason::ParkRejected => TurnStatus::Sealed,
        _ => TurnStatus::Interrupted,
    };
    if (outcome.error.is_some() || aborted || final_status == TurnStatus::Interrupted)
        && session.core_state().turn_status == TurnStatus::Active
    {
        session.abort_active_or_parked_turn();
    }
    let ledger = &session.core_state().ledger;
    channel.sync_turn_state(final_status, None, ledger);
    emit_v1_turn_terminal(channel.v1_state(), wi, turn_id.0, stop_reason, ledger);
    channel.push_event(SurfaceEvent::TurnFinished {
        turn_id,
        status: final_status,
    });
    if !aborted
        && !channel.is_shutdown()
        && let Some(steer_sub) = channel.pop_steer()
        && let SubmissionKind::Steer { text } = steer_sub.kind
    {
        drain_pending_steer_into_v1(channel, wi);
        return Some((text, workflow));
    }
    None
}
