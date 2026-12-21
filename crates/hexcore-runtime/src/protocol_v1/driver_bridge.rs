use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::ledger::{ToolCallId, TurnId, TurnStatus};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::ModelStreamDelta;
use hexcore_ports::surface::{SurfaceEvent, WorkflowKind};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_protocol::{ApprovalScope, EventPayload, TurnStopReason};

use crate::session::park_v1::V1ParkResolutionRequest;
use crate::session::wal_v1::v1_now_ms;
use crate::surface_driver::{SessionSupervisor, SurfaceChannel};
use crate::{ModelRouter, SessionOutcome};

use super::emit::{
    check_and_clear_expired_park, emit_v1_event, emit_v1_parked, emit_v1_turn_terminal,
    emit_v1_workflow_progress,
};
use super::helpers::{DeltaStageCtx, ParkAction};
use super::reconcile::handle_attempt_event;
use super::telemetry::emit_v1_telemetry_and_evidence;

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

pub fn handle_idle_v1_ticks(channel: &SurfaceChannel, supervisor: &mut SessionSupervisor) {
    let active_wi = supervisor.active().config().work_item_id;
    let take_abort = {
        let mut st = channel
            .v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.sessions
            .get_mut(&active_wi)
            .is_some_and(|s| std::mem::take(&mut s.pending_abort_for_expiry))
    };
    if take_abort {
        supervisor.active_mut().abort_active_or_parked_turn();
        channel.sync_turn_state(
            TurnStatus::Interrupted,
            None,
            &supervisor.active().core_state().ledger,
        );
    }
    if let Some((wi, tid)) =
        check_and_clear_expired_park(channel.v1_state(), supervisor.active().config())
    {
        supervisor.active_mut().abort_active_or_parked_turn();
        let ledger = &supervisor.active().core_state().ledger;
        channel.sync_turn_state(TurnStatus::Interrupted, None, ledger);
        emit_v1_turn_terminal(
            channel.v1_state(),
            wi,
            tid,
            TurnStopReason::ParkExpired,
            ledger,
        );
        channel.push_event(SurfaceEvent::TurnFinished {
            turn_id: TurnId(tid),
            status: TurnStatus::Interrupted,
        });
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
) {
    let ParkAction {
        turn_id,
        approved,
        approved_digest,
    } = action;
    let t0 = Instant::now();
    let usable_in = supervisor.usable_input_tokens();
    let session = supervisor.active_mut();
    let wi = session.config().work_item_id;
    let scope = {
        let mut st = channel
            .v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.sessions
            .get_mut(&wi)
            .and_then(|s| s.pending_park_scopes.remove(&turn_id.0))
            .unwrap_or(ApprovalScope::Once)
    };
    let mut aborted = false;
    let mut tool_seq = 0u64;
    let mut stage_idx = 0usize;
    let now_ms = v1_now_ms(session.config());
    let delta_ctx = DeltaStageCtx {
        wi,
        turn_id,
        workflow: WorkflowKind::Generalist,
        stage_count: 1,
        build_wf: |tid, _, _, _| SurfaceEvent::TurnStarted { turn_id: tid },
        classify_stage: |_, _, i| i,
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
    }
    if let Some(ref err) = outcome.error {
        channel.push_event(SurfaceEvent::TextDelta {
            turn_id,
            delta: format!("\n[error] {err}"),
        });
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
    } else {
        let stop_reason = if !approved {
            TurnStopReason::ParkRejected
        } else {
            stop_reason_from_outcome(channel, aborted, &outcome)
        };
        let final_status = match stop_reason {
            TurnStopReason::Completed | TurnStopReason::ParkRejected => TurnStatus::Sealed,
            _ => TurnStatus::Interrupted,
        };
        let ledger = &session.core_state().ledger;
        channel.sync_turn_state(final_status, None, ledger);
        emit_v1_turn_terminal(channel.v1_state(), wi, turn_id.0, stop_reason, ledger);
        channel.push_event(SurfaceEvent::TurnFinished {
            turn_id,
            status: final_status,
        });
    }
}

pub fn drain_pending_steer_into_v1(channel: &SurfaceChannel, wi: u128) {
    let mut st = channel
        .v1_state()
        .inner
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(sess) = st.sessions.get_mut(&wi) {
        sess.pending_soft_interrupts = sess.pending_soft_interrupts.saturating_sub(1);
    }
}

pub fn clear_park_in_v1_on_abort(
    channel: &SurfaceChannel,
    wi: u128,
    turn_id: TurnId,
    ledger: &hexcore_kernel::ledger::SessionLedger,
) {
    emit_v1_turn_terminal(
        channel.v1_state(),
        wi,
        turn_id.0,
        TurnStopReason::Aborted,
        ledger,
    );
}
