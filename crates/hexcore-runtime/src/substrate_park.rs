#![forbid(unsafe_code)]

//! Parked-turn resumption (`ParkNoteDeliberative`, `resume_parked_turn`, and `ResolvePark` UDS bridge)
//! for [`crate::substrate_pool::SubstrateBackendPool`].

use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::ledger::TurnStatus;
use hexcore_kernel::substrate::SUBSTRATE_CAP_DELIBERATIVE;
use hexcore_kernel::telemetry::HexCoreStageTimingsUs;
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::{
    BoxedModelDeltaStream, DeliberativeStreamPort, DynDeliberativePort, ModelDescriptor,
    ModelPortError, ProjectedMessage, SamplingPolicy, StochasticModelPort, StratifiedPrompt,
    ToolGrammarMode,
};
use hexcore_ports::surface::{SubmissionKind, SurfaceEvent, WorkflowKind};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_protocol::{ApprovalScope, EventPayload, TurnStopReason};

use crate::lane_economics::{LaneEconomics, kv_hit_pct_of};
use crate::protocol_uds::helpers::{DeltaStageCtx, ParkAction};
use crate::protocol_uds::{driver_bridge, emit, reconcile};
use crate::session::attempt::{AttemptCallback, AttemptStreamEvent};
use crate::session::park_resume::V1ParkResolutionRequest;
use crate::session::wal_sync::v1_now_ms;
use crate::session::{ModelRouter, PersistentSession, SessionOutcome, failed_outcome};
use crate::substrate_control::SubstrateTurnDeps;
use crate::substrate_pool::{SubstrateBackendPool, SubstrateRouteReceipt};
use crate::surface_driver::{
    SessionSupervisor, build_workflow_progress, classify_tool_workflow_stage,
    emit_turn_telemetry_and_evidence_bridge, workflow_stage_labels,
};

pub(crate) struct ParkNoteDeliberative<'a> {
    inner: &'a mut dyn DynDeliberativePort,
    note: Option<String>,
}

impl<'a> ParkNoteDeliberative<'a> {
    pub(crate) fn new(inner: &'a mut dyn DynDeliberativePort, note: Option<String>) -> Self {
        Self { inner, note }
    }
}

impl StochasticModelPort for ParkNoteDeliberative<'_> {
    fn descriptor(&self) -> &ModelDescriptor {
        self.inner.descriptor()
    }
    fn model_fingerprint(&self) -> &str {
        self.inner.model_fingerprint()
    }
}

impl DeliberativeStreamPort for ParkNoteDeliberative<'_> {
    type Err = ModelPortError;
    type Stream = BoxedModelDeltaStream;

    fn stream_turn(
        &mut self,
        prompt: &StratifiedPrompt,
        tool_grammar: ToolGrammarMode<'_>,
        sampling: SamplingPolicy,
    ) -> Result<Self::Stream, Self::Err> {
        let Some(note) = self.note.take() else {
            return self.inner.stream_turn_dyn(prompt, tool_grammar, sampling);
        };
        let mut patched = prompt.clone();
        let formatted = format!("[Operator Park Note]\n{note}");
        if !patched.zone3_volatile_tail.is_empty() {
            patched.zone3_volatile_tail.push(b'\n');
        }
        patched
            .zone3_volatile_tail
            .extend_from_slice(formatted.as_bytes());
        if let Some(ref mut view) = patched.structured {
            if patched.dialect.is_mid_turn_user_injection_safe() || view.tools.is_empty() {
                view.messages.push(ProjectedMessage::User(formatted));
            } else if let Some(ProjectedMessage::Tool { content, .. }) = view.messages.last_mut() {
                if !content.is_empty() {
                    content.push('\n');
                }
                content.push_str(&formatted);
            } else {
                view.messages.push(ProjectedMessage::User(formatted));
            }
        }
        self.inner.stream_turn_dyn(&patched, tool_grammar, sampling)
    }
}

impl SubstrateBackendPool {
    pub(crate) fn resume_parked_turn<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        res_req: (V1ParkResolutionRequest<'_>, Option<&str>),
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        mut on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> (SessionOutcome, SubstrateRouteReceipt) {
        let (req, note) = res_req;
        let t0 = Instant::now();
        let cleaned_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Some(delib_idx) = self.select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE) else {
            let out = failed_outcome(
                self.custody_mode.as_str(),
                "exact",
                "strict",
                String::from("no eligible deliberative endpoint for park resume"),
                0,
            );
            return (
                out,
                SubstrateRouteReceipt {
                    custody_mode: self.custody_mode,
                    selected_endpoint_id: String::from("none"),
                    selected_model: String::from("none"),
                    decision_endpoint_id: None,
                    gate0_decision: crate::profile_gate::Gate0Decision::FastPathDirect,
                    kv_hit_pct: 0,
                    cached_tokens: 0,
                    verification_disagreement: false,
                    stage_timings_us: HexCoreStageTimingsUs::default(),
                    endpoint_economics: Vec::new(),
                },
            );
        };
        let selected_ep_id = self.endpoints[delib_idx].endpoint_id.clone();
        let selected_model = self.endpoints[delib_idx].model_id.clone();
        let has_cb = on_attempt.is_some();
        let mut fwd =
            |ev: AttemptStreamEvent<'_>| on_attempt.as_deref_mut().map_or(Ok(()), |cb| cb(ev));
        let cb_opt = has_cb.then_some(&mut fwd as AttemptCallback<'_>);
        let outcome = {
            let mut note_adapter = ParkNoteDeliberative::new(
                self.endpoints[delib_idx].backend.as_deliberative_mut(),
                cleaned_note,
            );
            let mut router = ModelRouter::new(&mut note_adapter);
            session.resume_parked_turn_and_continue(
                req,
                &mut router,
                spent_nusd,
                telemetry,
                cb_opt,
                sandbox,
            )
        };
        let wall_ms = t0.elapsed().as_millis().max(1) as u64;
        let receipt = SubstrateRouteReceipt {
            custody_mode: self.custody_mode,
            selected_endpoint_id: selected_ep_id.clone(),
            selected_model: selected_model.clone(),
            decision_endpoint_id: None,
            gate0_decision: crate::profile_gate::Gate0Decision::FastPathDirect,
            kv_hit_pct: kv_hit_pct_of(outcome.tokens),
            cached_tokens: outcome.tokens.cached_read,
            verification_disagreement: false,
            stage_timings_us: HexCoreStageTimingsUs::default(),
            endpoint_economics: vec![LaneEconomics::from_usage(
                selected_ep_id,
                selected_model,
                outcome.tokens,
                outcome.cost_nusd,
                wall_ms,
            )],
        };
        (outcome, receipt)
    }
}

pub(crate) fn handle_substrate_resolve_park<S: OsSandboxPort>(
    deps: &mut SubstrateTurnDeps<'_, S>,
    supervisor: &mut SessionSupervisor,
    pool: &mut SubstrateBackendPool,
    action: ParkAction,
    note: Option<String>,
) -> Option<(String, WorkflowKind)> {
    let ParkAction {
        turn_id,
        approved,
        approved_digest,
        active_workflow,
    } = action;
    let (t0, channel, usable_in) = (Instant::now(), deps.channel, deps.usable_input_tokens);
    let session = supervisor.active_mut();
    let wi = session.config().work_item_id;
    let (scope, workflow) = {
        let mut st = match channel.v1_state().inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let mut sess = st.sessions.get_mut(&wi);
        let sc = match sess
            .as_deref_mut()
            .and_then(|s| s.pending_park_scopes.remove(&turn_id.0))
        {
            Some(s) => s,
            None => ApprovalScope::Once,
        };
        let wf = match sess.and_then(|s| s.parked_workflow) {
            Some(w) => w,
            None => active_workflow,
        };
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
    let req = V1ParkResolutionRequest {
        approved,
        approved_digest,
        scope,
        now_ms,
        extra_tools: None,
    };
    let (outcome, receipt) = pool.resume_parked_turn(
        session,
        (req, note.as_deref()),
        deps.spent_nusd,
        deps.telemetry,
        Some(&mut |ev| {
            let res = reconcile::handle_attempt_event(
                channel,
                &delta_ctx,
                ev,
                &mut tool_seq,
                &mut stage_idx,
            );
            if res.is_err() {
                aborted = true;
            }
            res
        }),
        deps.sandbox,
    );
    let _cleared_park = crate::lane_economics::take_parked_turn_context(wi);
    if !outcome.final_visible.is_empty() && !approved {
        channel.push_event(SurfaceEvent::TextDelta {
            turn_id,
            delta: outcome.final_visible.clone(),
        });
        emit::emit_v1_event(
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
        emit::emit_v1_turn_error(channel, wi, turn_id, err);
    }
    emit_turn_telemetry_and_evidence_bridge(channel, turn_id, &outcome, usable_in, t0.elapsed());
    crate::perf_telemetry::emit_v1_completed_turn_telemetry(
        channel.v1_state(),
        wi,
        turn_id.0,
        session.config(),
        &receipt,
        &outcome,
        (usable_in, t0.elapsed()),
    );
    if session.parked_checkpoint().is_some() {
        crate::lane_economics::record_parked_turn_context(wi, &receipt);
        let ledger = &session.core_state().ledger;
        channel.sync_turn_state(TurnStatus::Parked, Some(turn_id), ledger);
        emit::record_v1_parked_workflow(channel.v1_state(), wi, workflow);
        emit::emit_v1_parked(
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
        emit::emit_v1_workflow_progress(channel.v1_state(), wi, &wf_ev);
        channel.push_event(wf_ev);
    }
    let stop_reason = if !approved {
        TurnStopReason::ParkRejected
    } else {
        driver_bridge::stop_reason_from_outcome(channel, aborted, &outcome)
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
    emit::emit_v1_turn_terminal(channel.v1_state(), wi, turn_id.0, stop_reason, ledger);
    channel.push_event(SurfaceEvent::TurnFinished {
        turn_id,
        status: final_status,
    });
    if !aborted
        && !channel.is_shutdown()
        && let Some(steer_sub) = channel.pop_steer()
        && let SubmissionKind::Steer { text } = steer_sub.kind
    {
        driver_bridge::drain_pending_steer_into_v1(channel, wi);
        return Some((text, workflow));
    }
    None
}
