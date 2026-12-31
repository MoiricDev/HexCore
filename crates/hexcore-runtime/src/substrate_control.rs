#![forbid(unsafe_code)]

//! Control-plane dispatch, prompt loop, and `ResolvePark` handling for [`crate::substrate_pool::SubstrateBackendPool`].

use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::ledger::{TurnId, TurnStatus};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::{ControlCommand, SubmissionKind, SurfaceEvent, WorkflowKind};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_protocol::{EventPayload, TurnStopReason};

use crate::profile_gate::Gate0Input;
use crate::protocol_uds::helpers::DeltaStageCtx;
use crate::protocol_uds::{driver_bridge, emit, reconcile};
use crate::session::PersistentSession;
pub(crate) use crate::substrate_park::handle_substrate_resolve_park;
use crate::substrate_pool::SubstrateBackendPool;
use crate::surface_driver::{
    SessionSupervisor, SurfaceChannel, build_workflow_progress, classify_tool_workflow_stage,
    emit_parked_turn, emit_turn_telemetry_and_evidence_bridge, workflow_stage_labels,
};

pub(crate) struct SubstrateTurnDeps<'a, S: OsSandboxPort> {
    pub channel: &'a SurfaceChannel,
    pub usable_input_tokens: u64,
    pub spent_nusd: &'a AtomicU64,
    pub telemetry: &'a dyn TelemetryPort,
    pub sandbox: &'a mut S,
}

fn control_event(
    supervisor: &SessionSupervisor,
    command: ControlCommand,
    ok: bool,
    summary: String,
    zone2_pct: Option<u8>,
    reasoning_effort: Option<String>,
) -> SurfaceEvent {
    SurfaceEvent::ControlApplied {
        command,
        ok,
        active_session: supervisor.active_name.clone(),
        sessions: supervisor.session_names(),
        session_cards: supervisor.session_card_counts(),
        summary,
        zone2_pct,
        reasoning_effort,
    }
}

pub(crate) fn sync_pool_with_active_session(
    supervisor: &mut SessionSupervisor,
    pool: &mut SubstrateBackendPool,
) {
    let pool_models = pool.eligible_models_for_uds();
    let pool_ref = (!pool_models.is_empty()).then_some(pool_models.as_slice());
    let current = supervisor.active().config().model_label.clone();
    let effective = match supervisor.model_health.validate_model_for_cfg(
        &current,
        &supervisor.base_cfg,
        pool_ref,
    ) {
        Ok(valid) => valid,
        Err(_) => pool
            .active_model_id()
            .map_or_else(|| supervisor.base_cfg.model_label.clone(), str::to_owned),
    };
    if let Ok(resolved) = pool.pin_endpoint(Some(&effective)) {
        supervisor.active_mut().apply_switched_model(&resolved);
    } else {
        supervisor.active_mut().apply_switched_model(&effective);
    }
}

pub(crate) fn apply_substrate_control(
    supervisor: &mut SessionSupervisor,
    cmd: ControlCommand,
    pool: &mut SubstrateBackendPool,
    spent_nusd: &AtomicU64,
) -> SurfaceEvent {
    match cmd {
        ControlCommand::SwitchModel { ref model_id } => {
            let pool_models = pool.eligible_models_for_uds();
            let pool_ref = (!pool_models.is_empty()).then_some(pool_models.as_slice());
            let res = supervisor
                .model_health
                .validate_model_for_cfg(model_id, &supervisor.base_cfg, pool_ref)
                .and_then(|validated| pool.pin_endpoint(Some(&validated)));
            let (ok, summary) = match res {
                Ok(backing) => {
                    supervisor.base_cfg.model_label = backing.clone();
                    supervisor.base_cfg.usable_input_tokens =
                        crate::catalog::default_usable_input_tokens(&backing);
                    supervisor.base_cfg.pricing =
                        crate::catalog::default_pricing_for_model_and_tier(
                            &backing,
                            supervisor.base_cfg.service_tier,
                        );
                    supervisor.base_cfg.dialect = crate::catalog::resolve_model_dialect(
                        &supervisor.base_cfg.provider_label,
                        &backing,
                    );
                    supervisor.active_mut().apply_switched_model(&backing);
                    (true, format!("Switched active model to `{backing}`"))
                }
                Err(reason) => (false, reason),
            };
            control_event(supervisor, cmd, ok, summary, None, None)
        }
        ControlCommand::CompactZone2 { target_pct } => {
            let (ok, zone2_pct, summary) =
                match pool.compact_zone2(supervisor.active_mut(), target_pct, spent_nusd) {
                    Ok((before, after)) => (
                        true,
                        Some(after),
                        format!("Compacted Zone 2 ({before}% -> {after}%)"),
                    ),
                    Err(err) => (false, None, format!("Compaction skipped: {err}")),
                };
            control_event(supervisor, cmd, ok, summary, zone2_pct, None)
        }
        ControlCommand::SetReasoning { ref effort } => {
            let (ok, reasoning_effort, summary) = match ReasoningEffort::parse(effort) {
                Ok(parsed) => match pool.set_reasoning_effort(parsed) {
                    Ok(()) => {
                        supervisor.base_cfg.reasoning_effort = parsed;
                        supervisor.active_mut().set_reasoning_effort(parsed);
                        let badge = parsed.badge_label();
                        (
                            true,
                            Some(badge.clone()),
                            format!(
                                "Reasoning strength set to `{}` ({badge})",
                                parsed.as_config_string()
                            ),
                        )
                    }
                    Err(err) => (false, None, format!("Reasoning strength rejected: {err}")),
                },
                Err(err) => (false, None, err),
            };
            control_event(supervisor, cmd, ok, summary, None, reasoning_effort)
        }
        other => match pool.primary_router() {
            Ok(mut router) => supervisor.apply_control_with_budget(other, &mut router, spent_nusd),
            Err(err) => control_event(supervisor, other, false, err, None, None),
        },
    }
}

pub(crate) fn execute_substrate_prompt_loop<S: OsSandboxPort>(
    deps: &mut SubstrateTurnDeps<'_, S>,
    session: &mut PersistentSession,
    pool: &mut SubstrateBackendPool,
    turn_counter: &mut u64,
    initial_prompt: String,
    workflow: WorkflowKind,
) -> Option<TurnId> {
    let mut current_prompt = initial_prompt;
    let mut aborted_turn: Option<TurnId> = None;
    let wi = session.config().work_item_id;
    let channel = deps.channel;
    loop {
        let turn_id = TurnId(session.human_turn_count() + 1);
        *turn_counter = turn_id.0;
        if channel.take_abort() {
            aborted_turn = Some(turn_id);
        }
        channel.sync_turn_state(
            TurnStatus::Active,
            Some(turn_id),
            &session.core_state().ledger,
        );
        channel.push_event(SurfaceEvent::TurnStarted { turn_id });
        emit::emit_v1_event(
            channel.v1_state(),
            wi,
            EventPayload::TurnStarted { turn_id: turn_id.0 },
        );

        let t0 = Instant::now();
        let (mut aborted, mut tool_seq, mut active_stage_idx) = (false, 0u64, 0usize);
        let stage_count = workflow_stage_labels(workflow).len();
        let delta_ctx = DeltaStageCtx {
            wi,
            turn_id,
            workflow,
            stage_count,
            build_wf: build_workflow_progress,
            classify_stage: classify_tool_workflow_stage,
        };
        let (outcome, receipt) = pool.run_user_turn_with_attempt(
            session,
            Gate0Input::from_query(&current_prompt),
            deps.spent_nusd,
            deps.telemetry,
            Some(&mut |ev| {
                let res = reconcile::handle_attempt_event(
                    channel,
                    &delta_ctx,
                    ev,
                    &mut tool_seq,
                    &mut active_stage_idx,
                );
                if res.is_err() {
                    aborted = true;
                }
                res
            }),
            deps.sandbox,
        );

        emit_turn_telemetry_and_evidence_bridge(
            channel,
            turn_id,
            &outcome,
            deps.usable_input_tokens,
            t0.elapsed(),
        );
        crate::perf_telemetry::emit_v1_completed_turn_telemetry(
            channel.v1_state(),
            wi,
            turn_id.0,
            session.config(),
            &receipt,
            &outcome,
            (deps.usable_input_tokens, t0.elapsed()),
        );
        let engram_hit_bps = outcome
            .tokens
            .cached_read
            .saturating_mul(10_000)
            .checked_div(outcome.tokens.billed_input)
            .map_or(0u16, |bps| bps.min(10_000) as u16);
        emit::emit_v1_event(
            channel.v1_state(),
            wi,
            EventPayload::LatentMemory {
                gdn_state_bytes: 0,
                hola_active_slots: u32::try_from(pool.endpoint_count()).unwrap_or(1),
                hlpt_shared_kv_bytes: receipt.cached_tokens.saturating_mul(128),
                loop_dedup_pruned_tokens: u64::from(receipt.stage_timings_us.neural_tokens_saved),
                engram_hit_bps,
                conformal_wealth_q16: pool.gate0_guard.wealth_q16(),
                ville_alarm: pool.gate0_guard.is_escalated(),
                loop_kl_shift_q16: Some(pool.gate0_guard.last_filtered_shift_q16()),
                council_jsd_q16: pool.gate0_guard.last_council_jsd_q16(),
            },
        );

        if session.parked_checkpoint().is_some() || outcome.status == "parked" {
            crate::lane_economics::record_parked_turn_context(wi, &receipt);
            let prompt = "Approval required for tool execution";
            emit::record_v1_parked_workflow(channel.v1_state(), wi, workflow);
            emit_parked_turn(channel, session, turn_id, ("Apply", "action"), prompt);
            emit::emit_v1_parked(channel.v1_state(), session, ("Apply", "action"), prompt);
            break;
        }
        if let Some(ref err) = outcome.error
            && !aborted
        {
            reconcile::append_tui_diagnostic_log(turn_id, err);
            emit::emit_v1_turn_error(channel, wi, turn_id, err);
        }
        let stop_reason = driver_bridge::stop_reason_from_outcome(channel, aborted, &outcome);
        let final_status = match stop_reason {
            TurnStopReason::Completed | TurnStopReason::ParkRejected => TurnStatus::Sealed,
            _ => TurnStatus::Interrupted,
        };
        if aborted {
            aborted_turn = Some(turn_id);
        }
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
            && let SubmissionKind::Steer { text: steer_text } = steer_sub.kind
        {
            driver_bridge::drain_pending_steer_into_v1(channel, wi);
            current_prompt = steer_text;
            continue;
        }
        break;
    }
    aborted_turn
}
