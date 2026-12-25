//! Control-plane dispatch and session/pool synchronization for [`crate::profile_router::ProfilePoolRouter`].

use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::ledger::{TurnId, TurnStatus};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::{ControlCommand, SubmissionKind, SurfaceEvent, WorkflowKind};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_protocol::TurnStopReason;

use crate::profile_router::ProfilePoolRouter;
use crate::protocol_uds::helpers::DeltaStageCtx;
use crate::protocol_uds::{driver_bridge, emit, reconcile, telemetry as uds_tel};
use crate::session::PersistentSession;
use crate::surface_driver::{
    SessionSupervisor, SurfaceChannel, build_workflow_progress, classify_tool_workflow_stage,
    emit_parked_turn, emit_turn_telemetry_and_evidence_bridge, workflow_stage_labels,
};
use crate::visual_tool::emit_v1_post_turn_cards;

pub(crate) struct PoolTurnDeps<'a, S: OsSandboxPort> {
    pub channel: &'a SurfaceChannel,
    pub usable_input_tokens: u64,
    pub spent_nusd: &'a AtomicU64,
    pub telemetry: &'a dyn TelemetryPort,
    pub sandbox: &'a mut S,
}

pub(crate) fn refresh_idle_pool_lanes(
    supervisor: &SessionSupervisor,
    pool: &mut ProfilePoolRouter,
) {
    if let Some((lanes, tiers)) = supervisor
        .model_health
        .resolve_lanes_with_tiers(&supervisor.base_cfg)
    {
        for w in &tiers.warnings {
            eprintln!("{}", w.warning);
        }
        pool.refresh_resolved_targets_with_tiers(&lanes, &tiers);
    }
}

pub(crate) fn sync_pool_with_active_session(
    supervisor: &mut SessionSupervisor,
    pool: &mut ProfilePoolRouter,
) {
    let caps = Some((pool.has_tandem(), pool.has_arbiter()));
    let active = supervisor
        .sessions
        .get_mut(&supervisor.active_name)
        .expect("active session exists");
    let migrated =
        SystemProfileId::normalize_requested_profile_or_legacy(&active.config().model_label);
    let (profile, backing) = match supervisor.model_health.validate_profile_for_cfg(
        migrated.as_str(),
        &supervisor.base_cfg,
        caps,
    ) {
        Ok(ok) => ok,
        Err(_) => (
            SystemProfileId::Runner,
            pool.resolved_models().runner.clone(),
        ),
    };
    if let Err(err) = pool.set_active_profile(profile) {
        eprintln!("pool sync fallback to runner: {err}");
    }
    active.apply_profile_selection(profile, &backing);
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

pub(crate) fn apply_pool_control(
    supervisor: &mut SessionSupervisor,
    cmd: ControlCommand,
    pool: &mut ProfilePoolRouter,
    spent_nusd: &AtomicU64,
) -> SurfaceEvent {
    match cmd {
        ControlCommand::SwitchModel { ref model_id } => {
            let caps = Some((pool.has_tandem(), pool.has_arbiter()));
            let res = supervisor
                .model_health
                .validate_profile_for_cfg(model_id, &supervisor.base_cfg, caps)
                .and_then(|(profile, backing)| {
                    pool.set_active_profile(profile)?;
                    Ok((profile, backing))
                });
            let (ok, summary) = match res {
                Ok((profile, backing)) => {
                    supervisor.base_cfg.model_label = String::from(profile.as_str());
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
                    supervisor
                        .active_mut()
                        .apply_profile_selection(profile, &backing);
                    (
                        true,
                        format!("Switched active profile to `{}`", profile.as_str()),
                    )
                }
                Err(reason) => (false, reason),
            };
            control_event(supervisor, cmd, ok, summary, None, None)
        }
        ControlCommand::CompactZone2 { target_pct } => {
            let (ok, zone2_pct, summary) =
                match pool.compact_zone2_routed(supervisor.active_mut(), target_pct, spent_nusd) {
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
        other => {
            let mut router = pool.runner_router();
            supervisor.apply_control_with_budget(other, &mut router, spent_nusd)
        }
    }
}

pub(crate) fn execute_pool_prompt_loop<S: OsSandboxPort>(
    deps: &mut PoolTurnDeps<'_, S>,
    session: &mut PersistentSession,
    pool: &mut ProfilePoolRouter,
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
            hexcore_protocol::EventPayload::TurnStarted { turn_id: turn_id.0 },
        );

        let t0 = Instant::now();
        let mut aborted = false;
        let mut tool_seq: u64 = 0;
        let mut active_stage_idx: usize = 0;
        let stage_count = workflow_stage_labels(workflow).len();
        let delta_ctx = DeltaStageCtx {
            wi,
            turn_id,
            workflow,
            stage_count,
            build_wf: build_workflow_progress,
            classify_stage: classify_tool_workflow_stage,
        };
        let (outcome, receipt) = pool.run_user_turn_routed(
            session,
            &current_prompt,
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
        uds_tel::emit_v1_telemetry_and_evidence(
            channel.v1_state(),
            wi,
            turn_id.0,
            &outcome,
            deps.usable_input_tokens,
            t0.elapsed(),
            session.config().pricing.is_known,
        );
        emit_v1_post_turn_cards(channel.v1_state(), wi, turn_id.0, &receipt, &outcome);

        if session.parked_checkpoint().is_some() || outcome.status == "parked" {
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
