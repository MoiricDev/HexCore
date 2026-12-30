#![forbid(unsafe_code)]

//! Resident UDS surface loop backed by a persona-free [`crate::substrate_pool::SubstrateBackendPool`].

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use hexcore_kernel::ledger::{TurnId, TurnStatus};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::{ControlCommand, SubmissionKind, SurfaceEvent, WorkflowKind};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_sandbox::LinuxOsSandbox;

use crate::protocol_uds::helpers::ParkAction;
use crate::protocol_uds::{driver_bridge, emit, reconcile};
use crate::session::SessionConfig;
use crate::substrate_control::{
    SubstrateTurnDeps, apply_substrate_control, execute_substrate_prompt_loop,
    handle_substrate_resolve_park, sync_pool_with_active_session,
};
use crate::substrate_pool::SubstrateBackendPool;
use crate::surface_driver::{InteractiveSurfaceDriver, SessionSupervisor, SurfaceChannel};

impl InteractiveSurfaceDriver {
    /// Runs the blocking interactive UDS loop backed by a [`SubstrateBackendPool`].
    pub fn run_substrate_loop(
        channel: &SurfaceChannel,
        pool: &mut SubstrateBackendPool,
        base_cfg: &SessionConfig,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
    ) {
        let mut sandbox = LinuxOsSandbox::default();
        run_substrate_pool_loop_with_sandbox(
            channel,
            pool,
            base_cfg,
            spent_nusd,
            telemetry,
            &mut sandbox,
        );
    }
}

/// Runs the blocking interactive UDS loop backed by a [`SubstrateBackendPool`].
pub fn run_substrate_pool_loop(
    channel: &SurfaceChannel,
    pool: &mut SubstrateBackendPool,
    base_cfg: &SessionConfig,
    spent_nusd: &AtomicU64,
    telemetry: &dyn TelemetryPort,
) {
    InteractiveSurfaceDriver::run_substrate_loop(channel, pool, base_cfg, spent_nusd, telemetry);
}

/// Runs the blocking interactive UDS loop backed by [`SubstrateBackendPool`] with an explicit sandbox.
pub fn run_substrate_pool_loop_with_sandbox<S: OsSandboxPort>(
    channel: &SurfaceChannel,
    pool: &mut SubstrateBackendPool,
    base_cfg: &SessionConfig,
    spent_nusd: &AtomicU64,
    telemetry: &dyn TelemetryPort,
    sandbox: &mut S,
) {
    let mut supervisor = {
        let router = match pool.primary_router() {
            Ok(r) => r,
            Err(err) => {
                reconcile::append_tui_diagnostic_log(
                    TurnId(0),
                    &format!("failed to resolve primary substrate endpoint: {err}"),
                );
                channel.push_event(SurfaceEvent::TextDelta {
                    turn_id: TurnId(0),
                    delta: format!("[error] failed to resolve substrate endpoint: {err}"),
                });
                return;
            }
        };
        match SessionSupervisor::open(base_cfg.clone(), &router) {
            Ok(s) => s,
            Err(err) => {
                reconcile::append_tui_diagnostic_log(
                    TurnId(0),
                    &format!("failed to open SessionSupervisor: {err}"),
                );
                channel.push_event(SurfaceEvent::TextDelta {
                    turn_id: TurnId(0),
                    delta: format!("[error] failed to open persistent session: {err}"),
                });
                return;
            }
        }
    };
    supervisor.attach_model_health(Arc::clone(&channel.v1_state().model_health));
    crate::protocol_uds::route_evidence::set_v1_pool_models(
        channel.v1_state(),
        pool.eligible_models_for_uds(),
    );
    sync_pool_with_active_session(&mut supervisor, pool);

    if base_cfg.reasoning_effort != ReasoningEffort::Auto
        && let Err(err) = pool.set_reasoning_effort(base_cfg.reasoning_effort)
    {
        eprintln!("initial substrate reasoning effort skipped: {err}");
    }

    let startup_status = supervisor.active().core_state().turn_status;
    let startup_active_turn = supervisor.active().core_state().active_turn;
    let mut turn_counter: u64 = startup_active_turn.map_or_else(
        || u64::from(supervisor.active().core_state().current_turn_seq),
        |t| t.0,
    );
    channel.sync_turn_state(
        startup_status,
        startup_active_turn,
        &supervisor.active().core_state().ledger,
    );
    emit::sync_supervisor_on_startup(channel.v1_state(), &supervisor, base_cfg);
    driver_bridge::emit_recovered_park_if_any(channel, supervisor.active(), &mut turn_counter);

    let mut last_aborted_turn: Option<TurnId> = None;
    let mut active_workflow = WorkflowKind::Generalist;

    while !channel.is_shutdown() {
        driver_bridge::handle_idle_v1_ticks(channel, &mut supervisor);
        let allow_followup = supervisor.active().parked_checkpoint().is_none();
        let Some(sub) = reconcile::poll_next_submission_gated(
            channel,
            Duration::from_millis(20),
            allow_followup,
        ) else {
            continue;
        };
        driver_bridge::handle_idle_v1_ticks(channel, &mut supervisor);
        let req_id = sub.request_id.0;

        match sub.kind {
            SubmissionKind::NewTurn { text, workflow } => {
                active_workflow = match workflow {
                    Some(wf) => wf,
                    None => WorkflowKind::Generalist,
                };
                let usable_in = supervisor.usable_input_tokens();
                let mut deps = SubstrateTurnDeps {
                    channel,
                    usable_input_tokens: usable_in,
                    spent_nusd,
                    telemetry,
                    sandbox,
                };
                last_aborted_turn = execute_substrate_prompt_loop(
                    &mut deps,
                    supervisor.active_mut(),
                    pool,
                    &mut turn_counter,
                    text,
                    active_workflow,
                )
                .or(last_aborted_turn);
            }
            SubmissionKind::FollowUp { text } => {
                let usable_in = supervisor.usable_input_tokens();
                let mut deps = SubstrateTurnDeps {
                    channel,
                    usable_input_tokens: usable_in,
                    spent_nusd,
                    telemetry,
                    sandbox,
                };
                last_aborted_turn = execute_substrate_prompt_loop(
                    &mut deps,
                    supervisor.active_mut(),
                    pool,
                    &mut turn_counter,
                    text,
                    active_workflow,
                )
                .or(last_aborted_turn);
            }
            SubmissionKind::AbortTurn { turn_id } => {
                if last_aborted_turn == Some(turn_id)
                    && supervisor.active().core_state().turn_status != TurnStatus::Parked
                {
                    continue;
                }
                supervisor.active_mut().abort_active_or_parked_turn();
                last_aborted_turn = Some(turn_id);
                let wi = supervisor.active().config().work_item_id;
                let ledger = &supervisor.active().core_state().ledger;
                channel.sync_turn_state(TurnStatus::Interrupted, None, ledger);
                driver_bridge::clear_park_in_v1_on_abort(channel, wi, turn_id, ledger);
                channel.push_event(SurfaceEvent::TurnFinished {
                    turn_id,
                    status: TurnStatus::Interrupted,
                });
            }
            SubmissionKind::ResolvePark {
                turn_id,
                approved,
                approved_digest,
                note,
            } => {
                let usable_in = supervisor.usable_input_tokens();
                let mut deps = SubstrateTurnDeps {
                    channel,
                    usable_input_tokens: usable_in,
                    spent_nusd,
                    telemetry,
                    sandbox,
                };
                let next_steer = handle_substrate_resolve_park(
                    &mut deps,
                    &mut supervisor,
                    pool,
                    ParkAction {
                        turn_id,
                        approved,
                        approved_digest,
                        active_workflow,
                    },
                    note,
                );
                if let Some((steer_text, wf)) = next_steer {
                    active_workflow = wf;
                    last_aborted_turn = execute_substrate_prompt_loop(
                        &mut deps,
                        supervisor.active_mut(),
                        pool,
                        &mut turn_counter,
                        steer_text,
                        wf,
                    )
                    .or(last_aborted_turn);
                }
            }
            SubmissionKind::ForkSession { from_event } => {
                let cmd = ControlCommand::SessionFork {
                    name: format!("fork-{}", supervisor.session_names().len() + 1),
                    from_event: Some(from_event),
                };
                let event = apply_substrate_control(&mut supervisor, cmd, pool, spent_nusd);
                finish_control_event(
                    channel,
                    &supervisor,
                    event,
                    false,
                    &mut turn_counter,
                    req_id,
                );
            }
            SubmissionKind::Control(cmd) => {
                let is_switch = matches!(
                    cmd,
                    ControlCommand::SessionSwitch { .. } | ControlCommand::SessionNew { .. }
                );
                let event = apply_substrate_control(&mut supervisor, cmd, pool, spent_nusd);
                if is_switch {
                    sync_pool_with_active_session(&mut supervisor, pool);
                }
                finish_control_event(
                    channel,
                    &supervisor,
                    event,
                    is_switch,
                    &mut turn_counter,
                    req_id,
                );
            }
            SubmissionKind::Steer { .. } => {}
        }
    }
}

fn finish_control_event(
    channel: &SurfaceChannel,
    supervisor: &SessionSupervisor,
    event: SurfaceEvent,
    is_switch: bool,
    turn_counter: &mut u64,
    req_id: u128,
) {
    let applied_ok = matches!(event, SurfaceEvent::ControlApplied { ok: true, .. });
    let st = supervisor.active().core_state();
    *turn_counter = (*turn_counter).max(u64::from(st.current_turn_seq));
    channel.sync_turn_state(st.turn_status, st.active_turn, &st.ledger);
    emit::emit_v1_control_applied(channel.v1_state(), supervisor, &event);
    channel.push_event(event);
    if is_switch && applied_ok {
        driver_bridge::emit_recovered_park_if_any(channel, supervisor.active(), turn_counter);
    }
    driver_bridge::notify_sync_waiter(channel, req_id);
}
