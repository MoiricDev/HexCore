use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use hexcore_ports::surface::{BoundedSurfaceQueue, Submission};
use hexcore_protocol::{EventPayload, InFlightTurn, TurnLifecycleStatus};

use super::driver_bridge::forward_model_delta;
use super::helpers::DeltaStageCtx;
use super::state::{V1ChannelState, V1SessionState};
use crate::session::PersistentSession;
use crate::session::attempt::AttemptStreamEvent;
use crate::surface_driver::SurfaceChannel;

pub fn write_active_session_atomic(wal_dir: &Path, slug: &str) {
    if fs::create_dir_all(wal_dir).is_err() {
        return;
    }
    let tmp = wal_dir.join("active_session.state.tmp");
    let dst = wal_dir.join("active_session.state");
    if let Ok(mut f) = fs::File::create(&tmp)
        && f.write_all(slug.as_bytes()).is_ok()
        && f.sync_all().is_ok()
        && let Err(err) = fs::rename(&tmp, &dst)
    {
        eprintln!("failed to persist active session state: {err}");
    }
}

pub fn reconcile_session_in_flight(entry: &mut V1SessionState, sess: &PersistentSession) {
    if matches!(
        entry.turn_status,
        TurnLifecycleStatus::Active | TurnLifecycleStatus::Parked
    ) {
        if entry.in_flight.is_none() {
            let core = sess.core_state();
            let turn_id = sess
                .parked_approval_details()
                .map(|d| d.turn_id.0)
                .or_else(|| core.active_turn.map(|t| t.0))
                .unwrap_or_else(|| u64::from(core.current_turn_seq).max(1));
            entry.in_flight = Some(InFlightTurn {
                turn_id,
                text: String::new(),
                reasoning: None,
            });
            entry.attempt_base_seq = entry.head_seq;
            entry.attempt_has_provisional = false;
        }
    } else {
        entry.in_flight = None;
        entry.delta_log.clear();
        entry.attempt_has_provisional = false;
    }
}

pub fn begin_v1_attempt(v1: &V1ChannelState, wi: u128, turn_id: u64) {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(sess) = st.sessions.get_mut(&wi)
        && sess
            .in_flight
            .as_ref()
            .is_some_and(|i| i.turn_id == turn_id)
    {
        sess.attempt_base_seq = sess.head_seq;
        sess.attempt_has_provisional = false;
    }
}

pub fn retract_v1_attempt(v1: &V1ChannelState, wi: u128, turn_id: u64) {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let now_ms = V1ChannelState::now_ms_from_state(&st);
    let mut emitted = false;
    if let Some(sess) = st.sessions.get_mut(&wi)
        && sess.attempt_has_provisional
        && sess
            .in_flight
            .as_ref()
            .is_some_and(|i| i.turn_id == turn_id)
    {
        let to_seq = sess.attempt_base_seq;
        sess.push_event(EventPayload::Retract { turn_id, to_seq });
        sess.touch_activity(now_ms);
        emitted = true;
    }
    if emitted {
        v1.cvar.notify_all();
    }
}

pub fn handle_attempt_event(
    channel: &SurfaceChannel,
    ctx: &DeltaStageCtx,
    ev: AttemptStreamEvent<'_>,
    tool_seq: &mut u64,
    active_stage_idx: &mut usize,
) -> Result<(), String> {
    match ev {
        AttemptStreamEvent::BeginAttempt => {
            if channel.take_abort() || channel.is_shutdown() {
                return Err(String::from("aborted by user"));
            }
            begin_v1_attempt(channel.v1_state(), ctx.wi, ctx.turn_id.0);
            Ok(())
        }
        AttemptStreamEvent::Delta(delta) => {
            forward_model_delta(channel, ctx, delta, tool_seq, active_stage_idx)
        }
        AttemptStreamEvent::RetractAttempt => {
            retract_v1_attempt(channel.v1_state(), ctx.wi, ctx.turn_id.0);
            Ok(())
        }
    }
}

pub fn handle_idle_v1_ticks(
    channel: &SurfaceChannel,
    supervisor: &mut crate::surface_driver::SessionSupervisor,
) {
    use hexcore_kernel::ledger::{TurnId, TurnStatus};
    use hexcore_ports::surface::SurfaceEvent;
    use hexcore_protocol::TurnStopReason;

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
        super::emit::check_and_clear_expired_park(channel.v1_state(), supervisor.active().config())
    {
        supervisor.active_mut().abort_active_or_parked_turn();
        let ledger = &supervisor.active().core_state().ledger;
        channel.sync_turn_state(TurnStatus::Interrupted, None, ledger);
        super::emit::emit_v1_turn_terminal(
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
    turn_id: hexcore_kernel::ledger::TurnId,
    ledger: &hexcore_kernel::ledger::SessionLedger,
) {
    super::emit::emit_v1_turn_terminal(
        channel.v1_state(),
        wi,
        turn_id.0,
        hexcore_protocol::TurnStopReason::Aborted,
        ledger,
    );
}

pub fn append_tui_diagnostic_log(turn_id: hexcore_kernel::ledger::TurnId, detail: &str) {
    use std::time::{SystemTime, UNIX_EPOCH};
    const MAX_LOG_BYTES: u64 = 1024 * 1024;
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".local").join("state"))
        });
    let Some(state_root) = base else {
        return;
    };
    let dir = state_root.join("hexcore");
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("tui.log");
    let truncate = fs::metadata(&path).is_ok_and(|m| m.len() >= MAX_LOG_BYTES);
    let mut opts = fs::OpenOptions::new();
    opts.create(true)
        .write(true)
        .truncate(truncate)
        .append(!truncate);
    let Ok(mut file) = opts.open(&path) else {
        return;
    };
    let epoch_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let clean = crate::workspace_tools::redact_host_secrets(detail).replace('\n', " ");
    if let Err(err) = writeln!(file, "[ts={epoch_s}] turn={} error={clean}", turn_id.0) {
        eprintln!("hexcore diagnostic log write failed: {err}");
    }
}

pub(crate) fn poll_next_submission_gated(
    channel: &SurfaceChannel,
    poll_interval: Duration,
    allow_followup: bool,
) -> Option<Submission> {
    let pop = |q: &mut BoundedSurfaceQueue| {
        q.pop_immediate_or_control()
            .or_else(|| allow_followup.then(|| q.pop_followup()).flatten())
    };
    let (lock, cvar) = &**channel.raw_queue();
    let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(sub) = pop(&mut q) {
        return Some(sub);
    }
    if channel.is_shutdown() {
        return None;
    }
    let (mut guard, _) = cvar
        .wait_timeout(q, poll_interval)
        .unwrap_or_else(|e| e.into_inner());
    pop(&mut guard)
}
