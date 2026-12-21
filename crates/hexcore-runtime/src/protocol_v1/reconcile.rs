use std::fs;
use std::io::Write;
use std::path::Path;

use hexcore_protocol::{EventPayload, InFlightTurn, TurnLifecycleStatus};

use super::driver_bridge::forward_model_delta;
use super::helpers::DeltaStageCtx;
use super::state::{V1ChannelState, V1SessionState};
use crate::session::PersistentSession;
use crate::session::attempt_v1::AttemptStreamEvent;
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
