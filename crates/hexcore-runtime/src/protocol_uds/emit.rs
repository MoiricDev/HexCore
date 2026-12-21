use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::ledger::{SessionLedger, TurnId, WorkItemId};
use hexcore_ports::surface::{SurfaceEvent, WorkflowKind};
use hexcore_protocol::{
    ApprovalPayload, EventPayload, InFlightTurn, SessionCardCount, StopReason, TurnLifecycleStatus,
    TurnStopReason, WorkflowStepState, WorkflowStepStatus, hex_encode_lower,
};

use crate::SessionConfig;
use crate::session::PersistentSession;
use crate::session::approval_payload::build_approval_payload;
use crate::session::wal_sync::v1_now_ms;
use crate::surface_driver::{SessionSupervisor, SurfaceChannel};

use super::helpers::{from_port_control, lifecycle_from_turn_status};
use super::queries::{configured_model_ids, project_visible_records};
use super::reconcile::{reconcile_session_in_flight, write_active_session_atomic};
use super::state::{V1ChannelState, V1ParkedState, V1SessionState, V1State};

fn upsert_session_entry<'a>(
    st: &'a mut V1State,
    name: &str,
    sess: &PersistentSession,
    now_ms: u64,
) -> &'a mut V1SessionState {
    let cfg = sess.config();
    let wi = cfg.work_item_id;
    let core = sess.core_state();
    let profile_slug = String::from(
        SystemProfileId::normalize_requested_profile_or_legacy(&cfg.model_label).as_str(),
    );
    let entry = st
        .sessions
        .entry(wi)
        .or_insert_with(|| V1SessionState::new(wi, name.to_owned(), profile_slug.clone(), now_ms));
    entry.name = name.to_owned();
    entry.model_id = profile_slug;
    entry.turn_status = lifecycle_from_turn_status(core.turn_status);
    entry.visible_records = project_visible_records(&core.ledger);
    entry.active_head = core.ledger.active_head.map(|h| h.0);
    reconcile_session_in_flight(entry, sess);
    entry
}

pub fn sync_supervisor_on_startup(
    v1: &V1ChannelState,
    supervisor: &SessionSupervisor,
    base_cfg: &SessionConfig,
) {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.worker_attached = true;
    st.wal_dir = base_cfg.wal_dir.clone();
    st.clock_cfg = Some(base_cfg.clone());
    st.configured_models = if base_cfg.configured_models.is_empty() {
        match crate::config::default_config_path().and_then(|p| crate::config::load_config(&p)) {
            Ok(cfg) => configured_model_ids(&cfg, base_cfg.provider_preset),
            Err(_) => Vec::new(),
        }
    } else {
        base_cfg.configured_models.clone()
    };
    let now_ms = V1ChannelState::now_ms_from_state(&st);
    for (name, sess) in supervisor.sessions_map() {
        let wi = sess.config().work_item_id;
        let entry = upsert_session_entry(&mut st, name, sess, now_ms);
        if let Some(wal) = sess.shared_wal() {
            entry.wal = Some(wal.clone());
            let w = wal.lock();
            let receipts = w.persisted_submissions(WorkItemId(wi));
            let max_seq = w.max_accepted_seq(WorkItemId(wi));
            let (c_ms, l_ms) = w.session_timestamps(WorkItemId(wi));
            drop(w);
            entry.restore_wal_receipts(receipts, max_seq);
            if let Some(c) = c_ms {
                entry.created_ms = c;
            }
            if let Some(l) = l_ms {
                entry.last_activity_ms = l;
            } else {
                entry.touch_activity(now_ms);
            }
        }
    }
    st.active_work_item_id = supervisor.active().config().work_item_id;
    v1.cvar.notify_all();
}

pub fn sync_active_session_view(v1: &V1ChannelState, supervisor: &SessionSupervisor) {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let now_ms = V1ChannelState::now_ms_from_state(&st);
    let active_wi = supervisor.active().config().work_item_id;
    let active_slug = supervisor.active_session_name().to_owned();
    let switched = st.active_work_item_id != active_wi;
    for (name, sess) in supervisor.sessions_map() {
        let entry = upsert_session_entry(&mut st, name, sess, now_ms);
        if let Some(wal) = sess.shared_wal()
            && entry.wal.is_none()
        {
            entry.wal = Some(wal.clone());
        }
    }
    st.active_work_item_id = active_wi;
    if let Some(sess) = st.sessions.get_mut(&active_wi) {
        sess.touch_activity(now_ms);
    }
    if switched && let Some(ref dir) = st.wal_dir {
        write_active_session_atomic(dir, &active_slug);
    }
    v1.cvar.notify_all();
}

pub fn emit_v1_control_applied(
    v1: &V1ChannelState,
    supervisor: &SessionSupervisor,
    ev: &SurfaceEvent,
) {
    sync_active_session_view(v1, supervisor);
    let SurfaceEvent::ControlApplied {
        command,
        ok,
        active_session,
        sessions,
        session_cards,
        summary,
        zone2_pct,
        reasoning_effort,
    } = ev
    else {
        return;
    };
    let active_wi = supervisor.active().config().work_item_id;
    let payload = EventPayload::ControlApplied {
        ok: *ok,
        command: from_port_control(command),
        active_session: active_session.clone(),
        sessions: sessions.clone(),
        session_cards: session_cards
            .iter()
            .map(|(name, cards)| SessionCardCount {
                name: name.clone(),
                cards: *cards as u64,
            })
            .collect(),
        summary: summary.clone(),
        zone2_pct: *zone2_pct,
        reasoning_effort: reasoning_effort.clone(),
        active_work_item_id: active_wi,
    };
    emit_v1_event(v1, active_wi, payload);
}

pub fn emit_v1_event(v1: &V1ChannelState, wi: u128, payload: EventPayload) -> u64 {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let now_ms = V1ChannelState::now_ms_from_state(&st);
    let seq = if let Some(sess) = st.sessions.get_mut(&wi) {
        let s = sess.push_event(payload);
        sess.touch_activity(now_ms);
        s
    } else {
        0
    };
    v1.cvar.notify_all();
    seq
}

pub fn emit_v1_workflow_progress(v1: &V1ChannelState, wi: u128, ev: &SurfaceEvent) {
    let SurfaceEvent::WorkflowProgress {
        turn_id,
        workflow,
        label,
        completed_steps,
        total_steps,
        steps,
    } = ev
    else {
        return;
    };
    let mapped_steps = steps
        .iter()
        .map(|s| WorkflowStepStatus {
            label: s.label.clone(),
            state: match s.state {
                hexcore_ports::surface::WorkflowStepState::Done => WorkflowStepState::Done,
                hexcore_ports::surface::WorkflowStepState::Active => WorkflowStepState::Active,
                hexcore_ports::surface::WorkflowStepState::Queued => WorkflowStepState::Queued,
            },
        })
        .collect();
    emit_v1_event(
        v1,
        wi,
        EventPayload::WorkflowProgress {
            turn_id: turn_id.0,
            workflow: String::from(workflow.as_str()),
            label: label.clone(),
            completed_steps: u32::from(*completed_steps),
            total_steps: u32::from(*total_steps),
            steps: mapped_steps,
        },
    );
}

pub fn emit_v1_parked(
    v1: &V1ChannelState,
    session: &PersistentSession,
    verb_noun: (&str, &str),
    fallback_reason: &str,
) {
    let Some(det) = session.parked_approval_details() else {
        return;
    };
    let (verb, noun) = verb_noun;
    let reason_summary = if det.tool_name.is_empty() {
        String::from(fallback_reason)
    } else {
        format!("{verb} `{}` {noun}?", det.tool_name)
    };
    let preview_meta = build_approval_payload(&det.tool_name, &det.canonical_args_json);
    let dig_hex = hex_encode_lower(&det.prompt_digest);
    let wi = session.config().work_item_id;
    let payload = EventPayload::TurnParked {
        turn_id: det.turn_id.0,
        reason_summary,
        expires_ms: det.expires_at_ms,
        approval: ApprovalPayload {
            tool_name: det.tool_name.clone(),
            rule_id: det.rule_id,
            canonical_args_json: det.canonical_args_json,
            confirm_prompt: det.confirm_prompt,
            target_path: preview_meta.target_path,
            unified_diff: preview_meta.unified_diff,
            command_preview: preview_meta.command_preview,
            digest: dig_hex.clone(),
        },
    };
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let now_ms = V1ChannelState::now_ms_from_state(&st);
    if let Some(sess) = st.sessions.get_mut(&wi) {
        sess.visible_records = project_visible_records(&session.core_state().ledger);
        sess.active_head = session.core_state().ledger.active_head.map(|h| h.0);
        let seq = sess.push_event(payload.clone());
        sess.turn_status = TurnLifecycleStatus::Parked;
        if sess.in_flight.is_none() {
            sess.in_flight = Some(InFlightTurn {
                turn_id: det.turn_id.0,
                text: String::new(),
                reasoning: None,
            });
        }
        sess.parked = Some(V1ParkedState {
            turn_id: det.turn_id.0,
            seq,
            digest_hex: dig_hex,
            digest_bytes: det.prompt_digest,
            expires_ms: det.expires_at_ms,
            tool_name: det.tool_name,
            event: hexcore_protocol::SequencedEvent {
                seq,
                work_item_id: wi,
                payload,
            },
        });
        sess.touch_activity(now_ms);
    }
    v1.cvar.notify_all();
}

pub fn emit_v1_turn_terminal(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    stop_reason: TurnStopReason,
    ledger: &SessionLedger,
) {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let now_ms = V1ChannelState::now_ms_from_state(&st);
    if let Some(sess) = st.sessions.get_mut(&wi) {
        sess.visible_records = project_visible_records(ledger);
        sess.active_head = ledger.active_head.map(|h| h.0);
        if sess.emitted_done_turns.contains(&turn_id) {
            return;
        }
        let stopped = match stop_reason {
            TurnStopReason::Aborted => Some(StopReason::Aborted),
            TurnStopReason::Error => Some(StopReason::Error),
            TurnStopReason::Budget => Some(StopReason::Budget),
            TurnStopReason::Shutdown => Some(StopReason::Shutdown),
            TurnStopReason::ParkExpired => Some(StopReason::ParkExpired),
            TurnStopReason::Completed | TurnStopReason::ParkRejected => None,
        };
        if let Some(reason) = stopped {
            sess.push_event(EventPayload::TurnStopped { turn_id, reason });
        }
        let pending = sess.pending_soft_interrupts;
        sess.push_event(EventPayload::TurnDone {
            turn_id,
            success: stop_reason == TurnStopReason::Completed,
            stop_reason,
            pending_soft_interrupts: pending,
            status: stop_reason.expected_status(),
        });
        sess.touch_activity(now_ms);
    }
    v1.cvar.notify_all();
}

pub fn emit_v1_turn_error(channel: &SurfaceChannel, wi: u128, turn_id: TurnId, err: &str) {
    let clean = crate::workspace_tools::redact_host_secrets(err);
    let delta = format!("\n[error] {clean}");
    channel.push_event(SurfaceEvent::TextDelta {
        turn_id,
        delta: delta.clone(),
    });
    emit_v1_event(
        channel.v1_state(),
        wi,
        EventPayload::TextDelta {
            turn_id: turn_id.0,
            delta,
        },
    );
}

pub fn record_v1_parked_workflow(v1: &V1ChannelState, wi: u128, workflow: WorkflowKind) {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(sess) = st.sessions.get_mut(&wi) {
        sess.parked_workflow = Some(workflow);
    }
}

pub fn check_and_clear_expired_park(
    v1: &V1ChannelState,
    cfg: &SessionConfig,
) -> Option<(u128, u64)> {
    if !cfg.auto_park_expiry {
        return None;
    }
    let now_ms = v1_now_ms(cfg);
    let st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let active_wi = st.active_work_item_id;
    let sess = st.sessions.get(&active_wi)?;
    let park = sess.parked.as_ref()?;
    let exp = park.expires_ms?;
    (now_ms > exp).then_some((active_wi, park.turn_id))
}
