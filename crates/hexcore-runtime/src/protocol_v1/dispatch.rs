use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hexcore_kernel::ledger::{RequestId, TurnId, WorkItemId};
use hexcore_memory::ledger_wal::{PersistedParkResolution, PersistedSubmissionReceipt};
use hexcore_ports::ledger_store::LedgerStorePort;
use hexcore_ports::surface::{BoundedSurfaceQueue, Submission as PortSubmission, SubmissionPort};
use hexcore_protocol::{
    ErrorCode, EventPayload, ResponseResult, SequencedEvent, SoftInterruptSource, Submission,
    SubmissionKind, TurnLifecycleStatus, WireError, WireErrorKind,
};

use super::helpers::{map_submission_err, wire_err};
use super::state::V1ChannelState;
use super::submit_val::{ValidatedSub, validate_submission};

pub fn poll_deltas(
    v1: &V1ChannelState,
    client_id: Option<&str>,
    work_item_id: u128,
    since_seq: u64,
    stream_epoch: &str,
    max_batch: u32,
    wait_ms: Option<u64>,
) -> Result<ResponseResult, WireError> {
    let batch = max_batch.clamp(1, 256) as usize;
    let clamped_wait = wait_ms.map(|ms| Duration::from_millis(ms.min(25_000)));
    let deadline = clamped_wait.map(|d| Instant::now() + d);
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if !st.sessions.contains_key(&work_item_id) {
            return Err(wire_err(
                WireErrorKind::UnknownWorkItem,
                format!("unknown work_item_id `{work_item_id}`"),
            ));
        }
        if work_item_id != st.active_work_item_id {
            return Err(wire_err(
                WireErrorKind::InactiveWorkItem {
                    active_work_item_id: st.active_work_item_id,
                },
                "work_item is not active",
            ));
        }
        if stream_epoch != st.stream_epoch {
            return Err(wire_err(
                WireErrorKind::StreamEpochChanged {
                    stream_epoch: st.stream_epoch.clone(),
                },
                "stream_epoch changed",
            ));
        }
        let allows_soft = client_id
            .and_then(|cid| st.clients.get(cid).copied())
            .is_some_and(|v| v);
        let sess = &st.sessions[&work_item_id];
        if since_seq > sess.head_seq {
            return Err(wire_err(
                WireErrorKind::InvalidCursor {
                    head_seq: sess.head_seq,
                },
                "since_seq exceeds head_seq",
            ));
        }
        let earliest = sess
            .events
            .front()
            .map_or(sess.head_seq.saturating_add(1), |e| e.seq);
        if sess.head_seq > 0 && since_seq.saturating_add(1) < earliest {
            return Ok(ResponseResult::PollDeltasSnapshotRequired {
                earliest_retained_seq: earliest,
                head_seq: sess.head_seq,
            });
        }
        let events: Vec<SequencedEvent> = sess
            .events
            .iter()
            .filter(|e| e.seq > since_seq)
            .take(batch)
            .map(|e| project_event_for_client(e, allows_soft))
            .collect();
        if !events.is_empty() {
            return Ok(ResponseResult::PollDeltasEvents {
                head_seq: sess.head_seq,
                events,
            });
        }
        let Some(dl) = deadline else {
            return Ok(ResponseResult::PollDeltasEvents {
                head_seq: sess.head_seq,
                events,
            });
        };
        let now = Instant::now();
        if now >= dl {
            return Ok(ResponseResult::PollDeltasEvents {
                head_seq: sess.head_seq,
                events,
            });
        }
        let (guard, _) = v1
            .cvar
            .wait_timeout(st, dl.saturating_duration_since(now))
            .unwrap_or_else(|e| e.into_inner());
        st = guard;
    }
}

fn project_event_for_client(ev: &SequencedEvent, allows_soft: bool) -> SequencedEvent {
    if !allows_soft && matches!(ev.payload, EventPayload::SoftInterrupt { .. }) {
        SequencedEvent {
            seq: ev.seq,
            work_item_id: ev.work_item_id,
            payload: EventPayload::Gated,
        }
    } else {
        ev.clone()
    }
}

pub fn snapshot(v1: &V1ChannelState, work_item_id: u128) -> Result<ResponseResult, WireError> {
    let st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = st.sessions.get(&work_item_id) else {
        return Err(wire_err(
            WireErrorKind::UnknownWorkItem,
            format!("unknown work_item_id `{work_item_id}`"),
        ));
    };
    let in_flight = if matches!(
        s.turn_status,
        TurnLifecycleStatus::Active | TurnLifecycleStatus::Parked
    ) {
        s.in_flight.clone()
    } else {
        None
    };
    Ok(ResponseResult::Snapshot {
        snapshot_seq: s.head_seq,
        stream_epoch: st.stream_epoch.clone(),
        work_item_id,
        turn_status: s.turn_status,
        active_head: s.active_head,
        visible_records: s.visible_records.clone(),
        in_flight,
        parked: s.parked.as_ref().map(|p| p.event.clone()),
    })
}

pub fn submit(
    v1: &V1ChannelState,
    queue: &Arc<(Mutex<BoundedSurfaceQueue>, Condvar)>,
    abort_flag: &AtomicBool,
    client_id: Option<&str>,
    sub: Submission,
) -> Result<ResponseResult, WireError> {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    if !st.sessions.contains_key(&sub.work_item_id) {
        return Err(wire_err(
            WireErrorKind::UnknownWorkItem,
            format!("unknown work_item_id `{}`", sub.work_item_id),
        ));
    }
    if sub.work_item_id != st.active_work_item_id {
        return Err(wire_err(
            WireErrorKind::InactiveWorkItem {
                active_work_item_id: st.active_work_item_id,
            },
            "work_item is not active",
        ));
    }
    if let Some(&(accepted_seq, lane)) = st.sessions[&sub.work_item_id]
        .sub_dedup
        .get(&sub.request_id)
    {
        return Ok(ResponseResult::Submit {
            request_id: sub.request_id,
            accepted_seq,
            lane,
        });
    }

    let now_ms = V1ChannelState::now_ms_from_state(&st);
    let was_idle_or_parked = !matches!(
        st.sessions[&sub.work_item_id].turn_status,
        TurnLifecycleStatus::Active
    );
    let is_sync_control = matches!(
        sub.kind,
        SubmissionKind::Control { .. } | SubmissionKind::ForkSession { .. }
    );
    let ValidatedSub {
        lane,
        v0_kind,
        park_res,
    } = match validate_submission(&mut st, v1, &sub, now_ms) {
        Ok(v) => v,
        Err(e) => {
            if e.code() == ErrorCode::ParkExpired {
                queue
                    .0
                    .lock()
                    .unwrap_or_else(|g| g.into_inner())
                    .set_status(hexcore_kernel::ledger::TurnStatus::Interrupted, None);
            }
            return Err(e);
        }
    };
    if matches!(sub.kind, SubmissionKind::ResolvePark { .. }) && park_res.is_some() {
        let mut q_sync = queue.0.lock().unwrap_or_else(|e| e.into_inner());
        let tid = park_res.as_ref().map(|p| TurnId(p.turn_id));
        q_sync.set_status(hexcore_kernel::ledger::TurnStatus::Parked, tid);
    }

    let accepted_seq = st.sessions[&sub.work_item_id].next_accepted_seq;
    let unique_req_id =
        RequestId(((sub.work_item_id & 0xFFFF_FFFF) << 64) | u128::from(accepted_seq));
    let v0_sub = PortSubmission {
        request_id: unique_req_id,
        work_item_id: WorkItemId(sub.work_item_id),
        kind: v0_kind,
    };
    let is_abort = matches!(sub.kind, SubmissionKind::AbortTurn { .. });

    {
        let mut q = queue.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = q.submit(v0_sub) {
            return Err(map_submission_err(e));
        }
    }

    let sess = st
        .sessions
        .get_mut(&sub.work_item_id)
        .expect("checked above");
    if let Some(res) = park_res {
        if let Some(ref wal) = sess.wal {
            let mut w = wal.lock();
            w.record_submission_accepted(
                WorkItemId(sub.work_item_id),
                PersistedSubmissionReceipt {
                    request_id: RequestId(sub.request_id),
                    turn_id: Some(TurnId(res.turn_id)),
                    accepted_seq,
                    lane: String::from(lane.as_str()),
                },
            )
            .map_err(|e| wire_err(WireErrorKind::Internal, format!("wal write failed: {e:?}")))?;
            w.record_park_resolved(
                WorkItemId(sub.work_item_id),
                PersistedParkResolution {
                    turn_id: TurnId(res.turn_id),
                    approved: res.approved,
                    scope: res.scope_str,
                },
            )
            .map_err(|e| wire_err(WireErrorKind::Internal, format!("wal write failed: {e:?}")))?;
            w.save_parked_checkpoint(WorkItemId(sub.work_item_id), None)
                .map_err(|e| {
                    wire_err(
                        WireErrorKind::Internal,
                        format!("wal clear park failed: {e:?}"),
                    )
                })?;
        }
        sess.parked = None;
        sess.turn_status = TurnLifecycleStatus::Active;
        if let Some(sc) = res.pending_scope {
            sess.pending_park_scopes.insert(res.turn_id, sc);
        }
    } else if let Some(ref wal) = sess.wal {
        let turn_id = sess.in_flight.as_ref().map(|i| TurnId(i.turn_id));
        wal.lock()
            .record_submission_accepted(
                WorkItemId(sub.work_item_id),
                PersistedSubmissionReceipt {
                    request_id: RequestId(sub.request_id),
                    turn_id,
                    accepted_seq,
                    lane: String::from(lane.as_str()),
                },
            )
            .map_err(|e| wire_err(WireErrorKind::Internal, format!("wal write failed: {e:?}")))?;
    }
    sess.record_submission(sub.request_id, accepted_seq, lane);
    sess.touch_activity(now_ms);
    if let SubmissionKind::Steer { ref text } = sub.kind {
        sess.pending_soft_interrupts = sess.pending_soft_interrupts.saturating_add(1);
        sess.push_event(EventPayload::SoftInterrupt {
            source: SoftInterruptSource::UserSteer,
            client_id: client_id.map(str::to_owned),
            note: text.clone(),
        });
    }
    if is_abort {
        abort_flag.store(true, Ordering::SeqCst);
    }

    let waiter = (is_sync_control && st.worker_attached && was_idle_or_parked).then(|| {
        let w = Arc::new((Mutex::new(false), Condvar::new()));
        st.sync_waiters.insert(unique_req_id.0, Arc::clone(&w));
        w
    });
    v1.cvar.notify_all();
    drop(st);
    queue.1.notify_all();

    if let Some(w) = waiter {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut done = w.0.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (g, _) =
                w.1.wait_timeout(done, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|e| e.into_inner());
            done = g;
        }
        v1.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sync_waiters
            .remove(&unique_req_id.0);
    }

    Ok(ResponseResult::Submit {
        request_id: sub.request_id,
        accepted_seq,
        lane,
    })
}
