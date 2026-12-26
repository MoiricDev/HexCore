use hexcore_kernel::ledger::{TurnId, WorkItemId};
use hexcore_ports::ledger_store::LedgerStorePort;
use hexcore_ports::surface::SubmissionKind as PortSubKind;
use hexcore_protocol::{
    ApprovalScope, EventPayload, Lane, StopReason, Submission, SubmissionKind, TurnDoneStatus,
    TurnLifecycleStatus, TurnStopReason, WireError, WireErrorKind,
};

use super::helpers::{
    bad_request, parse_hex_32, to_port_workflow, validate_and_convert_control, wire_err,
};
use super::state::{V1ChannelState, V1State};
use crate::session::wal_sync::validate_resolve_park_scope;

pub struct ParkResAction {
    pub turn_id: u64,
    pub approved: bool,
    pub scope_str: String,
    pub pending_scope: Option<ApprovalScope>,
}

pub struct ValidatedSub {
    pub lane: Lane,
    pub v0_kind: PortSubKind,
    pub park_res: Option<ParkResAction>,
}

pub fn validate_submission(
    st: &mut V1State,
    v1: &V1ChannelState,
    sub: &Submission,
    now_ms: u64,
) -> Result<ValidatedSub, WireError> {
    let sess = st
        .sessions
        .get_mut(&sub.work_item_id)
        .expect("checked above");
    match &sub.kind {
        SubmissionKind::NewTurn { text, workflow } => {
            if text.trim().is_empty() {
                return Err(wire_err(WireErrorKind::EmptyPayload, "empty prompt text"));
            }
            if matches!(
                sess.turn_status,
                TurnLifecycleStatus::Active | TurnLifecycleStatus::Parked
            ) {
                return Err(wire_err(
                    WireErrorKind::TurnInProgress,
                    "turn already active or parked",
                ));
            }
            Ok(ValidatedSub {
                lane: Lane::Immediate,
                v0_kind: PortSubKind::NewTurn {
                    text: text.clone(),
                    workflow: workflow.map(to_port_workflow),
                },
                park_res: None,
            })
        }
        SubmissionKind::Steer { text } => {
            if text.trim().is_empty() {
                return Err(wire_err(WireErrorKind::EmptyPayload, "empty steer text"));
            }
            if !matches!(
                sess.turn_status,
                TurnLifecycleStatus::Active | TurnLifecycleStatus::Parked
            ) {
                return Err(wire_err(WireErrorKind::NoActiveTurn, "no active turn"));
            }
            Ok(ValidatedSub {
                lane: Lane::Steer,
                v0_kind: PortSubKind::Steer { text: text.clone() },
                park_res: None,
            })
        }
        SubmissionKind::Followup { text } => {
            if text.trim().is_empty() {
                return Err(wire_err(WireErrorKind::EmptyPayload, "empty followup text"));
            }
            Ok(ValidatedSub {
                lane: Lane::Followup,
                v0_kind: PortSubKind::FollowUp { text: text.clone() },
                park_res: None,
            })
        }
        SubmissionKind::AbortTurn { turn_id } => {
            let active_tid = sess
                .in_flight
                .as_ref()
                .map(|i| i.turn_id)
                .or_else(|| sess.parked.as_ref().map(|p| p.turn_id));
            if !matches!(
                sess.turn_status,
                TurnLifecycleStatus::Active | TurnLifecycleStatus::Parked
            ) || active_tid != Some(*turn_id)
            {
                return Err(wire_err(
                    WireErrorKind::NoActiveTurn,
                    "turn is not active or parked",
                ));
            }
            Ok(ValidatedSub {
                lane: Lane::Control,
                v0_kind: PortSubKind::AbortTurn {
                    turn_id: TurnId(*turn_id),
                },
                park_res: None,
            })
        }
        SubmissionKind::ForkSession { from_event } => {
            if matches!(
                sess.turn_status,
                TurnLifecycleStatus::Active | TurnLifecycleStatus::Parked
            ) {
                return Err(wire_err(
                    WireErrorKind::TurnInProgress,
                    "cannot fork while turn is active or parked",
                ));
            }
            Ok(ValidatedSub {
                lane: Lane::Control,
                v0_kind: PortSubKind::ForkSession {
                    from_event: hexcore_kernel::ledger::EventId(*from_event),
                },
                park_res: None,
            })
        }
        SubmissionKind::Control { command } => {
            let port_cmd = validate_and_convert_control(command)?;
            Ok(ValidatedSub {
                lane: Lane::Control,
                v0_kind: PortSubKind::Control(port_cmd),
                park_res: None,
            })
        }
        SubmissionKind::ResolvePark {
            turn_id,
            expected_seq,
            approved,
            approved_digest,
            scope,
            note,
        } => {
            let Some(park) = sess.parked.clone() else {
                return Err(wire_err(WireErrorKind::NotParked, "turn is not parked"));
            };
            if park.turn_id != *turn_id {
                return Err(wire_err(WireErrorKind::NotParked, "turn_id is not parked"));
            }
            if park.seq != *expected_seq {
                return Err(wire_err(
                    WireErrorKind::StalePark {
                        current_park_seq: Some(park.seq),
                    },
                    format!("expected_seq {} != current {}", expected_seq, park.seq),
                ));
            }
            if !*approved {
                return Ok(ValidatedSub {
                    lane: Lane::Control,
                    v0_kind: PortSubKind::ResolvePark {
                        turn_id: TurnId(*turn_id),
                        approved: false,
                        approved_digest: None,
                        note: note.clone(),
                    },
                    park_res: Some(ParkResAction {
                        turn_id: *turn_id,
                        approved: false,
                        scope_str: String::from("once"),
                        pending_scope: None,
                    }),
                });
            }
            if let Some(exp) = park.expires_ms
                && now_ms > exp
            {
                sess.parked = None;
                sess.in_flight = None;
                sess.delta_log.clear();
                sess.turn_status = TurnLifecycleStatus::Interrupted;
                sess.pending_abort_for_expiry = true;
                if let Some(ref wal) = sess.wal {
                    wal.lock()
                        .save_parked_checkpoint(WorkItemId(sub.work_item_id), None)
                        .map_err(|e| {
                            wire_err(
                                WireErrorKind::Internal,
                                format!("wal clear park failed: {e:?}"),
                            )
                        })?;
                }
                if !sess.emitted_done_turns.contains(turn_id) {
                    sess.push_event(EventPayload::TurnStopped {
                        turn_id: *turn_id,
                        reason: StopReason::ParkExpired,
                    });
                    let pending = sess.pending_soft_interrupts;
                    sess.push_event(EventPayload::TurnDone {
                        turn_id: *turn_id,
                        success: false,
                        stop_reason: TurnStopReason::ParkExpired,
                        pending_soft_interrupts: pending,
                        status: TurnDoneStatus::Interrupted,
                    });
                }
                v1.cvar.notify_all();
                return Err(wire_err(WireErrorKind::ParkExpired, "park expired"));
            }
            let Some(dig_str) = approved_digest.as_deref() else {
                return Err(wire_err(
                    WireErrorKind::DigestMismatch,
                    "missing approved_digest",
                ));
            };
            let Some(dig_bytes) = parse_hex_32(dig_str) else {
                return Err(wire_err(
                    WireErrorKind::DigestMismatch,
                    "invalid approved_digest format",
                ));
            };
            if dig_bytes != park.digest_bytes {
                return Err(wire_err(
                    WireErrorKind::DigestMismatch,
                    "approved_digest does not match parked prompt digest",
                ));
            }
            let eff_scope = scope.unwrap_or(ApprovalScope::Once);
            if let Err(msg) = validate_resolve_park_scope(&park.tool_name, eff_scope) {
                return Err(bad_request(msg));
            }
            Ok(ValidatedSub {
                lane: Lane::Control,
                v0_kind: PortSubKind::ResolvePark {
                    turn_id: TurnId(*turn_id),
                    approved: true,
                    approved_digest: Some(dig_bytes),
                    note: note.clone(),
                },
                park_res: Some(ParkResAction {
                    turn_id: *turn_id,
                    approved: true,
                    scope_str: String::from(eff_scope.as_str()),
                    pending_scope: Some(eff_scope),
                }),
            })
        }
    }
}
