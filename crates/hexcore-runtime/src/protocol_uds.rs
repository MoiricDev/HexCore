//! Protocol v1 surface state, dispatch, and lifecycle projections (`§6`–`§8`).

pub(crate) mod dispatch;
pub(crate) mod driver_bridge;
pub(crate) mod emit;
pub(crate) mod helpers;
pub(crate) mod model_health;
pub(crate) mod queries;
pub(crate) mod reconcile;
pub(crate) mod route_evidence;
pub(crate) mod state;
pub(crate) mod submit_val;
pub(crate) mod telemetry;
pub(crate) mod tier_policy;

use std::time::Duration;

use hexcore_protocol::{RequestOp, ResponseResult, Submission, WireError};

use crate::surface_driver::SurfaceChannel;

pub use model_health::{
    DEFAULT_MODEL_HEALTH_TTL, FIREWORKS_GLM_ARBITER_MODEL, FIREWORKS_GLM_FLASH_MODEL,
    FIREWORKS_MINIMAX_MODEL, ModelHealthProbe, ModelHealthRegistry,
};
pub use queries::configured_model_ids;
pub use state::V1ChannelState;
pub use tier_policy::{
    LaneTierFallback, ResolvedLaneTiers, filter_new_lane_tier_warnings, resolve_all_lane_tiers,
    resolve_lane_tier_with_fallback,
};

impl SurfaceChannel {
    /// Returns the daemon's immutable boot `stream_epoch` (32 lowercase hex chars).
    #[must_use]
    pub fn v1_stream_epoch(&self) -> String {
        self.v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stream_epoch
            .clone()
    }

    /// Registers a v1 client and returns the `hello` response (`client_id`, `stream_epoch`,
    /// `active_work_item_id`, `head_seq`).
    #[must_use]
    pub fn v1_hello(&self, caps: &[String]) -> ResponseResult {
        queries::hello(self.v1_state(), caps)
    }

    /// Prunes a disconnected v1 client from `V1State::clients` (`O(log C)`).
    pub fn v1_disconnect(&self, client_id: &str) -> bool {
        queries::disconnect(self.v1_state(), client_id)
    }

    /// Returns the number of currently tracked v1 clients (`O(1)`).
    #[must_use]
    pub fn v1_connected_client_count(&self) -> usize {
        self.v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clients
            .len()
    }

    /// Returns whether `client_id` negotiated the `soft_interrupt` capability.
    #[must_use]
    pub fn v1_client_allows_soft_interrupt(&self, client_id: Option<&str>) -> bool {
        let st = self
            .v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        client_id
            .and_then(|cid| st.clients.get(cid).copied())
            .is_some_and(|v| v)
    }

    /// Lists all tracked sessions ordered descending by `last_activity_ms`.
    #[must_use]
    pub fn v1_list_sessions(&self) -> ResponseResult {
        queries::list_sessions(self.v1_state())
    }

    /// Returns session metadata for `work_item_id` or `unknown_work_item`.
    pub fn v1_session_info(&self, work_item_id: u128) -> Result<ResponseResult, WireError> {
        queries::session_info(self.v1_state(), work_item_id)
    }

    /// Returns `true` once the runtime worker has attached (`O(1)`).
    #[must_use]
    pub fn v1_is_ready(&self) -> bool {
        let st = self
            .v1_state()
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.worker_attached
            || st
                .sessions
                .get(&st.active_work_item_id)
                .is_some_and(|s| s.model_id != "unconfigured")
    }

    pub fn set_model_health_probe(&self, probe: ModelHealthProbe) {
        self.v1_state()
            .model_health
            .set_probe(probe, DEFAULT_MODEL_HEALTH_TTL);
    }

    pub fn set_model_health_probe_with_ttl(&self, probe: ModelHealthProbe, ttl: Duration) {
        self.v1_state().model_health.set_probe(probe, ttl);
    }

    pub fn refresh_model_health(&self) -> Option<Result<Vec<String>, String>> {
        self.v1_state().model_health.refresh_now()
    }

    /// Lists available models and the active session's model identifier.
    #[must_use]
    pub fn v1_list_models(&self) -> ResponseResult {
        queries::list_models(self.v1_state())
    }

    /// Evaluates `poll_deltas` steps 1–6 under lock and waits up to clamped `wait_ms` when idle.
    pub fn v1_poll_deltas(
        &self,
        client_id: Option<&str>,
        work_item_id: u128,
        since_seq: u64,
        stream_epoch: &str,
        max_batch: u32,
        wait_ms: Option<u64>,
    ) -> Result<ResponseResult, WireError> {
        dispatch::poll_deltas(
            self.v1_state(),
            client_id,
            work_item_id,
            since_seq,
            stream_epoch,
            max_batch,
            wait_ms,
        )
    }

    /// Returns a stateless resync `snapshot` for `work_item_id`.
    pub fn v1_snapshot(&self, work_item_id: u128) -> Result<ResponseResult, WireError> {
        dispatch::snapshot(self.v1_state(), work_item_id)
    }

    /// Validates, deduplicates, WAL-persists, and routes a v1 submission synchronously.
    pub fn v1_submit(
        &self,
        client_id: Option<&str>,
        submission: Submission,
    ) -> Result<ResponseResult, WireError> {
        dispatch::submit(
            self.v1_state(),
            self.raw_queue(),
            self.abort_flag(),
            client_id,
            submission,
        )
    }

    /// Dispatches any non-device-admin v1 [`RequestOp`]; returns `None` for device admin ops.
    pub fn v1_dispatch(
        &self,
        client_id: Option<&str>,
        op: &RequestOp,
    ) -> Option<Result<ResponseResult, WireError>> {
        match op {
            RequestOp::Hello { caps, .. } => Some(Ok(self.v1_hello(caps))),
            RequestOp::ListSessions => Some(Ok(self.v1_list_sessions())),
            RequestOp::SessionInfo { work_item_id } => Some(self.v1_session_info(*work_item_id)),
            RequestOp::ListModels => Some(Ok(self.v1_list_models())),
            RequestOp::PollDeltas {
                work_item_id,
                since_seq,
                stream_epoch,
                max_batch,
                wait_ms,
            } => Some(self.v1_poll_deltas(
                client_id,
                *work_item_id,
                *since_seq,
                stream_epoch,
                *max_batch,
                *wait_ms,
            )),
            RequestOp::Snapshot { work_item_id } => Some(self.v1_snapshot(*work_item_id)),
            RequestOp::Submit { submission } => Some(self.v1_submit(client_id, submission.clone())),
            RequestOp::MintPair | RequestOp::ListDevices | RequestOp::RevokeDevice { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use std::thread;
    use std::time::Duration;

    use hexcore_kernel::council::sha256_digest;
    use hexcore_kernel::ledger::WorkItemId;
    use hexcore_memory::ledger_wal::WalLedgerStore;
    use hexcore_ports::telemetry::NoopTelemetryPort;
    use hexcore_protocol::{
        ApprovalPayload, ApprovalScope, ControlCommand, ErrorCode, EventPayload, Lane,
        ResponseResult, Submission, SubmissionKind, TurnLifecycleStatus, TurnStopReason,
        hex_encode_lower,
    };
    use llm_fake::FakeLlmAdapter;

    use crate::catalog::default_usable_input_tokens;
    use crate::session::wal_sync::SharedWalStore;
    use crate::surface_driver::{InteractiveSurfaceDriver, SurfaceChannel};
    use crate::{ModelRouter, SessionConfig};

    use super::state::V1ParkedState;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("hexcore-pv1-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn test_cfg(root: &std::path::Path, wi: u128) -> SessionConfig {
        let mut repos = BTreeMap::new();
        repos.insert(String::from("repo"), root.to_path_buf());
        let mut cfg = SessionConfig::new(
            "test-wi", "sys", "usr", "fake", "fake", 6, 1024, repos, false, true,
        );
        cfg.work_item_id = wi;
        cfg.wal_dir = Some(root.join("wal"));
        cfg.usable_input_tokens = default_usable_input_tokens("fake");
        cfg
    }

    fn make_park(
        seq: u64,
        turn_id: u64,
        tool_name: &str,
        expires_ms: Option<u64>,
    ) -> (V1ParkedState, String) {
        let summary = format!("Confirm `{tool_name}`?");
        let dig_bytes = sha256_digest(summary.as_bytes());
        let dig_hex = hex_encode_lower(&dig_bytes);
        let payload = EventPayload::TurnParked {
            turn_id,
            reason_summary: summary,
            expires_ms,
            approval: ApprovalPayload {
                tool_name: String::from(tool_name),
                rule_id: format!("rule-{tool_name}"),
                canonical_args_json: String::from("{}"),
                confirm_prompt: format!("Approve `{tool_name}`?"),
                target_path: None,
                unified_diff: None,
                command_preview: None,
                digest: dig_hex.clone(),
            },
        };
        let ev = hexcore_protocol::SequencedEvent {
            seq,
            work_item_id: 42,
            payload,
        };
        (
            V1ParkedState {
                turn_id,
                seq,
                digest_hex: dig_hex.clone(),
                digest_bytes: dig_bytes,
                expires_ms,
                tool_name: String::from(tool_name),
                event: ev,
            },
            dig_hex,
        )
    }

    #[test]
    fn hello_caps_gate_soft_interrupt_and_stream_epoch_is_32_hex() {
        let ch = SurfaceChannel::new(WorkItemId(42), 16, 64);
        let ResponseResult::Hello {
            client_id: c1,
            stream_epoch: ep1,
            active_work_item_id,
            ..
        } = ch.v1_hello(&[])
        else {
            panic!("expected hello");
        };
        assert_eq!(active_work_item_id, 42);
        assert_eq!(ep1.len(), 32);
        assert!(ep1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let ResponseResult::Hello { client_id: c2, .. } =
            ch.v1_hello(&[String::from("soft_interrupt")])
        else {
            panic!("expected hello");
        };
        assert_eq!(ch.v1_connected_client_count(), 2);
        assert!(ch.v1_client_allows_soft_interrupt(Some(&c2)));

        {
            let mut st = ch.v1_state().inner.lock().expect("lock");
            let s = st.sessions.get_mut(&42).expect("sess");
            s.push_event(EventPayload::TurnStarted { turn_id: 1 });
        }
        ch.sync_turn_state(
            hexcore_kernel::ledger::TurnStatus::Active,
            Some(hexcore_kernel::ledger::TurnId(1)),
            &hexcore_kernel::ledger::SessionLedger::new(WorkItemId(42)),
        );
        let sub_ok = ch
            .v1_submit(
                Some(&c2),
                Submission {
                    request_id: 1,
                    work_item_id: 42,
                    kind: SubmissionKind::Steer {
                        text: String::from("focus"),
                    },
                },
            )
            .expect("steer ok");
        assert!(matches!(
            sub_ok,
            ResponseResult::Submit {
                lane: Lane::Steer,
                ..
            }
        ));

        let ResponseResult::PollDeltasEvents { events: ev1, .. } = ch
            .v1_poll_deltas(Some(&c1), 42, 1, &ep1, 10, None)
            .expect("poll c1")
        else {
            panic!("expected events");
        };
        assert!(matches!(ev1[0].payload, EventPayload::Gated));

        let ResponseResult::PollDeltasEvents { events: ev2, .. } = ch
            .v1_poll_deltas(Some(&c2), 42, 1, &ep1, 10, None)
            .expect("poll c2")
        else {
            panic!("expected events");
        };
        assert!(matches!(ev2[0].payload, EventPayload::SoftInterrupt { .. }));
        assert!(ch.v1_disconnect(&c2));
        assert!(!ch.v1_disconnect(&c2));
        assert!(!ch.v1_client_allows_soft_interrupt(Some(&c2)));
        assert_eq!(ch.v1_connected_client_count(), 1);
        assert!(ch.v1_disconnect(&c1));
        assert_eq!(ch.v1_connected_client_count(), 0);
    }

    #[test]
    fn poll_deltas_enforces_steps_one_to_six_and_snapshot_required() {
        let ch = SurfaceChannel::new(WorkItemId(42), 16, 64);
        let ep = ch.v1_stream_epoch();

        let err_unk = ch.v1_poll_deltas(None, 999, 0, &ep, 10, None).unwrap_err();
        assert_eq!(err_unk.code(), ErrorCode::UnknownWorkItem);

        let err_ep = ch
            .v1_poll_deltas(None, 42, 0, "00000000000000000000000000000000", 10, None)
            .unwrap_err();
        assert_eq!(err_ep.code(), ErrorCode::StreamEpochChanged);

        let err_cur = ch.v1_poll_deltas(None, 42, 5, &ep, 10, None).unwrap_err();
        assert_eq!(err_cur.code(), ErrorCode::InvalidCursor);

        {
            let mut st = ch.v1_state().inner.lock().expect("lock");
            let s = st.sessions.get_mut(&42).expect("sess");
            for i in 0..1030u64 {
                s.push_event(EventPayload::TextDelta {
                    turn_id: 1,
                    delta: format!("{i}"),
                });
            }
        }
        let res = ch.v1_poll_deltas(None, 42, 2, &ep, 10, None).expect("res");
        assert!(matches!(
            res,
            ResponseResult::PollDeltasSnapshotRequired {
                earliest_retained_seq: 7,
                head_seq: 1030
            }
        ));
    }

    #[test]
    fn snapshot_tracks_in_flight_retract_and_nullable_active_head() {
        let ch = SurfaceChannel::new(WorkItemId(42), 16, 64);
        {
            let mut st = ch.v1_state().inner.lock().expect("lock");
            let s = st.sessions.get_mut(&42).expect("sess");
            s.push_event(EventPayload::TurnStarted { turn_id: 1 });
            let seq1 = s.push_event(EventPayload::TextDelta {
                turn_id: 1,
                delta: String::from("hello "),
            });
            s.push_event(EventPayload::TextDelta {
                turn_id: 1,
                delta: String::from("bad_tail"),
            });
            s.push_event(EventPayload::Retract {
                turn_id: 1,
                to_seq: seq1,
            });
        }
        let ResponseResult::Snapshot {
            active_head,
            in_flight,
            turn_status,
            ..
        } = ch.v1_snapshot(42).expect("snap")
        else {
            panic!("expected snapshot");
        };
        assert_eq!(active_head, None);
        assert_eq!(turn_status, TurnLifecycleStatus::Active);
        assert_eq!(in_flight.expect("in_flight").text, "hello ");
    }

    #[test]
    fn resolve_park_enforces_steps_one_to_seven_concurrency_and_scope() {
        let dir = temp_dir("resolve-park");
        let wal_dir = dir.join("wal");
        fs::create_dir_all(&wal_dir).expect("mkdir");
        let wal =
            SharedWalStore::new(WalLedgerStore::open(wal_dir.join("default.wal")).expect("wal"));
        let ch = SurfaceChannel::new(WorkItemId(42), 16, 64);

        let err_np = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 1,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 1,
                        expected_seq: 1,
                        approved: true,
                        approved_digest: None,
                        scope: None,
                        note: Some(String::from("ignored")),
                    },
                },
            )
            .unwrap_err();
        assert_eq!(err_np.code(), ErrorCode::NotParked);

        let (park, dig_hex) = make_park(5, 2, "write_file", Some(100));
        {
            let mut st = ch.v1_state().inner.lock().expect("lock");
            let mut cfg = test_cfg(&dir, 42);
            cfg.clock_offset_ms = Some(Arc::new(AtomicU64::new(500)));
            let now_ms = crate::session::wal_sync::v1_now_ms(&cfg);
            assert!(now_ms > 100);
            st.clock_cfg = Some(cfg);
            let s = st.sessions.get_mut(&42).expect("sess");
            s.wal = Some(wal.clone());
            s.turn_status = TurnLifecycleStatus::Parked;
            s.parked = Some(park);
        }
        let err_stale = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 2,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 2,
                        expected_seq: 4,
                        approved: true,
                        approved_digest: Some(dig_hex.clone()),
                        scope: None,
                        note: None,
                    },
                },
            )
            .unwrap_err();
        assert_eq!(err_stale.code(), ErrorCode::StalePark);

        let err_exp = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 3,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 2,
                        expected_seq: 5,
                        approved: true,
                        approved_digest: Some(dig_hex),
                        scope: None,
                        note: None,
                    },
                },
            )
            .unwrap_err();
        assert_eq!(err_exp.code(), ErrorCode::ParkExpired);

        let (park2, _dig2) = make_park(9, 3, "write_file", Some(100));
        {
            let mut st = ch.v1_state().inner.lock().expect("lock");
            let s = st.sessions.get_mut(&42).expect("sess");
            s.turn_status = TurnLifecycleStatus::Parked;
            s.parked = Some(park2);
        }
        let reject_expired = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 4,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 3,
                        expected_seq: 9,
                        approved: false,
                        approved_digest: None,
                        scope: None,
                        note: Some(String::from("bad")),
                    },
                },
            )
            .expect("step 3 approved:false on expired park must succeed");
        assert!(matches!(reject_expired, ResponseResult::Submit { .. }));

        let (park3, dig3) = make_park(12, 4, "write_file", None);
        {
            let mut st = ch.v1_state().inner.lock().expect("lock");
            let s = st.sessions.get_mut(&42).expect("sess");
            s.turn_status = TurnLifecycleStatus::Parked;
            s.parked = Some(park3);
        }
        let err_dig = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 5,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 4,
                        expected_seq: 12,
                        approved: true,
                        approved_digest: None,
                        scope: Some(ApprovalScope::Once),
                        note: None,
                    },
                },
            )
            .unwrap_err();
        assert_eq!(err_dig.code(), ErrorCode::DigestMismatch);

        let err_scope = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 6,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 4,
                        expected_seq: 12,
                        approved: true,
                        approved_digest: Some(dig3.clone()),
                        scope: Some(ApprovalScope::SessionNet),
                        note: None,
                    },
                },
            )
            .unwrap_err();
        assert_eq!(err_scope.code(), ErrorCode::BadRequest);

        let ok_res = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 7,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 4,
                        expected_seq: 12,
                        approved: true,
                        approved_digest: Some(dig3.clone()),
                        scope: Some(ApprovalScope::SessionWrites),
                        note: None,
                    },
                },
            )
            .expect("approve ok");
        assert!(matches!(ok_res, ResponseResult::Submit { .. }));

        let err_race = ch
            .v1_submit(
                None,
                Submission {
                    request_id: 8,
                    work_item_id: 42,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: 4,
                        expected_seq: 12,
                        approved: true,
                        approved_digest: Some(dig3),
                        scope: None,
                        note: None,
                    },
                },
            )
            .unwrap_err();
        assert_eq!(err_race.code(), ErrorCode::NotParked);
        assert_eq!(
            wal.lock().persisted_park_resolutions(WorkItemId(42)).len(),
            2
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dedup_window_over_1024_survives_wal_restart() {
        let dir = temp_dir("dedup-restart");
        let wal_dir = dir.join("wal");
        fs::create_dir_all(&wal_dir).expect("mkdir");
        let wal_path = wal_dir.join("default.wal");
        {
            let wal = SharedWalStore::new(WalLedgerStore::open(&wal_path).expect("open1"));
            let mut w = wal.lock();
            for seq in 1..=1025u64 {
                w.record_submission_accepted(
                    WorkItemId(42),
                    hexcore_memory::ledger_wal::PersistedSubmissionReceipt {
                        request_id: hexcore_kernel::ledger::RequestId(u128::from(seq)),
                        turn_id: None,
                        accepted_seq: seq,
                        lane: String::from("control"),
                    },
                )
                .expect("write sub");
            }
        }
        let wal2 = SharedWalStore::new(WalLedgerStore::open(&wal_path).expect("open2"));
        let receipts = wal2.lock().persisted_submissions(WorkItemId(42));
        assert_eq!(receipts.len(), 1024);
        assert_eq!(receipts[0].accepted_seq, 2);
        assert_eq!(receipts[1023].accepted_seq, 1025);

        let mut st = super::state::V1SessionState::new(
            42,
            String::from("default"),
            String::from("fake"),
            1000,
        );
        st.restore_wal_receipts(receipts, 1025);
        assert_eq!(st.sub_dedup.get(&2), Some(&(2, Lane::Control)));
        assert_eq!(st.sub_dedup.get(&1025), Some(&(1025, Lane::Control)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn surface_driver_fake_script_repark_switch_away_and_expiry() {
        let dir = temp_dir("e2e-repark");
        let script = r#"{
          "turns": [
            { "tool_calls": [ { "call_id": "tc-1", "tool_name": "write_file", "args_json": "{\"path\":\"a.txt\",\"content\":\"one\"}" } ] },
            { "tool_calls": [ { "call_id": "tc-2", "tool_name": "write_file", "args_json": "{\"path\":\"b.txt\",\"content\":\"two\"}" } ] },
            { "visible": "both written cleanly" }
          ]
        }"#;
        let mut fake = FakeLlmAdapter::from_script_json(script).expect("script");
        let cfg = test_cfg(&dir, 77);
        let ch = SurfaceChannel::new(WorkItemId(77), 32, 256);
        let spent = Arc::new(AtomicU64::new(0));

        let ch_worker = ch.clone();
        let cfg_worker = cfg.clone();
        let spent_worker = Arc::clone(&spent);
        let worker = thread::spawn(move || {
            let mut router = ModelRouter::from_backend(&mut fake);
            let tel = NoopTelemetryPort;
            InteractiveSurfaceDriver::run_loop(
                &ch_worker,
                &mut router,
                &cfg_worker,
                &spent_worker,
                &tel,
            );
        });

        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = ch.v1_hello(&[])
        else {
            panic!("hello");
        };
        let mut deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !ch.v1_state().inner.lock().expect("l").worker_attached {
            assert!(
                std::time::Instant::now() < deadline,
                "worker attach timeout"
            );
            thread::sleep(Duration::from_millis(5));
        }

        ch.v1_submit(
            None,
            Submission {
                request_id: 10,
                work_item_id: 77,
                kind: SubmissionKind::NewTurn {
                    text: String::from("write both"),
                    workflow: None,
                },
            },
        )
        .expect("new turn");

        let mut cursor = 0u64;
        let mut first_dig = String::new();
        let mut first_seq = 0u64;
        deadline = std::time::Instant::now() + Duration::from_secs(5);
        while first_dig.is_empty() && std::time::Instant::now() < deadline {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch.v1_poll_deltas(None, 77, cursor, &ep, 64, Some(50))
            {
                for ev in events {
                    cursor = ev.seq;
                    if let EventPayload::TurnParked {
                        approval, turn_id, ..
                    } = ev.payload
                    {
                        assert_eq!(turn_id, 1);
                        first_dig = approval.digest;
                        first_seq = ev.seq;
                    }
                }
            }
        }
        assert!(!first_dig.is_empty(), "expected first park");

        ch.v1_submit(
            None,
            Submission {
                request_id: 11,
                work_item_id: 77,
                kind: SubmissionKind::Control {
                    command: ControlCommand::SessionNew {
                        name: String::from("other"),
                    },
                },
            },
        )
        .expect("switch away while parked");
        let ResponseResult::Hello {
            active_work_item_id: active2,
            ..
        } = ch.v1_hello(&[])
        else {
            panic!("hello2");
        };
        assert_ne!(active2, 77);
        let ResponseResult::SessionInfo { session: s77 } = ch.v1_session_info(77).expect("info 77")
        else {
            panic!("info");
        };
        assert!(!s77.active);
        assert_eq!(s77.parked_seq, Some(first_seq));

        ch.v1_submit(
            None,
            Submission {
                request_id: 12,
                work_item_id: active2,
                kind: SubmissionKind::Control {
                    command: ControlCommand::SessionSwitch {
                        name: String::from("default"),
                    },
                },
            },
        )
        .expect("switch back");
        let mut switch_seq = 0u64;
        deadline = std::time::Instant::now() + Duration::from_secs(3);
        while switch_seq == 0 && std::time::Instant::now() < deadline {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch.v1_poll_deltas(None, 77, cursor, &ep, 64, Some(50))
            {
                for ev in events {
                    cursor = ev.seq;
                    if matches!(ev.payload, EventPayload::TurnParked { .. }) {
                        switch_seq = ev.seq;
                    }
                }
            }
        }
        assert!(
            switch_seq > first_seq,
            "switch back should re-emit turn_parked with fresh seq"
        );

        ch.v1_submit(
            None,
            Submission {
                request_id: 13,
                work_item_id: 77,
                kind: SubmissionKind::ResolvePark {
                    turn_id: 1,
                    expected_seq: switch_seq,
                    approved: true,
                    approved_digest: Some(first_dig),
                    scope: Some(ApprovalScope::Once),
                    note: None,
                },
            },
        )
        .expect("approve first");

        let mut second_dig = String::new();
        let mut second_seq = 0u64;
        deadline = std::time::Instant::now() + Duration::from_secs(5);
        while second_dig.is_empty() && std::time::Instant::now() < deadline {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch.v1_poll_deltas(None, 77, cursor, &ep, 64, Some(50))
            {
                for ev in events {
                    cursor = ev.seq;
                    if let EventPayload::TurnParked {
                        approval, turn_id, ..
                    } = ev.payload
                    {
                        assert_eq!(turn_id, 1);
                        second_dig = approval.digest;
                        second_seq = ev.seq;
                    }
                }
            }
        }
        assert!(
            !second_dig.is_empty(),
            "expected second write park on turn 1"
        );

        ch.v1_submit(
            None,
            Submission {
                request_id: 14,
                work_item_id: 77,
                kind: SubmissionKind::ResolvePark {
                    turn_id: 1,
                    expected_seq: second_seq,
                    approved: true,
                    approved_digest: Some(second_dig),
                    scope: Some(ApprovalScope::Once),
                    note: None,
                },
            },
        )
        .expect("approve second");

        let mut saw_done = false;
        let mut saw_none_cost = false;
        deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !saw_done && std::time::Instant::now() < deadline {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch.v1_poll_deltas(None, 77, cursor, &ep, 64, Some(50))
            {
                for ev in events {
                    cursor = ev.seq;
                    match ev.payload {
                        EventPayload::RuntimeTelemetry { turn_cost_uusd, .. } => {
                            saw_none_cost = turn_cost_uusd.is_none();
                        }
                        EventPayload::TurnDone {
                            turn_id,
                            stop_reason,
                            ..
                        } => {
                            assert_eq!(turn_id, 1);
                            assert_eq!(stop_reason, TurnStopReason::Completed);
                            saw_done = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(saw_done && saw_none_cost);
        assert_eq!(fs::read_to_string(dir.join("a.txt")).expect("a"), "one");
        assert_eq!(fs::read_to_string(dir.join("b.txt")).expect("b"), "two");

        ch.request_shutdown();
        worker.join().expect("worker join");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_park_expiry_reaper_emits_turn_stopped_and_turn_done() {
        let dir = temp_dir("auto-expiry");
        let script = r#"{
          "turns": [
            { "tool_calls": [ { "call_id": "tc-exp", "tool_name": "write_file", "args_json": "{\"path\":\"exp.txt\",\"content\":\"x\"}" } ] }
          ]
        }"#;
        let mut fake = FakeLlmAdapter::from_script_json(script).expect("script");
        let mut cfg = test_cfg(&dir, 88);
        cfg.park_ttl_ms = Some(1);
        cfg.auto_park_expiry = true;
        let ch = SurfaceChannel::new(WorkItemId(88), 16, 128);
        let spent = Arc::new(AtomicU64::new(0));
        let ch_worker = ch.clone();
        let worker = thread::spawn(move || {
            let mut router = ModelRouter::from_backend(&mut fake);
            let tel = NoopTelemetryPort;
            InteractiveSurfaceDriver::run_loop(&ch_worker, &mut router, &cfg, &spent, &tel);
        });

        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = ch.v1_hello(&[])
        else {
            panic!("hello");
        };
        let mut deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !ch.v1_state().inner.lock().expect("l").worker_attached {
            assert!(
                std::time::Instant::now() < deadline,
                "worker attach timeout"
            );
            thread::sleep(Duration::from_millis(5));
        }

        ch.v1_submit(
            None,
            Submission {
                request_id: 1,
                work_item_id: 88,
                kind: SubmissionKind::NewTurn {
                    text: String::from("park and expire"),
                    workflow: None,
                },
            },
        )
        .expect("new turn");

        let mut cursor = 0u64;
        let mut saw_stopped = false;
        let mut saw_done = false;
        deadline = std::time::Instant::now() + Duration::from_secs(5);
        while (!saw_stopped || !saw_done) && std::time::Instant::now() < deadline {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch.v1_poll_deltas(None, 88, cursor, &ep, 64, Some(50))
            {
                for ev in events {
                    cursor = ev.seq;
                    match ev.payload {
                        EventPayload::TurnStopped {
                            reason: hexcore_protocol::StopReason::ParkExpired,
                            ..
                        } => saw_stopped = true,
                        EventPayload::TurnDone {
                            stop_reason: TurnStopReason::ParkExpired,
                            status: hexcore_protocol::TurnDoneStatus::Interrupted,
                            success: false,
                            ..
                        } => saw_done = true,
                        _ => {}
                    }
                }
            }
        }
        assert!(
            saw_stopped && saw_done,
            "reaper must emit TurnStopped + TurnDone on expiry"
        );
        ch.request_shutdown();
        worker.join().expect("worker join");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restarted_parked_session_snapshot_includes_in_flight() {
        let dir = temp_dir("restart-park-inflight");
        let script1 = r#"{
          "turns": [
            { "tool_calls": [ { "call_id": "tc-1", "tool_name": "write_file", "args_json": "{\"path\":\"r.txt\",\"content\":\"hi\"}" } ] }
          ]
        }"#;
        let mut fake1 = FakeLlmAdapter::from_script_json(script1).expect("script1");
        let cfg1 = test_cfg(&dir, 91);
        let ch1 = SurfaceChannel::new(WorkItemId(91), 16, 128);
        let spent1 = Arc::new(AtomicU64::new(0));
        let ch1_w = ch1.clone();
        let cfg1_w = cfg1.clone();
        let w1 = thread::spawn(move || {
            let mut router = ModelRouter::from_backend(&mut fake1);
            let tel = NoopTelemetryPort;
            InteractiveSurfaceDriver::run_loop(&ch1_w, &mut router, &cfg1_w, &spent1, &tel);
        });
        let ResponseResult::Hello {
            stream_epoch: ep1, ..
        } = ch1.v1_hello(&[])
        else {
            panic!("hello1");
        };
        let mut dl = std::time::Instant::now() + Duration::from_secs(3);
        while !ch1.v1_state().inner.lock().expect("l").worker_attached {
            assert!(std::time::Instant::now() < dl);
            thread::sleep(Duration::from_millis(5));
        }
        ch1.v1_submit(
            None,
            Submission {
                request_id: 1,
                work_item_id: 91,
                kind: SubmissionKind::NewTurn {
                    text: String::from("park before restart"),
                    workflow: None,
                },
            },
        )
        .expect("new_turn");
        let mut cursor = 0u64;
        let mut parked = false;
        dl = std::time::Instant::now() + Duration::from_secs(5);
        while !parked && std::time::Instant::now() < dl {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch1.v1_poll_deltas(None, 91, cursor, &ep1, 64, Some(50))
            {
                for ev in events {
                    cursor = ev.seq;
                    if matches!(ev.payload, EventPayload::TurnParked { .. }) {
                        parked = true;
                    }
                }
            }
        }
        assert!(parked);
        ch1.request_shutdown();
        w1.join().expect("w1");

        let mut fake2 =
            FakeLlmAdapter::from_script_json(r#"{"turns":[{"visible":"ok"}]}"#).expect("s2");
        let cfg2 = test_cfg(&dir, 91);
        let ch2 = SurfaceChannel::new(WorkItemId(91), 16, 128);
        let spent2 = Arc::new(AtomicU64::new(0));
        let ch2_w = ch2.clone();
        let w2 = thread::spawn(move || {
            let mut router = ModelRouter::from_backend(&mut fake2);
            let tel = NoopTelemetryPort;
            InteractiveSurfaceDriver::run_loop(&ch2_w, &mut router, &cfg2, &spent2, &tel);
        });
        let ResponseResult::Hello {
            stream_epoch: ep2, ..
        } = ch2.v1_hello(&[])
        else {
            panic!("hello2");
        };
        let mut cursor2 = 0u64;
        let mut saw_recovered_park = false;
        dl = std::time::Instant::now() + Duration::from_secs(3);
        while !saw_recovered_park && std::time::Instant::now() < dl {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch2.v1_poll_deltas(None, 91, cursor2, &ep2, 64, Some(50))
            {
                for ev in events {
                    cursor2 = ev.seq;
                    if matches!(ev.payload, EventPayload::TurnParked { .. }) {
                        saw_recovered_park = true;
                    }
                }
            }
        }
        assert!(saw_recovered_park, "restart must re-emit turn_parked");
        let ResponseResult::Snapshot {
            turn_status,
            in_flight,
            parked: snap_parked,
            ..
        } = ch2.v1_snapshot(91).expect("snap")
        else {
            panic!("snapshot");
        };
        assert_eq!(turn_status, TurnLifecycleStatus::Parked);
        let inf = in_flight.expect("restarted parked session must include in_flight");
        assert_eq!(inf.turn_id, 1);
        assert!(snap_parked.is_some());
        ch2.request_shutdown();
        w2.join().expect("w2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transducer_repair_retry_emits_retract_before_repair_attempt() {
        let dir = temp_dir("retract-retry");
        let script = r#"{
          "turns": [
            { "reasoning": "draft thought", "visible": "Claim repo:missing_file.rs:1 fails." },
            { "visible": "Clean grounded synthesis." }
          ]
        }"#;
        let mut fake = FakeLlmAdapter::from_script_json(script).expect("script");
        let mut cfg = test_cfg(&dir, 92);
        cfg.neurosymbolic_arm.0 |= crate::session::NeurosymbolicArm::GROUNDED_TRANSDUCER.0;
        let ch = SurfaceChannel::new(WorkItemId(92), 16, 256);
        let spent = Arc::new(AtomicU64::new(0));
        let ch_w = ch.clone();
        let w = thread::spawn(move || {
            let mut router = ModelRouter::new(&mut fake);
            let tel = NoopTelemetryPort;
            InteractiveSurfaceDriver::run_loop(&ch_w, &mut router, &cfg, &spent, &tel);
        });
        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = ch.v1_hello(&[])
        else {
            panic!("hello");
        };
        let mut dl = std::time::Instant::now() + Duration::from_secs(3);
        while !ch.v1_state().inner.lock().expect("l").worker_attached {
            assert!(std::time::Instant::now() < dl);
            thread::sleep(Duration::from_millis(5));
        }
        ch.v1_submit(
            None,
            Submission {
                request_id: 1,
                work_item_id: 92,
                kind: SubmissionKind::NewTurn {
                    text: String::from("synthesize grounded"),
                    workflow: None,
                },
            },
        )
        .expect("new_turn");

        let mut cursor = 0u64;
        let mut saw_done = false;
        let mut collected = Vec::new();
        dl = std::time::Instant::now() + Duration::from_secs(5);
        while !saw_done && std::time::Instant::now() < dl {
            if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
                ch.v1_poll_deltas(None, 92, cursor, &ep, 64, Some(50))
            {
                for ev in events {
                    cursor = ev.seq;
                    if matches!(ev.payload, EventPayload::TurnDone { .. }) {
                        saw_done = true;
                    }
                    collected.push(ev);
                }
            }
        }
        assert!(saw_done);
        let start_seq = collected
            .iter()
            .find_map(|e| {
                matches!(e.payload, EventPayload::TurnStarted { turn_id: 1 }).then_some(e.seq)
            })
            .expect("turn_started");
        let retract_idx = collected
            .iter()
            .position(|e| matches!(e.payload, EventPayload::Retract { turn_id: 1, to_seq } if to_seq == start_seq))
            .expect("expected Retract { turn_id: 1, to_seq: start_seq }");
        let repair_text: String = collected[retract_idx + 1..]
            .iter()
            .filter_map(|e| match &e.payload {
                EventPayload::TextDelta { delta, .. } => Some(delta.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(repair_text, "Clean grounded synthesis.");
        let ResponseResult::Snapshot {
            turn_status,
            in_flight,
            ..
        } = ch.v1_snapshot(92).expect("snap")
        else {
            panic!("snap");
        };
        assert_eq!(turn_status, TurnLifecycleStatus::Sealed);
        assert!(in_flight.is_none());

        ch.request_shutdown();
        w.join().expect("w");
        let _ = fs::remove_dir_all(&dir);
    }
}
