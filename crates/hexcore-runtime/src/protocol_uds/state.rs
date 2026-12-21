use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hexcore_kernel::council::sha256_digest;
use hexcore_memory::ledger_wal::PersistedSubmissionReceipt;
use hexcore_protocol::{
    ApprovalScope, EventPayload, InFlightTurn, Lane, SequencedEvent, TurnLifecycleStatus,
    VisibleRecord, hex_encode_lower,
};

use super::model_health::ModelHealthRegistry;
use crate::SessionConfig;
use crate::session::wal_sync::SharedWalStore;

pub const MAX_EVENT_RING: usize = 1024;
pub const DEDUP_WINDOW_CAP: usize = 2048;
static EPOCH_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct V1ParkedState {
    pub turn_id: u64,
    pub seq: u64,
    pub digest_hex: String,
    pub digest_bytes: [u8; 32],
    pub expires_ms: Option<u64>,
    pub tool_name: String,
    pub event: SequencedEvent,
}

pub struct V1SessionState {
    pub work_item_id: u128,
    pub name: String,
    pub model_id: String,
    pub turn_status: TurnLifecycleStatus,
    pub created_ms: u64,
    pub last_activity_ms: u64,
    pub events: VecDeque<SequencedEvent>,
    pub head_seq: u64,
    pub next_seq: u64,
    pub visible_records: Vec<VisibleRecord>,
    pub active_head: Option<u64>,
    pub in_flight: Option<InFlightTurn>,
    pub delta_log: Vec<(u64, bool, String)>,
    pub parked: Option<V1ParkedState>,
    pub parked_workflow: Option<hexcore_ports::surface::WorkflowKind>,
    pub wal: Option<SharedWalStore>,
    pub sub_order: VecDeque<u128>,
    pub sub_dedup: BTreeMap<u128, (u64, Lane)>,
    pub next_accepted_seq: u64,
    pub pending_soft_interrupts: u32,
    pub pending_park_scopes: BTreeMap<u64, ApprovalScope>,
    pub pending_abort_for_expiry: bool,
    pub emitted_done_turns: BTreeSet<u64>,
    pub attempt_base_seq: u64,
    pub attempt_has_provisional: bool,
}

impl V1SessionState {
    #[must_use]
    pub fn new(work_item_id: u128, name: String, model_id: String, now_ms: u64) -> Self {
        Self {
            work_item_id,
            name,
            model_id,
            turn_status: TurnLifecycleStatus::Idle,
            created_ms: now_ms,
            last_activity_ms: now_ms,
            events: VecDeque::new(),
            head_seq: 0,
            next_seq: 1,
            visible_records: Vec::new(),
            active_head: None,
            in_flight: None,
            delta_log: Vec::new(),
            parked: None,
            parked_workflow: None,
            wal: None,
            sub_order: VecDeque::new(),
            sub_dedup: BTreeMap::new(),
            next_accepted_seq: 1,
            pending_soft_interrupts: 0,
            pending_park_scopes: BTreeMap::new(),
            pending_abort_for_expiry: false,
            emitted_done_turns: BTreeSet::new(),
            attempt_base_seq: 0,
            attempt_has_provisional: false,
        }
    }

    pub fn record_submission(&mut self, req_id: u128, seq: u64, lane: Lane) {
        self.next_accepted_seq = self.next_accepted_seq.max(seq.saturating_add(1));
        if let Some(slot) = self.sub_dedup.get_mut(&req_id) {
            *slot = (seq, lane);
            return;
        }
        if self.sub_order.len() == DEDUP_WINDOW_CAP
            && let Some(old) = self.sub_order.pop_front()
        {
            self.sub_dedup.remove(&old);
        }
        self.sub_order.push_back(req_id);
        self.sub_dedup.insert(req_id, (seq, lane));
    }

    pub fn restore_wal_receipts(&mut self, list: Vec<PersistedSubmissionReceipt>, max_seq: u64) {
        self.next_accepted_seq = self.next_accepted_seq.max(max_seq.saturating_add(1));
        for rec in list {
            let lane = Lane::parse(&rec.lane).unwrap_or(Lane::Control);
            self.record_submission(rec.request_id.0, rec.accepted_seq, lane);
        }
    }

    pub fn push_event(&mut self, payload: EventPayload) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.head_seq = seq;
        let ev = SequencedEvent {
            seq,
            work_item_id: self.work_item_id,
            payload: payload.clone(),
        };
        match payload {
            EventPayload::TurnStarted { turn_id } => {
                self.turn_status = TurnLifecycleStatus::Active;
                self.in_flight = Some(InFlightTurn {
                    turn_id,
                    text: String::new(),
                    reasoning: None,
                });
                self.delta_log.clear();
                self.emitted_done_turns.remove(&turn_id);
                self.attempt_base_seq = seq;
                self.attempt_has_provisional = false;
            }
            EventPayload::TextDelta { turn_id, ref delta } => {
                self.delta_log.push((seq, false, delta.clone()));
                if let Some(ref mut inf) = self.in_flight
                    && inf.turn_id == turn_id
                {
                    inf.text.push_str(delta);
                    self.attempt_has_provisional = true;
                }
            }
            EventPayload::ReasoningDelta { turn_id, ref delta } => {
                self.delta_log.push((seq, true, delta.clone()));
                if let Some(ref mut inf) = self.in_flight
                    && inf.turn_id == turn_id
                {
                    match inf.reasoning {
                        Some(ref mut r) => r.push_str(delta),
                        None => inf.reasoning = Some(delta.clone()),
                    }
                    self.attempt_has_provisional = true;
                }
            }
            EventPayload::Retract { turn_id, to_seq } => {
                self.delta_log.retain(|(s, _, _)| *s <= to_seq);
                if let Some(ref mut inf) = self.in_flight
                    && inf.turn_id == turn_id
                {
                    inf.text.clear();
                    let mut reasoning = String::new();
                    for (_, is_r, chunk) in &self.delta_log {
                        if *is_r {
                            reasoning.push_str(chunk);
                        } else {
                            inf.text.push_str(chunk);
                        }
                    }
                    inf.reasoning = (!reasoning.is_empty()).then_some(reasoning);
                    self.attempt_has_provisional = false;
                }
            }
            EventPayload::TurnDone {
                turn_id, status, ..
            } => {
                self.emitted_done_turns.insert(turn_id);
                self.in_flight = None;
                self.delta_log.clear();
                self.parked = None;
                self.parked_workflow = None;
                self.attempt_base_seq = 0;
                self.attempt_has_provisional = false;
                self.turn_status = match status {
                    hexcore_protocol::TurnDoneStatus::Sealed => TurnLifecycleStatus::Sealed,
                    hexcore_protocol::TurnDoneStatus::Interrupted => {
                        TurnLifecycleStatus::Interrupted
                    }
                };
            }
            _ => {}
        }
        if self.events.len() == MAX_EVENT_RING {
            self.events.pop_front();
        }
        self.events.push_back(ev);
        seq
    }

    pub fn touch_activity(&mut self, now_ms: u64) {
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        if let Some(ref wal) = self.wal
            && let Err(err) = wal.lock().record_session_meta(
                hexcore_kernel::ledger::WorkItemId(self.work_item_id),
                self.created_ms,
                self.last_activity_ms,
            )
        {
            eprintln!("wal meta update failed: {err:?}");
        }
    }
}

pub struct V1State {
    pub stream_epoch: String,
    pub active_work_item_id: u128,
    pub sessions: BTreeMap<u128, V1SessionState>,
    pub client_seq: u64,
    pub clients: BTreeMap<String, bool>,
    pub worker_attached: bool,
    pub wal_dir: Option<PathBuf>,
    pub clock_cfg: Option<SessionConfig>,
    pub configured_models: Vec<String>,
    pub pool_capabilities: Option<(bool, bool)>,
    pub sync_waiters: BTreeMap<u128, Arc<(Mutex<bool>, Condvar)>>,
}

pub struct V1ChannelState {
    pub inner: Mutex<V1State>,
    pub cvar: Condvar,
    pub model_health: Arc<ModelHealthRegistry>,
}

impl core::fmt::Debug for V1ChannelState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("V1ChannelState").finish_non_exhaustive()
    }
}

impl V1ChannelState {
    #[must_use]
    pub fn new(default_work_item_id: u128) -> Self {
        let now_ms = wall_now_ms();
        let mut sessions = BTreeMap::new();
        sessions.insert(
            default_work_item_id,
            V1SessionState::new(
                default_work_item_id,
                String::from("default"),
                String::from("unconfigured"),
                now_ms,
            ),
        );
        Self {
            inner: Mutex::new(V1State {
                stream_epoch: generate_stream_epoch(),
                active_work_item_id: default_work_item_id,
                sessions,
                client_seq: 0,
                clients: BTreeMap::new(),
                worker_attached: false,
                wal_dir: None,
                clock_cfg: None,
                configured_models: Vec::new(),
                pool_capabilities: None,
                sync_waiters: BTreeMap::new(),
            }),
            cvar: Condvar::new(),
            model_health: Arc::new(ModelHealthRegistry::new()),
        }
    }

    #[must_use]
    pub fn now_ms_from_state(st: &V1State) -> u64 {
        st.clock_cfg
            .as_ref()
            .map_or_else(wall_now_ms, crate::session::wal_sync::v1_now_ms)
    }
}

#[must_use]
pub fn wall_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

#[must_use]
pub fn generate_stream_epoch() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let cnt = EPOCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let seed = format!("{nanos}:{cnt}:{pid}:{:p}", &EPOCH_COUNTER);
    let dig = sha256_digest(seed.as_bytes());
    hex_encode_lower(&dig[..16])
}

#[must_use]
pub fn read_active_session_file(wal_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(wal_dir.join("active_session.state")).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}
