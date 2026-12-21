#![forbid(unsafe_code)]

//! Pure-Rust zero-FFI framed WAL implementation of [`LedgerStorePort`] (`Slice S3`).

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::lease::{ParkReason, ParkedToolSpec, ParkedTurnCheckpoint};
use hexcore_kernel::ledger::{
    AttemptId, CompositeEntryId, EventId, EventVisibility, HookDirection, RequestId, SessionEvent,
    SessionEventRecord, StepId, ToolCallId, TurnId, WorkItemId, WorkerId,
};
use hexcore_kernel::step::StepPhase;
use hexcore_ports::ledger_store::{
    LedgerRecoveryBundle, LedgerStoreError, LedgerStorePort, PreExecClaimRecord,
};

const DEDUP_WAL_CAPACITY: usize = 1024;
const PHASES: [StepPhase; 9] = {
    use StepPhase::*;
    [
        Phase1DeduplicateFence,
        Phase2AuditTokenPressure,
        Phase3DeriveStratifiedContext,
        Phase4ForwardPreModelHooks,
        Phase5StreamDualChannelInference,
        Phase6GateConcreteArgs,
        Phase7ParkOrDispatchSandboxed,
        Phase8SplitOutputAndAfterHooks,
        Phase9VerifySealReclaim,
    ]
};

fn corrupt(seq: u64, detail: impl Into<String>) -> LedgerStoreError {
    LedgerStoreError::CorruptRecord {
        seq,
        detail: detail.into(),
    }
}

fn io_err(e: std::io::Error) -> LedgerStoreError {
    LedgerStoreError::Io(e.to_string())
}

fn unsupported_park_label(reason: &ParkReason) -> Option<&'static str> {
    match reason {
        ParkReason::HumanConfirm { .. } => None,
        ParkReason::ChildAgent { .. } => Some("ChildAgent"),
        ParkReason::ExternalSignal { .. } => Some("ExternalSignal"),
    }
}

fn frame_start(frame: &str, wi: WorkItemId) -> String {
    format!(r#"{{"frame":"{frame}","work_item":"{}""#, wi.0)
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    out.push_str(&format!(r#","{key}":"#));
    push_json_escaped(out, val);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedSubmissionReceipt {
    pub request_id: RequestId,
    pub turn_id: Option<TurnId>,
    pub accepted_seq: u64,
    pub lane: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedParkResolution {
    pub turn_id: TurnId,
    pub approved: bool,
    pub scope: String,
}

#[derive(Default)]
struct WorkItemWalState {
    events: Vec<SessionEventRecord>,
    claims: BTreeMap<CompositeEntryId, PreExecClaimRecord>,
    claim_slot_by_tool: BTreeMap<ToolCallId, Vec<CompositeEntryId>>,
    parked: Option<ParkedTurnCheckpoint>,
    checked_out_head: Option<Option<EventId>>,
    sub_order: VecDeque<RequestId>,
    sub_dedup: BTreeMap<RequestId, PersistedSubmissionReceipt>,
    max_accepted_seq: u64,
    park_resolutions: Vec<PersistedParkResolution>,
    created_ms: Option<u64>,
    last_activity_ms: Option<u64>,
}

impl WorkItemWalState {
    fn record_sub(&mut self, rec: PersistedSubmissionReceipt) {
        self.max_accepted_seq = self.max_accepted_seq.max(rec.accepted_seq);
        if let Some(slot) = self.sub_dedup.get_mut(&rec.request_id) {
            *slot = rec;
            return;
        }
        if self.sub_order.len() == DEDUP_WAL_CAPACITY
            && let Some(old) = self.sub_order.pop_front()
        {
            self.sub_dedup.remove(&old);
        }
        self.sub_order.push_back(rec.request_id);
        self.sub_dedup.insert(rec.request_id, rec);
    }
}

/// Crash-safe zero-FFI WAL store implementing [`LedgerStorePort`].
pub struct WalLedgerStore {
    wal_path: Option<PathBuf>,
    writer: Option<BufWriter<File>>,
    items: BTreeMap<WorkItemId, WorkItemWalState>,
}

impl WalLedgerStore {
    /// Opens or recovers a [`WalLedgerStore`] backed by `path` (`O(N_wal)`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerStoreError> {
        let wal_path = path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
        let mut store = Self {
            wal_path: Some(wal_path.clone()),
            writer: None,
            items: BTreeMap::new(),
        };
        if wal_path.exists() {
            let file = File::open(&wal_path).map_err(io_err)?;
            for (idx, line_res) in BufReader::new(file).lines().enumerate() {
                let line = line_res.map_err(io_err)?;
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    store.replay_wal_line((idx + 1) as u64, trimmed)?;
                }
            }
        }
        for (wi, st) in &store.items {
            if let Some(ref cp) = st.parked
                && let Some(label) = unsupported_park_label(&cp.reason)
            {
                return Err(corrupt(
                    0,
                    format!("work_item {} has unsupported {label} park reason", wi.0),
                ));
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)
            .map_err(io_err)?;
        store.writer = Some(BufWriter::new(file));
        Ok(store)
    }

    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            wal_path: None,
            writer: None,
            items: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn wal_path(&self) -> Option<&Path> {
        self.wal_path.as_deref()
    }

    pub fn record_submission_accepted(
        &mut self,
        wi: WorkItemId,
        rec: PersistedSubmissionReceipt,
    ) -> Result<(), LedgerStoreError> {
        let mut out = frame_start("sub_accepted", wi);
        out.push_str(&format!(r#","req":"{}""#, rec.request_id.0));
        if let Some(tid) = rec.turn_id {
            out.push_str(&format!(r#","tid":{}"#, tid.0));
        }
        out.push_str(&format!(r#","seq":{}"#, rec.accepted_seq));
        push_kv_str(&mut out, "lane", &rec.lane);
        out.push('}');
        self.write_frame(&out)?;
        self.items.entry(wi).or_default().record_sub(rec);
        Ok(())
    }

    pub fn record_park_resolved(
        &mut self,
        wi: WorkItemId,
        res: PersistedParkResolution,
    ) -> Result<(), LedgerStoreError> {
        let mut out = frame_start("park_resolved", wi);
        out.push_str(&format!(
            r#","tid":{},"approved":{}"#,
            res.turn_id.0, res.approved
        ));
        push_kv_str(&mut out, "scope", &res.scope);
        out.push('}');
        self.write_frame(&out)?;
        self.items.entry(wi).or_default().park_resolutions.push(res);
        Ok(())
    }

    pub fn record_session_meta(
        &mut self,
        wi: WorkItemId,
        created_ms: u64,
        last_activity_ms: u64,
    ) -> Result<(), LedgerStoreError> {
        let mut out = frame_start("meta", wi);
        out.push_str(&format!(
            r#","created_ms":{created_ms},"last_activity_ms":{last_activity_ms}}}"#
        ));
        self.write_frame(&out)?;
        let st = self.items.entry(wi).or_default();
        st.created_ms = Some(created_ms);
        st.last_activity_ms = Some(last_activity_ms);
        Ok(())
    }

    #[must_use]
    pub fn persisted_submissions(&self, wi: WorkItemId) -> Vec<PersistedSubmissionReceipt> {
        self.items.get(&wi).map_or_else(Vec::new, |st| {
            st.sub_order
                .iter()
                .filter_map(|id| st.sub_dedup.get(id).cloned())
                .collect()
        })
    }

    #[must_use]
    pub fn max_accepted_seq(&self, wi: WorkItemId) -> u64 {
        self.items.get(&wi).map_or(0, |st| st.max_accepted_seq)
    }

    #[must_use]
    pub fn persisted_park_resolutions(&self, wi: WorkItemId) -> Vec<PersistedParkResolution> {
        self.items
            .get(&wi)
            .map_or_else(Vec::new, |st| st.park_resolutions.clone())
    }

    #[must_use]
    pub fn session_timestamps(&self, wi: WorkItemId) -> (Option<u64>, Option<u64>) {
        self.items
            .get(&wi)
            .map_or((None, None), |st| (st.created_ms, st.last_activity_ms))
    }

    fn write_frame(&mut self, json_line: &str) -> Result<(), LedgerStoreError> {
        if let Some(ref mut w) = self.writer {
            writeln!(w, "{json_line}").map_err(io_err)?;
            w.flush().map_err(io_err)?;
            w.get_ref().sync_data().map_err(io_err)?;
        }
        Ok(())
    }

    fn replay_wal_line(&mut self, seq: u64, raw: &str) -> Result<(), LedgerStoreError> {
        let root = Json::parse(raw).map_err(|detail| corrupt(seq, detail))?;
        let frame_kind = root
            .field("frame")
            .and_then(Json::as_str)
            .ok_or_else(|| corrupt(seq, "missing `frame` tag"))?;
        let work_item_id = WorkItemId(req_u128(&root, "work_item", seq)?);
        let state = self.items.entry(work_item_id).or_default();
        match frame_kind {
            "event" => {
                let rec = decode_event_record(&root, seq)?;
                match &rec.kind {
                    SessionEvent::SubmissionRecorded {
                        request_id,
                        turn_id,
                        accepted_seq,
                        lane,
                    } => {
                        state.record_sub(PersistedSubmissionReceipt {
                            request_id: *request_id,
                            turn_id: *turn_id,
                            accepted_seq: *accepted_seq,
                            lane: lane.clone(),
                        });
                    }
                    SessionEvent::ParkResolved {
                        turn_id,
                        approved,
                        scope,
                    } => {
                        state.park_resolutions.push(PersistedParkResolution {
                            turn_id: *turn_id,
                            approved: *approved,
                            scope: scope.clone(),
                        });
                    }
                    _ => {}
                }
                state.events.push(rec);
                state.checked_out_head = None;
            }
            "sub_accepted" => {
                state.record_sub(PersistedSubmissionReceipt {
                    request_id: RequestId(req_u128(&root, "req", seq)?),
                    turn_id: root.field("tid").and_then(Json::as_u64).map(TurnId),
                    accepted_seq: req_u64(&root, "seq", seq)?,
                    lane: req_str(&root, "lane", seq)?.to_owned(),
                });
            }
            "park_resolved" => {
                state.park_resolutions.push(PersistedParkResolution {
                    turn_id: TurnId(req_u64(&root, "tid", seq)?),
                    approved: req_bool(&root, "approved", seq)?,
                    scope: req_str(&root, "scope", seq)?.to_owned(),
                });
            }
            "meta" => {
                state.created_ms = Some(req_u64(&root, "created_ms", seq)?);
                state.last_activity_ms = Some(req_u64(&root, "last_activity_ms", seq)?);
            }
            "head_checkout" => {
                let head = match root.field("head") {
                    None | Some(Json::Null) => None,
                    Some(v) => Some(EventId(
                        v.as_u64_lenient()
                            .ok_or_else(|| corrupt(seq, "bad `head`"))?,
                    )),
                };
                state.checked_out_head = Some(head);
                state.parked = None;
            }
            "claim" => {
                let claim = decode_claim(&root, work_item_id, seq)?;
                let slots = state
                    .claim_slot_by_tool
                    .entry(claim.tool_call_id)
                    .or_default();
                if !slots.contains(&claim.slot) {
                    slots.push(claim.slot);
                }
                state.claims.insert(claim.slot, claim);
            }
            "claim_settled" => {
                let tc = ToolCallId(req_u64(&root, "tool_call_id", seq)?);
                if let Some(slots) = state.claim_slot_by_tool.get(&tc) {
                    for slot in slots {
                        if let Some(entry) = state.claims.get_mut(slot) {
                            entry.settled = true;
                        }
                    }
                }
            }
            "parked_set" => state.parked = Some(decode_parked(&root, work_item_id, seq)?),
            "parked_clear" => state.parked = None,
            other => return Err(corrupt(seq, format!("unknown WAL frame `{other}`"))),
        }
        Ok(())
    }
}

impl LedgerStorePort for WalLedgerStore {
    fn append_events(
        &mut self,
        work_item_id: WorkItemId,
        records: &[SessionEventRecord],
    ) -> Result<Option<EventId>, LedgerStoreError> {
        let already = self.items.get(&work_item_id).map_or(0, |s| s.events.len());
        if records.len() < already {
            return Err(corrupt(
                already as u64,
                "caller ledger shrank below persisted WAL length",
            ));
        }
        if already > 0
            && records[already - 1].id != self.items[&work_item_id].events[already - 1].id
        {
            return Err(corrupt(already as u64, "persisted prefix EventId mismatch"));
        }
        let mut frames = Vec::with_capacity(records.len().saturating_sub(already));
        for rec in &records[already..] {
            frames.push(encode_event_frame(work_item_id, rec));
        }
        for line in &frames {
            self.write_frame(line)?;
        }
        let newly_appended = already < records.len();
        let state = self.items.entry(work_item_id).or_default();
        state.events.extend_from_slice(&records[already..]);
        if newly_appended {
            state.checked_out_head = None;
        }
        Ok(state.events.last().map(|r| r.id))
    }

    fn record_head_checkout(
        &mut self,
        wi: WorkItemId,
        target_head: Option<EventId>,
    ) -> Result<(), LedgerStoreError> {
        let mut out = frame_start("head_checkout", wi);
        match target_head {
            Some(id) => out.push_str(&format!(r#","head":{}}}"#, id.0)),
            None => out.push_str(r#","head":null}"#),
        }
        self.write_frame(&out)?;
        let state = self.items.entry(wi).or_default();
        state.checked_out_head = Some(target_head);
        state.parked = None;
        Ok(())
    }

    fn persist_pre_exec_claim(
        &mut self,
        claim: PreExecClaimRecord,
    ) -> Result<bool, LedgerStoreError> {
        if let Some(existing) = self
            .items
            .get(&claim.work_item_id)
            .and_then(|s| s.claims.get(&claim.slot))
        {
            if existing.args_hash == claim.args_hash && existing.tool_name == claim.tool_name {
                return Ok(false);
            }
            return Err(LedgerStoreError::DuplicateConflictingClaim {
                work_item_id: claim.work_item_id,
                slot: claim.slot,
            });
        }
        let line = encode_claim_frame(&claim);
        self.write_frame(&line)?;
        let state = self.items.entry(claim.work_item_id).or_default();
        let slots = state
            .claim_slot_by_tool
            .entry(claim.tool_call_id)
            .or_default();
        if !slots.contains(&claim.slot) {
            slots.push(claim.slot);
        }
        state.claims.insert(claim.slot, claim);
        Ok(true)
    }

    fn mark_claim_settled(
        &mut self,
        work_item_id: WorkItemId,
        tool_call_id: ToolCallId,
    ) -> Result<(), LedgerStoreError> {
        let mut out = String::with_capacity(96);
        out.push_str(r#"{"frame":"claim_settled","work_item":"#);
        push_json_escaped(&mut out, &work_item_id.0.to_string());
        out.push_str(r#","tool_call_id":"#);
        out.push_str(&tool_call_id.0.to_string());
        out.push('}');
        self.write_frame(&out)?;

        let state = self.items.entry(work_item_id).or_default();
        if let Some(slots) = state.claim_slot_by_tool.get(&tool_call_id) {
            for slot in slots {
                if let Some(c) = state.claims.get_mut(slot) {
                    c.settled = true;
                }
            }
        }
        Ok(())
    }

    fn save_parked_checkpoint(
        &mut self,
        work_item_id: WorkItemId,
        checkpoint: Option<&ParkedTurnCheckpoint>,
    ) -> Result<(), LedgerStoreError> {
        match checkpoint {
            Some(cp) => {
                let line = encode_parked_frame(work_item_id, cp);
                self.write_frame(&line)?;
                self.items.entry(work_item_id).or_default().parked = Some(cp.clone());
            }
            None => {
                let mut out = frame_start("parked_clear", work_item_id);
                out.push('}');
                self.write_frame(&out)?;
                self.items.entry(work_item_id).or_default().parked = None;
            }
        }
        Ok(())
    }

    fn load_recovery_bundle(
        &self,
        work_item_id: WorkItemId,
    ) -> Result<LedgerRecoveryBundle, LedgerStoreError> {
        let Some(state) = self.items.get(&work_item_id) else {
            return Ok(LedgerRecoveryBundle::default());
        };
        if let Some(ref cp) = state.parked
            && let Some(label) = unsupported_park_label(&cp.reason)
        {
            return Err(corrupt(
                0,
                format!(
                    "work_item {} has unsupported {label} park reason",
                    work_item_id.0
                ),
            ));
        }
        let open_claims = state
            .claims
            .values()
            .filter(|c| !c.settled)
            .cloned()
            .collect();
        Ok(LedgerRecoveryBundle {
            events: state.events.clone(),
            open_claims,
            parked_checkpoint: state.parked.clone(),
            checked_out_head: state.checked_out_head,
        })
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(raw: &str, seq: u64) -> Result<[u8; 32], LedgerStoreError> {
    if raw.len() != 64 {
        return Err(corrupt(seq, "expected 64-char hex digest"));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        out[i] =
            (from_hex_nibble(bytes[i * 2], seq)? << 4) | from_hex_nibble(bytes[i * 2 + 1], seq)?;
    }
    Ok(out)
}

fn from_hex_nibble(b: u8, seq: u64) -> Result<u8, LedgerStoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(corrupt(seq, "invalid hex nibble")),
    }
}

fn req_str<'a>(obj: &'a Json, key: &str, seq: u64) -> Result<&'a str, LedgerStoreError> {
    obj.field(key)
        .and_then(Json::as_str)
        .ok_or_else(|| corrupt(seq, format!("missing `{key}`")))
}

fn req_u64(obj: &Json, key: &str, seq: u64) -> Result<u64, LedgerStoreError> {
    obj.field(key)
        .and_then(Json::as_u64)
        .ok_or_else(|| corrupt(seq, format!("missing u64 `{key}`")))
}

fn req_bool(obj: &Json, key: &str, seq: u64) -> Result<bool, LedgerStoreError> {
    obj.field(key)
        .and_then(Json::as_bool)
        .ok_or_else(|| corrupt(seq, format!("missing bool `{key}`")))
}

fn req_u128(obj: &Json, key: &str, seq: u64) -> Result<u128, LedgerStoreError> {
    req_str(obj, key, seq)?
        .parse::<u128>()
        .map_err(|_| corrupt(seq, format!("bad u128 `{key}`")))
}

fn encode_claim_frame(c: &PreExecClaimRecord) -> String {
    let mut out = frame_start("claim", c.work_item_id);
    out.push_str(&format!(
        r#","turn_seq":{},"step_seq":{},"attempt_seq":{},"slot":{},"tool_call_id":{}"#,
        c.slot.turn_seq, c.slot.step_seq, c.slot.attempt_seq, c.slot.slot, c.tool_call_id.0
    ));
    push_kv_str(&mut out, "tool_name", &c.tool_name);
    push_kv_str(&mut out, "args_hash", &hex_encode_32(&c.args_hash));
    out.push_str(&format!(r#","settled":{}}}"#, c.settled));
    out
}

fn decode_claim(
    obj: &Json,
    wi: WorkItemId,
    seq: u64,
) -> Result<PreExecClaimRecord, LedgerStoreError> {
    Ok(PreExecClaimRecord {
        work_item_id: wi,
        slot: CompositeEntryId {
            turn_seq: req_u64(obj, "turn_seq", seq)? as u32,
            step_seq: req_u64(obj, "step_seq", seq)? as u32,
            attempt_seq: req_u64(obj, "attempt_seq", seq)? as u16,
            slot: req_u64(obj, "slot", seq)? as u16,
        },
        tool_call_id: ToolCallId(req_u64(obj, "tool_call_id", seq)?),
        tool_name: req_str(obj, "tool_name", seq)?.to_owned(),
        args_hash: hex_decode_32(req_str(obj, "args_hash", seq)?, seq)?,
        settled: req_bool(obj, "settled", seq)?,
    })
}

fn encode_phase_code(p: StepPhase) -> u8 {
    PHASES
        .iter()
        .position(|x| *x == p)
        .map_or(1, |i| i as u8 + 1)
}

fn decode_phase_code(code: u64, seq: u64) -> Result<StepPhase, LedgerStoreError> {
    let p = code
        .checked_sub(1)
        .and_then(|v| PHASES.get(v as usize))
        .copied();
    p.ok_or_else(|| corrupt(seq, format!("invalid StepPhase code {code}")))
}

fn encode_tool_spec_json(out: &mut String, t: &ParkedToolSpec) {
    out.push_str(&format!(r#"{{"tool_call_id":{}"#, t.tool_call_id.0));
    push_kv_str(out, "tool_name", &t.tool_name);
    push_kv_str(out, "args_json", &t.args_json);
    out.push('}');
}

fn decode_tool_spec_json(obj: &Json, seq: u64) -> Result<ParkedToolSpec, LedgerStoreError> {
    Ok(ParkedToolSpec {
        tool_call_id: ToolCallId(req_u64(obj, "tool_call_id", seq)?),
        tool_name: req_str(obj, "tool_name", seq)?.to_owned(),
        args_json: req_str(obj, "args_json", seq)?.to_owned(),
    })
}

fn encode_parked_frame(wi: WorkItemId, cp: &ParkedTurnCheckpoint) -> String {
    let mut out = frame_start("parked_set", wi);
    out.push_str(&format!(
        r#","turn_id":{},"step_id":{},"step_seq":{},"resume_phase":{},"checkpoint_epoch":{}"#,
        cp.turn_id.0,
        cp.step_id.0,
        cp.step_seq,
        encode_phase_code(cp.resume_phase),
        cp.checkpoint_epoch
    ));
    if let Some(exp) = cp.expires_at_ms {
        out.push_str(&format!(r#","expires_at_ms":{exp}"#));
    }
    match &cp.reason {
        ParkReason::HumanConfirm {
            tool_call_id,
            prompt_digest,
        } => {
            out.push_str(&format!(
                r#","reason_tag":"confirm","reason_tc":{}"#,
                tool_call_id.0
            ));
            push_kv_str(&mut out, "prompt_digest", &hex_encode_32(prompt_digest));
        }
        ParkReason::ChildAgent { child_work_item } => {
            out.push_str(r#","reason_tag":"child""#);
            push_kv_str(&mut out, "child_work_item", &child_work_item.0.to_string());
        }
        ParkReason::ExternalSignal { signal_key } => {
            out.push_str(r#","reason_tag":"signal""#);
            push_kv_str(&mut out, "signal_key", signal_key);
        }
    }
    push_kv_str(&mut out, "rule_id", &cp.rule_id);
    push_kv_str(&mut out, "confirm_prompt", &cp.confirm_prompt);
    if let Some(ref pt) = cp.pending_tool {
        out.push_str(r#","pending_tool":"#);
        encode_tool_spec_json(&mut out, pt);
    }
    out.push_str(r#","siblings":["#);
    for (idx, sib) in cp.queued_sibling_tools.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        encode_tool_spec_json(&mut out, sib);
    }
    out.push_str("]}");
    out
}

fn decode_parked(
    obj: &Json,
    work_item_id: WorkItemId,
    seq: u64,
) -> Result<ParkedTurnCheckpoint, LedgerStoreError> {
    let reason = match req_str(obj, "reason_tag", seq)? {
        "confirm" => ParkReason::HumanConfirm {
            tool_call_id: ToolCallId(req_u64(obj, "reason_tc", seq)?),
            prompt_digest: hex_decode_32(req_str(obj, "prompt_digest", seq)?, seq)?,
        },
        "child" => ParkReason::ChildAgent {
            child_work_item: WorkItemId(req_u128(obj, "child_work_item", seq)?),
        },
        "signal" => ParkReason::ExternalSignal {
            signal_key: req_str(obj, "signal_key", seq)?.to_owned(),
        },
        other => return Err(corrupt(seq, format!("unknown ParkReason `{other}`"))),
    };
    let pending_tool = obj
        .field("pending_tool")
        .map(|pt| decode_tool_spec_json(pt, seq))
        .transpose()?;
    let mut queued_sibling_tools = Vec::new();
    if let Some(arr) = obj.field("siblings").and_then(Json::as_array) {
        for item in arr {
            queued_sibling_tools.push(decode_tool_spec_json(item, seq)?);
        }
    }
    let opt_s = |k| {
        obj.field(k)
            .and_then(Json::as_str)
            .map_or_else(String::new, str::to_owned)
    };
    Ok(ParkedTurnCheckpoint {
        work_item_id,
        turn_id: TurnId(req_u64(obj, "turn_id", seq)?),
        step_id: StepId(req_u64(obj, "step_id", seq)?),
        step_seq: req_u64(obj, "step_seq", seq)? as u32,
        resume_phase: decode_phase_code(req_u64(obj, "resume_phase", seq)?, seq)?,
        reason,
        rule_id: opt_s("rule_id"),
        confirm_prompt: opt_s("confirm_prompt"),
        pending_tool,
        queued_sibling_tools,
        checkpoint_epoch: req_u64(obj, "checkpoint_epoch", seq)?,
        expires_at_ms: obj.field("expires_at_ms").and_then(Json::as_u64),
    })
}

fn encode_event_frame(wi: WorkItemId, rec: &SessionEventRecord) -> String {
    let mut out = frame_start("event", wi);
    out.push_str(&format!(r#","id":{},"seq":{}"#, rec.id.0, rec.seq));
    if let Some(pid) = rec.parent_id {
        out.push_str(&format!(r#","parent_id":{}"#, pid.0));
    }
    if let Some(tid) = rec.turn_id {
        out.push_str(&format!(r#","turn_id":{}"#, tid.0));
    }
    if let Some(sid) = rec.step_id {
        out.push_str(&format!(r#","step_id":{}"#, sid.0));
    }
    if let Some(cid) = rec.composite_id {
        out.push_str(&format!(
            r#","c_turn":{},"c_step":{},"c_att":{},"c_slot":{}"#,
            cid.turn_seq, cid.step_seq, cid.attempt_seq, cid.slot
        ));
    }
    let vis = match rec.visibility {
        EventVisibility::Surface => 1u8,
        EventVisibility::AuditOnly => 0u8,
    };
    out.push_str(&format!(r#","vis":{vis},"ev":"#));
    encode_session_event(&mut out, &rec.kind);
    out.push('}');
    out
}

fn encode_session_event(out: &mut String, ev: &SessionEvent) {
    use SessionEvent::*;
    macro_rules! enc {
        ($t:literal $(, $nk:literal => $nv:expr)* $(; $($sk:literal => $sv:expr),+)?) => {{
            out.push_str(concat!(r#"{"t":""#, $t, r#"""#));
            $(out.push_str(&format!(concat!(r#",""#, $nk, r#"":{}"#), $nv));)*
            $($(push_kv_str(out, $sk, $sv);)+)?
            out.push('}');
        }};
    }
    match ev {
        SessionHeader {
            work_item_id: w,
            schema_version: s,
        } => enc!("SessionHeader", "sv" => s; "wi" => &w.0.to_string()),
        ForkSeedBoundary {
            parent_work_item: p,
            end_seed_event_id: s,
        } => enc!("ForkSeedBoundary", "seed" => s.0; "pwi" => &p.0.to_string()),
        LeaseFenced {
            epoch: e,
            holder: h,
        } => enc!("LeaseFenced", "ep" => e, "h" => h.0),
        SubmissionAccepted {
            request_id: r,
            turn_id: t,
        } => enc!("SubmissionAccepted", "tid" => t.0; "req" => &r.0.to_string()),
        SubmissionRecorded {
            request_id: r,
            turn_id: t,
            accepted_seq: sq,
            lane,
        } => {
            enc!("SubmissionRecorded", "seq" => sq; "req" => &r.0.to_string(), "lane" => lane);
            if let Some(tid) = t {
                out.pop();
                out.push_str(&format!(r#","tid":{}}}"#, tid.0));
            }
        }
        ParkResolved {
            turn_id: t,
            approved: a,
            scope,
        } => enc!("ParkResolved", "tid" => t.0, "approved" => a; "scope" => scope),
        AttemptFailed {
            attempt_id: a,
            reason_code: r,
            detail: d,
        } => enc!("AttemptFailed", "aid" => a.0, "rc" => r; "d" => d),
        HookAudit {
            hook_name: n,
            direction: d,
            verdict_code: v,
        } => {
            let dir = match d {
                HookDirection::BeforeModel => 0u8,
                HookDirection::AfterTool => 1u8,
            };
            enc!("HookAudit", "dir" => dir, "vc" => v; "n" => n);
        }
        ToolCallClaimed {
            tool_call_id: tc,
            tool_name: n,
            args_hash: h,
            idempotent_hint: i,
        } => enc!("ToolCallClaimed", "tc" => tc.0, "idem" => i; "n" => n, "h" => &hex_encode_32(h)),
        ToolCancelledBySteer {
            tool_call_id: tc,
            steer_request_id: r,
        } => enc!("ToolCancelledBySteer", "tc" => tc.0; "req" => &r.0.to_string()),
        TurnParked {
            turn_id: t,
            step_id: s,
            pending_call_id: p,
        } => {
            enc!("TurnParked", "tid" => t.0, "sid" => s.0);
            if let Some(tc) = p {
                out.pop();
                out.push_str(&format!(r#","tc":{}}}"#, tc.0));
            }
        }
        TurnResumed {
            turn_id: t,
            epoch: e,
        } => enc!("TurnResumed", "tid" => t.0, "ep" => e),
        CompactionCommitted {
            covered_through_event: c,
            summary_event_id: s,
            pressure_tokens: p,
        } => enc!("CompactionCommitted", "cov" => c.0, "sum" => s.0, "pt" => p),
        StepSealed {
            step_id: s,
            attempt_id: a,
        } => enc!("StepSealed", "sid" => s.0, "aid" => a.0),
        TurnSealed { turn_id: t } => enc!("TurnSealed", "tid" => t.0),
        FactCommitted {
            fact_id: f,
            status_code: s,
        } => enc!("FactCommitted", "fid" => f, "sc" => s),
        FactsInvalidatedByDigest {
            repo_hash: r,
            path_hash: p,
            count: c,
        } => enc!("FactsInvalidatedByDigest", "rh" => r, "cnt" => c; "ph" => &hex_encode_32(p)),
        SearchBranchSwitched {
            from_head: f,
            to_head: t,
            obligation_id: o,
        } => enc!("SearchBranchSwitched", "fh" => f.0, "th" => t.0, "ob" => o),
        PredictionSealed {
            probe_id: p,
            locus_id: l,
            hypothesis_id: h,
            expected_invariants_digest: d,
            prior_uncertainty_q16: u,
        } => {
            enc!("PredictionSealed", "pid" => p, "lid" => l, "hid" => h, "pu" => u; "dig" => &hex_encode_32(d))
        }
        PredictionSettled {
            probe_id: p,
            locus_id: l,
            prediction_error_q16: e,
            posterior_uncertainty_q16: u,
            compression_gain_q16: g,
            falsified: f,
        } => {
            enc!("PredictionSettled", "pid" => p, "lid" => l, "pe" => e, "po" => u, "cg" => g, "f" => f)
        }
        UserMessage { content } => enc!("UserMessage"; "c" => content),
        SteerInjected {
            request_id: r,
            content,
        } => enc!("SteerInjected"; "req" => &r.0.to_string(), "c" => content),
        AssistantMessage {
            visible_text: v,
            reasoning_content: r,
            interrupted: i,
        } => {
            enc!("AssistantMessage", "int" => i; "v" => v);
            if let Some(rc) = r {
                out.pop();
                push_kv_str(out, "r", rc);
                out.push('}');
            }
        }
        ToolCallProposed {
            tool_call_id: tc,
            tool_name: n,
            concrete_args_json: a,
        } => enc!("ToolCallProposed", "tc" => tc.0; "n" => n, "a" => a),
        ToolCallSettled {
            tool_call_id: tc,
            inline_preview: p,
            handle_ref: hr,
            is_error: e,
        } => {
            enc!("ToolCallSettled", "tc" => tc.0, "err" => e; "p" => p);
            if let Some(h) = hr {
                out.pop();
                push_kv_str(out, "hr", h);
                out.push('}');
            }
        }
        CompactionSummary {
            summary_text: s,
            covered_through_event: c,
        } => enc!("CompactionSummary", "cov" => c.0; "s" => s),
    }
}

fn decode_event_record(obj: &Json, seq: u64) -> Result<SessionEventRecord, LedgerStoreError> {
    let id = EventId(req_u64(obj, "id", seq)?);
    let rec_seq = req_u64(obj, "seq", seq)?;
    let parent_id = obj.field("parent_id").and_then(Json::as_u64).map(EventId);
    let turn_id = obj.field("turn_id").and_then(Json::as_u64).map(TurnId);
    let step_id = obj.field("step_id").and_then(Json::as_u64).map(StepId);
    let composite_id = if let Some(ct) = obj.field("c_turn").and_then(Json::as_u64) {
        Some(CompositeEntryId {
            turn_seq: ct as u32,
            step_seq: req_u64(obj, "c_step", seq)? as u32,
            attempt_seq: req_u64(obj, "c_att", seq)? as u16,
            slot: req_u64(obj, "c_slot", seq)? as u16,
        })
    } else {
        None
    };
    let visibility = match req_u64(obj, "vis", seq)? {
        1 => EventVisibility::Surface,
        0 => EventVisibility::AuditOnly,
        other => return Err(corrupt(seq, format!("bad vis {other}"))),
    };
    let ev_obj = obj.field("ev").ok_or_else(|| corrupt(seq, "missing ev"))?;
    Ok(SessionEventRecord {
        id,
        parent_id,
        seq: rec_seq,
        turn_id,
        step_id,
        composite_id,
        visibility,
        kind: decode_session_event(ev_obj, seq)?,
    })
}

fn decode_session_event(ev: &Json, seq: u64) -> Result<SessionEvent, LedgerStoreError> {
    use SessionEvent::*;
    let u = |k| req_u64(ev, k, seq);
    let u128_ = |k| req_u128(ev, k, seq);
    let s = |k| req_str(ev, k, seq).map(str::to_owned);
    let b = |k| req_bool(ev, k, seq);
    let h32 = |k| hex_decode_32(req_str(ev, k, seq)?, seq);
    let os = |k| ev.field(k).and_then(Json::as_str).map(str::to_owned);
    macro_rules! dec { ($var:ident, $($f:ident : $v:expr),+) => { Ok($var { $($f: $v),+ }) }; }
    match req_str(ev, "t", seq)? {
        "SessionHeader" => {
            dec!(SessionHeader, work_item_id: WorkItemId(u128_("wi")?), schema_version: u("sv")? as u16)
        }
        "ForkSeedBoundary" => {
            dec!(ForkSeedBoundary, parent_work_item: WorkItemId(u128_("pwi")?), end_seed_event_id: EventId(u("seed")?))
        }
        "LeaseFenced" => dec!(LeaseFenced, epoch: u("ep")?, holder: WorkerId(u("h")?)),
        "SubmissionAccepted" => {
            dec!(SubmissionAccepted, request_id: RequestId(u128_("req")?), turn_id: TurnId(u("tid")?))
        }
        "SubmissionRecorded" => {
            dec!(SubmissionRecorded, request_id: RequestId(u128_("req")?), turn_id: ev.field("tid").and_then(Json::as_u64).map(TurnId), accepted_seq: u("seq")?, lane: s("lane")?)
        }
        "ParkResolved" => {
            dec!(ParkResolved, turn_id: TurnId(u("tid")?), approved: b("approved")?, scope: s("scope")?)
        }
        "AttemptFailed" => {
            dec!(AttemptFailed, attempt_id: AttemptId(u("aid")? as u32), reason_code: u("rc")? as u16, detail: s("d")?)
        }
        "HookAudit" => {
            dec!(HookAudit, hook_name: s("n")?, direction: match u("dir")? { 0 => HookDirection::BeforeModel, 1 => HookDirection::AfterTool, other => return Err(corrupt(seq, format!("bad dir {other}"))) }, verdict_code: u("vc")? as u8)
        }
        "ToolCallClaimed" => {
            dec!(ToolCallClaimed, tool_call_id: ToolCallId(u("tc")?), tool_name: s("n")?, args_hash: h32("h")?, idempotent_hint: b("idem")?)
        }
        "ToolCancelledBySteer" => {
            dec!(ToolCancelledBySteer, tool_call_id: ToolCallId(u("tc")?), steer_request_id: RequestId(u128_("req")?))
        }
        "TurnParked" => {
            dec!(TurnParked, turn_id: TurnId(u("tid")?), step_id: StepId(u("sid")?), pending_call_id: ev.field("tc").and_then(Json::as_u64).map(ToolCallId))
        }
        "TurnResumed" => dec!(TurnResumed, turn_id: TurnId(u("tid")?), epoch: u("ep")?),
        "CompactionCommitted" => {
            dec!(CompactionCommitted, covered_through_event: EventId(u("cov")?), summary_event_id: EventId(u("sum")?), pressure_tokens: u("pt")?)
        }
        "StepSealed" => {
            dec!(StepSealed, step_id: StepId(u("sid")?), attempt_id: AttemptId(u("aid")? as u32))
        }
        "TurnSealed" => dec!(TurnSealed, turn_id: TurnId(u("tid")?)),
        "FactCommitted" => dec!(FactCommitted, fact_id: u("fid")?, status_code: u("sc")? as u8),
        "FactsInvalidatedByDigest" => {
            dec!(FactsInvalidatedByDigest, repo_hash: u("rh")?, path_hash: h32("ph")?, count: u("cnt")? as u32)
        }
        "SearchBranchSwitched" => {
            dec!(SearchBranchSwitched, from_head: EventId(u("fh")?), to_head: EventId(u("th")?), obligation_id: u("ob")?)
        }
        "PredictionSealed" => {
            dec!(PredictionSealed, probe_id: u("pid")?, locus_id: u("lid")? as u32, hypothesis_id: u("hid")?, expected_invariants_digest: h32("dig")?, prior_uncertainty_q16: u("pu")? as u16)
        }
        "PredictionSettled" => {
            dec!(PredictionSettled, probe_id: u("pid")?, locus_id: u("lid")? as u32, prediction_error_q16: u("pe")? as u16, posterior_uncertainty_q16: u("po")? as u16, compression_gain_q16: u("cg")? as u16, falsified: b("f")?)
        }
        "UserMessage" => dec!(UserMessage, content: s("c")?),
        "SteerInjected" => {
            dec!(SteerInjected, request_id: RequestId(u128_("req")?), content: s("c")?)
        }
        "AssistantMessage" => {
            dec!(AssistantMessage, visible_text: s("v")?, reasoning_content: os("r"), interrupted: b("int")?)
        }
        "ToolCallProposed" => {
            dec!(ToolCallProposed, tool_call_id: ToolCallId(u("tc")?), tool_name: s("n")?, concrete_args_json: s("a")?)
        }
        "ToolCallSettled" => {
            dec!(ToolCallSettled, tool_call_id: ToolCallId(u("tc")?), inline_preview: s("p")?, handle_ref: os("hr"), is_error: b("err")?)
        }
        "CompactionSummary" => {
            dec!(CompactionSummary, summary_text: s("s")?, covered_through_event: EventId(u("cov")?))
        }
        other => Err(corrupt(seq, format!("unknown SessionEvent `{other}`"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::step::{
        CoreInput, CoreState, EffectCommand, InterventionVerdict, TokenBudgetSnapshot,
        recover_from_persisted, replay_from_log, step,
    };

    fn budget() -> TokenBudgetSnapshot {
        TokenBudgetSnapshot {
            usable_input_tokens: 32_000,
            pressure_tokens: 1_000,
            shadow_delta_tokens: 0,
        }
    }

    #[test]
    fn wal_ledger_store_persists_events_claims_parked_checkpoints_and_replays_after_crash() {
        let dir =
            std::env::temp_dir().join(format!("hexcore-ledger-wal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_file = dir.join("session_ledger.wal");

        let wi = WorkItemId(0xDEAD_BEEF_CAFE_0001_u128);
        let slot = CompositeEntryId {
            turn_seq: 1,
            step_seq: 1,
            attempt_seq: 1,
            slot: 0,
        };

        {
            let mut store = WalLedgerStore::open(&wal_file).unwrap();
            let mut state = CoreState::new(wi, 8);
            state.next_park_expires_at_ms = Some(60_000);

            for inp in [
                CoreInput::Submit {
                    request_id: RequestId(1),
                    turn_id: TurnId(1),
                    text: String::from("deploy release"),
                },
                CoreInput::LeaseReady {
                    epoch: 0,
                    budget: budget(),
                },
                CoreInput::ContextProjected {
                    zone1_prefix_hash: 42,
                    zone2_tail_seq: 1,
                },
                CoreInput::PreModelCleared,
                CoreInput::ModelStreamFinished {
                    attempt_id: AttemptId(1),
                    proposed_tools: vec![(
                        ToolCallId(1),
                        String::from("write_file"),
                        String::from("{\"rel_path\":\"a.txt\"}"),
                    )],
                },
                CoreInput::InterventionResolved {
                    tool_call_id: ToolCallId(1),
                    verdict: InterventionVerdict::Confirm {
                        prompt_digest: [0x5A; 32],
                    },
                },
            ] {
                step(&mut state, inp).unwrap();
            }

            let created = store
                .persist_pre_exec_claim(PreExecClaimRecord {
                    work_item_id: wi,
                    slot,
                    tool_call_id: ToolCallId(1),
                    tool_name: String::from("write_file"),
                    args_hash: [0x11; 32],
                    settled: false,
                })
                .unwrap();
            assert!(created);

            // Idempotent retry returns Ok(false); conflicting hash returns DuplicateConflictingClaim.
            let retry = store
                .persist_pre_exec_claim(PreExecClaimRecord {
                    work_item_id: wi,
                    slot,
                    tool_call_id: ToolCallId(1),
                    tool_name: String::from("write_file"),
                    args_hash: [0x11; 32],
                    settled: false,
                })
                .unwrap();
            assert!(!retry);
            assert!(matches!(
                store.persist_pre_exec_claim(PreExecClaimRecord {
                    work_item_id: wi,
                    slot,
                    tool_call_id: ToolCallId(1),
                    tool_name: String::from("write_file"),
                    args_hash: [0x22; 32],
                    settled: false,
                }),
                Err(LedgerStoreError::DuplicateConflictingClaim { .. })
            ));

            step(
                &mut state,
                CoreInput::PreExecClaimPersisted {
                    tool_call_id: ToolCallId(1),
                },
            )
            .unwrap();

            store.append_events(wi, state.ledger.records()).unwrap();
            store
                .save_parked_checkpoint(wi, state.parked_checkpoint.as_ref())
                .unwrap();
        }

        // Simulate process restart: reload cold from WAL and verify replay_from_log succeeds.
        let mut recovered = WalLedgerStore::open(&wal_file).unwrap();
        let bundle = recovered.load_recovery_bundle(wi).unwrap();
        assert_eq!(bundle.open_claims.len(), 1);
        assert!(bundle.parked_checkpoint.is_some());
        let cp = bundle.parked_checkpoint.unwrap();
        assert_eq!(cp.expires_at_ms, Some(60_000));
        assert_eq!(
            cp.reason,
            ParkReason::HumanConfirm {
                tool_call_id: ToolCallId(1),
                prompt_digest: [0x5A; 32],
            }
        );

        replay_from_log(wi, &bundle.events, &[], 8).unwrap();
        let mut rehydrated = recover_from_persisted(wi, &bundle.events, Some(cp), 8).unwrap();
        assert_eq!(rehydrated.ledger.len(), bundle.events.len());

        // Resume the cold-rehydrated CoreState across process boundary using matching Confirm digest!
        step(
            &mut rehydrated,
            CoreInput::ResumeParked {
                turn_id: TurnId(1),
                approved: true,
                note: Some(String::from("approved after cold restart")),
                epoch: 1,
                approved_digest: Some([0x5A; 32]),
                now_ms: 10_000,
            },
        )
        .unwrap();
        let resumed_out = step(
            &mut rehydrated,
            CoreInput::LeaseReady {
                epoch: 1,
                budget: budget(),
            },
        )
        .unwrap();
        assert!(
            resumed_out
                .effects
                .iter()
                .any(|e| matches!(e, EffectCommand::DispatchSandboxedTool { .. }))
        );

        recovered.mark_claim_settled(wi, ToolCallId(1)).unwrap();
        recovered.save_parked_checkpoint(wi, None).unwrap();
        let cleared = recovered.load_recovery_bundle(wi).unwrap();
        assert!(cleared.open_claims.is_empty());
        assert!(cleared.parked_checkpoint.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_rejects_invalid_hook_direction_and_settles_multi_attempt_claims() {
        let dir = std::env::temp_dir().join(format!(
            "hexcore-ledger-wal-hardening-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bad_wal = dir.join("bad_hook_dir.wal");
        fs::write(
            &bad_wal,
            r#"{"frame":"event","work_item":"1","id":1,"seq":0,"vis":0,"ev":{"t":"HookAudit","n":"h","dir":99,"vc":0}}"#,
        )
        .unwrap();
        assert!(matches!(
            WalLedgerStore::open(&bad_wal),
            Err(LedgerStoreError::CorruptRecord { seq: 1, .. })
        ));

        let multi_wal = dir.join("multi_slot.wal");
        let wi = WorkItemId(77);
        {
            let mut store = WalLedgerStore::open(&multi_wal).unwrap();
            for attempt_seq in [1u16, 2u16] {
                assert!(
                    store
                        .persist_pre_exec_claim(PreExecClaimRecord {
                            work_item_id: wi,
                            slot: CompositeEntryId {
                                turn_seq: 1,
                                step_seq: 1,
                                attempt_seq,
                                slot: 0,
                            },
                            tool_call_id: ToolCallId(1),
                            tool_name: String::from("patch_apply"),
                            args_hash: [attempt_seq as u8; 32],
                            settled: false,
                        })
                        .unwrap()
                );
            }
            store.mark_claim_settled(wi, ToolCallId(1)).unwrap();
            assert!(
                store
                    .load_recovery_bundle(wi)
                    .unwrap()
                    .open_claims
                    .is_empty()
            );
        }

        let reopened = WalLedgerStore::open(&multi_wal).unwrap();
        assert!(
            reopened
                .load_recovery_bundle(wi)
                .unwrap()
                .open_claims
                .is_empty()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_v1_backwards_compat_non_confirm_fail_closed_and_receipts() {
        let dir = std::env::temp_dir().join(format!("hexcore-wal-v1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1) Old parked checkpoint without rule_id / confirm_prompt decodes cleanly.
        let legacy_wal = dir.join("legacy.wal");
        fs::write(
            &legacy_wal,
            r#"{"frame":"parked_set","work_item":"1","turn_id":1,"step_id":2,"step_seq":1,"resume_phase":6,"reason_tag":"confirm","reason_tc":3,"prompt_digest":"0000000000000000000000000000000000000000000000000000000000000000","checkpoint_epoch":0,"siblings":[]}"#,
        )
        .unwrap();
        let store = WalLedgerStore::open(&legacy_wal).unwrap();
        let cp = store
            .load_recovery_bundle(WorkItemId(1))
            .unwrap()
            .parked_checkpoint
            .unwrap();
        assert_eq!(cp.rule_id, "");
        assert_eq!(cp.confirm_prompt, "");

        // 2) Persisted ChildAgent / ExternalSignal parks fail closed on startup naming the work item.
        let bad_child = dir.join("child.wal");
        fs::write(
            &bad_child,
            r#"{"frame":"parked_set","work_item":"99","turn_id":1,"step_id":2,"step_seq":1,"resume_phase":6,"reason_tag":"child","child_work_item":"5","checkpoint_epoch":0,"siblings":[]}"#,
        )
        .unwrap();
        match WalLedgerStore::open(&bad_child) {
            Err(LedgerStoreError::CorruptRecord { detail, .. }) => {
                assert!(
                    detail.contains("99") && detail.contains("ChildAgent"),
                    "got: {detail}"
                );
            }
            Err(_) => panic!("expected CorruptRecord"),
            Ok(_) => panic!("expected non-HumanConfirm park to fail"),
        }

        // 3) Submission receipts & ParkResolved persist and replay (1024+ entries).
        let v1_wal = dir.join("v1.wal");
        {
            let mut s = WalLedgerStore::open(&v1_wal).unwrap();
            for idx in 1..=1030u128 {
                s.record_submission_accepted(
                    WorkItemId(7),
                    PersistedSubmissionReceipt {
                        request_id: RequestId(idx),
                        turn_id: Some(TurnId(1)),
                        accepted_seq: idx as u64,
                        lane: String::from("control"),
                    },
                )
                .unwrap();
            }
            s.record_park_resolved(
                WorkItemId(7),
                PersistedParkResolution {
                    turn_id: TurnId(1),
                    approved: true,
                    scope: String::from("session_writes"),
                },
            )
            .unwrap();
        }
        let s2 = WalLedgerStore::open(&v1_wal).unwrap();
        assert_eq!(s2.persisted_submissions(WorkItemId(7)).len(), 1024);
        assert_eq!(s2.max_accepted_seq(WorkItemId(7)), 1030);
        assert_eq!(s2.persisted_park_resolutions(WorkItemId(7)).len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
