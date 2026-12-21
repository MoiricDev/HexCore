use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use hexcore_kernel::lease::{ParkReason, ParkedTurnCheckpoint};
use hexcore_kernel::ledger::{
    EventId, SessionEvent, SessionEventRecord, ToolCallId, TurnId, WorkItemId,
};
use hexcore_memory::ledger_wal::WalLedgerStore;
use hexcore_ports::ledger_store::{
    LedgerRecoveryBundle, LedgerStoreError, LedgerStorePort, PreExecClaimRecord,
};
use hexcore_protocol::ApprovalScope;

use super::PersistentSession;
use super::types::{SessionConfig, ToolExecTrace};

#[derive(Clone)]
pub struct SharedWalStore(pub Arc<Mutex<WalLedgerStore>>);

impl SharedWalStore {
    #[must_use]
    pub fn new(store: WalLedgerStore) -> Self {
        Self(Arc::new(Mutex::new(store)))
    }

    pub fn lock(&self) -> MutexGuard<'_, WalLedgerStore> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl LedgerStorePort for SharedWalStore {
    fn append_events(
        &mut self,
        work_item_id: WorkItemId,
        records: &[SessionEventRecord],
    ) -> Result<Option<EventId>, LedgerStoreError> {
        self.lock().append_events(work_item_id, records)
    }

    fn record_head_checkout(
        &mut self,
        work_item_id: WorkItemId,
        target_head: Option<EventId>,
    ) -> Result<(), LedgerStoreError> {
        self.lock().record_head_checkout(work_item_id, target_head)
    }

    fn persist_pre_exec_claim(
        &mut self,
        claim: PreExecClaimRecord,
    ) -> Result<bool, LedgerStoreError> {
        self.lock().persist_pre_exec_claim(claim)
    }

    fn mark_claim_settled(
        &mut self,
        work_item_id: WorkItemId,
        tool_call_id: ToolCallId,
    ) -> Result<(), LedgerStoreError> {
        self.lock().mark_claim_settled(work_item_id, tool_call_id)
    }

    fn save_parked_checkpoint(
        &mut self,
        work_item_id: WorkItemId,
        checkpoint: Option<&ParkedTurnCheckpoint>,
    ) -> Result<(), LedgerStoreError> {
        self.lock().save_parked_checkpoint(work_item_id, checkpoint)
    }

    fn load_recovery_bundle(
        &self,
        work_item_id: WorkItemId,
    ) -> Result<LedgerRecoveryBundle, LedgerStoreError> {
        self.lock().load_recovery_bundle(work_item_id)
    }
}

#[must_use]
pub fn v1_now_ms(cfg: &SessionConfig) -> u64 {
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64);
    let atomic_off = cfg
        .clock_offset_ms
        .as_ref()
        .map_or(0, |a| a.load(Ordering::Acquire));
    let mut file_off = 0u64;
    if let Some(p) = &cfg.clock_offset_file
        && let Ok(raw) = std::fs::read_to_string(p)
        && let Ok(v) = raw.trim().parse::<u64>()
    {
        file_off = v;
    }
    base.saturating_add(atomic_off).saturating_add(file_off)
}

pub fn validate_resolve_park_scope(tool_name: &str, scope: ApprovalScope) -> Result<(), String> {
    match scope {
        ApprovalScope::Once => Ok(()),
        ApprovalScope::SessionNet => {
            if matches!(tool_name, "web_verify_fact" | "web_fetch_external") {
                Ok(())
            } else {
                Err(format!(
                    "scope `session_net` invalid for non-network tool `{tool_name}`"
                ))
            }
        }
        ApprovalScope::SessionWrites => {
            if matches!(
                tool_name,
                "patch_apply"
                    | "edit_file"
                    | "write_file"
                    | "exec_command"
                    | "profile_probe"
                    | "shell_exec"
            ) {
                Ok(())
            } else {
                Err(format!(
                    "scope `session_writes` invalid for non-write tool `{tool_name}`"
                ))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParkedApprovalDetails {
    pub turn_id: TurnId,
    pub rule_id: String,
    pub tool_name: String,
    pub canonical_args_json: String,
    pub confirm_prompt: String,
    pub prompt_digest: [u8; 32],
    pub expires_at_ms: Option<u64>,
    pub checkpoint_epoch: u64,
}

pub(crate) struct TurnRunHooks<'a, 'b> {
    pub extra_tools: Option<&'a mut dyn super::types::ExtraToolHandler>,
    pub on_delta: Option<super::types::DeltaCallback<'b>>,
}

pub(crate) struct TurnRunExtras {
    pub user_text: String,
    pub transducer_enabled: bool,
    pub cur_request_id: u128,
    pub grounded_prompt_snapshot: String,
    pub transducer_tokens: hexcore_kernel::telemetry::TokenBreakdown,
    pub transducer_cost: u64,
    pub pre_tool_execs: Vec<ToolExecTrace>,
}

impl PersistentSession {
    pub fn attach_shared_wal(&mut self, wal: SharedWalStore) {
        self.shared_wal = Some(wal.clone());
        self.ledger_store = Some(Box::new(wal));
    }

    #[must_use]
    pub fn shared_wal(&self) -> Option<&SharedWalStore> {
        self.shared_wal.as_ref()
    }

    #[must_use]
    pub fn config(&self) -> &SessionConfig {
        &self.cfg
    }

    /// Aborts an active or `Parked` turn, clearing `parked_checkpoint` in both kernel state
    /// and the attached [`LedgerStorePort`] WAL (`O(1)`).
    pub fn abort_active_or_parked_turn(&mut self) {
        if self.state.phase != hexcore_kernel::step::StepPhase::Phase1DeduplicateFence
            || self.state.turn_status == hexcore_kernel::ledger::TurnStatus::Parked
        {
            if let Err(err) = hexcore_kernel::step::step(
                &mut self.state,
                hexcore_kernel::step::CoreInput::UserAbort,
            ) {
                eprintln!("abort step failed: {err:?}");
            }
            if let Some(ref mut store) = self.ledger_store {
                if let Err(err) = store.save_parked_checkpoint(self.state.work_item_id, None) {
                    eprintln!("abort clear park failed: {err:?}");
                }
                if let Err(err) =
                    store.append_events(self.state.work_item_id, self.state.ledger.records())
                {
                    eprintln!("abort append events failed: {err:?}");
                }
            }
        }
    }

    #[must_use]
    pub const fn human_turn_count(&self) -> u64 {
        self.human_turn_count
    }

    pub fn set_human_turn_count_min(&mut self, min_val: u64) {
        self.human_turn_count = self.human_turn_count.max(min_val);
    }

    pub fn replay_park_resolved_flags(&self) {
        let Some(ref wal) = self.shared_wal else {
            return;
        };
        let list = wal
            .lock()
            .persisted_park_resolutions(self.state.work_item_id);
        for res in list {
            if !res.approved {
                continue;
            }
            match res.scope.as_str() {
                "session_writes" => self.session_writes_approved.store(true, Ordering::Release),
                "session_net" => self.session_net_approved.store(true, Ordering::Release),
                "forge_writes" => self.forge_writes_approved.store(true, Ordering::Release),
                _ => {}
            }
        }
    }

    #[must_use]
    pub fn parked_approval_details(&self) -> Option<ParkedApprovalDetails> {
        let cp = self.state.parked_checkpoint.as_ref()?;
        let ParkReason::HumanConfirm { prompt_digest, .. } = cp.reason else {
            return None;
        };
        let pending = cp.pending_tool.as_ref()?;
        Some(ParkedApprovalDetails {
            turn_id: cp.turn_id,
            rule_id: if cp.rule_id.is_empty() {
                String::from("Confirm")
            } else {
                cp.rule_id.clone()
            },
            tool_name: pending.tool_name.clone(),
            canonical_args_json: pending.args_json.clone(),
            confirm_prompt: if cp.confirm_prompt.is_empty() {
                String::from("Confirm pending action?")
            } else {
                cp.confirm_prompt.clone()
            },
            prompt_digest,
            expires_at_ms: cp.expires_at_ms,
            checkpoint_epoch: cp.checkpoint_epoch,
        })
    }

    pub fn apply_v1_approval_scope(&self, tool_name: &str, scope: ApprovalScope) {
        match scope {
            ApprovalScope::Once => {}
            ApprovalScope::SessionWrites | ApprovalScope::SessionNet => {
                self.record_session_scope_approval(tool_name);
            }
        }
    }
}

pub(crate) fn max_turn_id_in_events(
    records: &[SessionEventRecord],
    cp: Option<&ParkedTurnCheckpoint>,
) -> u64 {
    let mut best = cp.map_or(0, |c| c.turn_id.0);
    for rec in records {
        if let Some(tid) = rec.turn_id {
            best = best.max(tid.0);
        }
        if let SessionEvent::TurnParked { turn_id, .. }
        | SessionEvent::TurnSealed { turn_id }
        | SessionEvent::TurnResumed { turn_id, .. }
        | SessionEvent::SubmissionAccepted { turn_id, .. } = &rec.kind
        {
            best = best.max(turn_id.0);
        }
    }
    best
}
