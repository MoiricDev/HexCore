//! One-shot [`SessionDriver`] wrapper delegating directly to [`super::PersistentSession`].

use std::collections::BTreeSet;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::ledger::{AttemptId, SessionEvent, SessionEventRecord, TurnStatus, WorkerId};
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_sandbox::LinuxOsSandbox;

use super::PersistentSession;
use super::effects::flush_ledger_events;
use super::types::{DeltaCallback, ExtraToolHandler, ModelRouter, SessionConfig, SessionOutcome};

/// Canonical single-brain bounded multi-turn session driver.
pub struct SessionDriver;

impl SessionDriver {
    /// Drives a bounded multi-turn session through all 9 Sans-I/O kernel phases,
    /// `ModelRouter`, per-step `StepArena`, cross-step `SessionSpillStore`, `PolicyGate`,
    /// `WorkspaceTools<LinuxConfinedFs>`, and `TelemetryPort`.
    pub fn run(
        router: &mut ModelRouter<'_>,
        cfg: &SessionConfig,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        extra_tools: Option<&mut dyn ExtraToolHandler>,
        on_delta: Option<DeltaCallback<'_>>,
    ) -> SessionOutcome {
        let mut sandbox = LinuxOsSandbox::default();
        Self::run_with_sandbox(
            router,
            cfg,
            spent_nusd,
            telemetry,
            extra_tools,
            on_delta,
            &mut sandbox,
        )
    }

    /// Drives a one-shot session with an explicit [`OsSandboxPort`] backend (used by offline unit
    /// tests and custom OS sandboxes).
    pub fn run_with_sandbox<S: OsSandboxPort>(
        router: &mut ModelRouter<'_>,
        cfg: &SessionConfig,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        extra_tools: Option<&mut dyn ExtraToolHandler>,
        on_delta: Option<DeltaCallback<'_>>,
        sandbox: &mut S,
    ) -> SessionOutcome {
        let t_start = Instant::now();
        let extra_ref: Option<&dyn ExtraToolHandler> =
            extra_tools.as_deref().map(|h| h as &dyn ExtraToolHandler);
        let mut session = match PersistentSession::open(cfg.clone(), router, extra_ref) {
            Ok(s) => s,
            Err(err) => {
                let conv = cfg
                    .convergence_override
                    .unwrap_or(cfg.dialect.convergence_policy);
                return failed_outcome(
                    cfg.dialect.custody.as_str(),
                    cfg.dialect.fidelity.as_str(),
                    conv.as_str(),
                    err,
                    t_start.elapsed().as_millis(),
                );
            }
        };
        session.run_user_turn(
            &cfg.user_prompt,
            router,
            spent_nusd,
            telemetry,
            extra_tools,
            on_delta,
            sandbox,
        )
    }
}

pub(crate) fn failed_outcome(
    custody: &'static str,
    fidelity: &'static str,
    convergence_policy: &'static str,
    err: String,
    wall_ms: u128,
) -> SessionOutcome {
    SessionOutcome {
        status: "error",
        custody,
        fidelity,
        convergence_policy,
        turns: 0,
        tool_calls: 0,
        tokens: TokenBreakdown::default(),
        verified_citations: 0,
        ungrounded_citations: 0,
        invalid_citations: 0,
        verified_symbols: 0,
        ungrounded_symbols: 0,
        model_inefficiencies: Vec::new(),
        harness_inefficiencies: Vec::new(),
        trajectory: Vec::new(),
        cost_nusd: 0,
        wall_ms,
        final_visible: String::new(),
        verified_read_paths: BTreeSet::new(),
        error: Some(err),
    }
}

impl PersistentSession {
    /// Replaces the trailing sealed draft `AssistantMessage` on the active DAG branch with
    /// the arbiter-repaired visible text and flushes the append-only frames to WAL.
    pub(crate) fn persist_arbiter_repaired_message(
        &mut self,
        repaired_text: &str,
    ) -> Result<(), String> {
        if self.state.turn_status != TurnStatus::Sealed {
            return Ok(());
        }
        let branch = self.state.ledger.active_branch();
        let Some(last_tid) = branch.iter().rev().find_map(|r| r.turn_id) else {
            return Ok(());
        };
        let (mut rewind_target, mut step_id, mut composite_id) =
            (self.state.ledger.active_head, None, None);
        for rec in branch.iter().rev() {
            if rec.turn_id != Some(last_tid) {
                break;
            }
            match &rec.kind {
                SessionEvent::TurnSealed { .. } | SessionEvent::StepSealed { .. } => {
                    rewind_target = rec.parent_id;
                }
                SessionEvent::AssistantMessage { .. } => {
                    rewind_target = rec.parent_id;
                    step_id = rec.step_id;
                    composite_id = rec.composite_id.map(|mut c| {
                        c.attempt_seq = c.attempt_seq.saturating_add(1);
                        c
                    });
                    break;
                }
                _ => break,
            }
        }
        let guard = self
            .state
            .lease
            .claim_lease(WorkerId(1), self.state.lease.epoch)
            .map_err(|e| format!("arbiter repair lease claim failed: {e:?}"))?;
        let attempt_id = AttemptId(u32::from(composite_id.map_or(1, |c| c.attempt_seq)));
        let append_res: Result<(), String> = (|| {
            if let Some(pid) = rewind_target {
                self.state
                    .ledger
                    .checkout_branch(pid, guard.proof())
                    .map_err(|e| format!("arbiter repair checkout failed: {e:?}"))?;
            }
            let mut push = |sid_arg, cid_arg, kind: SessionEvent| -> Result<(), String> {
                let rec = SessionEventRecord {
                    id: self.state.ledger.next_event_id(),
                    parent_id: self.state.ledger.active_head,
                    seq: self.state.ledger.len() as u64,
                    turn_id: Some(last_tid),
                    step_id: sid_arg,
                    composite_id: cid_arg,
                    visibility: kind.expected_visibility(),
                    kind,
                };
                self.state
                    .ledger
                    .append_with_proof(rec, guard.proof())
                    .map_err(|e| format!("arbiter repair ledger append failed: {e:?}"))
            };
            push(
                step_id,
                composite_id,
                SessionEvent::AssistantMessage {
                    visible_text: repaired_text.to_owned(),
                    reasoning_content: None,
                    interrupted: false,
                },
            )?;
            if let Some(sid) = step_id {
                push(
                    Some(sid),
                    None,
                    SessionEvent::StepSealed {
                        step_id: sid,
                        attempt_id,
                    },
                )?;
            }
            push(
                step_id,
                None,
                SessionEvent::TurnSealed { turn_id: last_tid },
            )
        })();
        if let Err(err) = append_res {
            self.state.lease.release();
            return Err(err);
        }
        guard
            .commit(&mut self.state.lease)
            .map_err(|e| format!("arbiter repair lease commit failed: {e:?}"))?;
        self.active_epoch = self.state.lease.epoch;
        self.branch_rewind_epoch = self.branch_rewind_epoch.saturating_add(1);
        flush_ledger_events(self.ledger_store.as_mut(), &self.state)?;
        self.recompute_projected_pressure();
        Ok(())
    }
}
