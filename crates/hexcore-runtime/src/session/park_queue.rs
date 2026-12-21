use std::sync::atomic::{AtomicU64, Ordering};

use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::ledger::{SessionEvent, ToolCallId};
use hexcore_kernel::step::{CoreInput, CoreState, InterventionVerdict as KernelVerdict, StepPhase};
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::containment::{
    GateDecision, OsSandboxPort, PolicyGate, ResolvedArgs, RuntimeGatedProof,
};
use hexcore_ports::telemetry::TelemetryPort;

use crate::workspace_tools::json_error;

use super::PersistentSession;
use super::effects::{flush_ledger_events, kernel_step};
use super::park::{ApprovedConfirmOnce, compute_confirm_prompt_digest};
use super::types::{ExtraToolHandler, SessionOutcome, ToolExecTrace, TurnTrace, failed_outcome};
use super::wal_sync::v1_now_ms;

pub(super) struct ResumeOutcomeMeta {
    pub(super) custody: &'static str,
    pub(super) fidelity: &'static str,
    pub(super) conv: &'static str,
    pub(super) elapsed_ms: u128,
}

pub(super) fn clear_resumed_once_gate(
    tool_name: &str,
    tc_id: ToolCallId,
    args_json: &str,
) -> Result<RuntimeGatedProof, String> {
    let mut once_gate = PolicyGate::new();
    once_gate.register(Box::new(ApprovedConfirmOnce {
        expected_tool: tool_name.to_owned(),
        expected_json: args_json.to_owned(),
        consumed: false,
    }));
    match once_gate.evaluate(ResolvedArgs {
        tool_name: tool_name.to_owned(),
        call_id: format!("resume_{}", tc_id.0),
        canonical_json: args_json.to_owned(),
    }) {
        GateDecision::Cleared { proof, .. } => Ok(proof),
        other => Err(format!("unexpected resume gate rejection: {other:?}")),
    }
}

pub(super) fn lookup_proposed_slot(state: &CoreState, tc_id: ToolCallId) -> u16 {
    for rec in state.ledger.records().iter().rev() {
        if let SessionEvent::ToolCallProposed { tool_call_id, .. } = &rec.kind
            && *tool_call_id == tc_id
            && let Some(cid) = rec.composite_id
        {
            return cid.slot;
        }
    }
    0
}

impl PersistentSession {
    pub(super) fn maybe_park_queued_tools_after_resume<S: OsSandboxPort>(
        &mut self,
        extra_tools: &mut Option<&mut dyn ExtraToolHandler>,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
        spent_nusd: &AtomicU64,
        tool_executions: &mut Vec<ToolExecTrace>,
        meta: ResumeOutcomeMeta,
    ) -> Option<SessionOutcome> {
        let ResumeOutcomeMeta {
            custody,
            fidelity,
            conv,
            elapsed_ms,
        } = meta;
        match self.drain_queued_tools_after_resume(
            extra_tools,
            telemetry,
            sandbox,
            spent_nusd,
            tool_executions,
        ) {
            Ok(true) => {
                let mut parked_out =
                    failed_outcome(custody, fidelity, conv, String::new(), elapsed_ms);
                parked_out.status = "parked";
                parked_out.error = None;
                parked_out.tool_calls = tool_executions.len() as u64;
                if !tool_executions.is_empty() {
                    parked_out.trajectory.push(TurnTrace {
                        turn_index: 0,
                        tokens: TokenBreakdown::default(),
                        ttft_ns: 0,
                        stream_ns: 0,
                        sse_frames: 0,
                        capacity_retries: 0,
                        cache_hit_bytes: 0,
                        model_fingerprint: String::from("resume_parked"),
                        reasoning_content: String::new(),
                        visible_output: String::new(),
                        tool_calls: Vec::new(),
                        tool_executions: std::mem::take(tool_executions),
                        model_inefficiencies: Vec::new(),
                        harness_inefficiencies: Vec::new(),
                    });
                }
                Some(parked_out)
            }
            Ok(false) => None,
            Err(err) => {
                let mut err_out = failed_outcome(custody, fidelity, conv, err, elapsed_ms);
                err_out.tool_calls = tool_executions.len() as u64;
                if !tool_executions.is_empty() {
                    err_out.trajectory.push(TurnTrace {
                        turn_index: 0,
                        tokens: TokenBreakdown::default(),
                        ttft_ns: 0,
                        stream_ns: 0,
                        sse_frames: 0,
                        capacity_retries: 0,
                        cache_hit_bytes: 0,
                        model_fingerprint: String::from("resume_parked"),
                        reasoning_content: String::new(),
                        visible_output: String::new(),
                        tool_calls: Vec::new(),
                        tool_executions: std::mem::take(tool_executions),
                        model_inefficiencies: Vec::new(),
                        harness_inefficiencies: Vec::new(),
                    });
                }
                Some(err_out)
            }
        }
    }

    /// Drains any sibling tools still sitting in `state.queued_tools` after a parked tool
    /// resolves so `run_turn_loop` is never entered from `Phase6GateConcreteArgs`.
    /// Returns `Ok(true)` if a queued sibling tool parked for confirmation.
    pub(super) fn drain_queued_tools_after_resume<S: OsSandboxPort>(
        &mut self,
        extra_tools: &mut Option<&mut dyn ExtraToolHandler>,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
        _spent_nusd: &AtomicU64,
        tool_executions: &mut Vec<ToolExecTrace>,
    ) -> Result<bool, String> {
        while self.state.phase == StepPhase::Phase6GateConcreteArgs {
            let Some((tc_id, tn, aj)) = self.state.active_tool_dispatch() else {
                break;
            };
            let tool_name = tn.to_owned();
            let args_json = aj.to_owned();

            let decision = self.gate.evaluate(ResolvedArgs {
                tool_name: tool_name.clone(),
                call_id: format!("resume_q_{}", tc_id.0),
                canonical_json: args_json.clone(),
            });
            let decision = if matches!(decision, GateDecision::Cleared { .. })
                && tool_name == "web_verify_fact"
                && !self.cfg.allow_net
                && !self.session_net_approved.load(Ordering::Acquire)
            {
                GateDecision::ConfirmPending {
                    rule_id: String::from("net-egress-approval"),
                    prompt: String::from(
                        "Approve quarantined HTTPS knowledge fetch? [y] allow once / [a] allow session / [n] deny",
                    ),
                    guides: Vec::new(),
                }
            } else {
                decision
            };

            match decision {
                GateDecision::ConfirmPending {
                    rule_id,
                    prompt: confirm_prompt,
                    ..
                } => {
                    let prompt_digest = compute_confirm_prompt_digest(
                        &rule_id,
                        &tool_name,
                        &args_json,
                        &confirm_prompt,
                    );
                    let effective_expiry = self.park_ttl_ms.or_else(|| {
                        self.cfg
                            .park_ttl_ms
                            .map(|ttl| v1_now_ms(&self.cfg).saturating_add(ttl))
                    });
                    self.state.next_park_expires_at_ms = effective_expiry;
                    self.state.next_park_rule_id = Some(rule_id);
                    self.state.next_park_confirm_prompt = Some(confirm_prompt);
                    kernel_step(
                        &mut self.state,
                        CoreInput::InterventionResolved {
                            tool_call_id: tc_id,
                            verdict: KernelVerdict::Confirm { prompt_digest },
                        },
                    )?;
                    kernel_step(
                        &mut self.state,
                        CoreInput::PreExecClaimPersisted {
                            tool_call_id: tc_id,
                        },
                    )?;
                    if let Some(store) = self.ledger_store.as_mut() {
                        flush_ledger_events(Some(store), &self.state)?;
                        store
                            .save_parked_checkpoint(
                                self.state.work_item_id,
                                self.state.parked_checkpoint.as_ref(),
                            )
                            .map_err(|e| {
                                format!("ledger store save_parked_checkpoint failed: {e:?}")
                            })?;
                    }
                    return Ok(true);
                }
                GateDecision::Denied {
                    rule_id, reason, ..
                } => {
                    let combined = format!("{rule_id}: {reason}");
                    let out = kernel_step(
                        &mut self.state,
                        CoreInput::InterventionResolved {
                            tool_call_id: tc_id,
                            verdict: KernelVerdict::Deny {
                                reason: combined.clone(),
                            },
                        },
                    )?;
                    if out.next_phase == StepPhase::Phase9VerifySealReclaim {
                        kernel_step(
                            &mut self.state,
                            CoreInput::InboxChecked {
                                steer: None,
                                completion_verified: false,
                            },
                        )?;
                    }
                    let mut preview =
                        String::from("{\"ok\":false,\"error\":\"policy_denied\",\"reason\":");
                    push_json_escaped(&mut preview, &combined);
                    preview.push('}');
                    tool_executions.push(ToolExecTrace {
                        tool_name,
                        arguments_json: args_json,
                        result_json: preview,
                        ok: false,
                        policy_denied: true,
                        duration_ns: 0,
                    });
                }
                GateDecision::Guided { notes } => {
                    let feedback: String = notes
                        .iter()
                        .map(|n| format!("{}: {}", n.handler_id, n.message))
                        .collect::<Vec<_>>()
                        .join("; ");
                    let out = kernel_step(
                        &mut self.state,
                        CoreInput::InterventionResolved {
                            tool_call_id: tc_id,
                            verdict: KernelVerdict::Guide {
                                feedback: feedback.clone(),
                            },
                        },
                    )?;
                    if out.next_phase == StepPhase::Phase9VerifySealReclaim {
                        kernel_step(
                            &mut self.state,
                            CoreInput::InboxChecked {
                                steer: None,
                                completion_verified: false,
                            },
                        )?;
                    }
                    tool_executions.push(ToolExecTrace {
                        tool_name,
                        arguments_json: args_json,
                        result_json: json_error(&feedback),
                        ok: false,
                        policy_denied: true,
                        duration_ns: 0,
                    });
                }
                GateDecision::Cleared { args, .. } => {
                    kernel_step(
                        &mut self.state,
                        CoreInput::InterventionResolved {
                            tool_call_id: tc_id,
                            verdict: KernelVerdict::Proceed,
                        },
                    )?;
                    kernel_step(
                        &mut self.state,
                        CoreInput::PreExecClaimPersisted {
                            tool_call_id: tc_id,
                        },
                    )?;
                    let exec = self.exec_resumed_tool_v1(
                        &tool_name,
                        tc_id,
                        &args.canonical_json,
                        extra_tools,
                        telemetry,
                        sandbox,
                    )?;
                    tool_executions.push(exec);
                }
            }
        }
        Ok(false)
    }
}
