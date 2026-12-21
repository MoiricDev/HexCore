use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use hexcore_kernel::lease::ParkedTurnCheckpoint;
use hexcore_kernel::ledger::ToolCallId;
use hexcore_kernel::step::{CoreInput, EffectCommand, TokenBudgetSnapshot};
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::containment::{GateDecision, OsSandboxPort, PolicyGate, ResolvedArgs};
use hexcore_ports::telemetry::{TelemetryPort, ToolObservation};
use hexcore_protocol::ApprovalScope;
use hexcore_sandbox::LinuxConfinedFs;

use crate::hierarchy::execute_verify_milestone;
use crate::workspace_tools::{
    ScopedSessionPostureGuard, execute_workspace_tool_with_shell, json_error,
};

use super::PersistentSession;
use super::attempt_v1::{AttemptCallback, TurnRunHooks};
use super::effects::{kernel_step, persist_pre_exec_claim, settle_pre_exec_claim};
use super::epistemic::update_blackboard_after_tool;
use super::park::ApprovedConfirmOnce;
use super::types::{
    ExtraToolHandler, ModelRouter, NeurosymbolicArm, SessionOutcome, ToolExecTrace, failed_outcome,
};
use super::wal_v1::{TurnRunExtras, validate_resolve_park_scope};

pub struct V1ParkResolutionRequest<'a> {
    pub approved: bool,
    pub approved_digest: Option<[u8; 32]>,
    pub scope: ApprovalScope,
    pub now_ms: u64,
    pub extra_tools: Option<&'a mut dyn ExtraToolHandler>,
}

impl PersistentSession {
    pub(crate) fn resume_parked_turn_and_continue<S: OsSandboxPort>(
        &mut self,
        req: V1ParkResolutionRequest<'_>,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> SessionOutcome {
        let _posture_scope = ScopedSessionPostureGuard::enter(
            Arc::clone(&self.session_edit_posture),
            Arc::clone(&self.session_engineering_phase),
            Arc::clone(&self.session_net_approved),
        );
        let t_start = Instant::now();
        let (custody, fidelity, conv) = (
            self.dialect.custody.as_str(),
            self.dialect.fidelity.as_str(),
            self.convergence.as_str(),
        );
        let fail = |msg: String| {
            failed_outcome(custody, fidelity, conv, msg, t_start.elapsed().as_millis())
        };

        let Some(cp) = self.state.parked_checkpoint.clone() else {
            return fail(String::from("not_parked"));
        };
        let tool_name = cp
            .pending_tool
            .as_ref()
            .map_or("", |t| t.tool_name.as_str());
        if req.approved {
            if req.approved_digest.is_none() {
                return fail(String::from("digest_mismatch: missing approved_digest"));
            }
            if let Err(err) = validate_resolve_park_scope(tool_name, req.scope) {
                return fail(err);
            }
        }
        let resume_inp = CoreInput::ResumeParked {
            turn_id: cp.turn_id,
            approved: req.approved,
            note: None,
            epoch: cp.checkpoint_epoch,
            approved_digest: req.approved_digest,
            now_ms: req.now_ms,
        };
        if let Err(err) = kernel_step(&mut self.state, resume_inp) {
            return fail(err);
        }
        let lease_inp = CoreInput::LeaseReady {
            epoch: cp.checkpoint_epoch,
            budget: TokenBudgetSnapshot {
                usable_input_tokens: self.cfg.usable_input_tokens,
                pressure_tokens: self.last_pressure.max(1),
                shadow_delta_tokens: 0,
            },
        };
        let lease_out = match kernel_step(&mut self.state, lease_inp) {
            Ok(out) => out,
            Err(err) => return fail(err),
        };
        self.active_epoch = self.state.lease.epoch;
        if let Some(ref mut store) = self.ledger_store
            && let Err(e) = store.save_parked_checkpoint(self.state.work_item_id, None)
        {
            return fail(format!("failed to clear parked checkpoint: {e:?}"));
        }
        if !req.approved {
            return self.settle_denied_park_v1(telemetry, t_start);
        }
        self.apply_v1_approval_scope(tool_name, req.scope);

        let mut tool_executions = Vec::new();
        let dispatch = lease_out.effects.iter().find_map(|e| match e {
            EffectCommand::DispatchSandboxedTool {
                tool_call_id,
                args_json,
            } => Some((*tool_call_id, args_json.clone())),
            _ => None,
        });
        if let Some((tc_id, args_json)) = dispatch {
            match self.exec_resumed_tool_v1(
                &cp,
                tc_id,
                &args_json,
                req.extra_tools,
                telemetry,
                sandbox,
            ) {
                Ok(exec) => tool_executions.push(exec),
                Err(err) => return fail(err),
            }
        }
        let extras = TurnRunExtras {
            user_text: String::new(),
            transducer_enabled: false,
            cur_request_id: self.next_request_id,
            grounded_prompt_snapshot: String::new(),
            transducer_tokens: TokenBreakdown::default(),
            transducer_cost: 0,
            pre_tool_execs: tool_executions,
        };
        self.run_turn_loop(
            router,
            spent_nusd,
            telemetry,
            TurnRunHooks {
                extra_tools: None,
                on_delta: None,
                on_attempt,
            },
            sandbox,
            extras,
        )
    }

    fn exec_resumed_tool_v1<S: OsSandboxPort>(
        &mut self,
        cp: &ParkedTurnCheckpoint,
        tc_id: ToolCallId,
        args_json: &str,
        extra_tools: Option<&mut dyn ExtraToolHandler>,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
    ) -> Result<ToolExecTrace, String> {
        let tool_name = cp
            .pending_tool
            .as_ref()
            .map_or_else(String::new, |t| t.tool_name.clone());
        persist_pre_exec_claim(
            self.ledger_store.as_mut(),
            &self.state,
            0,
            tc_id,
            &tool_name,
            args_json,
        )?;
        let mut once_gate = PolicyGate::new();
        once_gate.register(Box::new(ApprovedConfirmOnce {
            expected_tool: tool_name.clone(),
            expected_json: args_json.to_owned(),
            consumed: false,
        }));
        let proof = match once_gate.evaluate(ResolvedArgs {
            tool_name: tool_name.clone(),
            call_id: format!("resume_{}", tc_id.0),
            canonical_json: args_json.to_owned(),
        }) {
            GateDecision::Cleared { proof, .. } => proof,
            other => return Err(format!("unexpected resume gate rejection: {other:?}")),
        };
        let lease_proof = self
            .state
            .lease
            .validate_active_epoch(self.state.lease.epoch)
            .map_err(|e| format!("lease proof unavailable: {e:?}"))?;
        let t0 = Instant::now();
        let allow_write =
            self.cfg.allow_write || self.session_writes_approved.load(Ordering::Acquire);
        let allow_net = matches!(tool_name.as_str(), "web_verify_fact" | "web_fetch_external")
            || self.session_net_approved.load(Ordering::Acquire);
        let (mut res, ok) = if tool_name == "verify_milestone"
            && let Some(ref mut h) = self.hierarchy
        {
            match LinuxConfinedFs::new(&h.context_root) {
                Ok(mut fs) => execute_verify_milestone(
                    &mut fs,
                    sandbox,
                    h,
                    self.cfg.integrity_mode,
                    args_json,
                    &lease_proof,
                    proof,
                    |op| match self.gate.evaluate(ResolvedArgs {
                        tool_name: String::from(op),
                        call_id: format!("rg_{op}"),
                        canonical_json: String::from("{}"),
                    }) {
                        GateDecision::Cleared { proof: cp, .. } => Ok(cp),
                        other => Err(format!("denied: {other:?}")),
                    },
                ),
                Err(e) => (json_error(&format!("confined fs failed: {e:?}")), false),
            }
        } else if let Some(extra) = extra_tools
            && let Some(out) = extra.execute(&tool_name, args_json)
        {
            (out.result_json, out.ok)
        } else {
            let roots = self
                .hierarchy
                .as_ref()
                .map_or(&[][..], |h| h.allowed_paths.as_slice());
            let (r, ok, _) = execute_workspace_tool_with_shell(
                &tool_name,
                args_json,
                &self.cfg.repos,
                roots,
                self.hierarchy.as_ref(),
                &self.step_arena,
                &mut self.spill_store,
                sandbox,
                &lease_proof,
                proof,
                || {
                    let (rt, rj) = if tool_name == "write_file" {
                        (
                            String::from("forge_manifest_sync"),
                            String::from("{\"rel_path\":\"tools/manifest.toml\"}"),
                        )
                    } else {
                        (tool_name.clone(), args_json.to_owned())
                    };
                    match self.gate.evaluate(ResolvedArgs {
                        tool_name: rt,
                        call_id: String::from("resume_probe"),
                        canonical_json: rj,
                    }) {
                        GateDecision::Cleared { proof: cp, .. } => Ok(cp),
                        other => Err(format!("denied: {other:?}")),
                    }
                },
                &mut self.verified_read_paths,
                self.cfg.usable_input_tokens,
                allow_write,
                allow_net,
                &mut self.shell_state,
                &mut self.execution_receipts,
            );
            (r, ok)
        };
        if let Err(err) = self.step_arena.reset() {
            return Err(format!("step_arena reset failed: {err:?}"));
        }
        let bb = self
            .cfg
            .neurosymbolic_arm
            .contains(NeurosymbolicArm::RELATIONAL_BLACKBOARD);
        if let Some(_note) = update_blackboard_after_tool(
            &mut self.blackboard,
            &self.cfg.repos,
            &tool_name,
            args_json,
            &mut res,
            ok,
            bb,
        ) {}
        let dur_ns = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let _tool_receipt = telemetry.record_tool(&ToolObservation {
            correlation_id: self.cfg.correlation_id.clone(),
            run_id: self.cfg.run_id.clone(),
            work_item_id: self.cfg.work_item_label.clone(),
            turn_index: 0,
            call_index: 0,
            tool_name: tool_name.clone(),
            arguments_json: args_json.to_owned(),
            ok,
            policy_denied: false,
            duration_ns: dur_ns,
            result_bytes: res.len(),
            error_code: (!ok).then(|| String::from("tool_error")),
        });
        kernel_step(
            &mut self.state,
            CoreInput::ToolResult {
                tool_call_id: tc_id,
                inline_preview: res.clone(),
                handle_ref: None,
                requires_offload: false,
                is_error: !ok,
            },
        )?;
        if let Err(err) = settle_pre_exec_claim(self.ledger_store.as_mut(), &self.state, tc_id) {
            return Err(format!("wal settle failed: {err:?}"));
        }
        kernel_step(&mut self.state, CoreInput::AfterHooksSettled)?;
        kernel_step(
            &mut self.state,
            CoreInput::InboxChecked {
                steer: None,
                completion_verified: false,
            },
        )?;
        Ok(ToolExecTrace {
            tool_name,
            arguments_json: args_json.to_owned(),
            result_json: res,
            ok,
            policy_denied: false,
            duration_ns: dur_ns,
        })
    }
}
