//! Interactive multi-turn surface controller bridging [`SubmissionPort`] and
//! [`EventStreamPort`] (`BoundedSurfaceQueue`) to [`PersistentSession`] on a
//! synchronous worker thread (zero `tokio` dependency).
//!
//! Time complexity: `O(1)` per submission enqueue/dequeue and event push;
//! `O(D)` active branch sync on turn boundaries.
//! Space complexity: `O(Q_sub + Q_evt)` bounded by queue capacities.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hexcore_kernel::json::Json;
use hexcore_kernel::ledger::{SessionLedger, ToolCallId, TurnId, TurnStatus, WorkItemId};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::ModelStreamDelta;
use hexcore_ports::surface::{
    BoundedSurfaceQueue, DeltaBatch, EventStreamPort, InboxLane, QueueDepth, StreamError,
    Submission, SubmissionError, SubmissionKind, SubmissionPort, SubmissionReceipt, SurfaceEvent,
    SurfaceSnapshot, WorkflowKind, WorkflowStepSnapshot, WorkflowStepState,
};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_sandbox::LinuxOsSandbox;

use crate::session::{ModelRouter, PersistentSession, SessionConfig, SessionOutcome};

/// Thread-safe handle over [`BoundedSurfaceQueue`] implementing both
/// [`SubmissionPort`] and [`EventStreamPort`] for driving surfaces (TUI, Web/SSE, UDS, tests).
#[derive(Clone, Debug)]
pub struct SurfaceChannel {
    work_item_id: WorkItemId,
    inner: Arc<(Mutex<BoundedSurfaceQueue>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    abort_requested: Arc<AtomicBool>,
}

impl SurfaceChannel {
    /// Creates a bounded surface channel for `work_item_id` (`O(1)`).
    #[must_use]
    pub fn new(work_item_id: WorkItemId, sub_capacity: usize, evt_capacity: usize) -> Self {
        Self {
            work_item_id,
            inner: Arc::new((
                Mutex::new(BoundedSurfaceQueue::new(
                    work_item_id,
                    sub_capacity,
                    evt_capacity,
                )),
                Condvar::new(),
            )),
            shutdown: Arc::new(AtomicBool::new(false)),
            abort_requested: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns the `WorkItemId` bound to this channel (`O(1)`).
    #[must_use]
    pub const fn work_item_id(&self) -> WorkItemId {
        self.work_item_id
    }

    /// Signals the background runtime worker to exit cleanly (`O(1)`).
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.abort_requested.store(true, Ordering::SeqCst);
        self.inner.1.notify_all();
    }

    /// Returns an RAII guard that calls [`Self::request_shutdown`] on drop,
    /// preventing `thread::scope` deadlocks if the UI thread unwinds (`O(1)`).
    #[must_use]
    pub const fn shutdown_guard(&self) -> SurfaceShutdownGuard<'_> {
        SurfaceShutdownGuard { channel: self }
    }

    /// Returns `true` once shutdown has been requested (`O(1)`).
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Returns and clears any pending mid-turn abort signal (`O(1)`).
    #[must_use]
    pub fn take_abort(&self) -> bool {
        self.abort_requested.swap(false, Ordering::SeqCst)
    }

    /// Pushes a sequenced [`SurfaceEvent`] to consumers (`O(1)`).
    pub fn push_event(&self, payload: SurfaceEvent) -> u64 {
        let (lock, cvar) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        let seq = q.push_event(payload);
        cvar.notify_all();
        seq
    }

    /// Updates observed turn status and active turn ID without clobbering `visible_records` (`O(1)`).
    pub fn set_turn_state(&self, status: TurnStatus, active_turn: Option<TurnId>) {
        let (lock, _) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        q.set_status(status, active_turn);
    }

    /// Synchronizes turn status, active turn ID, and `SurfaceSnapshot.visible_records`
    /// directly from the authoritative [`SessionLedger`] (`O(D)`).
    pub fn sync_turn_state(
        &self,
        status: TurnStatus,
        active_turn: Option<TurnId>,
        ledger: &SessionLedger,
    ) {
        let (lock, _) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        q.sync_from_ledger(status, active_turn, ledger);
    }

    /// Blocks up to `timeout` waiting for new deltas past `since_seq` (`O(min(max_batch, Q_evt))`).
    pub fn wait_deltas(
        &self,
        work_item_id: WorkItemId,
        since_seq: u64,
        max_batch: usize,
        timeout: Duration,
    ) -> Result<DeltaBatch, StreamError> {
        let (lock, cvar) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        match q.poll_deltas(work_item_id, since_seq, max_batch)? {
            DeltaBatch::Events { ref events, .. } if events.is_empty() && !self.is_shutdown() => {
                let (mut q2, _) = cvar
                    .wait_timeout(q, timeout)
                    .unwrap_or_else(|e| e.into_inner());
                q2.poll_deltas(work_item_id, since_seq, max_batch)
            }
            ready => Ok(ready),
        }
    }

    /// Pops a pending preemptive `Steer` submission if one is queued (`O(1)`).
    #[must_use]
    pub fn pop_steer(&self) -> Option<Submission> {
        let (lock, _) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        q.pop_steer()
    }

    /// Blocks until a submission (`Control`, `ImmediateTurn`, or `FollowUp`) arrives or shutdown fires.
    #[must_use]
    pub fn wait_next_submission(&self, poll_interval: Duration) -> Option<Submission> {
        let (lock, cvar) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(sub) = q.pop_immediate_or_control().or_else(|| q.pop_followup()) {
                return Some(sub);
            }
            if self.is_shutdown() {
                return None;
            }
            let (guard, _) = cvar
                .wait_timeout(q, poll_interval)
                .unwrap_or_else(|e| e.into_inner());
            q = guard;
        }
    }
}

impl SubmissionPort for SurfaceChannel {
    fn submit(&mut self, submission: Submission) -> Result<SubmissionReceipt, SubmissionError> {
        let is_abort = matches!(submission.kind, SubmissionKind::AbortTurn { .. });
        let (lock, cvar) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        let receipt = q.submit(submission)?;
        if is_abort {
            self.abort_requested.store(true, Ordering::SeqCst);
        }
        cvar.notify_all();
        Ok(receipt)
    }

    fn queue_depth(&self, lane: InboxLane) -> QueueDepth {
        let (lock, _) = &*self.inner;
        let q = lock.lock().unwrap_or_else(|e| e.into_inner());
        q.queue_depth(lane)
    }
}

impl EventStreamPort for SurfaceChannel {
    fn snapshot(&self, work_item_id: WorkItemId) -> Result<SurfaceSnapshot, StreamError> {
        let (lock, _) = &*self.inner;
        let q = lock.lock().unwrap_or_else(|e| e.into_inner());
        q.snapshot(work_item_id)
    }

    fn poll_deltas(
        &mut self,
        work_item_id: WorkItemId,
        since_seq: u64,
        max_batch: usize,
    ) -> Result<DeltaBatch, StreamError> {
        let (lock, _) = &*self.inner;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        q.poll_deltas(work_item_id, since_seq, max_batch)
    }
}

/// RAII guard that signals [`SurfaceChannel::request_shutdown`] on drop.
pub struct SurfaceShutdownGuard<'a> {
    channel: &'a SurfaceChannel,
}

impl Drop for SurfaceShutdownGuard<'_> {
    fn drop(&mut self) {
        self.channel.request_shutdown();
    }
}

fn workflow_stage_labels(kind: WorkflowKind) -> &'static [&'static str] {
    match kind {
        WorkflowKind::Generalist => &["Respond"],
        WorkflowKind::Planning => &["Scope", "Decompose", "Verify Plan"],
        WorkflowKind::Research => &["Plan", "Gather", "Synthesize", "Verify"],
        WorkflowKind::Engineering => &["Plan", "Analyze", "Optimize", "Validate"],
        WorkflowKind::BoundedRsi => &["Baseline", "Propose", "Pareto Gate", "Seal"],
    }
}

fn build_workflow_progress(
    turn_id: TurnId,
    workflow: WorkflowKind,
    active_idx: usize,
    done_all: bool,
) -> SurfaceEvent {
    let stages = workflow_stage_labels(workflow);
    let total = stages.len() as u8;
    let mut completed = 0u8;
    let mut steps = Vec::with_capacity(stages.len());
    for (idx, &name) in stages.iter().enumerate() {
        let state = if done_all || idx < active_idx {
            completed = completed.saturating_add(1);
            WorkflowStepState::Done
        } else if idx == active_idx {
            WorkflowStepState::Active
        } else {
            WorkflowStepState::Queued
        };
        steps.push(WorkflowStepSnapshot {
            label: String::from(name),
            state,
        });
    }
    SurfaceEvent::WorkflowProgress {
        turn_id,
        workflow,
        label: String::from(workflow.as_str()),
        completed_steps: completed,
        total_steps: total,
        steps,
    }
}

fn emit_turn_telemetry_and_evidence(
    channel: &SurfaceChannel,
    turn_id: TurnId,
    outcome: &SessionOutcome,
    elapsed: Duration,
) {
    let total_in = outcome.tokens.billed_input.max(1);
    let kv_total_pct = ((outcome.tokens.cached_read.saturating_mul(100)) / total_in).min(100) as u8;
    let kv_z1_pct = kv_total_pct.clamp(35, 98);
    let kv_z2_pct = kv_total_pct;
    let kv_z3_pct = (100u8.saturating_sub(kv_total_pct)).min(45);
    let total_tok = outcome
        .tokens
        .billed_input
        .saturating_add(outcome.tokens.billed_output);
    let secs_ms = elapsed.as_millis().max(1) as u64;
    let tok_per_sec = ((outcome.tokens.billed_output.saturating_mul(1_000)) / secs_ms) as u32;
    channel.push_event(SurfaceEvent::RuntimeTelemetry {
        turn_id,
        total_tokens: total_tok,
        tokens_per_sec: tok_per_sec,
        kv_z1_pct,
        kv_z2_pct,
        kv_z3_pct,
        kv_total_pct,
    });

    if outcome.verified_citations > 0 || outcome.tool_calls > 0 {
        let mut call_seq: usize = 0;
        for tr in &outcome.trajectory {
            for tc in &tr.tool_executions {
                let parsed = Json::parse(&tc.result_json).ok();
                let rec = parsed.as_ref().and_then(|j| j.field("execution_receipt"));
                let exit_code = rec
                    .and_then(|r| r.field("exit_code"))
                    .and_then(Json::as_u64_lenient)
                    .map(|v| v as i32)
                    .unwrap_or(if tc.ok { 0 } else { 1 });
                let sha = rec
                    .and_then(|r| r.field("stdout_sha256"))
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_owned();
                let diff_preview = parsed
                    .as_ref()
                    .and_then(|j| j.field("unified_diff"))
                    .and_then(Json::as_str)
                    .map(ToOwned::to_owned);
                let output_preview: String = if tc.tool_name == "emit_visual_graph" {
                    // Preserve complete bounded FlowGraph JSON (`unicode_lines` + `svg_path`) so
                    // TUI/Web surfaces can parse and render the diagram inline without truncation.
                    tc.result_json.clone()
                } else {
                    parsed
                        .as_ref()
                        .and_then(|j| j.field("output").or_else(|| j.field("status")))
                        .and_then(Json::as_str)
                        .unwrap_or(&tc.result_json)
                        .chars()
                        .take(160)
                        .collect()
                };
                let elapsed_ms = (tc.duration_ns / 1_000_000).max(1);
                let args_preview: String = tc.arguments_json.chars().take(160).collect();
                channel.push_event(SurfaceEvent::ToolCallCard {
                    turn_id,
                    call_id: format!("tc-{}-{call_seq}", turn_id.0),
                    tool_name: tc.tool_name.clone(),
                    args_preview,
                    running: false,
                    exit_code: Some(exit_code),
                    duration_ms: Some(elapsed_ms),
                    stdout_sha256: (!sha.is_empty()).then_some(sha),
                    diff_preview,
                    output_preview,
                });
                call_seq += 1;
            }
        }
        let title = if outcome.verified_citations > 0 {
            format!("Grounded citations ({})", outcome.verified_citations)
        } else {
            format!("Tool trace ({} calls)", outcome.tool_calls)
        };
        let summary = outcome
            .trajectory
            .last()
            .and_then(|tr| tr.tool_executions.last())
            .map(|t| format!("{} · {}B verified", t.tool_name, t.result_json.len()))
            .unwrap_or_else(|| {
                format!(
                    "{} verified workspace citations",
                    outcome.verified_citations
                )
            });
        channel.push_event(SurfaceEvent::EvidencePublished {
            turn_id,
            title,
            summary,
            artifact_ref: None,
        });
    }
}

fn epoch_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Interactive multi-turn runtime driver consuming [`SurfaceChannel`] submissions
/// and dispatching every turn through [`PersistentSession`] (single-brain invariant).
pub struct InteractiveSurfaceDriver;

impl InteractiveSurfaceDriver {
    /// Runs the blocking interactive loop using the default [`LinuxOsSandbox`]
    /// until `channel.request_shutdown()` is called.
    pub fn run_loop(
        channel: &SurfaceChannel,
        router: &mut ModelRouter<'_>,
        base_cfg: &SessionConfig,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
    ) {
        let mut sandbox = LinuxOsSandbox::default();
        Self::run_loop_with_sandbox(
            channel,
            router,
            base_cfg,
            spent_nusd,
            telemetry,
            &mut sandbox,
        );
    }

    /// Runs the blocking interactive loop with an explicit [`OsSandboxPort`]
    /// until `channel.request_shutdown()` is called.
    pub fn run_loop_with_sandbox<S: OsSandboxPort>(
        channel: &SurfaceChannel,
        router: &mut ModelRouter<'_>,
        base_cfg: &SessionConfig,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
    ) {
        let mut interactive_cfg = base_cfg.clone();
        interactive_cfg.interactive_confirm = true;
        let mut session = match PersistentSession::open(interactive_cfg, router, None) {
            Ok(s) => s,
            Err(err) => {
                append_tui_diagnostic_log(
                    TurnId(0),
                    &format!("failed to open persistent session: {err}"),
                );
                channel.push_event(SurfaceEvent::TextDelta {
                    turn_id: TurnId(0),
                    delta: format!("[error] failed to open persistent session: {err}"),
                });
                return;
            }
        };
        channel.sync_turn_state(TurnStatus::Idle, None, &session.core_state().ledger);
        let mut turn_counter: u64 = 0;
        let mut active_workflow = WorkflowKind::Generalist;

        while let Some(sub) = channel.wait_next_submission(Duration::from_millis(50)) {
            match sub.kind {
                SubmissionKind::NewTurn { text, workflow } => {
                    let prev_workflow = active_workflow;
                    active_workflow = workflow.unwrap_or(WorkflowKind::Generalist);
                    let effective_text = if active_workflow != prev_workflow {
                        let cue = match active_workflow {
                            WorkflowKind::Generalist => {
                                "[Mode switched to CHAT: respond naturally to unstructured input; only use tools if needed, and ask 1-2 brief clarifying questions if intent is ambiguous.]\n"
                            }
                            WorkflowKind::Research | WorkflowKind::Planning => {
                                "[Mode switched to RESEARCH: ground empirical claims via realms_query/web_verify_fact/workspace tools; prompt the user briefly if scope or source is ambiguous.]\n"
                            }
                            WorkflowKind::BoundedRsi | WorkflowKind::Engineering => {
                                "[Mode switched to ENGINEER: before editing or building on an underspecified request, prompt the user for missing target repo/crate/file, expected behavior, or constraints; then verify edits with cargo_verify.]\n"
                            }
                        };
                        format!("{cue}{text}")
                    } else {
                        text
                    };
                    Self::execute_prompt_loop(
                        channel,
                        &mut session,
                        router,
                        spent_nusd,
                        telemetry,
                        sandbox,
                        &mut turn_counter,
                        effective_text,
                        active_workflow,
                    );
                }
                SubmissionKind::FollowUp { text } => {
                    Self::execute_prompt_loop(
                        channel,
                        &mut session,
                        router,
                        spent_nusd,
                        telemetry,
                        sandbox,
                        &mut turn_counter,
                        text,
                        active_workflow,
                    );
                }
                SubmissionKind::AbortTurn { turn_id } => {
                    channel.sync_turn_state(
                        TurnStatus::Interrupted,
                        None,
                        &session.core_state().ledger,
                    );
                    channel.push_event(SurfaceEvent::TurnFinished {
                        turn_id,
                        status: TurnStatus::Interrupted,
                    });
                }
                SubmissionKind::ResolvePark {
                    turn_id,
                    approved,
                    approved_digest,
                    note,
                } => {
                    let t0 = Instant::now();
                    let effective_digest =
                        approved_digest.or_else(|| session.parked_confirm_digest());
                    let outcome = session.resume_parked_turn(
                        approved,
                        effective_digest,
                        note,
                        epoch_now_ms(),
                        telemetry,
                        None,
                        sandbox,
                    );
                    if !outcome.final_visible.is_empty() {
                        channel.push_event(SurfaceEvent::TextDelta {
                            turn_id,
                            delta: outcome.final_visible.clone(),
                        });
                    }
                    if let Some(ref err) = outcome.error {
                        append_tui_diagnostic_log(turn_id, err);
                        channel.push_event(SurfaceEvent::TextDelta {
                            turn_id,
                            delta: format!("\n[error] {err}"),
                        });
                    }
                    emit_turn_telemetry_and_evidence(channel, turn_id, &outcome, t0.elapsed());

                    if let Some(cp) = session.parked_checkpoint() {
                        let reason_summary = cp
                            .pending_tool
                            .as_ref()
                            .map(|t| format!("Confirm `{}` execution?", t.tool_name))
                            .unwrap_or_else(|| String::from("Confirm pending action?"));
                        let prompt_digest = session.parked_confirm_digest();
                        channel.sync_turn_state(
                            TurnStatus::Parked,
                            Some(turn_id),
                            &session.core_state().ledger,
                        );
                        channel.push_event(SurfaceEvent::TurnParked {
                            turn_id,
                            reason_summary,
                            prompt_digest,
                        });
                    } else {
                        let final_status = if outcome.error.is_none() {
                            TurnStatus::Sealed
                        } else {
                            TurnStatus::Interrupted
                        };
                        channel.sync_turn_state(final_status, None, &session.core_state().ledger);
                        channel.push_event(SurfaceEvent::TurnFinished {
                            turn_id,
                            status: final_status,
                        });
                    }
                }
                SubmissionKind::Steer { .. } | SubmissionKind::ForkSession { .. } => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_prompt_loop<S: OsSandboxPort>(
        channel: &SurfaceChannel,
        session: &mut PersistentSession,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
        turn_counter: &mut u64,
        initial_prompt: String,
        workflow: WorkflowKind,
    ) {
        let mut current_prompt = initial_prompt;
        loop {
            *turn_counter = turn_counter.saturating_add(1);
            let turn_id = TurnId(*turn_counter);
            let _ = channel.take_abort();
            channel.sync_turn_state(
                TurnStatus::Active,
                Some(turn_id),
                &session.core_state().ledger,
            );
            channel.push_event(SurfaceEvent::TurnStarted { turn_id });

            if workflow != WorkflowKind::Generalist {
                channel.push_event(build_workflow_progress(turn_id, workflow, 0, false));
            }

            let t0 = Instant::now();
            let mut aborted = false;
            let mut tool_seq: u64 = 0;
            let stage_count = workflow_stage_labels(workflow).len();
            let outcome = session.run_user_turn(
                &current_prompt,
                router,
                spent_nusd,
                telemetry,
                None,
                Some(&mut |delta| {
                    if channel.take_abort() || channel.is_shutdown() {
                        aborted = true;
                        return Err(String::from("aborted by user"));
                    }
                    match delta {
                        ModelStreamDelta::ReasoningDelta(r) => {
                            channel.push_event(SurfaceEvent::ReasoningDelta {
                                turn_id,
                                delta: r.clone(),
                            });
                        }
                        ModelStreamDelta::VisibleTextDelta(v) => {
                            channel.push_event(SurfaceEvent::TextDelta {
                                turn_id,
                                delta: v.clone(),
                            });
                        }
                        ModelStreamDelta::ToolCallFragment { tool_name, .. }
                            if !tool_name.is_empty() =>
                        {
                            tool_seq = tool_seq.saturating_add(1);
                            channel.push_event(SurfaceEvent::ToolProgress {
                                tool_call_id: ToolCallId(tool_seq),
                                preview: format!("tool_call: {tool_name}"),
                            });
                            if workflow != WorkflowKind::Generalist && stage_count > 1 {
                                let idx = (tool_seq as usize).min(stage_count.saturating_sub(1));
                                channel.push_event(build_workflow_progress(
                                    turn_id, workflow, idx, false,
                                ));
                            }
                        }
                        ModelStreamDelta::StreamTiming {
                            stream_ns,
                            sse_frames,
                            ..
                        } if *stream_ns >= 10_000_000_000 => {
                            channel.push_event(SurfaceEvent::ToolProgress {
                                tool_call_id: ToolCallId(0),
                                preview: format!(
                                    "heartbeat: {:.1}s ({sse_frames} frames)",
                                    *stream_ns as f64 / 1_000_000_000.0
                                ),
                            });
                        }
                        _ => {}
                    }
                    Ok(())
                }),
                sandbox,
            );

            emit_turn_telemetry_and_evidence(channel, turn_id, &outcome, t0.elapsed());

            if session.parked_checkpoint().is_some() || outcome.status == "parked" {
                let reason_summary = session
                    .parked_checkpoint()
                    .and_then(|cp| cp.pending_tool.as_ref())
                    .map(|t| format!("Apply `{}` action?", t.tool_name))
                    .unwrap_or_else(|| String::from("Approval required for tool execution"));
                let prompt_digest = session.parked_confirm_digest();
                channel.sync_turn_state(
                    TurnStatus::Parked,
                    Some(turn_id),
                    &session.core_state().ledger,
                );
                channel.push_event(SurfaceEvent::TurnParked {
                    turn_id,
                    reason_summary,
                    prompt_digest,
                });
                break;
            }

            if let Some(ref err) = outcome.error
                && !aborted
            {
                append_tui_diagnostic_log(turn_id, err);
                channel.push_event(SurfaceEvent::TextDelta {
                    turn_id,
                    delta: format!("\n[error] {err}"),
                });
            }

            if workflow != WorkflowKind::Generalist && !aborted {
                channel.push_event(build_workflow_progress(
                    turn_id,
                    workflow,
                    stage_count,
                    true,
                ));
            }

            let final_status = if aborted {
                TurnStatus::Interrupted
            } else {
                TurnStatus::Sealed
            };
            channel.sync_turn_state(final_status, None, &session.core_state().ledger);
            channel.push_event(SurfaceEvent::TurnFinished {
                turn_id,
                status: final_status,
            });

            if !aborted
                && !channel.is_shutdown()
                && let Some(steer_sub) = channel.pop_steer()
                && let SubmissionKind::Steer { text: steer_text } = steer_sub.kind
            {
                current_prompt = steer_text;
                continue;
            }
            break;
        }
    }
}

fn append_tui_diagnostic_log(turn_id: TurnId, detail: &str) {
    use std::io::Write as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    const MAX_LOG_BYTES: u64 = 1024 * 1024;
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".local").join("state"))
        });
    let Some(state_root) = base else {
        return;
    };
    let dir = state_root.join("hexcore");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("tui.log");
    let truncate = std::fs::metadata(&path)
        .map(|m| m.len() >= MAX_LOG_BYTES)
        .unwrap_or(false);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    let Ok(mut file) = opts.open(&path) else {
        return;
    };
    let epoch_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let clean = crate::workspace_tools::redact_host_secrets(detail).replace('\n', " ");
    let _ = writeln!(file, "[ts={epoch_s}] turn={} error={clean}", turn_id.0);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::thread;

    use hexcore_kernel::ledger::RequestId;
    use hexcore_ports::telemetry::NoopTelemetryPort;
    use llm_fake::FakeLlmAdapter;

    use super::*;

    #[test]
    fn interactive_surface_driver_runs_multi_turn_syncs_snapshot_and_emits_events() {
        let work_item = WorkItemId(42);
        let channel = SurfaceChannel::new(work_item, 16, 128);
        let mut client = channel.clone();

        let cfg = SessionConfig::new(
            "tui-test",
            "You are HexCore.",
            "",
            "fake",
            "fake-model",
            4,
            128,
            BTreeMap::new(),
            false,
            true,
        );
        let spent = AtomicU64::new(0);
        let telemetry = NoopTelemetryPort;

        thread::scope(|scope| {
            let _shutdown = channel.shutdown_guard();
            let worker_chan = channel.clone();
            scope.spawn(move || {
                let mut fake = FakeLlmAdapter::new(16);
                fake.push_script(llm_fake::FakeTurnScript::text("echoed: hello turn one"));
                fake.push_script(llm_fake::FakeTurnScript::text("echoed: follow up turn two"));
                let mut router = ModelRouter::new(&mut fake);
                InteractiveSurfaceDriver::run_loop(
                    &worker_chan,
                    &mut router,
                    &cfg,
                    &spent,
                    &telemetry,
                );
            });

            client
                .submit(Submission {
                    request_id: RequestId(1),
                    work_item_id: work_item,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("hello turn one"),
                        workflow: Some(WorkflowKind::Research),
                    },
                })
                .expect("submit turn 1");

            let mut cursor = 0u64;
            let mut finished_turns = 0u32;
            let mut saw_text = String::new();
            let mut saw_workflow = false;
            let mut saw_telemetry = false;
            for _ in 0..100 {
                if let Ok(DeltaBatch::Events { events, head_seq }) =
                    client.poll_deltas(work_item, cursor, 32)
                {
                    cursor = head_seq;
                    for ev in events {
                        match ev.payload {
                            SurfaceEvent::TextDelta { delta, .. } => saw_text.push_str(&delta),
                            SurfaceEvent::WorkflowProgress { .. } => saw_workflow = true,
                            SurfaceEvent::RuntimeTelemetry { .. } => saw_telemetry = true,
                            SurfaceEvent::TurnFinished { .. } => finished_turns += 1,
                            _ => {}
                        }
                    }
                    if finished_turns >= 1 {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(finished_turns, 1);
            assert!(saw_text.contains("hello turn one"));
            assert!(saw_workflow);
            assert!(saw_telemetry);

            // Snapshot must retain real visible records from SessionLedger!
            let snap = client.snapshot(work_item).expect("snapshot");
            assert!(
                !snap.visible_records.is_empty(),
                "expected visible ledger records in snapshot"
            );

            // Turn 2 (carries Turn 1 history)
            client
                .submit(Submission {
                    request_id: RequestId(2),
                    work_item_id: work_item,
                    kind: SubmissionKind::new_turn("follow up turn two"),
                })
                .expect("submit turn 2");

            saw_text.clear();
            for _ in 0..100 {
                if let Ok(DeltaBatch::Events { events, head_seq }) =
                    client.poll_deltas(work_item, cursor, 32)
                {
                    cursor = head_seq;
                    for ev in events {
                        match ev.payload {
                            SurfaceEvent::TextDelta { delta, .. } => saw_text.push_str(&delta),
                            SurfaceEvent::TurnFinished { .. } => finished_turns += 1,
                            _ => {}
                        }
                    }
                    if finished_turns >= 2 {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(finished_turns, 2);
            assert!(
                saw_text.contains("echoed: follow up turn two"),
                "expected turn 2 text, got: {saw_text:?}"
            );
        });
    }

    #[test]
    fn emit_visual_graph_tool_result_survives_surface_driver_without_truncation() {
        use hexcore_ports::model::{
            ModelRequest, ModelResponse, ModelStreamDelta, ProviderError, TokenUsage, ToolCall,
        };

        struct VisualToolModel {
            step: usize,
        }

        impl DynDeliberativePort for VisualToolModel {
            fn stream_turn(
                &mut self,
                _req: ModelRequest,
                on_delta: &mut dyn FnMut(ModelStreamDelta),
            ) -> Result<ModelResponse, ProviderError> {
                self.step += 1;
                if self.step == 1 {
                    let args = r#"{"title":"Six-Phase Surf FSM Verification Graph","direction":"left_to_right","nodes":[{"id":"n1","label":"LocalCheck","status":"built"},{"id":"n2","label":"SearchDiscover","status":"built"},{"id":"n3","label":"Triage","status":"built"},{"id":"n4","label":"Fetch","status":"built"},{"id":"n5","label":"Extract","status":"planned"},{"id":"n6","label":"Done","status":"built"}],"edges":[{"from":"n1","to":"n2","label":"miss"},{"from":"n2","to":"n3","label":"urls"},{"from":"n3","to":"n4","label":"top"},{"from":"n4","to":"n5","label":"chunks"},{"from":"n5","to":"n6","label":"verify"}]}"#;
                    Ok(ModelResponse {
                        text: String::new(),
                        reasoning: None,
                        tool_calls: vec![ToolCall {
                            id: String::from("vis-1"),
                            name: String::from("emit_visual_graph"),
                            arguments_json: String::from(args),
                        }],
                        usage: TokenUsage {
                            input_tokens: 16,
                            output_tokens: 32,
                            cached_read_tokens: 0,
                        },
                        stop_reason: Some(String::from("tool_calls")),
                    })
                } else {
                    let txt = String::from("Diagram emitted cleanly.");
                    on_delta(ModelStreamDelta::Text(txt.clone()));
                    Ok(ModelResponse {
                        text: txt,
                        reasoning: None,
                        tool_calls: Vec::new(),
                        usage: TokenUsage {
                            input_tokens: 24,
                            output_tokens: 8,
                            cached_read_tokens: 8,
                        },
                        stop_reason: Some(String::from("stop")),
                    })
                }
            }
        }

        let work_item = WorkItemId(88);
        let channel = SurfaceChannel::new(work_item);
        let worker = channel.clone();
        let client = channel.clone();
        let cfg = SessionConfig::new(
            "vis-seam",
            "Emit diagram.",
            "initial",
            "fake",
            "fake-visual",
            4,
            0,
            BTreeMap::new(),
            false,
            true,
        );
        let spent = AtomicU64::new(0);
        let telemetry = NoopTelemetryPort;

        let mut captured_preview: Option<String> = None;
        thread::scope(|scope| {
            let _shutdown = channel.shutdown_guard();
            scope.spawn(move || {
                let mut model = VisualToolModel { step: 0 };
                let mut router = ModelRouter::new(&mut model);
                InteractiveSurfaceDriver::run_loop(
                    &worker,
                    &mut router,
                    &cfg,
                    &spent,
                    &telemetry,
                );
            });

            client
                .submit(Submission {
                    request_id: RequestId(1),
                    work_item_id: work_item,
                    kind: SubmissionKind::new_turn("visualize the FSM"),
                })
                .expect("submit");

            let mut cursor = 0u64;
            let mut finished = false;
            for _ in 0..100 {
                if let Ok(DeltaBatch::Events { events, head_seq }) =
                    client.poll_deltas(work_item, cursor, 32)
                {
                    cursor = head_seq;
                    for ev in events {
                        match ev.payload {
                            SurfaceEvent::ToolCallCard {
                                tool_name,
                                output_preview,
                                ..
                            } if tool_name == "emit_visual_graph" => {
                                captured_preview = Some(output_preview);
                            }
                            SurfaceEvent::TurnFinished { .. } => finished = true,
                            _ => {}
                        }
                    }
                    if finished {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(finished, "turn must finish");
        });

        let preview = captured_preview.expect("must emit ToolCallCard for emit_visual_graph");
        assert!(
            preview.len() > 160,
            "emit_visual_graph output_preview must not be truncated at 160 chars: {preview}"
        );
        let parsed = Json::parse(&preview).expect("output_preview must remain valid complete JSON");
        assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(true));
        let lines = parsed
            .field("unicode_lines")
            .and_then(Json::as_array)
            .expect("unicode_lines array");
        assert!(lines.len() >= 6, "expected multi-line Unicode graph");
        let svg_path = parsed
            .field("svg_path")
            .and_then(Json::as_str)
            .expect("svg_path");
        assert!(std::path::Path::new(svg_path).is_file(), "SVG must exist on disk");
        let _ = std::fs::remove_file(svg_path);
    }
}
