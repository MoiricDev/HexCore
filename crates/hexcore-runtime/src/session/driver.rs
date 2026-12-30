//! One-shot [`SessionDriver`] wrapper delegating directly to [`super::PersistentSession`].

use std::collections::BTreeSet;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_sandbox::LinuxOsSandbox;

use super::PersistentSession;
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
