use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::ledger::RequestId;
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::blackboard::{CounterexampleWitness, FactBlackboardPort, OracleKind};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::ModelStreamDelta;
use hexcore_ports::telemetry::TelemetryPort;

use super::PersistentSession;
use super::types::{DeltaCallback, ExtraToolHandler, ModelRouter, SessionOutcome};

pub(crate) enum AttemptStreamEvent<'a> {
    BeginAttempt,
    Delta(&'a ModelStreamDelta),
    RetractAttempt,
}

pub(crate) type AttemptCallback<'a> =
    &'a mut dyn FnMut(AttemptStreamEvent<'_>) -> Result<(), String>;

pub(crate) struct TurnRunHooks<'a, 'b, 'c> {
    pub extra_tools: Option<&'a mut dyn ExtraToolHandler>,
    pub on_delta: Option<DeltaCallback<'b>>,
    pub on_attempt: Option<AttemptCallback<'c>>,
}

pub(crate) fn dispatch_attempt_event(
    on_delta: &mut Option<DeltaCallback<'_>>,
    on_attempt: &mut Option<AttemptCallback<'_>>,
    ev: AttemptStreamEvent<'_>,
) -> Result<(), String> {
    if let Some(cb) = on_attempt.as_deref_mut() {
        return cb(ev);
    }
    if let AttemptStreamEvent::Delta(delta) = ev
        && let Some(cb) = on_delta.as_deref_mut()
    {
        return cb(delta);
    }
    Ok(())
}

impl PersistentSession {
    pub(crate) fn run_user_turn_v1<S: OsSandboxPort>(
        &mut self,
        user_text: &str,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> SessionOutcome {
        let extras =
            match self.prepare_user_turn_extras(user_text, router, spent_nusd, Instant::now()) {
                Ok(e) => e,
                Err(early) => return *early,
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
}

pub(crate) fn build_transducer_repair_steer(
    blackboard: &mut EpistemicBlackboard,
    ungrounded_symbols: &[String],
    ic: u32,
    integrity_fault: Option<&str>,
    next_request_id: u128,
    turn_idx: usize,
) -> (RequestId, String) {
    let bad_syms: Vec<&str> = ungrounded_symbols
        .iter()
        .take(10)
        .map(String::as_str)
        .collect();
    let mut cex_msg = String::from("[COUNTEREXAMPLE] Your draft violated grounded evidence:");
    if !bad_syms.is_empty() {
        cex_msg.push_str(&format!(" ungrounded_symbols=[{}]", bad_syms.join(", ")));
    }
    if ic > 0 {
        cex_msg.push_str(&format!(" invalid_citations={ic}"));
    }
    if let Some(fault) = integrity_fault {
        cex_msg.push_str(&format!(" output_integrity_fault={fault}"));
    }
    cex_msg.push_str(
        ". Rewrite a concise, complete technical synthesis citing ONLY verified `<alias>:<rel_path>` files and ONLY real symbol names present in the grounded evidence above. Remove all fabricated symbols, stay within the output token budget, and do NOT emit `<tool_call>` tags or `read_batch` pseudocode.",
    );
    let witness = CounterexampleWitness::bounded(
        OracleKind::SymbolicConstraint,
        String::from("GROUNDING_VIOLATION"),
        None,
        None,
        &cex_msg,
        None,
        true,
    );
    if let Err(err) =
        blackboard.record_counterexample(String::from("grounded_transducer_verifier"), witness)
    {
        eprintln!("counterexample record failed: {err:?}");
    }
    (
        RequestId(
            next_request_id
                .saturating_mul(1_000)
                .saturating_add(turn_idx as u128 + 1),
        ),
        cex_msg,
    )
}
