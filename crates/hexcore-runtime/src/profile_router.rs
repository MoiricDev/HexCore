//! Multi-lane KV-cache-preserving [`ProfilePoolRouter`] and zero-switch-tax routing.
//!
//! Isolates each specialist lane (`runner`, `synthesis`, `decider`, `compressor`, `arbiter`)
//! behind its own persistent [`ModelBackendPort`] so differing `ModelDialect` projections
//! never cross-contaminate Zone-1/Zone-2 prefix bytes or trigger cold-prefill switch taxes.

use std::sync::atomic::AtomicU64;

use hexcore_app::lineage::SystemProfileId;
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::ModelBackendPort;
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::telemetry::TelemetryPort;

pub use crate::profile_arbiter::{MAX_ARBITER_BLACKBOARD_BYTES, MAX_ARBITER_BLACKBOARD_TOKENS};
use crate::profile_arbiter::{
    run_arbiter_repair_on_runner, run_bounded_arbiter_pass, should_run_arbiter,
};
pub use crate::profile_sidecar::{ResolvedLaneModels, RouteReceipt, turn_is_clean_synthesis_seam};
use crate::profile_sidecar::{kv_hit_pct_from, run_sidecar_query_plan};
use crate::session::attempt::AttemptCallback;
use crate::session::{ModelRouter, PersistentSession, SessionOutcome};

/// Persistent multi-lane router owning isolated backend instances per specialist lane.
pub struct ProfilePoolRouter {
    runner_lane: Box<dyn ModelBackendPort + Send>,
    synthesis_lane: Option<Box<dyn ModelBackendPort + Send>>,
    decider_lane: Option<Box<dyn ModelBackendPort + Send>>,
    compressor_lane: Option<Box<dyn ModelBackendPort + Send>>,
    arbiter_lane: Option<Box<dyn ModelBackendPort + Send>>,
    resolved: ResolvedLaneModels,
    active_profile: SystemProfileId,
}

impl ProfilePoolRouter {
    /// Creates a single-lane pool (`Runner` only).
    #[must_use]
    pub fn single(
        runner: Box<dyn ModelBackendPort + Send>,
        runner_model: impl Into<String>,
    ) -> Self {
        Self {
            runner_lane: runner,
            synthesis_lane: None,
            decider_lane: None,
            compressor_lane: None,
            arbiter_lane: None,
            resolved: ResolvedLaneModels {
                runner: runner_model.into(),
                synthesis: None,
                arbiter: None,
                tie_breaker: None,
            },
            active_profile: SystemProfileId::Runner,
        }
    }

    /// Attaches isolated `synthesis`, `decider`, and `compressor` lanes enabling `Tandem`.
    #[must_use]
    pub fn with_synthesis_lanes(
        mut self,
        synthesis: Box<dyn ModelBackendPort + Send>,
        decider: Box<dyn ModelBackendPort + Send>,
        compressor: Box<dyn ModelBackendPort + Send>,
        synthesis_model: impl Into<String>,
    ) -> Self {
        self.synthesis_lane = Some(synthesis);
        self.decider_lane = Some(decider);
        self.compressor_lane = Some(compressor);
        self.resolved.synthesis = Some(synthesis_model.into());
        self
    }

    /// Attaches an isolated cross-family `arbiter` lane enabling `Arbiter`.
    #[must_use]
    pub fn with_arbiter_lane(
        mut self,
        arbiter: Box<dyn ModelBackendPort + Send>,
        arbiter_model: impl Into<String>,
    ) -> Self {
        self.arbiter_lane = Some(arbiter);
        self.resolved.arbiter = Some(arbiter_model.into());
        self
    }

    #[must_use]
    pub const fn active_profile(&self) -> SystemProfileId {
        self.active_profile
    }
    #[must_use]
    pub const fn has_tandem(&self) -> bool {
        self.synthesis_lane.is_some() || self.decider_lane.is_some()
    }
    #[must_use]
    pub const fn has_arbiter(&self) -> bool {
        self.arbiter_lane.is_some()
    }
    #[must_use]
    pub const fn resolved_models(&self) -> &ResolvedLaneModels {
        &self.resolved
    }
    /// Borrows the sticky `runner_lane` as a unified [`ModelRouter`].
    #[must_use]
    pub fn runner_router(&mut self) -> ModelRouter<'_> {
        ModelRouter::from_backend(self.runner_lane.as_mut())
    }

    /// Switches the active system profile, rejecting unavailable multi-lane profiles.
    pub fn set_active_profile(&mut self, profile: SystemProfileId) -> Result<(), String> {
        match profile {
            SystemProfileId::Runner => {
                self.active_profile = profile;
                Ok(())
            }
            SystemProfileId::Tandem if self.has_tandem() => {
                self.active_profile = profile;
                Ok(())
            }
            SystemProfileId::Arbiter if self.has_arbiter() => {
                self.active_profile = profile;
                Ok(())
            }
            _ => Err(format!(
                "Profile `{}` is unavailable on active provider",
                profile.as_str()
            )),
        }
    }

    /// Hot-refreshes idle lane target increments discovered by the live health poll.
    pub fn refresh_resolved_targets(&mut self, next: &ResolvedLaneModels) {
        if next.runner != self.resolved.runner
            && self.runner_lane.switch_model(&next.runner).is_ok()
        {
            self.resolved.runner = next.runner.clone();
        }
        if let Some(ref synth) = next.synthesis
            && self.resolved.synthesis.as_deref() != Some(synth.as_str())
        {
            for lane in [
                self.synthesis_lane.as_mut(),
                self.decider_lane.as_mut(),
                self.compressor_lane.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                if let Err(err) = lane.switch_model(synth) {
                    eprintln!("synthesis lane refresh failed: {err:?}");
                }
            }
            self.resolved.synthesis = Some(synth.clone());
        }
        if let Some(ref arb) = next.arbiter
            && self.resolved.arbiter.as_deref() != Some(arb.as_str())
            && let Some(lane) = self.arbiter_lane.as_mut()
            && lane.switch_model(arb).is_ok()
        {
            self.resolved.arbiter = Some(arb.clone());
        }
        self.resolved.tie_breaker = next.tie_breaker.clone();
    }

    /// Updates primary reasoning effort while keeping sidecar decider/compressor fast.
    pub fn set_reasoning_effort(&mut self, effort: ReasoningEffort) -> Result<(), String> {
        self.runner_lane
            .set_reasoning_effort(effort)
            .map_err(|e| format!("{e:?}"))?;
        for lane in [self.synthesis_lane.as_mut(), self.arbiter_lane.as_mut()]
            .into_iter()
            .flatten()
        {
            if let Err(err) = lane.set_reasoning_effort(effort) {
                eprintln!("lane reasoning effort sync skipped: {err:?}");
            }
        }
        Ok(())
    }

    /// Compacts Zone 2 using `compressor_lane` under `Tandem`/`Arbiter`, or `runner_lane` under `Runner`.
    pub fn compact_zone2_routed(
        &mut self,
        session: &mut PersistentSession,
        target_pct: u8,
        spent_nusd: &AtomicU64,
    ) -> Result<(u8, u8), String> {
        if self.active_profile != SystemProfileId::Runner
            && let Some(comp) = self.compressor_lane.as_mut()
        {
            let mut router = ModelRouter::from_backend(comp.as_mut());
            return session.compact_zone2_now(target_pct, &mut router, spent_nusd);
        }
        let mut router = ModelRouter::from_backend(self.runner_lane.as_mut());
        session.compact_zone2_now(target_pct, &mut router, spent_nusd)
    }

    /// Public turn execution entry point without internal attempt callbacks.
    pub fn run_user_turn_direct<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        user_text: &str,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
    ) -> (SessionOutcome, RouteReceipt) {
        self.run_user_turn_routed(session, user_text, spent_nusd, telemetry, None, sandbox)
    }

    /// Executes one user turn according to the active [`SystemProfileId`] with zero switch-tax.
    pub(crate) fn run_user_turn_routed<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        user_text: &str,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> (SessionOutcome, RouteReceipt) {
        let profile = self.active_profile;
        if profile == SystemProfileId::Runner || !self.has_tandem() {
            let mut router = ModelRouter::from_backend(self.runner_lane.as_mut());
            let outcome = session.run_user_turn_v1(
                user_text,
                &mut router,
                spent_nusd,
                telemetry,
                on_attempt,
                sandbox,
            );
            let receipt = RouteReceipt::from_outcome(
                profile,
                "runner",
                self.resolved.runner.clone(),
                None,
                &outcome,
            );
            return (outcome, receipt);
        }

        let sidecar = run_sidecar_query_plan(
            self.decider_lane.as_mut(),
            self.resolved.synthesis.as_deref(),
            user_text,
            session.config(),
            spent_nusd,
        );
        let plan_intent = sidecar.intent;
        let sidecar_summary = sidecar.summary;
        let clean_seam = plan_intent.is_some_and(|intent| {
            turn_is_clean_synthesis_seam(
                intent,
                session.sealed_zone2_bytes_len(),
                sidecar.tools_needed,
            )
        });

        let (primary_lane, primary_model, mut outcome) =
            if clean_seam && let Some(synth) = self.synthesis_lane.as_mut() {
                let model = self
                    .resolved
                    .synthesis
                    .clone()
                    .unwrap_or_else(|| self.resolved.runner.clone());
                session.sync_lane_model_params(&model);
                let mut router = ModelRouter::new(synth.as_deliberative_mut());
                let out = session.run_user_turn_with_plan(
                    (user_text, sidecar.plan),
                    &mut router,
                    spent_nusd,
                    telemetry,
                    on_attempt,
                    sandbox,
                );
                session.sync_lane_model_params(&self.resolved.runner);
                ("synthesis", model, out)
            } else {
                let mut router = ModelRouter::new(self.runner_lane.as_deliberative_mut());
                if let Some(dec) = self.decider_lane.as_mut().and_then(|b| b.as_decider_mut()) {
                    router = router.with_decider(dec);
                }
                if let Some(comp) = self
                    .compressor_lane
                    .as_mut()
                    .and_then(|b| b.as_compressor_mut())
                {
                    router = router.with_compressor(comp);
                }
                let out = session.run_user_turn_with_plan(
                    (user_text, sidecar.plan),
                    &mut router,
                    spent_nusd,
                    telemetry,
                    on_attempt,
                    sandbox,
                );
                ("runner", self.resolved.runner.clone(), out)
            };

        outcome.tokens.accum_assign(&sidecar.usage);
        outcome.cost_nusd = outcome.cost_nusd.saturating_add(sidecar.cost_nusd);
        let mut receipt = RouteReceipt::from_outcome(
            profile,
            primary_lane,
            primary_model,
            sidecar_summary,
            &outcome,
        );
        if profile == SystemProfileId::Arbiter
            && should_run_arbiter(&outcome, plan_intent)
            && let Some(arb) = self.arbiter_lane.as_mut()
        {
            let res = run_bounded_arbiter_pass(
                arb.as_mut(),
                &self.resolved,
                user_text,
                &outcome,
                session,
                spent_nusd,
            );
            outcome.tokens.accum_assign(&res.usage);
            outcome.cost_nusd = outcome.cost_nusd.saturating_add(res.cost_nusd);
            receipt.arbiter_summary = res.summary;
            receipt.arbiter_packet_tokens = res.packet_tokens;
            receipt.council_disagreement = res.council_disagreement;
            if res.council_disagreement
                && outcome.error.is_none()
                && let Some(ref directive) = res.directive
                && let Some((repaired, rep_usage, rep_cost)) = run_arbiter_repair_on_runner(
                    self.runner_lane.as_mut(),
                    session,
                    directive,
                    spent_nusd,
                )
            {
                outcome.final_visible = repaired;
                outcome.tokens.accum_assign(&rep_usage);
                outcome.cost_nusd = outcome.cost_nusd.saturating_add(rep_cost);
                receipt.kv_hit_pct = kv_hit_pct_from(&outcome);
                receipt.cached_tokens = outcome.tokens.cached_read;
            }
        }
        (outcome, receipt)
    }
}
