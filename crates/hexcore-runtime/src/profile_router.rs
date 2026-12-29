//! Multi-lane KV-cache-preserving [`ProfilePoolRouter`] and zero-switch-tax routing.
use crate::{arbiter_verdict, profile_gate, profile_park};

use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::retrieval_funnel::ConformalStepOutcome;
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::ModelBackendPort;
use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::telemetry::TelemetryPort;
use std::sync::atomic::AtomicU64;

pub use crate::profile_arbiter::{
    MAX_ARBITER_BLACKBOARD_BYTES, MAX_ARBITER_BLACKBOARD_TOKENS, format_failed_tool_witness,
};
use crate::profile_sidecar::run_sidecar_query_plan;
pub use crate::profile_sidecar::{ResolvedLaneModels, RouteReceipt, turn_is_clean_synthesis_seam};
use crate::session::attempt::AttemptCallback;
use crate::session::{ModelRouter, PersistentSession, SessionOutcome};

/// Persistent multi-lane router owning isolated backend instances per specialist lane.
pub struct ProfilePoolRouter {
    runner_lane: Box<dyn ModelBackendPort + Send>,
    synthesis_lane: Option<Box<dyn ModelBackendPort + Send>>,
    decider_lane: Option<Box<dyn ModelBackendPort + Send>>,
    compressor_lane: Option<Box<dyn ModelBackendPort + Send>>,
    arbiter_lane: Option<Box<dyn ModelBackendPort + Send>>,
    tie_breaker_lane: Option<Box<dyn ModelBackendPort + Send>>,
    resolved: ResolvedLaneModels,
    active_profile: SystemProfileId,
    sovereign_only: bool,
    sticky: profile_gate::PoolStickyState,
}

impl ProfilePoolRouter {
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
            tie_breaker_lane: None,
            resolved: ResolvedLaneModels {
                runner: runner_model.into(),
                synthesis: None,
                arbiter: None,
                tie_breaker: None,
            },
            active_profile: SystemProfileId::Runner,
            sovereign_only: false,
            sticky: profile_gate::PoolStickyState::default(),
        }
    }

    #[must_use]
    pub fn with_sovereign_only(mut self, sovereign_only: bool) -> Self {
        self.sovereign_only = sovereign_only;
        self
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

    /// Attaches an isolated 3rd-family `tie_breaker` lane invoked strictly on council disagreement.
    #[must_use]
    pub fn with_tie_breaker_lane(
        mut self,
        tie_breaker: Box<dyn ModelBackendPort + Send>,
        tie_breaker_model: impl Into<String>,
    ) -> Self {
        self.tie_breaker_lane = Some(tie_breaker);
        self.resolved.tie_breaker = Some(tie_breaker_model.into());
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
    pub const fn has_tie_breaker(&self) -> bool {
        self.tie_breaker_lane.is_some()
    }
    #[must_use]
    pub const fn resolved_models(&self) -> &ResolvedLaneModels {
        &self.resolved
    }
    #[must_use]
    pub fn runner_router(&mut self) -> ModelRouter<'_> {
        ModelRouter::from_backend(self.runner_lane.as_mut())
    }

    /// Feeds a Gate-0 calibration observation `(p_hat_bps, warranted)` into the router's
    /// conformal e-process guard (`CONFORMAL_EPROCESS_ETA_BPS == 20`) (`O(1)`).
    pub fn observe_gate0_conformal(
        &mut self,
        p_hat_bps: u16,
        warranted: bool,
    ) -> ConformalStepOutcome {
        self.sticky.gate0_guard.observe(p_hat_bps, warranted)
    }

    /// Returns `true` when the router's Gate-0 conformal e-process is currently in Ville alarm (`O(1)`).
    #[must_use]
    pub const fn gate0_conformal_escalated(&self) -> bool {
        self.sticky.gate0_guard.is_escalated()
    }

    pub fn set_active_profile(&mut self, profile: SystemProfileId) -> Result<(), String> {
        crate::profile_arbiter::check_profile_available(
            profile,
            self.sovereign_only,
            self.has_tandem(),
            self.has_arbiter(),
        )?;
        self.active_profile = profile;
        Ok(())
    }

    /// Hot-refreshes idle lane models and effective per-lane tiers from live health polling.
    pub fn refresh_resolved_targets_with_tiers(
        &mut self,
        next: &ResolvedLaneModels,
        tiers: &crate::protocol_uds::ResolvedLaneTiers,
    ) {
        self.refresh_resolved_targets(next);
        let opt = [
            self.synthesis_lane.as_mut(),
            self.decider_lane.as_mut(),
            self.compressor_lane.as_mut(),
        ];
        crate::protocol_uds::tier_policy::apply_pool_lane_tiers(
            self.runner_lane.as_mut(),
            opt,
            self.arbiter_lane.as_mut(),
            self.tie_breaker_lane.as_mut(),
            tiers,
        );
    }

    /// Hot-refreshes idle lane target increments discovered by the live health poll.
    pub fn refresh_resolved_targets(&mut self, next: &ResolvedLaneModels) {
        let opt = [
            self.synthesis_lane.as_mut(),
            self.decider_lane.as_mut(),
            self.compressor_lane.as_mut(),
        ];
        arbiter_verdict::refresh_pool_targets(
            self.runner_lane.as_mut(),
            opt,
            &mut self.arbiter_lane,
            &mut self.tie_breaker_lane,
            &mut self.resolved,
            next,
        );
    }

    /// Updates primary reasoning effort while keeping sidecar decider/compressor fast.
    pub fn set_reasoning_effort(&mut self, effort: ReasoningEffort) -> Result<(), String> {
        crate::protocol_uds::tier_policy::apply_pool_reasoning_effort(
            self.runner_lane.as_mut(),
            [
                self.synthesis_lane.as_mut(),
                self.arbiter_lane.as_mut(),
                self.tie_breaker_lane.as_mut(),
            ],
            effort,
        )
    }

    /// Compacts Zone 2 via `compressor_lane` (or `runner_lane` under `Runner`).
    pub fn compact_zone2_routed(
        &mut self,
        session: &mut PersistentSession,
        target_pct: u8,
        spent_nusd: &AtomicU64,
    ) -> Result<(u8, u8), String> {
        let lane = if self.active_profile != SystemProfileId::Runner {
            self.compressor_lane
                .as_deref_mut()
                .unwrap_or(self.runner_lane.as_mut())
        } else {
            self.runner_lane.as_mut()
        };
        session.compact_zone2_now(target_pct, &mut ModelRouter::from_backend(lane), spent_nusd)
    }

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

    /// Resumes a parked turn with operator note forwarding and Arbiter audit when active.
    pub(crate) fn resume_parked_turn_routed<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        res_req: (
            crate::session::park_resume::V1ParkResolutionRequest<'_>,
            Option<&str>,
        ),
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> (SessionOutcome, RouteReceipt) {
        let lanes = profile_park::PoolResumeLanes {
            runner: self.runner_lane.as_mut(),
            decider: self.decider_lane.as_deref_mut().map(|b| &mut *b as _),
            compressor: self.compressor_lane.as_deref_mut().map(|b| &mut *b as _),
            arbiter: self.arbiter_lane.as_deref_mut().map(|b| &mut *b as _),
            tie_breaker: self.tie_breaker_lane.as_deref_mut().map(|b| &mut *b as _),
            resolved: &self.resolved,
            active_profile: self.active_profile,
            sticky: &mut self.sticky,
        };
        profile_park::run_resumed_park_with_arbiter(
            lanes, session, res_req, spent_nusd, telemetry, on_attempt, sandbox,
        )
    }

    /// Executes one user turn according to the active [`SystemProfileId`] with zero switch-tax.
    pub(crate) fn run_user_turn_routed<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        user_text: &str,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        mut on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> (SessionOutcome, RouteReceipt) {
        let profile = self.active_profile;
        self.sticky
            .sync_session(&session.config().run_id, session.sealed_zone2_bytes_len());
        if profile == SystemProfileId::Sovereign
            || profile == SystemProfileId::Runner
            || (profile == SystemProfileId::Tandem && !self.has_tandem())
        {
            return profile_gate::run_single_lane_turn(
                (self.runner_lane.as_mut(), &self.resolved.runner, profile),
                &mut self.sticky,
                (session, user_text, spent_nusd, telemetry),
                on_attempt,
                sandbox,
            );
        }

        let gate0_bypassed = profile_gate::gate0_should_bypass_decider(
            user_text,
            session.sealed_zone2_bytes_len(),
            self.sticky.last_primary_lane,
            &session.config().repos,
            &self.sticky.gate0_guard,
        );
        let sidecar = if gate0_bypassed {
            profile_gate::bypassed_sidecar_outcome()
        } else {
            run_sidecar_query_plan(
                self.decider_lane.as_mut(),
                self.resolved.synthesis.as_deref(),
                user_text,
                session.config(),
                spent_nusd,
            )
        };
        let plan_intent = sidecar.intent;
        let clean_seam = plan_intent.is_some_and(|i| {
            profile_gate::should_route_to_synthesis(
                i,
                session.sealed_zone2_bytes_len(),
                sidecar.tools_needed,
                self.sticky.last_primary_lane,
            )
        });
        let p_t0 = std::time::Instant::now();
        let d_lanes = profile_gate::PrimaryDispatchLanes {
            runner: self.runner_lane.as_mut(),
            synth: self.synthesis_lane.as_deref_mut().map(|b| &mut *b as _),
            decider: self.decider_lane.as_deref_mut().map(|b| &mut *b as _),
            compressor: self.compressor_lane.as_deref_mut().map(|b| &mut *b as _),
            runner_model: &self.resolved.runner,
            synth_model: self.resolved.synthesis.as_deref(),
        };
        let (primary_lane, primary_model, mut outcome) = profile_gate::dispatch_primary_with_cb(
            clean_seam,
            d_lanes,
            (session, user_text, sidecar.plan.clone()),
            (spent_nusd, telemetry, &mut on_attempt),
            sandbox,
        );
        if let Some(ref sc) = sidecar.lane_econ {
            outcome.wall_ms = outcome.wall_ms.saturating_add(u128::from(sc.wall_ms));
        }
        self.sticky.record_turn(
            &session.config().run_id,
            primary_lane,
            session.parked_checkpoint().is_some(),
            user_text,
            plan_intent,
        );
        let mut receipt = crate::perf_telemetry::finalize_routed_receipt(
            profile,
            (primary_lane, primary_model),
            sidecar,
            &mut outcome,
            p_t0,
        );
        let a_lanes = arbiter_verdict::ArbiterMaybeLanes {
            runner: self.runner_lane.as_mut(),
            arbiter: self.arbiter_lane.as_deref_mut().map(|b| &mut *b as _),
            tie_breaker: self.tie_breaker_lane.as_deref_mut().map(|b| &mut *b as _),
            resolved: &self.resolved,
        };
        arbiter_verdict::maybe_run_arbiter_stage(
            profile,
            a_lanes,
            (user_text, plan_intent),
            session,
            spent_nusd,
            (&mut on_attempt, &mut outcome, &mut receipt),
        );
        if profile_gate::should_observe_gate0_turn(user_text) {
            let warranted = profile_gate::is_turn_outcome_warranted(
                outcome.error.is_some(),
                outcome.status,
                receipt.council_disagreement,
            );
            let p_hat_bps = if gate0_bypassed { 8_500 } else { 5_000 };
            let _ = self.sticky.gate0_guard.observe(p_hat_bps, warranted);
        }
        (outcome, receipt)
    }
}
