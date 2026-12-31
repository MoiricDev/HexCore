#![forbid(unsafe_code)]

//! Algorithmic Gate-0 substrate gating: Lag-1 [`LoopShiftFilter`], `eta = 0.002`
//! [`ConformalEProcessTracker`] (`W_t >= 20` Ville alarm), typed `ToolGrammar` slot
//! requirements, Q16.16 Net Value-of-Computation, and `0`-alloc structural code-anchor detection.
//!
//! Zero English greeting or verb keyword lists.

use hexcore_kernel::retrieval_funnel::{
    CONFORMAL_EPROCESS_ETA_BPS, CONFORMAL_EPROCESS_ETA_PPM, ConformalEProcessTracker,
    ConformalStepOutcome, DEFAULT_LOOP_SHIFT_THRESHOLD_Q16, LOOP_SHIFT_CALIBRATION_P_HAT_BPS,
    LoopShiftFilter, LoopShiftObservation,
};
use hexcore_kernel::substrate::compute_net_voc_q16;
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_ports::model::{ModelBackendPort, ServingCustody};

/// Locked Gate-0 conformal supermartingale floor mixing weight (`eta = 0.002`, `20 bps`).
pub const GATE0_CONFORMAL_ETA_BPS: u64 = CONFORMAL_EPROCESS_ETA_BPS;
/// Locked Gate-0 conformal supermartingale floor mixing weight in parts-per-million (`2,000 / 1,000,000`).
pub const GATE0_CONFORMAL_ETA_PPM: u64 = CONFORMAL_EPROCESS_ETA_PPM;
/// Calibrated Gate-0 fast-path nominal reliability floor (`95.00%` = `9,500 bps`, Ville `W_t >= 20`, `alpha <= 0.05`).
pub const GATE0_FAST_PATH_P_HAT_BPS: u16 = LOOP_SHIFT_CALIBRATION_P_HAT_BPS;
/// Calibrated Gate-0 escalated-turn nominal reliability floor (`90.00%` = `9,000 bps`; 45% failure rate trips `W_t >= 20`).
pub const GATE0_ESCALATED_P_HAT_BPS: u16 = 9_000;
/// Mandatory span + counterfactual verification hop depth required under Ville alarm on side-effecting turns.
pub const SIDE_EFFECT_ONE_HOP_VERIFICATION_HOPS: u8 = 1;

/// Combined step telemetry emitted by [`Gate0ConformalGuard::observe_loop_shift`] (`O(1)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gate0LoopShiftOutcome {
    pub filter: LoopShiftObservation,
    pub conformal: ConformalStepOutcome,
}

/// Verification gate emitted for side-effecting or required-slot turns when Ville's alarm is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideEffectVerificationGate {
    /// Turn is read-only without required schema slots, or conformal wealth remains below `W_t >= 20`.
    StandardExecution,
    /// Ville alarm (`W_t >= 20`) active on a side-effecting or required-slot turn: triggers mandatory
    /// 1-hop byte-span inclusion and independent counterfactual verification (`verification_hops == 1`).
    RequireOneHopVerification {
        wealth_q16: u64,
        filtered_shift_q16: u32,
        council_jsd_q16: Option<u32>,
        verification_hops: u8,
    },
}

/// Algorithmic Gate-0 escalation decision (`O(|user_text| + |slot_specs|)`, `0` heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate0Decision {
    /// Safe for direct fast-path dispatch (control/empty frame, or unanchored non-positive VoC turn).
    FastPathDirect,
    /// Structural code anchor, required `ToolGrammar` slot, declared side-effect, or positive Net VoC.
    EscalateAlgorithmic {
        has_code_anchor: bool,
        required_slots: u16,
        net_voc_q16: i64,
    },
    /// Conformal e-process (`CONFORMAL_EPROCESS_ETA_BPS == 20`) tripped Ville's `W_t >= 20` alarm.
    EscalateConformalAlarm { wealth_q16: u64, brier_err_bps: u32 },
}

/// Typed algorithmic inputs evaluated by [`Gate0ConformalGuard::evaluate_algorithmic`].
#[derive(Debug, Clone, Copy)]
pub struct Gate0Input<'a> {
    pub user_text: &'a str,
    pub slot_specs: &'a [ToolSlotSpec<'a>],
    pub declared_side_effect: bool,
    pub delta_risk_q16: u32,
    pub lambda_q16: u32,
    pub cost_q16: u32,
}

impl<'a> Gate0Input<'a> {
    /// Constructs a query-only algorithmic Gate-0 input with zero schema slots and zero VoC (`O(1)`).
    #[must_use]
    pub const fn from_query(user_text: &'a str) -> Self {
        Self {
            user_text,
            slot_specs: &[],
            declared_side_effect: false,
            delta_risk_q16: 0,
            lambda_q16: 0,
            cost_q16: 0,
        }
    }
}

/// Stateful Gate-0 escalation guard backed by [`LoopShiftFilter`] and [`ConformalEProcessTracker`] (`eta = 0.002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate0ConformalGuard {
    tracker: ConformalEProcessTracker,
    loop_filter: LoopShiftFilter,
    last_outcome: ConformalStepOutcome,
    last_filtered_shift_q16: u32,
    last_council_jsd_q16: Option<u32>,
}

impl Default for Gate0ConformalGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Gate0ConformalGuard {
    /// Initializes an unescalated Gate-0 conformal guard (`O(1)`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tracker: ConformalEProcessTracker::new(),
            loop_filter: LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16),
            last_outcome: ConformalStepOutcome {
                wealth_q16: 65_536,
                brier_err_bps: 0,
                ville_alarm: false,
            },
            last_filtered_shift_q16: 0,
            last_council_jsd_q16: None,
        }
    }

    /// Returns the locked floor mixing weight in basis points (`20`, i.e., `eta = 0.002`) (`O(1)`).
    #[must_use]
    pub const fn eta_bps(&self) -> u64 {
        GATE0_CONFORMAL_ETA_BPS
    }

    /// Current conformal supermartingale wealth in Q16.16 (`O(1)`).
    #[must_use]
    pub const fn wealth_q16(&self) -> u64 {
        self.tracker.wealth_q16()
    }

    /// Most recent Lag-1 filtered loop-shift statistic in Q16.16 (`O(1)`).
    #[must_use]
    pub const fn last_filtered_shift_q16(&self) -> u32 {
        self.last_filtered_shift_q16
    }

    /// Most recent council JSD disagreement metric in Q16.16, if observed (`O(1)`).
    #[must_use]
    pub const fn last_council_jsd_q16(&self) -> Option<u32> {
        self.last_council_jsd_q16
    }

    /// Records one `(p_hat_bps, warranted)` outcome into the unreflected conformal supermartingale (`O(1)`).
    pub fn observe(&mut self, p_hat_bps: u16, warranted: bool) -> ConformalStepOutcome {
        let out = self.tracker.observe(p_hat_bps, warranted);
        self.last_outcome = out;
        out
    }

    /// Feeds `(delta_kl_t, council_jsd_q16)` through the Lag-1 [`LoopShiftFilter`] into the
    /// `eta = 0.002` (`2,000 / 1,000,000`) wealth-floored [`ConformalEProcessTracker`] (`O(1)`).
    pub fn observe_loop_shift(
        &mut self,
        delta_kl_t: u32,
        council_jsd_q16: Option<u32>,
    ) -> Gate0LoopShiftOutcome {
        let filter = self.loop_filter.observe(delta_kl_t, council_jsd_q16);
        let conformal = self
            .tracker
            .observe(LOOP_SHIFT_CALIBRATION_P_HAT_BPS, !filter.exceeded_threshold);
        self.last_outcome = conformal;
        self.last_filtered_shift_q16 = filter.filtered_shift_q16;
        self.last_council_jsd_q16 = council_jsd_q16;
        Gate0LoopShiftOutcome { filter, conformal }
    }

    /// Evaluates whether a declared side-effecting turn must trigger mandatory 1-hop verification (`O(1)`).
    #[must_use]
    pub const fn evaluate_side_effect_turn(
        &self,
        declared_side_effect: bool,
    ) -> SideEffectVerificationGate {
        if declared_side_effect && self.tracker.is_ville_alarm() {
            SideEffectVerificationGate::RequireOneHopVerification {
                wealth_q16: self.tracker.wealth_q16(),
                filtered_shift_q16: self.last_filtered_shift_q16,
                council_jsd_q16: self.last_council_jsd_q16,
                verification_hops: SIDE_EFFECT_ONE_HOP_VERIFICATION_HOPS,
            }
        } else {
            SideEffectVerificationGate::StandardExecution
        }
    }

    /// Evaluates 1-hop verification purely from typed `ToolGrammar` slot requirements and
    /// declared tool effect class — never from English prompt keywords (`O(|slot_specs|)`).
    #[must_use]
    pub fn evaluate_schema_effect_gate(
        &self,
        slot_specs: &[ToolSlotSpec<'_>],
        declared_side_effect: bool,
    ) -> SideEffectVerificationGate {
        let has_required_slot = slot_specs
            .iter()
            .any(|s| s.requirement == SlotRequirement::Required);
        self.evaluate_side_effect_turn(declared_side_effect || has_required_slot)
    }

    /// Returns `true` when Ville's anytime-valid alarm forces Gate-0 escalation (`O(1)`).
    #[must_use]
    pub const fn is_escalated(&self) -> bool {
        self.tracker.is_ville_alarm()
    }

    /// Returns the most recent conformal supermartingale step outcome (`O(1)`).
    #[must_use]
    pub const fn last_outcome(&self) -> ConformalStepOutcome {
        self.last_outcome
    }

    /// Evaluates Gate-0 fast-path vs. escalation strictly from conformal Ville wealth,
    /// `0`-alloc structural code anchors, typed `ToolSlotSpec` requirements, and Net VoC (`0` allocs).
    #[must_use]
    pub fn evaluate_algorithmic(&self, input: Gate0Input<'_>) -> Gate0Decision {
        if !should_observe_gate0_turn(input.user_text) {
            return Gate0Decision::FastPathDirect;
        }
        if self.tracker.is_ville_alarm() {
            return Gate0Decision::EscalateConformalAlarm {
                wealth_q16: self.tracker.wealth_q16(),
                brier_err_bps: self.tracker.brier_err_bps(),
            };
        }
        let has_code_anchor =
            crate::composite_pipeline::query_has_concrete_code_anchors(input.user_text);
        let required_slots = input
            .slot_specs
            .iter()
            .filter(|s| s.requirement == SlotRequirement::Required)
            .count() as u16;
        let net_voc_q16 =
            compute_net_voc_q16(input.delta_risk_q16, input.lambda_q16, input.cost_q16);
        if has_code_anchor || required_slots > 0 || input.declared_side_effect || net_voc_q16 > 0 {
            Gate0Decision::EscalateAlgorithmic {
                has_code_anchor,
                required_slots,
                net_voc_q16,
            }
        } else {
            Gate0Decision::FastPathDirect
        }
    }

    /// Convenience wrapper evaluating `user_text` with empty schema slots and zero VoC (`0` allocs).
    #[must_use]
    pub fn evaluate_query(&self, user_text: &str) -> Gate0Decision {
        self.evaluate_algorithmic(Gate0Input::from_query(user_text))
    }
}

/// Returns `true` iff `user_text` is a non-empty, non-slash turn eligible for Gate-0 conformal tracking.
#[must_use]
pub fn should_observe_gate0_turn(user_text: &str) -> bool {
    let trimmed = user_text.trim();
    !trimmed.is_empty() && !trimmed.starts_with('/')
}

/// Returns `true` iff a completed turn settled cleanly without verification disagreement (`O(1)`).
#[must_use]
pub fn is_turn_outcome_warranted(
    has_error: bool,
    status: &str,
    verification_disagreement: bool,
) -> bool {
    !has_error && status == "ok" && !verification_disagreement
}

/// Synchronizes an endpoint's [`ModelDescriptor`] after `switch_model`, preserving local custody.
pub(crate) fn sync_endpoint_descriptor(endpoint: &mut dyn ModelBackendPort, model_id: &str) {
    let existing_custody = endpoint.descriptor().custody;
    let mut desc = crate::catalog::resolve_model_descriptor("", model_id);
    if matches!(existing_custody, ServingCustody::PinnedEngine { .. }) {
        desc.custody = existing_custody;
        desc.dialect.custody = existing_custody;
    }
    endpoint.set_descriptor(desc);
}
