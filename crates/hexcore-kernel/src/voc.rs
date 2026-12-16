//! Value-of-Computation (VoC) think halting, 32-byte epistemic step frames,
//! calibrated VSA cycle-distance thresholds, and `EpistemicThermodynamic`
//! (`Joules / warranted answer`) budgeting.
//!
//! All arithmetic is deterministic `#![no_std]` fixed-point integer math
//! (`O(1)` time, `O(1)` auxiliary space, `0` heap allocations per step).

use signet_kernel::telemetry::EnergyJoules;

/// Fixed byte length of a serialized [`EpistemicStepFrame`].
pub const EPISTEMIC_STEP_FRAME_BYTES: usize = 32;

/// Normalized Hamming distance (`0.50` in Q16) between independent orthogonal bipolar VSA vectors.
pub const VSA_ORTHOGONAL_HAMMING_Q16: u16 = 32_768;

/// Calibrated VSA cycle-halting threshold (`~0.180` normalized Hamming distance in Q16)
/// for `D = 8,192` bipolar SRHT hypervectors.
///
/// Catches noisy semantic repetition loops (typically `0.10..0.18` normalized Hamming
/// under token/punctuation jitter) while staying `> 50 sigma` below random orthogonal
/// reasoning transitions (`0.50`, `sigma = 364` Q16 at `D = 8,192`).
pub const CALIBRATED_VSA_CYCLE_HAMMING_HALT_Q16: u16 = 11_796;

/// Deterministic integer square root (`floor(sqrt(n))`). Complexity: `O(log n)` time, `O(1)` space.
#[must_use]
pub const fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = 1u64 << ((64 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) / 2;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Calibrates `cycle_hamming_halt_q16` for bipolar VSA dimensionality `vsa_dim`, requiring
/// at least `sigma_margin_q8 / 256` standard deviations of separation below the random
/// orthogonal baseline (`32_768` Q16) while clamping to `loop_upper_q16`.
///
/// Complexity: `O(log vsa_dim)` time, `O(1)` auxiliary space.
#[must_use]
pub const fn calibrate_cycle_hamming_q16(
    vsa_dim: u32,
    sigma_margin_q8: u16,
    loop_upper_q16: u16,
) -> u16 {
    let dim = if vsa_dim < 64 { 64 } else { vsa_dim };
    let sqrt_d = isqrt_u64(dim as u64);
    let sigma_q16 = (VSA_ORTHOGONAL_HAMMING_Q16 as u64) / if sqrt_d == 0 { 1 } else { sqrt_d };
    let margin_q16 = (sigma_q16.saturating_mul(sigma_margin_q8 as u64)) >> 8;
    let safe_ceiling = (VSA_ORTHOGONAL_HAMMING_Q16 as u64).saturating_sub(margin_q16);
    let floor = 1_024u64;
    let clamped_ceiling = if safe_ceiling < floor {
        floor
    } else {
        safe_ceiling
    };
    let target = loop_upper_q16 as u64;
    let bounded = if target < floor {
        floor
    } else if target > clamped_ceiling {
        clamped_ceiling
    } else {
        target
    };
    bounded as u16
}

/// Per-step epistemic telemetry emitted during deliberative thinking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpistemicStepFrame {
    pub top32_entropy_micronats: u32,
    pub moe_router_dispersion_ppm: u32,
    pub think_cycle_hamming_q16: u16,
    pub tier_hits: [u16; 3],
    pub active_lora_epoch: u32,
    pub d8_step_hash: u64,
    pub flags: u32,
}

impl EpistemicStepFrame {
    /// Serializes into a canonical 32-byte little-endian array. Complexity: `O(1)` time & aux space.
    pub const fn to_le_bytes(&self) -> [u8; EPISTEMIC_STEP_FRAME_BYTES] {
        let e = self.top32_entropy_micronats.to_le_bytes();
        let d = self.moe_router_dispersion_ppm.to_le_bytes();
        let h = self.think_cycle_hamming_q16.to_le_bytes();
        let t0 = self.tier_hits[0].to_le_bytes();
        let t1 = self.tier_hits[1].to_le_bytes();
        let t2 = self.tier_hits[2].to_le_bytes();
        let l = self.active_lora_epoch.to_le_bytes();
        let s = self.d8_step_hash.to_le_bytes();
        let f = self.flags.to_le_bytes();
        [
            e[0], e[1], e[2], e[3], d[0], d[1], d[2], d[3], h[0], h[1], t0[0], t0[1], t1[0], t1[1],
            t2[0], t2[1], l[0], l[1], l[2], l[3], s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            f[0], f[1], f[2], f[3],
        ]
    }

    /// Deserializes a canonical 32-byte little-endian array. Complexity: `O(1)` time & aux space.
    pub const fn from_le_bytes(bytes: &[u8; EPISTEMIC_STEP_FRAME_BYTES]) -> Self {
        Self {
            top32_entropy_micronats: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            moe_router_dispersion_ppm: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            think_cycle_hamming_q16: u16::from_le_bytes([bytes[8], bytes[9]]),
            tier_hits: [
                u16::from_le_bytes([bytes[10], bytes[11]]),
                u16::from_le_bytes([bytes[12], bytes[13]]),
                u16::from_le_bytes([bytes[14], bytes[15]]),
            ],
            active_lora_epoch: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            d8_step_hash: u64::from_le_bytes([
                bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26],
                bytes[27],
            ]),
            flags: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
        }
    }
}

/// Configuration thresholds for [`VocThinkMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VocHaltConfig {
    pub max_think_steps: u32,
    pub cycle_hamming_halt_q16: u16,
    pub min_cycle_streak: u32,
    pub high_entropy_micronats: u32,
    pub high_dispersion_ppm: u32,
    pub prior_continue_floor_q16: u16,
    pub prior_floor_min_steps: u32,
    pub low_gain_halt_streak: u32,
}

impl Default for VocHaltConfig {
    /// Returns calibrated default VoC thresholds for `D = 8,192` VSA. Complexity: `O(1)` time & aux space.
    fn default() -> Self {
        Self {
            max_think_steps: 256,
            cycle_hamming_halt_q16: CALIBRATED_VSA_CYCLE_HAMMING_HALT_Q16,
            min_cycle_streak: 3,
            high_entropy_micronats: 1_800_000,
            high_dispersion_ppm: 350_000,
            prior_continue_floor_q16: 16_384,
            prior_floor_min_steps: 4,
            low_gain_halt_streak: 3,
        }
    }
}

impl VocHaltConfig {
    /// Constructs a [`VocHaltConfig`] with `cycle_hamming_halt_q16` calibrated for `vsa_dim`
    /// and a `sigma_margin_q8 / 256` standard-deviation guard below random orthogonal distance (`O(log D)`).
    #[must_use]
    pub const fn calibrated_vsa(vsa_dim: u32, sigma_margin_q8: u16) -> Self {
        Self {
            max_think_steps: 256,
            cycle_hamming_halt_q16: calibrate_cycle_hamming_q16(
                vsa_dim,
                sigma_margin_q8,
                CALIBRATED_VSA_CYCLE_HAMMING_HALT_Q16,
            ),
            min_cycle_streak: 3,
            high_entropy_micronats: 1_800_000,
            high_dispersion_ppm: 350_000,
            prior_continue_floor_q16: 16_384,
            prior_floor_min_steps: 4,
            low_gain_halt_streak: 3,
        }
    }
}

/// Action recommended by [`VocThinkMonitor::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VocAction {
    ContinueThink,
    HaltConverged,
    HaltRepetitiveCycle,
    HaltBudgetExhausted,
}

/// Decision returned by [`VocThinkMonitor::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VocHaltDecision {
    pub action: VocAction,
    pub voc_score_q16: u16,
    pub prior_floor_active: bool,
}

/// Stateful, zero-allocation Value-of-Computation monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VocThinkMonitor {
    config: VocHaltConfig,
    steps: u32,
    cycle_streak: u32,
    low_gain_streak: u32,
}

impl VocThinkMonitor {
    /// Creates a new monitor. Complexity: `O(1)` time & aux space.
    pub const fn new(config: VocHaltConfig) -> Self {
        Self {
            config,
            steps: 0,
            cycle_streak: 0,
            low_gain_streak: 0,
        }
    }

    /// Evaluates one frame and returns the halting decision. Complexity: `O(1)` time & aux space (`0` allocs).
    pub fn step(&mut self, frame: &EpistemicStepFrame) -> VocHaltDecision {
        self.steps = self.steps.saturating_add(1);
        if frame.think_cycle_hamming_q16 <= self.config.cycle_hamming_halt_q16 {
            self.cycle_streak = self.cycle_streak.saturating_add(1);
        } else {
            self.cycle_streak = 0;
        }
        if self.cycle_streak >= self.config.min_cycle_streak {
            return VocHaltDecision {
                action: VocAction::HaltRepetitiveCycle,
                voc_score_q16: 0,
                prior_floor_active: false,
            };
        }

        let ent_den = (self.config.high_entropy_micronats as u64).max(1);
        let disp_den = (self.config.high_dispersion_ppm as u64).max(1);
        let ent_q16 = ((frame.top32_entropy_micronats as u64) * 32_768 / ent_den).min(32_768);
        let disp_q16 = ((frame.moe_router_dispersion_ppm as u64) * 32_768 / disp_den).min(32_768);
        let raw_voc_q16 = (ent_q16 + disp_q16).min(65_535) as u16;

        if self.steps >= self.config.max_think_steps {
            return VocHaltDecision {
                action: VocAction::HaltBudgetExhausted,
                voc_score_q16: raw_voc_q16,
                prior_floor_active: false,
            };
        }

        let low_entropy = frame.top32_entropy_micronats < self.config.high_entropy_micronats / 4;
        let low_disp = frame.moe_router_dispersion_ppm < self.config.high_dispersion_ppm / 4;
        if low_entropy && low_disp {
            self.low_gain_streak = self.low_gain_streak.saturating_add(1);
        } else {
            self.low_gain_streak = 0;
        }

        if self.steps <= self.config.prior_floor_min_steps {
            return VocHaltDecision {
                action: VocAction::ContinueThink,
                voc_score_q16: raw_voc_q16.max(self.config.prior_continue_floor_q16),
                prior_floor_active: true,
            };
        }
        if self.low_gain_streak >= self.config.low_gain_halt_streak {
            return VocHaltDecision {
                action: VocAction::HaltConverged,
                voc_score_q16: raw_voc_q16,
                prior_floor_active: false,
            };
        }
        VocHaltDecision {
            action: VocAction::ContinueThink,
            voc_score_q16: raw_voc_q16,
            prior_floor_active: false,
        }
    }

    /// Returns processed step count. Complexity: `O(1)` time & aux space.
    pub const fn steps(&self) -> u32 {
        self.steps
    }

    /// Resets step and streak counters. Complexity: `O(1)` time & aux space.
    pub fn reset(&mut self) {
        self.steps = 0;
        self.cycle_streak = 0;
        self.low_gain_streak = 0;
    }
}

/// Measured silicon power and duration sample for one decoding step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StepEnergySample {
    /// GPU board power draw in milliwatts (`mW`).
    pub gpu_power_mw: u32,
    /// CPU package power draw in milliwatts (`mW`).
    pub cpu_power_mw: u32,
    /// Step wall-clock duration in microseconds (`us`).
    pub step_duration_us: u64,
}

impl StepEnergySample {
    /// Computes deterministic step energy in microjoules (`uJ = mW * us / 1_000`).
    ///
    /// Complexity: `O(1)` time & aux space (`0` allocs, overflow-safe `u128` intermediate).
    #[must_use]
    pub const fn energy_uj(&self) -> u64 {
        let total_mw = (self.gpu_power_mw as u128) + (self.cpu_power_mw as u128);
        let uj = (total_mw * (self.step_duration_us as u128)) / 1_000;
        if uj > (u64::MAX as u128) {
            u64::MAX
        } else {
            uj as u64
        }
    }

    /// Returns deterministic step energy wrapped in `signet-kernel`'s [`EnergyJoules`] (`O(1)`).
    #[must_use]
    pub const fn energy(&self) -> EnergyJoules {
        EnergyJoules::from_microjoules(self.energy_uj())
    }
}

/// Configuration for [`EpistemicThermodynamicBudgeter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThermodynamicBudgetConfig {
    /// Hard per-turn energy ceiling in microjoules (`0` disables per-turn cap).
    pub max_turn_energy_uj: u64,
    /// Hard session-wide energy ceiling in microjoules (`0` disables session cap).
    pub max_session_energy_uj: u64,
    /// Minimum Q16 VoC score per Joule (`voc_score_q16 * 1_000_000 / step_energy_uj`)
    /// required to continue thinking once the prior-floor window closes.
    pub min_voc_per_joule_q16: u32,
    /// Consecutive steps below `min_voc_per_joule_q16` before halting cleanly.
    pub low_efficiency_halt_streak: u32,
}

impl Default for ThermodynamicBudgetConfig {
    /// Returns default `EpistemicThermodynamic` budget thresholds (`120 J`/turn ceiling).
    /// Complexity: `O(1)` time & aux space.
    fn default() -> Self {
        Self {
            max_turn_energy_uj: 120_000_000,
            max_session_energy_uj: 0,
            min_voc_per_joule_q16: 4_096,
            low_efficiency_halt_streak: 3,
        }
    }
}

/// Joint VoC + thermodynamic halting verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermodynamicAction {
    ContinueThink,
    HaltConverged,
    HaltRepetitiveCycle,
    HaltBudgetExhausted,
    HaltEnergyCapExceeded,
    HaltDiminishingVocPerJoule,
}

impl ThermodynamicAction {
    /// Returns canonical snake_case telemetry label (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContinueThink => "continue_think",
            Self::HaltConverged => "halt_converged",
            Self::HaltRepetitiveCycle => "halt_repetitive_cycle",
            Self::HaltBudgetExhausted => "halt_budget_exhausted",
            Self::HaltEnergyCapExceeded => "halt_energy_cap_exceeded",
            Self::HaltDiminishingVocPerJoule => "halt_diminishing_voc_per_joule",
        }
    }

    /// Returns `true` when this action requests halting thinking (`O(1)`).
    #[must_use]
    pub const fn is_halt(self) -> bool {
        !matches!(self, Self::ContinueThink)
    }
}

/// Per-step decision produced by [`EpistemicThermodynamicBudgeter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThermodynamicDecision {
    pub action: ThermodynamicAction,
    pub voc_score_q16: u16,
    pub voc_per_joule_q16: u32,
    pub turn_energy_uj: u64,
    pub prior_floor_active: bool,
}

/// Zero-allocation `EpistemicThermodynamic` budgeter tracking `Joules / warranted answer`
/// and enforcing marginal VoC-per-Joule halting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpistemicThermodynamicBudgeter {
    config: ThermodynamicBudgetConfig,
    total_energy_uj: u64,
    turn_energy_uj: u64,
    tokens_generated: u64,
    warranted_answers: u64,
    unwarranted_answers: u64,
    low_efficiency_streak: u32,
}

impl EpistemicThermodynamicBudgeter {
    /// Creates a new budgeter (`O(1)` time & aux space, `0` allocs).
    #[must_use]
    pub const fn new(config: ThermodynamicBudgetConfig) -> Self {
        Self {
            config,
            total_energy_uj: 0,
            turn_energy_uj: 0,
            tokens_generated: 0,
            warranted_answers: 0,
            unwarranted_answers: 0,
            low_efficiency_streak: 0,
        }
    }

    /// Computes exact fixed-point Q16 VoC score per Joule (`voc_score_q16 * 1_000_000 / energy_uj`)
    /// clamped to `u32::MAX` (`O(1)` time & aux space).
    #[must_use]
    pub const fn voc_per_joule_q16(voc_score_q16: u16, step_energy_uj: u64) -> u32 {
        if step_energy_uj == 0 {
            return if voc_score_q16 == 0 { 0 } else { u32::MAX };
        }
        let ratio = ((voc_score_q16 as u128) * 1_000_000) / (step_energy_uj as u128);
        if ratio > (u32::MAX as u128) {
            u32::MAX
        } else {
            ratio as u32
        }
    }

    /// Combines a [`VocHaltDecision`] with measured step energy in microjoules (`O(1)`, `0` allocs).
    pub fn observe_step(
        &mut self,
        voc_decision: VocHaltDecision,
        step_energy_uj: u64,
    ) -> ThermodynamicDecision {
        self.total_energy_uj = self.total_energy_uj.saturating_add(step_energy_uj);
        self.turn_energy_uj = self.turn_energy_uj.saturating_add(step_energy_uj);
        self.tokens_generated = self.tokens_generated.saturating_add(1);
        let vpj = Self::voc_per_joule_q16(voc_decision.voc_score_q16, step_energy_uj);

        let voc_action = match voc_decision.action {
            VocAction::HaltRepetitiveCycle => Some(ThermodynamicAction::HaltRepetitiveCycle),
            VocAction::HaltConverged => Some(ThermodynamicAction::HaltConverged),
            VocAction::HaltBudgetExhausted => Some(ThermodynamicAction::HaltBudgetExhausted),
            VocAction::ContinueThink => None,
        };
        if let Some(action) = voc_action {
            return ThermodynamicDecision {
                action,
                voc_score_q16: voc_decision.voc_score_q16,
                voc_per_joule_q16: vpj,
                turn_energy_uj: self.turn_energy_uj,
                prior_floor_active: false,
            };
        }

        let turn_exceeded = self.config.max_turn_energy_uj > 0
            && self.turn_energy_uj >= self.config.max_turn_energy_uj;
        let session_exceeded = self.config.max_session_energy_uj > 0
            && self.total_energy_uj >= self.config.max_session_energy_uj;
        if turn_exceeded || session_exceeded {
            return ThermodynamicDecision {
                action: ThermodynamicAction::HaltEnergyCapExceeded,
                voc_score_q16: voc_decision.voc_score_q16,
                voc_per_joule_q16: vpj,
                turn_energy_uj: self.turn_energy_uj,
                prior_floor_active: false,
            };
        }

        if !voc_decision.prior_floor_active
            && step_energy_uj > 0
            && vpj < self.config.min_voc_per_joule_q16
        {
            self.low_efficiency_streak = self.low_efficiency_streak.saturating_add(1);
        } else {
            self.low_efficiency_streak = 0;
        }

        if !voc_decision.prior_floor_active
            && self.config.low_efficiency_halt_streak > 0
            && self.low_efficiency_streak >= self.config.low_efficiency_halt_streak
        {
            return ThermodynamicDecision {
                action: ThermodynamicAction::HaltDiminishingVocPerJoule,
                voc_score_q16: voc_decision.voc_score_q16,
                voc_per_joule_q16: vpj,
                turn_energy_uj: self.turn_energy_uj,
                prior_floor_active: false,
            };
        }

        ThermodynamicDecision {
            action: ThermodynamicAction::ContinueThink,
            voc_score_q16: voc_decision.voc_score_q16,
            voc_per_joule_q16: vpj,
            turn_energy_uj: self.turn_energy_uj,
            prior_floor_active: voc_decision.prior_floor_active,
        }
    }

    /// Records the verifier outcome of a completed turn and resets per-turn counters (`O(1)`).
    pub fn record_answer_verdict(&mut self, warranted: bool) {
        if warranted {
            self.warranted_answers = self.warranted_answers.saturating_add(1);
        } else {
            self.unwarranted_answers = self.unwarranted_answers.saturating_add(1);
        }
        self.turn_energy_uj = 0;
        self.low_efficiency_streak = 0;
    }

    /// Returns cumulative microjoules per verifier-warranted answer, or `None` if zero warranted (`O(1)`).
    #[must_use]
    pub const fn joules_per_warranted_answer_uj(&self) -> Option<u64> {
        self.total_energy_uj.checked_div(self.warranted_answers)
    }

    /// Returns cumulative microjoules per generated token, or `None` if zero tokens (`O(1)`).
    #[must_use]
    pub const fn joules_per_token_uj(&self) -> Option<u64> {
        self.total_energy_uj.checked_div(self.tokens_generated)
    }

    /// Returns cumulative energy consumed across all turns in microjoules (`O(1)`).
    #[must_use]
    pub const fn total_energy_uj(&self) -> u64 {
        self.total_energy_uj
    }

    /// Returns cumulative energy consumed across all turns as `signet-kernel` [`EnergyJoules`] (`O(1)`).
    #[must_use]
    pub const fn total_energy(&self) -> EnergyJoules {
        EnergyJoules::from_microjoules(self.total_energy_uj)
    }

    /// Returns energy consumed in the current turn in microjoules (`O(1)`).
    #[must_use]
    pub const fn turn_energy_uj(&self) -> u64 {
        self.turn_energy_uj
    }

    /// Returns energy consumed in the current turn as `signet-kernel` [`EnergyJoules`] (`O(1)`).
    #[must_use]
    pub const fn turn_energy(&self) -> EnergyJoules {
        EnergyJoules::from_microjoules(self.turn_energy_uj)
    }

    /// Returns verifier-warranted answer count (`O(1)`).
    #[must_use]
    pub const fn warranted_answers(&self) -> u64 {
        self.warranted_answers
    }

    /// Returns unwarranted/failed answer count (`O(1)`).
    #[must_use]
    pub const fn unwarranted_answers(&self) -> u64 {
        self.unwarranted_answers
    }

    /// Returns total tokens observed across all steps (`O(1)`).
    #[must_use]
    pub const fn tokens_generated(&self) -> u64 {
        self.tokens_generated
    }
}

/// Combined zero-allocation VoC + `EpistemicThermodynamic` step monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VocThermodynamicMonitor {
    voc: VocThinkMonitor,
    budgeter: EpistemicThermodynamicBudgeter,
}

impl VocThermodynamicMonitor {
    /// Creates a new combined monitor (`O(1)` time & aux space).
    #[must_use]
    pub const fn new(voc_config: VocHaltConfig, thermo_config: ThermodynamicBudgetConfig) -> Self {
        Self {
            voc: VocThinkMonitor::new(voc_config),
            budgeter: EpistemicThermodynamicBudgeter::new(thermo_config),
        }
    }

    /// Evaluates one epistemic step frame paired with its silicon energy sample (`O(1)`, `0` allocs).
    pub fn step_with_energy(
        &mut self,
        frame: &EpistemicStepFrame,
        sample: StepEnergySample,
    ) -> ThermodynamicDecision {
        let voc_dec = self.voc.step(frame);
        self.budgeter.observe_step(voc_dec, sample.energy_uj())
    }

    /// Records the turn's verifier warrant verdict and resets per-turn state (`O(1)`).
    pub fn finish_turn(&mut self, warranted: bool) {
        self.voc.reset();
        self.budgeter.record_answer_verdict(warranted);
    }

    /// Borrows the underlying [`EpistemicThermodynamicBudgeter`] (`O(1)`).
    #[must_use]
    pub const fn budgeter(&self) -> &EpistemicThermodynamicBudgeter {
        &self.budgeter
    }

    /// Borrows the underlying [`VocThinkMonitor`] (`O(1)`).
    #[must_use]
    pub const fn voc(&self) -> &VocThinkMonitor {
        &self.voc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_frame(entropy: u32, dispersion: u32, hamming: u16) -> EpistemicStepFrame {
        EpistemicStepFrame {
            top32_entropy_micronats: entropy,
            moe_router_dispersion_ppm: dispersion,
            think_cycle_hamming_q16: hamming,
            tier_hits: [1, 2, 3],
            active_lora_epoch: 7,
            d8_step_hash: 0x0123_4567_89ab_cdef,
            flags: 0x1122_3344,
        }
    }

    #[test]
    fn frame_roundtrip_le_bytes() {
        let frame = sample_frame(900_000, 120_000, 16_384);
        let bytes = frame.to_le_bytes();
        assert_eq!(bytes.len(), EPISTEMIC_STEP_FRAME_BYTES);
        assert_eq!(EpistemicStepFrame::from_le_bytes(&bytes), frame);
    }

    #[test]
    fn repetitive_cycle_halts_even_inside_prior_floor() {
        let mut monitor = VocThinkMonitor::new(VocHaltConfig::default());
        let rep = sample_frame(2_000_000, 400_000, 4_096);
        assert_eq!(monitor.step(&rep).action, VocAction::ContinueThink);
        assert_eq!(monitor.step(&rep).action, VocAction::ContinueThink);
        let third = monitor.step(&rep);
        assert_eq!(third.action, VocAction::HaltRepetitiveCycle);
        assert!(!third.prior_floor_active);
    }

    #[test]
    fn calibrated_vsa_threshold_catches_noisy_loops_and_tightens_for_small_dim() {
        let d8192 = VocHaltConfig::calibrated_vsa(8_192, 16 * 256);
        assert_eq!(
            d8192.cycle_hamming_halt_q16,
            CALIBRATED_VSA_CYCLE_HAMMING_HALT_Q16
        );
        let d256 = VocHaltConfig::calibrated_vsa(256, 12 * 256);
        assert!(d256.cycle_hamming_halt_q16 < d8192.cycle_hamming_halt_q16);
        assert!(d256.cycle_hamming_halt_q16 >= 1_024);
    }

    #[test]
    fn prior_floor_and_convergence_halt() {
        let mut monitor = VocThinkMonitor::new(VocHaltConfig::default());
        let low = sample_frame(100_000, 10_000, 32_768);
        for _ in 0..4 {
            let d = monitor.step(&low);
            assert_eq!(d.action, VocAction::ContinueThink);
            assert!(d.prior_floor_active);
            assert!(d.voc_score_q16 >= VocHaltConfig::default().prior_continue_floor_q16);
        }
        let d5 = monitor.step(&low);
        assert_eq!(d5.action, VocAction::HaltConverged);
        assert!(!d5.prior_floor_active);
    }

    #[test]
    fn epistemic_thermodynamic_budgeter_tracks_joules_per_warrant_and_halts_on_cap_or_low_voc() {
        let mut mon = VocThermodynamicMonitor::new(
            VocHaltConfig {
                prior_floor_min_steps: 2,
                ..VocHaltConfig::default()
            },
            ThermodynamicBudgetConfig {
                max_turn_energy_uj: 50_000_000, // 50 J
                max_session_energy_uj: 0,
                min_voc_per_joule_q16: 8_192,
                low_efficiency_halt_streak: 2,
            },
        );
        // 50W (50_000 mW) * 100_000 us (0.1 s) = 5_000_000 uJ (5 J) per step.
        let sample = StepEnergySample {
            gpu_power_mw: 35_000,
            cpu_power_mw: 15_000,
            step_duration_us: 100_000,
        };
        assert_eq!(sample.energy_uj(), 5_000_000);
        // Medium entropy (~10_000 raw VoC) -> 10_000 / 5 J = 2_000 VoC/J < 8_192!
        let mid_frame = sample_frame(500_000, 100_000, 32_768);
        // Steps 1..=2 inside prior floor continue.
        assert_eq!(
            mon.step_with_energy(&mid_frame, sample).action,
            ThermodynamicAction::ContinueThink
        );
        assert_eq!(
            mon.step_with_energy(&mid_frame, sample).action,
            ThermodynamicAction::ContinueThink
        );
        // Step 3: first low-efficiency step after prior floor.
        assert_eq!(
            mon.step_with_energy(&mid_frame, sample).action,
            ThermodynamicAction::ContinueThink
        );
        // Step 4: second consecutive low-efficiency step -> HaltDiminishingVocPerJoule!
        let d4 = mon.step_with_energy(&mid_frame, sample);
        assert_eq!(d4.action, ThermodynamicAction::HaltDiminishingVocPerJoule);
        assert_eq!(d4.turn_energy_uj, 20_000_000);
        assert_eq!(mon.budgeter().joules_per_warranted_answer_uj(), None);

        mon.finish_turn(true);
        assert_eq!(
            mon.budgeter().joules_per_warranted_answer_uj(),
            Some(20_000_000)
        );
        assert_eq!(mon.budgeter().joules_per_token_uj(), Some(5_000_000));
    }
}
