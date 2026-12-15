//! Value-of-Computation (VoC) think halting and 32-byte epistemic step frames.

/// Fixed byte length of a serialized [`EpistemicStepFrame`].
pub const EPISTEMIC_STEP_FRAME_BYTES: usize = 32;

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
    /// Returns default VoC thresholds. Complexity: `O(1)` time & aux space.
    fn default() -> Self {
        Self {
            max_think_steps: 256,
            cycle_hamming_halt_q16: 8_192,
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
}
