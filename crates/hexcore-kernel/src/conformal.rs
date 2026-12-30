//! Pure `#![no_std]` wealth-floored [`ConformalEProcessTracker`] (`eta = 0.002`, Ville `W_t >= 20`)
//! and Lag-1 anchored [`LoopShiftFilter`].

/// Floor mixing weight (`eta = 0.002`) in basis points (`20 / 10,000`).
pub const CONFORMAL_EPROCESS_ETA_BPS: u64 = 20;
/// Floor mixing weight (`eta = 0.002`) in parts-per-million (`2,000 / 1,000,000`).
pub const CONFORMAL_EPROCESS_ETA_PPM: u64 = 2_000;
/// Parts-per-million denominator (`1,000,000`) paired with [`CONFORMAL_EPROCESS_ETA_PPM`].
pub const CONFORMAL_EPROCESS_PPM_SCALE: u64 = 1_000_000;
/// Ville anytime-valid alarm threshold in Q16 fixed-point (`W_t >= 20.0`, `alpha <= 0.05`).
pub const CONFORMAL_EPROCESS_VILLE_ALARM_Q16: u64 = 20 * 65_536;
/// Overflow-safe upper clamp for supermartingale wealth (`10,000.0` in Q16).
pub const CONFORMAL_EPROCESS_MAX_WEALTH_Q16: u64 = 10_000 * 65_536;
/// Default calibrated Lag-1 loop-shift threshold in Q16 fixed-point (`0.25` = `16,384`).
pub const DEFAULT_LOOP_SHIFT_THRESHOLD_Q16: u32 = 16_384;
/// Calibrated nominal stability belief (`95.00%` = `9,500 bps`) pairing `alpha <= 0.05` with Ville `W_t >= 20`.
pub const LOOP_SHIFT_CALIBRATION_P_HAT_BPS: u16 = 9_500;

/// Output of one [`ConformalEProcessTracker::observe`] update (`O(1)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConformalStepOutcome {
    pub wealth_q16: u64,
    pub brier_err_bps: u32,
    pub ville_alarm: bool,
}

/// Pure `#![no_std]` integer unreflected wealth-floored conformal supermartingale and EWMA Brier
/// tracker pairing confidence predictions (`p_hat_bps`) with binary verifier warrants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConformalEProcessTracker {
    wealth_q16: u64,
    brier_err_bps: u32,
    observations: u64,
    bet_lambda_bps: u16,
    ewma_alpha_bps: u16,
}

impl Default for ConformalEProcessTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ConformalEProcessTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            wealth_q16: 65_536,
            brier_err_bps: 0,
            observations: 0,
            bet_lambda_bps: 5_000,
            ewma_alpha_bps: 2_000,
        }
    }

    #[must_use]
    pub const fn wealth_q16(&self) -> u64 {
        self.wealth_q16
    }

    #[must_use]
    pub const fn brier_err_bps(&self) -> u32 {
        self.brier_err_bps
    }

    #[must_use]
    pub const fn observations(&self) -> u64 {
        self.observations
    }

    #[must_use]
    pub const fn is_ville_alarm(&self) -> bool {
        self.wealth_q16 >= CONFORMAL_EPROCESS_VILLE_ALARM_Q16
    }

    pub fn observe(&mut self, p_hat_bps: u16, warranted: bool) -> ConformalStepOutcome {
        let p = p_hat_bps.min(10_000) as i64;
        let y = if warranted { 10_000i64 } else { 0i64 };
        let diff = p - y;

        let bet_term = (i64::from(self.bet_lambda_bps) * diff) / 10_000i64;
        let e_bps = (10_000i64 + bet_term).clamp(1_000, 20_000) as u64;

        let raw_next = (u128::from(self.wealth_q16) * u128::from(e_bps)) / 10_000u128;
        let eta_ppm = u128::from(CONFORMAL_EPROCESS_ETA_PPM);
        let scale_ppm = u128::from(CONFORMAL_EPROCESS_PPM_SCALE);
        let floored = ((scale_ppm - eta_ppm) * raw_next + eta_ppm * 65_536u128) / scale_ppm;
        self.wealth_q16 = floored.min(u128::from(CONFORMAL_EPROCESS_MAX_WEALTH_Q16)) as u64;

        let abs_diff = u128::from(diff.unsigned_abs());
        let sq_bps = ((abs_diff * abs_diff) / 10_000u128) as u32;
        if self.observations == 0 {
            self.brier_err_bps = sq_bps;
        } else {
            let alpha = u128::from(self.ewma_alpha_bps);
            let ewma = (alpha * u128::from(sq_bps)
                + (10_000u128 - alpha) * u128::from(self.brier_err_bps))
                / 10_000u128;
            self.brier_err_bps = ewma as u32;
        }
        self.observations = self.observations.saturating_add(1);

        ConformalStepOutcome {
            wealth_q16: self.wealth_q16,
            brier_err_bps: self.brier_err_bps,
            ville_alarm: self.wealth_q16 >= CONFORMAL_EPROCESS_VILLE_ALARM_Q16,
        }
    }
}

/// Output of one Lag-1 [`LoopShiftFilter::observe`] update in `Q16` integer arithmetic (`O(1)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoopShiftObservation {
    pub delta_kl_t: u32,
    pub delta_kl_t_minus_1: u32,
    pub council_jsd_q16: Option<u32>,
    pub filtered_shift_q16: u32,
    pub exceeded_threshold: bool,
}

/// Pure `#![no_std]` Lag-1 anchored loop-shift filter fusing `delta_kl_t`, `delta_kl_{t-1}`,
/// and optional `council_jsd_q16` before feeding [`ConformalEProcessTracker`] (`O(1)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopShiftFilter {
    threshold_q16: u32,
    prev_delta_kl_q16: u32,
    steps: u64,
}

impl Default for LoopShiftFilter {
    fn default() -> Self {
        Self::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16)
    }
}

impl LoopShiftFilter {
    #[must_use]
    pub const fn new(threshold_q16: u32) -> Self {
        Self {
            threshold_q16,
            prev_delta_kl_q16: 0,
            steps: 0,
        }
    }

    #[must_use]
    pub const fn threshold_q16(&self) -> u32 {
        self.threshold_q16
    }

    #[must_use]
    pub const fn prev_delta_kl_q16(&self) -> u32 {
        self.prev_delta_kl_q16
    }

    pub fn observe(
        &mut self,
        delta_kl_t: u32,
        council_jsd_q16: Option<u32>,
    ) -> LoopShiftObservation {
        let lag_prev = self.prev_delta_kl_q16;
        let min_pair = delta_kl_t.min(lag_prev);
        let anchored_kl = ((3 * u64::from(min_pair) + u64::from(delta_kl_t)) / 4) as u32;
        let jsd_boost = match council_jsd_q16 {
            Some(jsd) => (jsd / 2).saturating_add(jsd / 4),
            None => 0,
        };
        let filtered_shift_q16 = anchored_kl.saturating_add(jsd_boost);
        let exceeded_threshold = filtered_shift_q16 >= self.threshold_q16;
        self.prev_delta_kl_q16 = delta_kl_t;
        self.steps = self.steps.saturating_add(1);
        LoopShiftObservation {
            delta_kl_t,
            delta_kl_t_minus_1: lag_prev,
            council_jsd_q16,
            filtered_shift_q16,
            exceeded_threshold,
        }
    }
}

#[cfg(test)]
mod conformal_tests {
    use super::*;

    #[test]
    fn unreflected_conformal_eprocess_stays_below_ville_on_calibrated_and_alarms_on_overconfidence()
    {
        assert_eq!(CONFORMAL_EPROCESS_ETA_BPS, 20);
        assert_eq!(CONFORMAL_EPROCESS_VILLE_ALARM_Q16, 20 * 65_536);

        let mut cal = ConformalEProcessTracker::new();
        for i in 0..200u32 {
            let out = cal.observe(5_000, i % 2 == 1);
            assert!(!out.ville_alarm);
            assert!(out.wealth_q16 < CONFORMAL_EPROCESS_VILLE_ALARM_Q16);
        }

        let mut mis = ConformalEProcessTracker::new();
        let mut tripped = false;
        let mut last = ConformalStepOutcome::default();
        for _ in 0..40 {
            last = mis.observe(9_000, false);
            if last.ville_alarm {
                tripped = true;
            }
        }
        assert!(tripped);
        assert!(last.brier_err_bps > 5_000);

        let mut ext = ConformalEProcessTracker::new();
        for _ in 0..1_000 {
            let out = ext.observe(10_000, false);
            assert!(out.wealth_q16 <= CONFORMAL_EPROCESS_MAX_WEALTH_Q16);
        }
    }
}
