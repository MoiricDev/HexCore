#![forbid(unsafe_code)]

//! `E2` Noisy `do(X)` causal vs. confounded structure disambiguator.
//!
//! Compares `CausalXToY` (`X=U, Y=X`) against `ConfoundedCommonCause` (`X=U, Y=U`), which
//! share identical passive observational distributions (`P(Y|X)`) but diverge under
//! interventions `do(X=x)`. Evaluates noisy receipts strictly by their sensor-noise
//! likelihood (`sensor_noise_ppm < 500_000`) rather than collapsing noisy outcomes into
//! certain latent labels.
//!
//! Time complexity: `O(log R)` per `observe` (idempotent receipt-ID lookup + `O(1)` Bayes update).
//! Space complexity: `O(R)` across distinct accepted `receipt_id`s.

use std::collections::BTreeMap;

/// Competing structural causal models disambiguated by `do(X)` interventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CausalStructure {
    /// `X = U, Y = X` (intervening on `X` changes `Y` up to sensor flip rate `eps`).
    CausalXToY,
    /// `X = U, Y = U` (intervening on `X` breaks confounding so `Y` is independent 50/50).
    ConfoundedCommonCause,
}

/// Public provenance-bearing receipt for one passive or interventional trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoisyInterventionReceipt {
    pub receipt_id: u64,
    pub intervened_x: bool,
    pub do_x_value: bool,
    pub observed_y: bool,
    /// Declared symmetric sensor flip rate in parts per million (`0..500_000`).
    pub sensor_noise_ppm: u32,
}

/// Errors emitted by [`NoisyDoDisambiguator::observe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoisyDoError {
    InvalidNoisePpm(u32),
    ConflictingReceiptId(u64),
}

const PPM_SCALE: u128 = 1_000_000;
const UNIFORM_PRIOR_Q16: u16 = 32_768;
const DECISIVE_MARGIN_Q16: u16 = 26_214; // ~0.40 away from 0.50 (i.e., >=0.90 or <=0.10)

/// Exact integer Bayesian likelihood disambiguator for noisy `do(X)` receipts.
#[derive(Debug, Clone)]
pub struct NoisyDoDisambiguator {
    p_causal_q16: u16,
    seen_receipts: BTreeMap<u64, NoisyInterventionReceipt>,
}

impl Default for NoisyDoDisambiguator {
    fn default() -> Self {
        Self::new()
    }
}

impl NoisyDoDisambiguator {
    /// Initializes a uniform prior (`0.50` in `Q0.16` = `32,768`, `O(1)` time & space).
    #[must_use]
    pub fn new() -> Self {
        Self {
            p_causal_q16: UNIFORM_PRIOR_Q16,
            seen_receipts: BTreeMap::new(),
        }
    }

    /// Updates posterior `P(CausalXToY | receipts)` using exact sensor-noise likelihoods (`O(log R)`).
    ///
    /// Passive observations (`!intervened_x`) leave the posterior unchanged because `X=U, Y=X`
    /// and `X=U, Y=U` are observationally equivalent. Repeating an identical `receipt_id` is
    /// idempotent; reusing `receipt_id` with a different payload fails closed.
    pub fn observe(&mut self, receipt: NoisyInterventionReceipt) -> Result<u16, NoisyDoError> {
        if receipt.sensor_noise_ppm >= 500_000 {
            return Err(NoisyDoError::InvalidNoisePpm(receipt.sensor_noise_ppm));
        }
        if let Some(&prev) = self.seen_receipts.get(&receipt.receipt_id) {
            if prev == receipt {
                return Ok(self.p_causal_q16);
            }
            return Err(NoisyDoError::ConflictingReceiptId(receipt.receipt_id));
        }
        self.seen_receipts.insert(receipt.receipt_id, receipt);

        if !receipt.intervened_x {
            return Ok(self.p_causal_q16);
        }

        let eps = u128::from(receipt.sensor_noise_ppm);
        let like_causal = if receipt.observed_y == receipt.do_x_value {
            PPM_SCALE - eps
        } else {
            eps
        };
        let like_confounded = PPM_SCALE / 2;

        let prior = u128::from(self.p_causal_q16).clamp(1, 65_534);
        let num = prior * like_causal;
        let den = num + (65_535u128 - prior) * like_confounded;
        let post = ((num * 65_535) / den.max(1)).clamp(1, 65_534) as u16;
        self.p_causal_q16 = post;
        Ok(post)
    }

    /// Returns posterior `P(CausalXToY)` in `Q0.16` (`O(1)`).
    #[must_use]
    pub const fn posterior_causal_q16(&self) -> u16 {
        self.p_causal_q16
    }

    /// Returns MAP causal structure, or `None` when posterior is tied at `32,768` (`O(1)`).
    #[must_use]
    pub const fn map_structure(&self) -> Option<CausalStructure> {
        if self.p_causal_q16 > UNIFORM_PRIOR_Q16 {
            Some(CausalStructure::CausalXToY)
        } else if self.p_causal_q16 < UNIFORM_PRIOR_Q16 {
            Some(CausalStructure::ConfoundedCommonCause)
        } else {
            None
        }
    }

    /// Returns `true` when posterior uncertainty warrants another active `do(X)` probe (`O(1)`).
    #[must_use]
    pub const fn recommend_intervention(&self) -> bool {
        self.p_causal_q16.abs_diff(UNIFORM_PRIOR_Q16) < DECISIVE_MARGIN_Q16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_is_uninformative_and_active_disambiguates_under_noise() {
        let mut d = NoisyDoDisambiguator::new();
        assert!(d.recommend_intervention());
        assert_eq!(d.map_structure(), None);
        let p = d
            .observe(NoisyInterventionReceipt {
                receipt_id: 1,
                intervened_x: false,
                do_x_value: true,
                observed_y: true,
                sensor_noise_ppm: 150_000,
            })
            .unwrap();
        assert_eq!(p, 32_768);
        assert_eq!(
            d.observe(NoisyInterventionReceipt {
                receipt_id: 2,
                intervened_x: true,
                do_x_value: true,
                observed_y: true,
                sensor_noise_ppm: 150_000,
            })
            .unwrap()
                > 32_768,
            true
        );
    }
}
