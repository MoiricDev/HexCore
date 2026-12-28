//! Pure Sans-I/O retrieval funnel, typed decision gates, and cache-miss anomaly detection.
//!
//! Enforces proposal/policy separation at the type level: [`LocalProposalText`] can only be
//! consumed as retrieval anchors or episodic summaries, never as executable diffs or tool calls.
//! Compiles strictly `#![no_std]` + `alloc` with zero I/O and zero error-masking helpers.

use alloc::string::String;
use alloc::vec::Vec;

/// Non-executable free-text output emitted by a local block-diffusion expander.
/// Cannot be turned directly into an AST patch or tool call by type construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalProposalText {
    text: String,
    token_count: u32,
}

impl LocalProposalText {
    /// Wraps raw local expander output as strictly non-executable anchor text (`O(|text|)`).
    #[must_use]
    pub fn from_raw(text: String, token_count: u32) -> Self {
        Self { text, token_count }
    }

    /// Borrows the anchor text strictly for retrieval/summary consumption (`O(1)`).
    #[must_use]
    pub fn as_anchor_text(&self) -> &str {
        &self.text
    }

    /// Returns the reported token count (`O(1)`).
    #[must_use]
    pub const fn token_count(&self) -> u32 {
        self.token_count
    }

    /// Splits anchor text into whitespace-separated non-empty tokens (`O(|text|)`).
    #[must_use]
    pub fn extract_anchor_terms(&self, max_terms: usize) -> Vec<String> {
        let mut out = Vec::new();
        for tok in self.text.split_whitespace() {
            if out.len() >= max_terms {
                break;
            }
            let cleaned = tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != ':');
            if cleaned.len() >= 2 {
                out.push(String::from(cleaned));
            }
        }
        out
    }
}

/// Typed zero-output-token question evaluated against a cached prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypedQuestion {
    TrueFalse {
        id: String,
        prompt: String,
    },
    MultiChoice {
        id: String,
        prompt: String,
        options: Vec<String>,
    },
    GradedScale {
        id: String,
        prompt: String,
        min: u8,
        max: u8,
    },
}

impl TypedQuestion {
    /// Returns the question identifier (`O(1)`).
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::TrueFalse { id, .. }
            | Self::MultiChoice { id, .. }
            | Self::GradedScale { id, .. } => id.as_str(),
        }
    }
}

/// Calibrated probability distribution returned for a single [`TypedQuestion`].
#[derive(Clone, Debug, PartialEq)]
pub struct TypedAnswerDist {
    pub id: String,
    /// Ordered class probabilities (`[p_false, p_true]` for `TrueFalse`, per-option for `MultiChoice`,
    /// or per-grade `min..=max` for `GradedScale`).
    pub probs: Vec<f32>,
}

impl TypedAnswerDist {
    /// Returns `P(true)` when encoded as `[p_false, p_true]` (`O(1)`).
    #[must_use]
    pub fn prob_true(&self) -> Option<f32> {
        (self.probs.len() == 2).then(|| self.probs[1])
    }

    /// Returns the highest-probability class index (`O(K)`).
    #[must_use]
    pub fn argmax(&self) -> Option<(usize, f32)> {
        let mut best: Option<(usize, f32)> = None;
        for (idx, &p) in self.probs.iter().enumerate() {
            if !p.is_finite() {
                continue;
            }
            match best {
                None => best = Some((idx, p)),
                Some((_, bp)) if p > bp => best = Some((idx, p)),
                Some(_) => {}
            }
        }
        best
    }

    /// Returns expected value over `min..=min+probs.len()-1` (`O(K)`).
    #[must_use]
    pub fn expected_grade(&self, min: u8) -> Option<f32> {
        if self.probs.is_empty() {
            return None;
        }
        let mut acc = 0.0f32;
        for (idx, &p) in self.probs.iter().enumerate() {
            if !p.is_finite() {
                return None;
            }
            acc += (f32::from(min) + idx as f32) * p;
        }
        Some(acc)
    }
}

/// Metadata identifying a content-addressed source AST chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AstChunkMeta {
    pub chunk_id: u64,
    pub repo_rev: String,
    pub file_path: String,
    pub symbol_path: String,
    pub byte_start: u32,
    pub byte_end: u32,
    pub content_sha256: [u8; 32],
    pub token_count: u32,
}

/// Scored chunk emitted by retrieval or rerank funnel stages.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoredChunk {
    pub meta: AstChunkMeta,
    pub score: f32,
    pub text: String,
}

/// Routing policy selected by Gate 1 pre-flight evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutePolicy {
    ExpandLocalRetrieval,
    DirectRunner,
    ArchitectThenRunner,
    LocalOnly,
}

/// Threshold configuration governing Gates 1, 2, and 3.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DrexGateConfig {
    pub theta_ctx_sufficient: f32,
    pub theta_direct_runner: f32,
    pub max_direct_blast_radius: f32,
    pub theta_deadlock_escalate: f32,
}

impl Default for DrexGateConfig {
    fn default() -> Self {
        Self {
            theta_ctx_sufficient: 0.70,
            theta_direct_runner: 0.60,
            max_direct_blast_radius: 2.5,
            theta_deadlock_escalate: 0.65,
        }
    }
}

/// Gate 1 pre-flight sufficiency, route, and blast-radius arbitration (`O(K)`).
#[must_use]
pub fn evaluate_gate1(
    cfg: &DrexGateConfig,
    ctx_sufficient: &TypedAnswerDist,
    route_choice: &TypedAnswerDist,
    blast_radius: &TypedAnswerDist,
) -> RoutePolicy {
    let p_ctx = match ctx_sufficient.prob_true() {
        Some(p) if p.is_finite() => p,
        _ => return RoutePolicy::ExpandLocalRetrieval,
    };
    if p_ctx < cfg.theta_ctx_sufficient {
        return RoutePolicy::ExpandLocalRetrieval;
    }
    let expected_blast = match blast_radius.expected_grade(1) {
        Some(g) => g,
        None => return RoutePolicy::ArchitectThenRunner,
    };
    if expected_blast > cfg.max_direct_blast_radius {
        return RoutePolicy::ArchitectThenRunner;
    }
    let p_direct = route_choice.probs.first().copied().unwrap_or(-1.0);
    if p_direct.is_finite() && p_direct >= cfg.theta_direct_runner {
        RoutePolicy::DirectRunner
    } else {
        RoutePolicy::ArchitectThenRunner
    }
}

/// Gate 2 Best-of-N candidate selection choosing the highest expected rubric score (`O(N * K)`).
#[must_use]
pub fn select_gate2_winner(candidates: &[TypedAnswerDist], min_grade: u8) -> Option<(usize, f32)> {
    let mut best: Option<(usize, f32)> = None;
    for (idx, dist) in candidates.iter().enumerate() {
        let Some(score) = dist.expected_grade(min_grade) else {
            continue;
        };
        match best {
            None => best = Some((idx, score)),
            Some((_, bs)) if score > bs => best = Some((idx, score)),
            Some(_) => {}
        }
    }
    best
}

/// Gate 3 immediate compiler deadlock escalation (`O(1)`).
#[must_use]
pub fn evaluate_gate3_deadlock(cfg: &DrexGateConfig, deadlock_dist: &TypedAnswerDist) -> bool {
    deadlock_dist
        .prob_true()
        .is_some_and(|p| p.is_finite() && p >= cfg.theta_deadlock_escalate)
}

/// Alert emitted when Turn >= 2 cached-prefix hit ratio drops below target threshold.
#[derive(Clone, Debug, PartialEq)]
pub struct CacheMissAnomaly {
    pub lane: String,
    pub turn_number: u32,
    pub observed_ratio: f32,
    pub min_expected_ratio: f32,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
}

/// Detects unexpected prefix-cache invalidation on Turn >= 2 (`O(1)`).
#[must_use]
pub fn detect_cache_miss_anomaly(
    lane: &str,
    turn_number: u32,
    prompt_tokens: u64,
    cached_tokens: u64,
    min_expected_ratio: f32,
) -> Option<CacheMissAnomaly> {
    if turn_number < 2 || prompt_tokens == 0 {
        return None;
    }
    let ratio = (cached_tokens.min(prompt_tokens) as f32) / (prompt_tokens as f32);
    if ratio < min_expected_ratio {
        Some(CacheMissAnomaly {
            lane: String::from(lane),
            turn_number,
            observed_ratio: ratio,
            min_expected_ratio,
            prompt_tokens,
            cached_tokens,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod conformal_tests {
    use super::*;

    #[test]
    fn unreflected_conformal_eprocess_stays_below_ville_on_calibrated_and_alarms_on_overconfidence()
    {
        assert_eq!(CONFORMAL_EPROCESS_ETA_BPS, 100);
        assert_eq!(CONFORMAL_EPROCESS_VILLE_ALARM_Q16, 20 * 65_536);

        // Calibrated alternating stream: p = 0.50, y = 0, 1, 0, 1... stays well below Ville alarm.
        let mut cal = ConformalEProcessTracker::new();
        for i in 0..200u32 {
            let out = cal.observe(5_000, i % 2 == 1);
            assert!(
                !out.ville_alarm,
                "calibrated stream alarmed at step {i}: wealth_q16={}",
                out.wealth_q16
            );
            assert!(out.wealth_q16 < CONFORMAL_EPROCESS_VILLE_ALARM_Q16);
        }

        // Overconfident miscalibrated stream: p = 0.90, y = false repeated trips Ville alarm.
        let mut mis = ConformalEProcessTracker::new();
        let mut tripped = false;
        let mut last = ConformalStepOutcome::default();
        for _ in 0..40 {
            last = mis.observe(9_000, false);
            if last.ville_alarm {
                tripped = true;
            }
        }
        assert!(
            tripped,
            "miscalibrated stream must trip Ville alarm; wealth_q16={}",
            last.wealth_q16
        );
        assert!(last.brier_err_bps > 5_000);

        // Overflow resilience over 1,000 extreme steps.
        let mut ext = ConformalEProcessTracker::new();
        for _ in 0..1_000 {
            let out = ext.observe(10_000, false);
            assert!(out.wealth_q16 <= CONFORMAL_EPROCESS_MAX_WEALTH_Q16);
        }
    }
}
