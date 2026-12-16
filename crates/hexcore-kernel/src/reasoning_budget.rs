//! Model-agnostic adaptive reasoning-effort and think-budget controller.
//!
//! Pure `#![no_std]` with `#![forbid(unsafe_code)]`, `O(1)` time, `O(1)` auxiliary
//! space, and zero heap allocations per turn.

/// Discrete deliberative reasoning effort levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    /// Returns canonical lowercase wire label (`"low"`, `"medium"`, or `"high"`).
    ///
    /// Complexity: `O(1)` time, `O(1)` auxiliary space.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Parses a wire effort label (ASCII case-insensitive).
    ///
    /// Complexity: `O(B)` time where `B = s.len()`, `O(1)` auxiliary space.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("low") {
            Some(Self::Low)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Some(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("high") {
            Some(Self::High)
        } else {
            None
        }
    }

    /// Steps effort up by one level, saturating at [`Self::High`] (`O(1)`).
    #[must_use]
    pub const fn step_up(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium | Self::High => Self::High,
        }
    }

    /// Steps effort down by one level, saturating at [`Self::Low`] (`O(1)`).
    #[must_use]
    pub const fn step_down(self) -> Self {
        match self {
            Self::High => Self::Medium,
            Self::Medium | Self::Low => Self::Low,
        }
    }
}

/// Configuration thresholds for [`ReasoningBudgetController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReasoningBudgetConfig {
    pub initial_effort: ReasoningEffort,
    pub min_effort: ReasoningEffort,
    pub max_effort: ReasoningEffort,
    pub verified_streak_to_step_down: u32,
    pub rejections_to_step_up: u32,
    pub low_think_budget: u32,
    pub medium_think_budget: u32,
    pub high_think_budget: u32,
}

impl Default for ReasoningBudgetConfig {
    /// Default adaptive reasoning policy (`Medium` start, 1 rejection -> up, 2 routine passes -> down).
    ///
    /// Complexity: `O(1)` time & aux space.
    fn default() -> Self {
        Self {
            initial_effort: ReasoningEffort::Medium,
            min_effort: ReasoningEffort::Low,
            max_effort: ReasoningEffort::High,
            verified_streak_to_step_down: 2,
            rejections_to_step_up: 1,
            low_think_budget: 256,
            medium_think_budget: 1_024,
            high_think_budget: 4_096,
        }
    }
}

impl ReasoningBudgetConfig {
    #[must_use]
    const fn clamp_effort(self, effort: ReasoningEffort) -> ReasoningEffort {
        let min = self.min_effort;
        let max = if (self.max_effort as u8) < (min as u8) {
            min
        } else {
            self.max_effort
        };
        if (effort as u8) < (min as u8) {
            min
        } else if (effort as u8) > (max as u8) {
            max
        } else {
            effort
        }
    }

    /// Maps an effort tier to its configured think-token budget (`O(1)`).
    #[must_use]
    pub const fn budget_for(self, effort: ReasoningEffort) -> u32 {
        match effort {
            ReasoningEffort::Low => self.low_think_budget,
            ReasoningEffort::Medium => self.medium_think_budget,
            ReasoningEffort::High => self.high_think_budget,
        }
    }
}

/// Deterministic verifier outcome observed after each turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningTurnSignal {
    /// Verifier accepted the turn (`routine == true` counts toward dialing down effort).
    VerifierPassed { routine: bool },
    /// Verifier rejected the turn (`severe == true` escalates directly to `max_effort`).
    VerifierRejected { severe: bool },
    /// Turn abstained cleanly due to missing evidence (preserves current effort).
    AbstainedMissingEvidence,
}

/// State transition decision emitted by [`ReasoningBudgetController::observe_turn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReasoningEffortDecision {
    pub previous: ReasoningEffort,
    pub next: ReasoningEffort,
    pub think_token_budget: u32,
    pub reason: &'static str,
}

/// Zero-allocation adaptive reasoning-effort controller (`O(1)` time & aux space).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasoningBudgetController {
    config: ReasoningBudgetConfig,
    current: ReasoningEffort,
    verified_streak: u32,
    rejection_streak: u32,
    total_escalations: u64,
    total_deescalations: u64,
}

impl ReasoningBudgetController {
    /// Creates a new controller initialized to `config.initial_effort` clamped to `[min, max]`.
    #[must_use]
    pub const fn new(config: ReasoningBudgetConfig) -> Self {
        let current = config.clamp_effort(config.initial_effort);
        Self {
            config,
            current,
            verified_streak: 0,
            rejection_streak: 0,
            total_escalations: 0,
            total_deescalations: 0,
        }
    }

    /// Returns the active [`ReasoningEffort`] (`O(1)`).
    #[must_use]
    pub const fn current_effort(&self) -> ReasoningEffort {
        self.current
    }

    /// Returns the think-token budget for the active effort level (`O(1)`).
    #[must_use]
    pub const fn current_think_budget(&self) -> u32 {
        self.config.budget_for(self.current)
    }

    /// Returns consecutive routine verified turns since the last transition (`O(1)`).
    #[must_use]
    pub const fn verified_streak(&self) -> u32 {
        self.verified_streak
    }

    /// Returns consecutive verifier rejections (`O(1)`).
    #[must_use]
    pub const fn rejection_streak(&self) -> u32 {
        self.rejection_streak
    }

    /// Returns cumulative upward effort transitions (`O(1)`).
    #[must_use]
    pub const fn total_escalations(&self) -> u64 {
        self.total_escalations
    }

    /// Returns cumulative downward effort transitions (`O(1)`).
    #[must_use]
    pub const fn total_deescalations(&self) -> u64 {
        self.total_deescalations
    }

    /// Updates reasoning effort in response to one verifier turn signal (`O(1)`, `0` allocs).
    pub fn observe_turn(&mut self, signal: ReasoningTurnSignal) -> ReasoningEffortDecision {
        let previous = self.current;
        let reason = match signal {
            ReasoningTurnSignal::VerifierRejected { severe } => {
                self.verified_streak = 0;
                self.rejection_streak = self.rejection_streak.saturating_add(1);
                let target = if severe {
                    self.config.clamp_effort(self.config.max_effort)
                } else if self.rejection_streak >= self.config.rejections_to_step_up.max(1) {
                    self.config.clamp_effort(self.current.step_up())
                } else {
                    self.current
                };
                if target != self.current {
                    self.current = target;
                    self.total_escalations = self.total_escalations.saturating_add(1);
                    if severe {
                        "severe_verifier_rejection_max_effort"
                    } else {
                        "verifier_rejection_step_up"
                    }
                } else {
                    "verifier_rejection_at_ceiling"
                }
            }
            ReasoningTurnSignal::VerifierPassed { routine: true } => {
                self.rejection_streak = 0;
                self.verified_streak = self.verified_streak.saturating_add(1);
                let step_threshold = self.config.verified_streak_to_step_down.max(1);
                if self.verified_streak >= step_threshold {
                    self.verified_streak = 0;
                    let target = self.config.clamp_effort(self.current.step_down());
                    if target != self.current {
                        self.current = target;
                        self.total_deescalations = self.total_deescalations.saturating_add(1);
                        "routine_verified_streak_step_down"
                    } else {
                        "routine_verified_at_floor"
                    }
                } else {
                    "routine_verified_accumulating"
                }
            }
            ReasoningTurnSignal::VerifierPassed { routine: false } => {
                self.rejection_streak = 0;
                self.verified_streak = 0;
                "non_routine_verified_hold"
            }
            ReasoningTurnSignal::AbstainedMissingEvidence => {
                self.rejection_streak = 0;
                self.verified_streak = 0;
                "abstention_preserve_effort"
            }
        };

        ReasoningEffortDecision {
            previous,
            next: self.current,
            think_token_budget: self.config.budget_for(self.current),
            reason,
        }
    }

    /// Resets effort and streak counters back to `config.initial_effort` (`O(1)`).
    pub fn reset(&mut self) {
        self.current = self.config.clamp_effort(self.config.initial_effort);
        self.verified_streak = 0;
        self.rejection_streak = 0;
    }
}
