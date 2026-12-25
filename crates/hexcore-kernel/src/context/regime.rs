//! Pure execution-mechanism physics orthogonal to vendor names and API transport.
//!
//! Separates forward-pass state/memory regimes (`StandardAttention`, `LoopedRecurrent`,
//! `LinearHybrid`, `BlockDiffusion`) and wire reasoning codecs from specific model slugs.

use alloc::format;
use alloc::string::String;

/// Forward-pass compute and state-memory regime governing KV/state caching and latency guards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ArchitectureRegime {
    /// Dense or MoE transformer with linearly growing KV cache and standard prefix sharing.
    #[default]
    StandardAttention,
    /// Looped transformer reusing middle layers across multiple passes with hybrid global/sliding
    /// KV cache and elevated marathon-thinking tail latency.
    LoopedRecurrent,
    /// SSM / linear-attention / conv-attention hybrid with fixed-size recurrent state `S_t`
    /// that cannot cheaply fork mid-sequence without engine state snapshots.
    LinearHybrid,
    /// Parallel masked block diffusion prone to intra-block joint syntax collisions;
    /// restricted to free-text retrieval anchors and summaries (never structured tool calls).
    BlockDiffusion,
}

impl ArchitectureRegime {
    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StandardAttention => "standard-attention",
            Self::LoopedRecurrent => "looped-recurrent",
            Self::LinearHybrid => "linear-hybrid",
            Self::BlockDiffusion => "block-diffusion",
        }
    }
}

/// Wire encoding contract for `"reasoning_effort"` supported by a model endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ReasoningEffortCodec {
    /// Standard OpenAI/Fireworks levels (`none`, `low`, `medium`, `high`, `xhigh`, `max`) plus token budgets.
    #[default]
    StandardLevels,
    /// Thinking-only standard transformer rejecting `"none"` (clamps `None -> "low"`).
    StandardLevelsNoNone,
    /// Thinking-only 3-bucket looped model (`"low" | "high" | "max"`); never omits `Auto`
    /// (preventing silent `max` marathon loops) and never sends `"none"` or raw integers.
    TriLevelLowHighMax,
    /// Continuous `1..=100` numeric prompt scale alongside named levels and token budgets.
    ContinuousScale100,
    /// Endpoint does not accept `"reasoning_effort"` (always omitted on the wire).
    Unsupported,
}

impl ReasoningEffortCodec {
    /// Maps a discrete effort level (`0=Auto, 1=None, 2=Low, 3=Medium, 4=High, 5=XHigh, 6=Max`),
    /// optional continuous `1..=100` scale, or optional `>= 1024` token budget to `(Option<&str>, Option<u32>)`.
    #[must_use]
    pub const fn encode_effort(
        self,
        kind: u8,
        scale: u8,
        budget: u32,
    ) -> (Option<&'static str>, Option<u32>) {
        match self {
            Self::Unsupported => (None, None),
            Self::TriLevelLowHighMax => (
                Some(match kind {
                    1 | 2 => "low",
                    0 | 3 | 4 => "high",
                    5 | 6 => "max",
                    7 if scale <= 55 => "low",
                    7 if scale <= 89 => "high",
                    8 if budget <= 1_024 => "low",
                    8 if budget <= 4_096 => "high",
                    _ => "max",
                }),
                None,
            ),
            Self::StandardLevelsNoNone if kind == 1 => (Some("low"), None),
            Self::ContinuousScale100 if kind == 7 => {
                let c = if scale < 1 {
                    1
                } else if scale > 100 {
                    100
                } else {
                    scale
                };
                (None, Some(c as u32))
            }
            _ => match kind {
                0 => (None, None),
                1 => (Some("none"), None),
                2 => (Some("low"), None),
                3 => (Some("medium"), None),
                4 => (Some("high"), None),
                5 => (Some("xhigh"), None),
                6 => (Some("max"), None),
                7 if scale <= 55 => (Some("low"), None),
                7 if scale <= 70 => (Some("medium"), None),
                7 if scale <= 89 => (Some("high"), None),
                7 => (Some("max"), None),
                _ => (None, Some(if budget < 1_024 { 1_024 } else { budget })),
            },
        }
    }
}

/// Wire policy for multi-turn `"reasoning_history"` passback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ReasoningHistoryMode {
    /// Omit `"reasoning_history"` and let provider defaults apply.
    #[default]
    Default,
    /// Emit `"reasoning_history":"preserved"` so prior reasoning stays in the KV prefix.
    Preserved,
    /// Emit `"reasoning_history":"interleaved"` (retains within-turn tool loops, strips across user turns).
    Interleaved,
}

impl ReasoningHistoryMode {
    /// Wire JSON string value when explicitly emitted.
    #[must_use]
    pub const fn wire_value(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Preserved => Some("preserved"),
            Self::Interleaved => Some("interleaved"),
        }
    }
}

/// Declarative execution-mechanism profile carried inside [`super::dialect::ModelDialect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionProfile {
    pub regime: ArchitectureRegime,
    pub effort_codec: ReasoningEffortCodec,
    pub reasoning_history: ReasoningHistoryMode,
    pub allows_structured_tool_calls: bool,
    pub supports_prefix_branch_fork: bool,
    pub max_reasoning_tokens_before_visible: Option<u32>,
    pub max_effort_timeout_secs: u64,
}

impl ExecutionProfile {
    /// Default standard dense/MoE transformer profile.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            regime: ArchitectureRegime::StandardAttention,
            effort_codec: ReasoningEffortCodec::StandardLevels,
            reasoning_history: ReasoningHistoryMode::Default,
            allows_structured_tool_calls: true,
            supports_prefix_branch_fork: true,
            max_reasoning_tokens_before_visible: None,
            max_effort_timeout_secs: 120,
        }
    }

    /// Looped transformer profile: tri-level effort, preserved KV reasoning history,
    /// runaway-thinking breaker, and extended `max`-effort stream timeout.
    #[must_use]
    pub const fn looped_recurrent() -> Self {
        Self {
            regime: ArchitectureRegime::LoopedRecurrent,
            effort_codec: ReasoningEffortCodec::TriLevelLowHighMax,
            reasoning_history: ReasoningHistoryMode::Preserved,
            allows_structured_tool_calls: true,
            supports_prefix_branch_fork: true,
            max_reasoning_tokens_before_visible: Some(6_144),
            max_effort_timeout_secs: 240,
        }
    }

    /// Linear/SSM/conv-attention hybrid profile: non-forkable recurrent state `S_t`.
    #[must_use]
    pub const fn linear_hybrid() -> Self {
        Self {
            regime: ArchitectureRegime::LinearHybrid,
            effort_codec: ReasoningEffortCodec::StandardLevels,
            reasoning_history: ReasoningHistoryMode::Default,
            allows_structured_tool_calls: true,
            supports_prefix_branch_fork: false,
            max_reasoning_tokens_before_visible: None,
            max_effort_timeout_secs: 120,
        }
    }

    /// Masked block-diffusion profile: tool calls disabled to enforce proposal/policy isolation.
    #[must_use]
    pub const fn block_diffusion() -> Self {
        Self {
            regime: ArchitectureRegime::BlockDiffusion,
            effort_codec: ReasoningEffortCodec::Unsupported,
            reasoning_history: ReasoningHistoryMode::Default,
            allows_structured_tool_calls: false,
            supports_prefix_branch_fork: false,
            max_reasoning_tokens_before_visible: None,
            max_effort_timeout_secs: 60,
        }
    }

    /// Returns a copy with an explicit [`ReasoningEffortCodec`].
    #[must_use]
    pub const fn with_effort_codec(mut self, effort_codec: ReasoningEffortCodec) -> Self {
        self.effort_codec = effort_codec;
        self
    }

    /// Returns a copy with an explicit [`ReasoningHistoryMode`].
    #[must_use]
    pub const fn with_reasoning_history(mut self, reasoning_history: ReasoningHistoryMode) -> Self {
        self.reasoning_history = reasoning_history;
        self
    }

    /// Recommended effort label by execution role (`low` routine vote, `high` spec, `max` deadlock).
    #[must_use]
    pub const fn recommended_role_effort(
        self,
        is_routine_vote: bool,
        is_deadlock_escalation: bool,
    ) -> &'static str {
        match self.regime {
            ArchitectureRegime::LoopedRecurrent => {
                if is_deadlock_escalation {
                    "max"
                } else if is_routine_vote {
                    "low"
                } else {
                    "high"
                }
            }
            ArchitectureRegime::BlockDiffusion => "none",
            ArchitectureRegime::StandardAttention | ArchitectureRegime::LinearHybrid => {
                if is_deadlock_escalation {
                    "high"
                } else if is_routine_vote {
                    "low"
                } else {
                    "medium"
                }
            }
        }
    }
}

impl Default for ExecutionProfile {
    fn default() -> Self {
        Self::standard()
    }
}

/// Parses a reasoning strength specifier into `(kind, scale, budget)` without regexes.
pub fn parse_effort_spec(raw: &str) -> Result<(u8, u8, u32), String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "auto" | "default" => return Ok((0, 0, 0)),
        "none" | "off" | "disabled" | "false" => return Ok((1, 0, 0)),
        "low" => return Ok((2, 0, 0)),
        "medium" | "med" => return Ok((3, 0, 0)),
        "high" => return Ok((4, 0, 0)),
        "xhigh" | "x-high" | "extra-high" => return Ok((5, 0, 0)),
        "max" | "maximum" => return Ok((6, 0, 0)),
        _ => {}
    }
    if let Some(rest) = lower.strip_prefix("scale:") {
        let val = rest
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("invalid reasoning scale `{raw}`; expected integer in 1..=100"))?;
        if !(1..=100).contains(&val) {
            return Err(format!(
                "reasoning scale `{val}` out of range; expected 1..=100"
            ));
        }
        return Ok((7, val, 0));
    }
    if let Some(rest) = lower.strip_prefix("budget:") {
        let val = rest.trim().parse::<u32>().map_err(|_| {
            format!("invalid reasoning token budget `{raw}`; expected integer >= 1024")
        })?;
        if val < 1_024 {
            return Err(format!(
                "reasoning token budget `{val}` too small; minimum is 1024 tokens"
            ));
        }
        return Ok((8, 0, val));
    }
    if let Ok(num) = lower.parse::<u32>() {
        return match num {
            1..=100 => Ok((7, num as u8, 0)),
            1_024..=u32::MAX => Ok((8, 0, num)),
            _ => Err(format!(
                "ambiguous numeric reasoning effort `{num}`; use `1..=100` for DeepSeek V4.1 prompt scale or `>= 1024` for a thinking-token cap"
            )),
        };
    }
    Err(format!(
        "unsupported reasoning effort `{raw}`; expected `auto`, `none`, `low`, `medium`, `high`, `xhigh`, `max`, `1..=100`, or `>=1024`"
    ))
}

/// Fallback codec resolution when a caller supplies an unresolved generic dialect.
#[must_use]
pub fn fallback_codec_for_model(model: &str) -> ReasoningEffortCodec {
    let lower = model.to_ascii_lowercase();
    if lower.contains("deepseek-v4p1")
        || lower.contains("deepseek-v4.1")
        || lower.contains("deepseek-v4-1")
    {
        ReasoningEffortCodec::ContinuousScale100
    } else if lower.contains("glm-5p4") || lower.contains("glm-5.4") {
        ReasoningEffortCodec::TriLevelLowHighMax
    } else if lower.contains("glm-5p3") || lower.contains("glm-5.3") {
        ReasoningEffortCodec::StandardLevelsNoNone
    } else {
        ReasoningEffortCodec::StandardLevels
    }
}
