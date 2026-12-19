#![forbid(unsafe_code)]

//! Zero-dependency provider preset, service tier, reasoning strength, retry policy,
//! and bearer secret contract shared across `hexcore-runtime`, `hexcore-cli`, and
//! optional egress adapters.
//!
//! Keeping these pure value types in `hexcore-ports` allows sovereign default builds of
//! `hexcore-runtime` and `hexcore-cli` to operate with `0` external runtime crates while
//! gating HTTP/TLS (`llm-openai-compat` / `ureq`) strictly behind `--features cloud-openai`.
//!
//! Time complexity: `O(|model| + |base_url|)` for [`resolve_provider_wire_target`];
//! `O(1)` for enum operations and jittered backoff computation; `O(B_key)` for [`bearer_secret`].
//! Space complexity: `O(|model|)` for [`resolve_provider_wire_target`], `O(B_key)` for [`bearer_secret`].

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;

use crate::containment::SecretLeaseMaterial;

/// Default Fireworks AI OpenAI-compatible base URL.
pub const FIREWORKS_BASE_URL: &str = "https://api.fireworks.ai/inference/v1";

/// Default Fireworks AI model identifier (override via `--model` or `hexcore config set`).
pub const FIREWORKS_DEFAULT_MODEL: &str = "accounts/fireworks/models/deepseek-v4p1-flash-1214";

/// Default local OpenAI-compatible base URL (`vLLM` / `llama.cpp` / `Ollama`).
pub const LOCAL_BASE_URL: &str = "http://127.0.0.1:8000/v1";

/// Default local model identifier.
pub const LOCAL_DEFAULT_MODEL: &str = "local-model";

/// Default sovereign Acumen HTTP base URL (loopback or private mesh endpoint).
pub const ACUMEN_DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080/v1";

/// Default sovereign Acumen model identifier.
pub const ACUMEN_DEFAULT_MODEL: &str = "acumen-sovereign";

/// Fireworks / OpenAI-compatible serverless execution tier.
///
/// On Fireworks Serverless, `Standard`, `Priority`, and `Spot` use the base `models/<slug>` ID
/// with an optional JSON `service_tier` body field, whereas `Flex` and `Ultrafast` route via
/// dedicated `accounts/fireworks/routers/<slug>-flex` / `-ultrafast` endpoints with `service_tier`
/// omitted (`FlexSpot` combines the `-flex` router ID with `"service_tier": "spot"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceTier {
    #[default]
    Standard,
    Flex,
    Spot,
    FlexSpot,
    Priority,
    Ultrafast,
}

impl ServiceTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Flex => "flex",
            Self::Spot => "spot",
            Self::FlexSpot => "flex-spot",
            Self::Priority => "priority",
            Self::Ultrafast => "ultrafast",
        }
    }

    /// Generic OpenAI-compatible `service_tier` JSON field value for non-Fireworks providers.
    ///
    /// Call [`resolve_provider_wire_target`] when constructing live HTTP payloads so Fireworks
    /// `Flex` and `Ultrafast` rewrite the router model ID rather than emitting unsupported
    /// `service_tier` strings.
    #[must_use]
    pub const fn wire_value(self) -> Option<&'static str> {
        match self {
            Self::Standard | Self::Ultrafast => None,
            Self::Flex => Some("flex"),
            Self::Spot | Self::FlexSpot => Some("spot"),
            Self::Priority => Some("priority"),
        }
    }

    /// Returns `true` when this tier uses best-effort Spot capacity (`Spot` or `FlexSpot`).
    #[must_use]
    pub const fn is_spot_family(self) -> bool {
        matches!(self, Self::Spot | Self::FlexSpot)
    }

    /// Returns the non-Spot counterpart tier when `SpotFallback::Standard` triggers (`O(1)`).
    #[must_use]
    pub const fn without_spot(self) -> Self {
        match self {
            Self::Spot => Self::Standard,
            Self::FlexSpot => Self::Flex,
            other => other,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" | "default" => Ok(Self::Standard),
            "flex" => Ok(Self::Flex),
            "spot" => Ok(Self::Spot),
            "flex-spot" | "flex_spot" | "flexspot" => Ok(Self::FlexSpot),
            "priority" => Ok(Self::Priority),
            "ultrafast" | "ultra-fast" => Ok(Self::Ultrafast),
            other => Err(format!(
                "unsupported service tier `{other}`; expected `standard`, `flex`, `spot`, `flex-spot`, `priority`, or `ultrafast`"
            )),
        }
    }
}

/// Returns `true` when `base_url` or provider label targets Fireworks AI (`O(|base_url|)`).
#[must_use]
pub fn is_fireworks_endpoint(base_url: &str) -> bool {
    let trimmed = base_url.trim();
    if trimmed.eq_ignore_ascii_case("fireworks") {
        return true;
    }
    let after_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host = authority.split(':').next().unwrap_or(authority);
    host.eq_ignore_ascii_case("api.fireworks.ai")
        || host.eq_ignore_ascii_case("fireworks.ai")
        || (host.len() > ".fireworks.ai".len()
            && host[host.len() - ".fireworks.ai".len()..].eq_ignore_ascii_case(".fireworks.ai"))
}

/// Returns `true` when `model` identifies the DeepSeek V4.1 family supporting the continuous
/// `1..=100` numeric reasoning prompt scale (`O(|model|)`).
#[must_use]
pub fn is_deepseek_v4p1_model(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    lower.contains("deepseek-v4p1")
        || lower.contains("deepseek-v4.1")
        || lower.contains("deepseek-v4-1")
}

fn strip_fireworks_slug(model: &str) -> Option<&str> {
    let raw = model
        .strip_prefix("accounts/fireworks/models/")
        .or_else(|| model.strip_prefix("accounts/fireworks/routers/"))?;
    let base = raw
        .strip_suffix("-flex-spot")
        .or_else(|| raw.strip_suffix("-flex"))
        .or_else(|| raw.strip_suffix("-ultrafast"))
        .or_else(|| raw.strip_suffix("-fast"))
        .or_else(|| raw.strip_suffix("-us-spot"))
        .or_else(|| raw.strip_suffix("-spot"))
        .unwrap_or(raw);
    (!base.is_empty()).then_some(base)
}

/// Resolves the exact wire `(model_id, service_tier_json_field)` pair for `(base_url, model, tier)`
/// (`O(|model| + |base_url|)`).
///
/// Honors Fireworks Serverless routing rules:
/// - `Standard`: keeps `model` as-is (or `accounts/fireworks/models/<slug>`), `service_tier = None`.
/// - `Priority`: `accounts/fireworks/models/<slug>` + `Some("priority")`.
/// - `Spot`: `accounts/fireworks/models/<slug>` + `Some("spot")` (if `model` was already a `-flex`
///   router ID, preserves the `-flex` router + `Some("spot")`).
/// - `Flex`: `accounts/fireworks/routers/<slug>-flex` + `None` (never sends `"service_tier": "flex"`).
/// - `FlexSpot`: `accounts/fireworks/routers/<slug>-flex` + `Some("spot")`.
/// - `Ultrafast`: `accounts/fireworks/routers/<slug>-ultrafast` + `None`.
#[must_use]
pub fn resolve_provider_wire_target(
    base_url: &str,
    model: &str,
    tier: ServiceTier,
) -> (String, Option<&'static str>) {
    let trimmed = model.trim();
    if (is_fireworks_endpoint(base_url) || trimmed.starts_with("accounts/fireworks/"))
        && let Some(slug) = strip_fireworks_slug(trimmed)
    {
        let already_flex = trimmed.ends_with("-flex") || trimmed.ends_with("-flex-spot");
        let already_ultrafast = trimmed.ends_with("-ultrafast");
        return match tier {
            ServiceTier::Standard if already_flex => {
                (format!("accounts/fireworks/routers/{slug}-flex"), None)
            }
            ServiceTier::Standard if already_ultrafast => {
                (format!("accounts/fireworks/routers/{slug}-ultrafast"), None)
            }
            ServiceTier::Standard => (trimmed.to_owned(), None),
            ServiceTier::Priority => (
                format!("accounts/fireworks/models/{slug}"),
                Some("priority"),
            ),
            ServiceTier::Spot if already_flex => (
                format!("accounts/fireworks/routers/{slug}-flex"),
                Some("spot"),
            ),
            ServiceTier::Spot => (format!("accounts/fireworks/models/{slug}"), Some("spot")),
            ServiceTier::Flex => (format!("accounts/fireworks/routers/{slug}-flex"), None),
            ServiceTier::FlexSpot => (
                format!("accounts/fireworks/routers/{slug}-flex"),
                Some("spot"),
            ),
            ServiceTier::Ultrafast => {
                (format!("accounts/fireworks/routers/{slug}-ultrafast"), None)
            }
        };
    }
    (trimmed.to_owned(), tier.wire_value())
}

/// Wire representation of [`ReasoningEffort`] serialized into `"reasoning_effort"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningWireValue {
    /// Omit `"reasoning_effort"` so the model/provider default applies.
    Omit,
    /// Emit `"reasoning_effort": "<level>"` (`"none" | "low" | "medium" | "high" | "xhigh" | "max"`).
    Str(&'static str),
    /// Emit `"reasoning_effort": <n>` (`1..=100` prompt scale on DeepSeek V4.1, or `>= 1024` token cap).
    Int(u32),
}

/// Target reasoning depth / thinking effort forwarded to reasoning-capable backends (`HX-SPEC-01`).
///
/// On Fireworks DeepSeek V4.1 Flash (`deepseek-v4p1-flash-1214`), omitting `reasoning_effort`
/// defaults to `High` (`75` on the `1..=100` vendor scale); targeting [`Self::Max`] (`"max"` / `100`)
/// unlocks full maximum-effort reasoning, [`Self::Scale`] targets any continuous `1..=100` point,
/// [`Self::BudgetTokens`] enforces a hard `>= 1024` thinking-token cap, and [`Self::None`] disables
/// thinking for low-latency utility calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReasoningEffort {
    #[default]
    Auto,
    None,
    Low,
    Medium,
    High,
    XHigh,
    Max,
    /// Continuous DeepSeek V4.1 prompt scale (`1..=100`, where `50`=Low, `75`=High, `100`=Max).
    Scale(u8),
    /// Hard thinking-token cap (`>= 1024` tokens).
    BudgetTokens(u32),
}

impl ReasoningEffort {
    /// Canonical CLI/config string representation (`O(1)`).
    #[must_use]
    pub fn as_config_string(self) -> String {
        match self {
            Self::Auto => String::from("auto"),
            Self::None => String::from("none"),
            Self::Low => String::from("low"),
            Self::Medium => String::from("medium"),
            Self::High => String::from("high"),
            Self::XHigh => String::from("xhigh"),
            Self::Max => String::from("max"),
            Self::Scale(n) => format!("scale:{}", n.clamp(1, 100)),
            Self::BudgetTokens(n) => format!("budget:{}", n.max(1_024)),
        }
    }

    /// Compact uppercase badge for TUI and Web headers (`O(1)`).
    #[must_use]
    pub fn badge_label(self) -> String {
        match self {
            Self::Auto => String::from("AUTO"),
            Self::None => String::from("OFF"),
            Self::Low => String::from("LOW"),
            Self::Medium => String::from("MED"),
            Self::High => String::from("HIGH"),
            Self::XHigh => String::from("XHIGH"),
            Self::Max => String::from("MAX"),
            Self::Scale(n) => format!("S{}", n.clamp(1, 100)),
            Self::BudgetTokens(n) => format!("{}K", n.max(1_024) / 1_024),
        }
    }

    /// Resolves the model-safe wire representation for `"reasoning_effort"` (`O(|model|)`).
    ///
    /// DeepSeek V4.1 accepts `1..=100` natively as its continuous prompt scale; other model
    /// families receive the closest canonical string tier (`"low" | "medium" | "high" | "max"`)
    /// so `Scale(1..=100)` never triggers an HTTP 400 validation failure.
    #[must_use]
    pub fn wire_value_for_model(self, model: &str) -> ReasoningWireValue {
        match self {
            Self::Auto => ReasoningWireValue::Omit,
            Self::None => ReasoningWireValue::Str("none"),
            Self::Low => ReasoningWireValue::Str("low"),
            Self::Medium => ReasoningWireValue::Str("medium"),
            Self::High => ReasoningWireValue::Str("high"),
            Self::XHigh => ReasoningWireValue::Str("xhigh"),
            Self::Max => ReasoningWireValue::Str("max"),
            Self::Scale(raw) => {
                let clamped = raw.clamp(1, 100);
                if is_deepseek_v4p1_model(model) {
                    ReasoningWireValue::Int(u32::from(clamped))
                } else {
                    match clamped {
                        1..=55 => ReasoningWireValue::Str("low"),
                        56..=70 => ReasoningWireValue::Str("medium"),
                        71..=89 => ReasoningWireValue::Str("high"),
                        _ => ReasoningWireValue::Str("max"),
                    }
                }
            }
            Self::BudgetTokens(tokens) => ReasoningWireValue::Int(tokens.max(1_024)),
        }
    }

    /// Parses a reasoning strength specifier (`auto`, `none`/`off`, `low`, `medium`, `high`,
    /// `xhigh`, `max`, `1..=100` / `scale:<1..=100>`, or `<>=1024>` / `budget:<>=1024>`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "auto" | "default" => return Ok(Self::Auto),
            "none" | "off" | "disabled" | "false" => return Ok(Self::None),
            "low" => return Ok(Self::Low),
            "medium" | "med" => return Ok(Self::Medium),
            "high" => return Ok(Self::High),
            "xhigh" | "x-high" | "extra-high" => return Ok(Self::XHigh),
            "max" | "maximum" => return Ok(Self::Max),
            _ => {}
        }
        if let Some(rest) = lower.strip_prefix("scale:") {
            let val = rest.trim().parse::<u8>().map_err(|_| {
                format!("invalid reasoning scale `{raw}`; expected integer in 1..=100")
            })?;
            if !(1..=100).contains(&val) {
                return Err(format!(
                    "reasoning scale `{val}` out of range; expected 1..=100"
                ));
            }
            return Ok(Self::Scale(val));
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
            return Ok(Self::BudgetTokens(val));
        }
        if let Ok(num) = lower.parse::<u32>() {
            return match num {
                1..=100 => Ok(Self::Scale(num as u8)),
                1_024..=u32::MAX => Ok(Self::BudgetTokens(num)),
                _ => Err(format!(
                    "ambiguous numeric reasoning effort `{num}`; use `1..=100` for DeepSeek V4.1 prompt scale or `>= 1024` for a thinking-token cap"
                )),
            };
        }
        Err(format!(
            "unsupported reasoning effort `{raw}`; expected `auto`, `none`, `low`, `medium`, `high`, `xhigh`, `max`, `1..=100`, or `>=1024`"
        ))
    }
}

/// Explicit fallback policy when Spot capacity retries are exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpotFallback {
    /// Never silently upgrade Spot to Standard (protects budget caps).
    #[default]
    None,
    /// Explicitly allow falling back to Standard tier after Spot retries exhaust.
    Standard,
}

impl SpotFallback {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Standard => "standard",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "standard" => Ok(Self::Standard),
            other => Err(format!(
                "unsupported spot fallback `{other}`; expected `none` or `standard`"
            )),
        }
    }
}

/// Attempt-level capacity retry policy for HTTP `429` / `503` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_capacity_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub spot_fallback: SpotFallback,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_capacity_retries: 3,
            base_backoff_ms: 500,
            max_backoff_ms: 15_000,
            spot_fallback: SpotFallback::None,
        }
    }
}

impl RetryPolicy {
    /// Computes backoff delay in milliseconds using exponential backoff with
    /// full jitter and an explicit `Retry-After` floor (`O(1)`).
    #[must_use]
    pub fn compute_backoff_ms(self, attempt: u32, retry_after_ms: u64, jitter_seed: u64) -> u64 {
        let shift = attempt.min(16);
        let exp = self
            .base_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(self.max_backoff_ms);
        let ceiling = exp
            .max(retry_after_ms)
            .min(self.max_backoff_ms.max(retry_after_ms));
        if ceiling <= retry_after_ms {
            return retry_after_ms;
        }
        let span = ceiling - retry_after_ms;
        let mixed = jitter_seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        retry_after_ms.saturating_add(mixed % span.saturating_add(1))
    }
}

/// Well-known OpenAI-compatible and sovereign provider presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderPreset {
    Fireworks,
    Local,
    Acumen,
}

impl ProviderPreset {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fireworks => "fireworks",
            Self::Local => "local",
            Self::Acumen => "acumen",
        }
    }

    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::Fireworks => FIREWORKS_BASE_URL,
            Self::Local => LOCAL_BASE_URL,
            Self::Acumen => ACUMEN_DEFAULT_BASE_URL,
        }
    }

    #[must_use]
    pub const fn default_model(self) -> &'static str {
        match self {
            Self::Fireworks => FIREWORKS_DEFAULT_MODEL,
            Self::Local => LOCAL_DEFAULT_MODEL,
            Self::Acumen => ACUMEN_DEFAULT_MODEL,
        }
    }

    #[must_use]
    pub const fn env_var_name(self) -> &'static str {
        match self {
            Self::Fireworks => "FIREWORKS_API_KEY",
            Self::Local => "OPENAI_API_KEY",
            Self::Acumen => "ACUMEN_API_KEY",
        }
    }

    #[must_use]
    pub const fn requires_api_key(self) -> bool {
        matches!(self, Self::Fireworks | Self::Acumen)
    }

    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "fireworks" => Ok(Self::Fireworks),
            "local" => Ok(Self::Local),
            "acumen" => Ok(Self::Acumen),
            other => Err(format!(
                "unsupported provider `{other}`; expected `fireworks`, `local`, or `acumen`"
            )),
        }
    }
}

/// Wraps a raw bearer API key into a zeroizing [`SecretLeaseMaterial`] (`O(B_key)`).
#[must_use]
pub fn bearer_secret(raw_key: &str) -> SecretLeaseMaterial {
    SecretLeaseMaterial {
        header_name: String::from("Authorization"),
        raw_value: format!("Bearer {}", raw_key.trim()).into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fireworks_wire_target_rewrites_flex_and_ultrafast_routers_without_service_tier() {
        let base = FIREWORKS_BASE_URL;
        let m = FIREWORKS_DEFAULT_MODEL;

        assert_eq!(
            resolve_provider_wire_target(base, m, ServiceTier::Standard),
            (String::from(m), None)
        );
        assert_eq!(
            resolve_provider_wire_target(base, m, ServiceTier::Priority),
            (String::from(m), Some("priority"))
        );
        assert_eq!(
            resolve_provider_wire_target(base, m, ServiceTier::Spot),
            (String::from(m), Some("spot"))
        );
        assert_eq!(
            resolve_provider_wire_target(base, m, ServiceTier::Flex),
            (
                String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"),
                None
            )
        );
        assert_eq!(
            resolve_provider_wire_target(base, m, ServiceTier::FlexSpot),
            (
                String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"),
                Some("spot")
            )
        );
        assert_eq!(
            resolve_provider_wire_target(base, m, ServiceTier::Ultrafast),
            (
                String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-ultrafast"),
                None
            )
        );
    }

    #[test]
    fn reasoning_effort_parses_max_scale_and_budget_with_model_aware_degradation() {
        assert_eq!(ReasoningEffort::parse("MAX"), Ok(ReasoningEffort::Max));
        assert_eq!(
            ReasoningEffort::parse("100"),
            Ok(ReasoningEffort::Scale(100))
        );
        assert_eq!(
            ReasoningEffort::parse("scale:75"),
            Ok(ReasoningEffort::Scale(75))
        );
        assert_eq!(
            ReasoningEffort::parse("4096"),
            Ok(ReasoningEffort::BudgetTokens(4_096))
        );
        assert!(ReasoningEffort::parse("0").is_err());
        assert!(ReasoningEffort::parse("512").is_err());

        assert_eq!(
            ReasoningEffort::Max.wire_value_for_model(FIREWORKS_DEFAULT_MODEL),
            ReasoningWireValue::Str("max")
        );
        assert_eq!(
            ReasoningEffort::Scale(90).wire_value_for_model(FIREWORKS_DEFAULT_MODEL),
            ReasoningWireValue::Int(90)
        );
        assert_eq!(
            ReasoningEffort::Scale(90).wire_value_for_model("accounts/fireworks/models/glm-5p3"),
            ReasoningWireValue::Str("max")
        );
    }
}
