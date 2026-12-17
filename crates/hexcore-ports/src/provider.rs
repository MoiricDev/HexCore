#![forbid(unsafe_code)]

//! Zero-dependency provider preset, service tier, retry policy, and bearer secret
//! contract shared across `hexcore-runtime`, `hexcore-cli`, and optional egress adapters.
//!
//! Keeping these pure value types in `hexcore-ports` allows sovereign default builds of
//! `hexcore-runtime` and `hexcore-cli` to operate with `0` external runtime crates while
//! gating HTTP/TLS (`llm-openai-compat` / `ureq`) strictly behind `--features cloud-openai`.
//!
//! Time complexity: `O(1)` for all enum operations and jittered backoff computation;
//! `O(B_key)` for [`bearer_secret`].
//! Space complexity: `O(B_key)` for [`bearer_secret`], `O(1)` otherwise.

use alloc::format;
use alloc::string::String;

use crate::containment::SecretLeaseMaterial;

/// Default Fireworks AI OpenAI-compatible base URL.
pub const FIREWORKS_BASE_URL: &str = "https://api.fireworks.ai/inference/v1";

/// Default Fireworks AI model identifier (override via `--model` or `hexcore config set`).
pub const FIREWORKS_DEFAULT_MODEL: &str =
    "accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b";

/// Default local OpenAI-compatible base URL (`vLLM` / `llama.cpp` / `Ollama`).
pub const LOCAL_BASE_URL: &str = "http://127.0.0.1:8000/v1";

/// Default local model identifier.
pub const LOCAL_DEFAULT_MODEL: &str = "local-model";

/// Default sovereign Acumen HTTP base URL (loopback or private mesh endpoint).
pub const ACUMEN_DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080/v1";

/// Default sovereign Acumen model identifier.
pub const ACUMEN_DEFAULT_MODEL: &str = "acumen-sovereign";

/// Fireworks / OpenAI-compatible serverless execution tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceTier {
    #[default]
    Standard,
    Spot,
    Priority,
}

impl ServiceTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Spot => "spot",
            Self::Priority => "priority",
        }
    }

    /// Returns the JSON `service_tier` value to include in the request body,
    /// omitting `standard` so local OpenAI-compatible servers stay unaffected.
    #[must_use]
    pub const fn wire_value(self) -> Option<&'static str> {
        match self {
            Self::Standard => None,
            Self::Spot => Some("spot"),
            Self::Priority => Some("priority"),
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" | "default" => Ok(Self::Standard),
            "spot" => Ok(Self::Spot),
            "priority" => Ok(Self::Priority),
            other => Err(format!(
                "unsupported service tier `{other}`; expected `standard`, `spot`, or `priority`"
            )),
        }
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
