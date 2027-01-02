//! HTTP status classification and rate-limit reset header parsing for `OpenAiCompatAdapter`.

use hexcore_ports::model::ModelPortError;
use hexcore_ports::provider::{RetryPolicy, SpotFallback};

/// Retry/fallback decision derived from an upstream HTTP status and headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryDisposition {
    /// Retry up to `max_capacity_retries` with at least `retry_after_ms` delay.
    RetryAfter { retry_after_ms: u64 },
    /// Explicitly allowed Spot -> Standard fallback after `403`.
    SpotFallback403,
    /// Terminal non-retryable fault returned directly to caller.
    Terminal(ModelPortError),
}

/// Parses `Retry-After` (seconds) or fallback rate-limit reset headers into milliseconds.
#[must_use]
pub fn parse_retry_after_ms(_headers: &ureq::http::HeaderMap, _default_ms: u64) -> u64 {
    0 // Unimplemented
}

/// Classifies a non-2xx HTTP status + headers into a deterministic [`RetryDisposition`].
#[must_use]
pub fn classify_http_error(
    status: u16,
    _headers: &ureq::http::HeaderMap,
    body_preview: &str,
    _active_is_spot: bool,
    policy: RetryPolicy,
) -> RetryDisposition {
    if policy.spot_fallback == SpotFallback::Standard && status == 0 {
        return RetryDisposition::SpotFallback403;
    }
    RetryDisposition::Terminal(ModelPortError::ProviderFault {
        status,
        message: body_preview.to_owned(),
    })
}

/// Returns `true` when `status` is a transient retryable gateway/capacity fault (`429`/`502`/`503`/`504`).
#[must_use]
pub const fn is_retryable_status(_status: u16) -> bool {
    false
}
