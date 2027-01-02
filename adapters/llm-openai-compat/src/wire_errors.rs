//! HTTP status classification and rate-limit reset header parsing for `OpenAiCompatAdapter`.
//!
//! Time complexity: `O(H)` over response headers (at most 3 header lookups + linear scan of one
//! short ASCII duration token).
//! Space complexity: `O(1)` auxiliary space beyond the returned error preview string.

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

/// Returns `true` when `status` is a transient retryable gateway/capacity fault (`429`/`502`/`503`/`504`).
#[must_use]
pub const fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

fn parse_seconds_to_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs.saturating_mul(1_000));
    }
    let (whole, frac) = trimmed.split_once('.')?;
    let whole_secs = whole.trim().parse::<u64>().ok()?;
    let frac = frac.trim();
    if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut frac_ms: u64 = 0;
    let mut place: u64 = 100;
    for b in frac.bytes().take(3) {
        frac_ms = frac_ms.saturating_add(u64::from(b - b'0').saturating_mul(place));
        place /= 10;
    }
    Some(whole_secs.saturating_mul(1_000).saturating_add(frac_ms))
}

fn parse_reset_duration_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() > 2 && trimmed[trimmed.len() - 2..].eq_ignore_ascii_case("ms") {
        return trimmed[..trimmed.len() - 2].trim().parse::<u64>().ok();
    }
    if trimmed
        .as_bytes()
        .last()
        .is_some_and(|b| b.eq_ignore_ascii_case(&b's'))
    {
        return parse_seconds_to_ms(&trimmed[..trimmed.len() - 1]);
    }
    trimmed
        .parse::<u64>()
        .ok()
        .map(|secs| secs.saturating_mul(1_000))
}

/// Parses `Retry-After` (seconds) or fallback rate-limit reset headers into milliseconds.
#[must_use]
pub fn parse_retry_after_ms(headers: &ureq::http::HeaderMap, default_ms: u64) -> u64 {
    if let Some(ms) = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.saturating_mul(1_000))
    {
        return ms;
    }
    for header_name in ["x-ratelimit-reset-requests", "x-ratelimit-reset-tokens"] {
        if let Some(ms) = headers
            .get(header_name)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_reset_duration_ms)
        {
            return ms;
        }
    }
    default_ms
}

/// Classifies a non-2xx HTTP status + headers into a deterministic [`RetryDisposition`].
#[must_use]
pub fn classify_http_error(
    status: u16,
    headers: &ureq::http::HeaderMap,
    body_preview: &str,
    active_is_spot: bool,
    policy: RetryPolicy,
) -> RetryDisposition {
    if is_retryable_status(status) {
        return RetryDisposition::RetryAfter {
            retry_after_ms: parse_retry_after_ms(headers, 1_000),
        };
    }
    if status == 403 && active_is_spot && policy.spot_fallback == SpotFallback::Standard {
        return RetryDisposition::SpotFallback403;
    }
    RetryDisposition::Terminal(ModelPortError::ProviderFault {
        status,
        message: body_preview.to_owned(),
    })
}

/// Validates a received HTTP response, returning `Ok(response)` for 2xx or a classified
/// [`RetryDisposition`] for non-2xx statuses without blocking to read retryable error bodies.
pub(crate) fn classify_response(
    response: ureq::http::Response<ureq::Body>,
    active_is_spot: bool,
    policy: RetryPolicy,
) -> Result<ureq::http::Response<ureq::Body>, RetryDisposition> {
    let status = response.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(response);
    }
    let headers = response.headers().clone();
    let body_preview = if is_retryable_status(status) {
        String::new()
    } else {
        let body = response
            .into_body()
            .read_to_string()
            .unwrap_or_else(|_| String::from("<unreadable error body>"));
        body.chars().take(512).collect()
    };
    Err(classify_http_error(
        status,
        &headers,
        &body_preview,
        active_is_spot,
        policy,
    ))
}
