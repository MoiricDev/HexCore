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
    /// Retry up to `max_capacity_retries` with server-requested `retry_after_ms` hint (`0` = none).
    RetryAfter { status: u16, retry_after_ms: u64 },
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

/// Parses Go-style duration tokens (`1h2m3s`, `1m30s`, `250ms`, `1.5s`, `1.5`, `4`).
fn parse_reset_duration_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(ms) = parse_seconds_to_ms(trimmed) {
        return Some(ms);
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut total_ms = 0u64;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start || i >= bytes.len() {
            return None;
        }
        let num = &trimmed[num_start..i];
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let part_ms = match trimmed[unit_start..i].to_ascii_lowercase().as_str() {
            "ms" => num.parse::<u64>().ok()?,
            "s" => parse_seconds_to_ms(num)?,
            "m" => parse_seconds_to_ms(num)?.saturating_mul(60),
            "h" => parse_seconds_to_ms(num)?.saturating_mul(3_600),
            _ => return None,
        };
        total_ms = total_ms.saturating_add(part_ms);
    }
    Some(total_ms)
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
            status,
            retry_after_ms: parse_retry_after_ms(headers, 0),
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

/// Action returned by [`advance_retry_state`] after a failed HTTP attempt.
pub(crate) enum RetryStep {
    SleepAndRetry(std::time::Duration),
    FallbackToStandard,
    Fail(ModelPortError),
}

/// Computes the next bounded backoff step, Spot fallback, or terminal error for a failed attempt.
#[must_use]
pub(crate) fn advance_retry_state(
    disp: RetryDisposition,
    policy: RetryPolicy,
    active_is_spot: bool,
    attempt: u32,
    attempt_seed: u64,
) -> RetryStep {
    match disp {
        RetryDisposition::RetryAfter {
            status,
            retry_after_ms,
        } => {
            if attempt < policy.max_capacity_retries {
                let seed = attempt_seed
                    .wrapping_add(u64::from(attempt))
                    .wrapping_add(u64::from(std::process::id()));
                let hint = retry_after_ms.min(policy.max_backoff_ms);
                let delay_ms = policy
                    .compute_backoff_ms(attempt, hint, seed)
                    .min(policy.max_backoff_ms);
                RetryStep::SleepAndRetry(std::time::Duration::from_millis(delay_ms))
            } else if active_is_spot && policy.spot_fallback == SpotFallback::Standard {
                RetryStep::FallbackToStandard
            } else {
                RetryStep::Fail(exhausted_retry_error(status, retry_after_ms, attempt))
            }
        }
        RetryDisposition::SpotFallback403 => RetryStep::FallbackToStandard,
        RetryDisposition::Terminal(err) => RetryStep::Fail(err),
    }
}

/// Maps an exhausted retryable HTTP fault into `RateLimited` (`429`) or `ProviderFault` (`5xx`).
#[must_use]
pub(crate) fn exhausted_retry_error(
    status: u16,
    retry_after_ms: u64,
    attempt: u32,
) -> ModelPortError {
    if status == 429 {
        return ModelPortError::RateLimited { retry_after_ms };
    }
    ModelPortError::ProviderFault {
        status,
        message: format!("upstream HTTP {status} persisted after {attempt} retries"),
    }
}

/// Validates a received HTTP response, returning `Ok(response)` for 2xx or a classified
/// [`RetryDisposition`] without blocking to read retryable or spot-fallback error bodies.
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
    let skip_body = is_retryable_status(status)
        || (status == 403 && active_is_spot && policy.spot_fallback == SpotFallback::Standard);
    let body_preview = if skip_body {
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
