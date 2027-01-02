#![forbid(unsafe_code)]
//! Pure outbound egress traffic-class, body-compression, and runtime-bounds policy.

use alloc::string::String;

/// Logical egress traffic class isolating latency-critical control calls from bulk uploads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EgressTrafficClass {
    ControlPlane,
    #[default]
    InteractiveStream,
    BulkAndCompaction,
}

/// Opt-in HTTP request body compression policy for bulk egress payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequestCompressionPolicy {
    #[default]
    None,
    Gzip,
}

impl RequestCompressionPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "identity" | "off" => Ok(Self::None),
            "gzip" => Ok(Self::Gzip),
            other => Err(alloc::format!(
                "unsupported request compression `{other}`; expected `none` or `gzip`"
            )),
        }
    }
}

/// Validates endpoint URL, model ID, read timeout, and retry backoff bounds (`O(|url| + |model|)`).
pub fn validate_endpoint_runtime_bounds(
    base_url: &str,
    model_id: &str,
    timeout_secs: u64,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
) -> Result<(), String> {
    if base_url.trim().is_empty() || base_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(String::from(
            "base_url must be non-empty without control characters",
        ));
    }
    if model_id.trim().is_empty() || model_id.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(String::from(
            "model_id must be non-empty without control characters",
        ));
    }
    if timeout_secs == 0 {
        return Err(String::from("timeout_secs must be >= 1"));
    }
    if max_backoff_ms < base_backoff_ms {
        return Err(String::from("max_backoff_ms must be >= base_backoff_ms"));
    }
    Ok(())
}
