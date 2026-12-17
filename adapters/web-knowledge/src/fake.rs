#![forbid(unsafe_code)]

//! Deterministic `$0` offline [`FakeWebKnowledgeAdapter`] implementing [`WebKnowledgePort`].
//!
//! Enforces the exact same HTTPS-only SSRF guard, redirect-hop validation, `<= 64 KiB`
//! payload sanitization, SHA-256 digesting, and zero-tool claim extraction as
//! [`crate::UreqWebKnowledgeAdapter`] without touching the OS network stack.
//!
//! Time complexity: `O(R + B)` per fetch (`R <= 5`, `B <= MAX_WEB_EVIDENCE_BYTES`).
//! Space complexity: `O(F + B)` for `F` registered fixture URLs.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use hexcore_ports::knowledge::{
    ClaimCandidate, KnowledgeError, MAX_WEB_EVIDENCE_BYTES, SourceTier, UntrustedEvidenceChunk,
    WebFetchRequest, WebKnowledgePort,
};
use hexcore_ports::verification::sha256_bytes;

use crate::extract::extract_claims_from_chunk;
use crate::handlers::classify_primary_source;
use crate::sanitize::sanitize_payload;
use crate::ssrf::{parse_and_validate_https_url, resolve_redirect_url};

/// Fixture response served by [`FakeWebKnowledgeAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub redirect_location: Option<String>,
    pub tier_override: Option<SourceTier>,
    pub fetched_at_epoch_s: u64,
}

impl FakeResponse {
    /// Creates an HTTP `200 OK` fixture response (`O(|body|)`).
    #[must_use]
    pub fn ok(
        content_type: impl Into<String>,
        body: impl Into<Vec<u8>>,
        fetched_at_epoch_s: u64,
    ) -> Self {
        Self {
            status: 200,
            content_type: content_type.into(),
            body: body.into(),
            redirect_location: None,
            tier_override: None,
            fetched_at_epoch_s,
        }
    }

    /// Creates an HTTP `302 Found` redirect fixture response (`O(|location|)`).
    #[must_use]
    pub fn redirect(location: impl Into<String>) -> Self {
        Self {
            status: 302,
            content_type: String::from("text/plain"),
            body: Vec::new(),
            redirect_location: Some(location.into()),
            tier_override: None,
            fetched_at_epoch_s: 0,
        }
    }

    /// Overrides the [`SourceTier`] emitted on the chunk (`O(1)`).
    #[must_use]
    pub fn with_tier(mut self, tier: SourceTier) -> Self {
        self.tier_override = Some(tier);
        self
    }
}

/// Offline protocol fake for [`WebKnowledgePort`] with atomic fetch/byte accounting.
#[derive(Debug, Default)]
pub struct FakeWebKnowledgeAdapter {
    fixtures: BTreeMap<String, FakeResponse>,
    fetch_calls: AtomicUsize,
    bytes_fetched: AtomicU64,
}

impl FakeWebKnowledgeAdapter {
    /// Creates an empty [`FakeWebKnowledgeAdapter`] (`O(1)`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a fixture response for `url` (`O(log F)`).
    pub fn insert(&mut self, url: impl Into<String>, response: FakeResponse) -> &mut Self {
        self.fixtures.insert(url.into(), response);
        self
    }

    /// Returns total `fetch` invocations that passed URL validation (`O(1)`).
    #[must_use]
    pub fn fetch_calls(&self) -> usize {
        self.fetch_calls.load(Ordering::Relaxed)
    }

    /// Returns total sanitized bytes returned across all fetches (`O(1)`).
    #[must_use]
    pub fn bytes_fetched(&self) -> u64 {
        self.bytes_fetched.load(Ordering::Relaxed)
    }
}

impl WebKnowledgePort for FakeWebKnowledgeAdapter {
    fn fetch(&self, request: &WebFetchRequest) -> Result<UntrustedEvidenceChunk, KnowledgeError> {
        let cap = request
            .effective_max_bytes()
            .clamp(1, MAX_WEB_EVIDENCE_BYTES);
        let max_hops = request.max_redirects.min(5);
        let mut parsed = parse_and_validate_https_url(&request.url)?;

        for hop in 0..=max_hops {
            let Some(fixture) = self.fixtures.get(&parsed.raw) else {
                return Err(KnowledgeError::NetworkFailure(format!(
                    "no offline fixture registered for `{}`",
                    parsed.raw
                )));
            };

            if matches!(fixture.status, 301 | 302 | 303 | 307 | 308) {
                if hop == max_hops {
                    return Err(KnowledgeError::RedirectBlocked {
                        location: parsed.raw.clone(),
                        reason: format!("exceeded maximum redirect hops ({max_hops})"),
                    });
                }
                let loc = fixture.redirect_location.as_deref().ok_or_else(|| {
                    KnowledgeError::RedirectBlocked {
                        location: String::new(),
                        reason: String::from("redirect missing Location"),
                    }
                })?;
                parsed = resolve_redirect_url(&parsed, loc)?;
                continue;
            }

            if !(200..300).contains(&fixture.status) {
                return Err(KnowledgeError::NetworkFailure(format!(
                    "fixture HTTP status {}",
                    fixture.status
                )));
            }

            let sanitized_bytes = sanitize_payload(&fixture.body, &fixture.content_type, cap);
            if sanitized_bytes.is_empty() {
                return Err(KnowledgeError::EmptyEvidence);
            }
            let doc_sha256 = sha256_bytes(&sanitized_bytes);
            let (_, classified_tier) = classify_primary_source(&parsed.raw);
            let source_tier = fixture.tier_override.unwrap_or(classified_tier);

            self.fetch_calls.fetch_add(1, Ordering::Relaxed);
            self.bytes_fetched
                .fetch_add(sanitized_bytes.len() as u64, Ordering::Relaxed);

            return Ok(UntrustedEvidenceChunk {
                source_url: request.url.clone(),
                final_url: parsed.raw,
                source_tier,
                content_type: fixture.content_type.clone(),
                sanitized_bytes,
                doc_sha256,
                fetched_at_epoch_s: fixture.fetched_at_epoch_s,
            });
        }

        Err(KnowledgeError::RedirectBlocked {
            location: parsed.raw,
            reason: String::from("redirect loop exhausted"),
        })
    }

    fn extract_claims(
        &self,
        chunk: &UntrustedEvidenceChunk,
    ) -> Result<Vec<ClaimCandidate>, KnowledgeError> {
        extract_claims_from_chunk(chunk)
    }
}
