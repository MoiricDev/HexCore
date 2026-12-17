#![forbid(unsafe_code)]

//! Driven external web knowledge acquisition port and untrusted evidence quarantine
//! contracts (`HX1`).
//!
//! Compiles strictly `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]` and zero
//! HTTP, TLS, DNS, or OS socket dependencies. All fetched payloads are capped at
//! [`MAX_WEB_EVIDENCE_BYTES`] (`64 KiB`), stripped of ambient credentials, and must
//! verify via [`verify_span_inclusion`] before entering [`hexcore_kernel::aletheia`].
//!
//! Time complexity:
//! - [`WebFetchRequest::effective_max_bytes`][]: `O(1)`.
//! - [`ClaimCandidate::verify_into_kernel`][]: `O(1)` relative to document length
//!   (`O(|verbatim_quote|)` slice verification).
//!
//! Space complexity: `O(min(|payload|, MAX_WEB_EVIDENCE_BYTES))` per evidence chunk.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use hexcore_kernel::aletheia::{
    ClaimTriple, ClaimWitness, DEFAULT_VOC_NET_THRESHOLD_Q16, ResolutionOutcome, SourceTier,
    SpanInclusionProof, VerifiedClaimCandidate, VocNetGateDecision, VocNetGateInput,
    VocNetGateOutcome, WarrantedFact, decide_voc_net_gate, evaluate_voc_net_gate,
    resolve_claim_groups, resolve_claims, verify_span_inclusion,
};

/// Hard payload ceiling (`64 KiB`) enforced on every untrusted external evidence chunk.
pub const MAX_WEB_EVIDENCE_BYTES: usize = 65_536;

/// Default maximum HTTP redirect hops validated against the SSRF guard.
pub const DEFAULT_MAX_REDIRECTS: u8 = 3;

/// Default bounded fetch timeout (`10 s`) in milliseconds.
pub const DEFAULT_FETCH_TIMEOUT_MS: u64 = 10_000;

/// Bounded external web knowledge request dispatched across [`WebKnowledgePort`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebFetchRequest {
    pub url: String,
    pub query: String,
    pub expected_tier: SourceTier,
    pub max_bytes: usize,
    pub timeout_ms: u64,
    pub max_redirects: u8,
}

impl WebFetchRequest {
    /// Constructs a bounded [`WebFetchRequest`] using [`MAX_WEB_EVIDENCE_BYTES`] (`64 KiB`)
    /// and default redirect/timeout limits (`O(1)`).
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        query: impl Into<String>,
        expected_tier: SourceTier,
    ) -> Self {
        Self {
            url: url.into(),
            query: query.into(),
            expected_tier,
            max_bytes: MAX_WEB_EVIDENCE_BYTES,
            timeout_ms: DEFAULT_FETCH_TIMEOUT_MS,
            max_redirects: DEFAULT_MAX_REDIRECTS,
        }
    }

    /// Returns the effective byte cap clamped to [`MAX_WEB_EVIDENCE_BYTES`] (`O(1)`).
    #[must_use]
    pub fn effective_max_bytes(&self) -> usize {
        self.max_bytes.min(MAX_WEB_EVIDENCE_BYTES)
    }
}

/// Quarantined, byte-bounded external payload returned by [`WebKnowledgePort::fetch`].
///
/// Untrusted HTML tags, scripts, cookies, and authentication headers must be stripped
/// by the adapter before constructing this chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntrustedEvidenceChunk {
    pub source_url: String,
    pub final_url: String,
    pub source_tier: SourceTier,
    pub content_type: String,
    pub sanitized_bytes: Vec<u8>,
    pub doc_sha256: [u8; 32],
    pub fetched_at_epoch_s: u64,
}

impl UntrustedEvidenceChunk {
    /// Borrows `sanitized_bytes` as UTF-8 text when valid (`O(|sanitized_bytes|)`).
    pub fn as_str(&self) -> Result<&str, KnowledgeError> {
        core::str::from_utf8(&self.sanitized_bytes).map_err(|_| {
            KnowledgeError::MalformedPayload(String::from("sanitized evidence is not valid UTF-8"))
        })
    }

    /// Verifies that `computed_sha256` matches the chunk's recorded `doc_sha256` (`O(1)`).
    #[must_use]
    pub fn matches_sha256(&self, computed_sha256: [u8; 32]) -> bool {
        self.doc_sha256 == computed_sha256
    }
}

/// Unverified claim candidate extracted from an [`UntrustedEvidenceChunk`].
///
/// Must pass [`ClaimCandidate::verify_into_kernel`] before entering the Aletheia lattice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimCandidate {
    pub triple: ClaimTriple,
    pub tier: SourceTier,
    pub valid_from: u64,
    pub valid_to: Option<u64>,
    pub observed_at: u64,
    pub source_url: String,
    pub verbatim_quote: String,
    pub span_proof: SpanInclusionProof,
    pub supersedes: bool,
}

impl ClaimCandidate {
    /// Verifies `self.span_proof` against `doc_bytes` and `computed_sha256` in `O(1)` relative
    /// to `doc_bytes.len()`, promoting into [`VerifiedClaimCandidate`] only on exact byte inclusion.
    pub fn verify_into_kernel(
        &self,
        doc_bytes: &[u8],
        computed_sha256: [u8; 32],
    ) -> Result<VerifiedClaimCandidate, KnowledgeError> {
        VerifiedClaimCandidate {
            triple: self.triple.clone(),
            tier: self.tier,
            valid_from: self.valid_from,
            valid_to: self.valid_to,
            observed_at: self.observed_at,
            source_id: self.source_url.clone(),
            verbatim_quote: self.verbatim_quote.clone(),
            span_proof: self.span_proof,
            supersedes: self.supersedes,
        }
        .into_verified(doc_bytes, computed_sha256)
        .ok_or_else(|| {
            KnowledgeError::SpanVerificationFailed(String::from(
                "verbatim quote does not match SpanInclusionProof and document SHA-256",
            ))
        })
    }
}

/// Errors emitted by [`WebKnowledgePort`] adapters and span verification boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KnowledgeError {
    InvalidUrl(String),
    UnsupportedScheme(String),
    SsrfBlocked {
        host: String,
        reason: String,
    },
    RedirectBlocked {
        location: String,
        reason: String,
    },
    ResponseTooLarge {
        limit_bytes: usize,
        actual_bytes: usize,
    },
    NetworkFailure(String),
    Timeout(u64),
    PolicyDenied(String),
    SpanVerificationFailed(String),
    MalformedPayload(String),
    EmptyEvidence,
}

impl fmt::Display for KnowledgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid knowledge URL: {msg}"),
            Self::UnsupportedScheme(scheme) => {
                write!(f, "unsupported URI scheme `{scheme}` (HTTPS required)")
            }
            Self::SsrfBlocked { host, reason } => {
                write!(f, "SSRF guard blocked host `{host}`: {reason}")
            }
            Self::RedirectBlocked { location, reason } => {
                write!(f, "redirect blocked to `{location}`: {reason}")
            }
            Self::ResponseTooLarge {
                limit_bytes,
                actual_bytes,
            } => write!(
                f,
                "response exceeded {limit_bytes} byte cap (observed {actual_bytes} bytes)"
            ),
            Self::NetworkFailure(msg) => write!(f, "knowledge network failure: {msg}"),
            Self::Timeout(ms) => write!(f, "knowledge request timed out after {ms} ms"),
            Self::PolicyDenied(msg) => write!(f, "knowledge policy denied: {msg}"),
            Self::SpanVerificationFailed(msg) => {
                write!(f, "span inclusion verification failed: {msg}")
            }
            Self::MalformedPayload(msg) => write!(f, "malformed evidence payload: {msg}"),
            Self::EmptyEvidence => write!(f, "evidence payload yielded no verifiable content"),
        }
    }
}

impl core::error::Error for KnowledgeError {}

/// Driven port implemented by quarantined external web knowledge adapters.
pub trait WebKnowledgePort: Send + Sync {
    /// Fetches and sanitizes an untrusted external source under strict SSRF, HTTPS,
    /// credential-stripping, and `<= 64 KiB` size caps.
    fn fetch(&self, request: &WebFetchRequest) -> Result<UntrustedEvidenceChunk, KnowledgeError>;

    /// Extracts zero-tool [`ClaimCandidate`]s anchored by [`SpanInclusionProof`]s
    /// inside `chunk.sanitized_bytes`.
    fn extract_claims(
        &self,
        chunk: &UntrustedEvidenceChunk,
    ) -> Result<Vec<ClaimCandidate>, KnowledgeError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::council::sha256_digest;

    #[test]
    fn web_fetch_request_clamps_to_64kib_cap() {
        let mut req = WebFetchRequest::new(
            "https://huggingface.co/api/models/deepseek-ai/DeepSeek-V3",
            "context_length",
            SourceTier::PrimaryAuthority,
        );
        assert_eq!(req.effective_max_bytes(), MAX_WEB_EVIDENCE_BYTES);
        req.max_bytes = 512 * 1024;
        assert_eq!(req.effective_max_bytes(), MAX_WEB_EVIDENCE_BYTES);
        req.max_bytes = 4096;
        assert_eq!(req.effective_max_bytes(), 4096);
    }

    #[test]
    fn claim_candidate_rejects_fabricated_quote_and_promotes_verified_span() {
        let doc = b"context_length=131072";
        let digest = sha256_digest(doc);
        let candidate = ClaimCandidate {
            triple: ClaimTriple::new("deepseek", "context_length", "131072"),
            tier: SourceTier::PrimaryAuthority,
            valid_from: 1_700_000_000,
            valid_to: None,
            observed_at: 1_700_000_010,
            source_url: String::from("https://api.example.invalid/model"),
            verbatim_quote: String::from("context_length=131072"),
            span_proof: SpanInclusionProof {
                doc_sha256: digest,
                byte_offset: 0,
                byte_len: u32::try_from(doc.len()).unwrap(),
            },
            supersedes: false,
        };
        assert!(candidate.verify_into_kernel(doc, digest).is_ok());

        let mut fabricated = candidate.clone();
        fabricated.verbatim_quote = String::from("context_length=999999");
        assert!(matches!(
            fabricated.verify_into_kernel(doc, digest),
            Err(KnowledgeError::SpanVerificationFailed(_))
        ));
    }
}
