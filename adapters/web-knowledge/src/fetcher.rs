#![forbid(unsafe_code)]

//! Credential-stripped HTTPS [`ureq`] fetcher implementing [`WebKnowledgePort`].
//!
//! Enforces:
//! - HTTPS-only + SSRF IP guard on initial URL AND every redirect hop (`max_redirects`).
//! - Zero ambient cookies, `Authorization`, `Proxy-Authorization`, or env-var credentials.
//! - Hard `<= 64 KiB` (`MAX_WEB_EVIDENCE_BYTES`) sanitized payload cap.
//! - SHA-256 document digest over `sanitized_bytes`.
//!
//! Time complexity: `O(R + B)` for `R` redirect hops and `B <= 256 KiB` raw response bytes.
//! Space complexity: `O(min(B, MAX_WEB_EVIDENCE_BYTES))`.

use std::io::Read;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hexcore_ports::knowledge::{
    ClaimCandidate, KnowledgeError, MAX_WEB_EVIDENCE_BYTES, UntrustedEvidenceChunk,
    WebFetchRequest, WebKnowledgePort,
};
use hexcore_ports::verification::sha256_bytes;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

use crate::extract::extract_claims_from_chunk;
use crate::handlers::classify_primary_source;
use crate::sanitize::sanitize_payload;
use crate::ssrf::{parse_and_validate_https_url, resolve_and_validate_host, resolve_redirect_url};

/// Hard ceiling on raw HTML bytes read before tag-stripping (`1 MiB`).
const MAX_RAW_HTML_READ_BYTES: usize = 1_048_576;
/// Reject responses advertising a `Content-Length` above `4 MiB` before reading.
const MAX_ADVERTISED_CONTENT_LENGTH: usize = 4_194_304;

/// Quarantined HTTPS fetcher backed by [`ureq::Agent`] with zero ambient credentials.
#[derive(Clone, Debug)]
pub struct UreqWebKnowledgeAdapter {
    user_agent: String,
}

impl Default for UreqWebKnowledgeAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct PinnedSsrfResolver {
    addrs: Vec<SocketAddr>,
}

impl Resolver for PinnedSsrfResolver {
    fn resolve(
        &self,
        _uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut out = self.empty();
        for &addr in self.addrs.iter().take(16) {
            out.push(addr);
        }
        if out.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

impl UreqWebKnowledgeAdapter {
    /// Creates a new credential-stripped [`UreqWebKnowledgeAdapter`] (`O(1)`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            user_agent: String::from("HexCore-Aletheia/0.1 (quarantined-knowledge-fetcher)"),
        }
    }

    fn build_agent(&self, timeout_ms: u64, pinned_addrs: Vec<SocketAddr>) -> ureq::Agent {
        let clamped_ms = timeout_ms.clamp(500, 30_000);
        let timeout = Duration::from_millis(clamped_ms);
        let connect_timeout = Duration::from_millis(clamped_ms.min(5_000));
        let tls_cfg = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::WebPki)
            .build();
        let cfg = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .timeout_connect(Some(connect_timeout))
            .timeout_recv_response(Some(timeout))
            .timeout_per_read(Some(timeout))
            .tls_config(tls_cfg)
            .build();
        ureq::Agent::with_parts(
            cfg,
            DefaultConnector::default(),
            PinnedSsrfResolver {
                addrs: pinned_addrs,
            },
        )
    }
}

impl WebKnowledgePort for UreqWebKnowledgeAdapter {
    fn fetch(&self, request: &WebFetchRequest) -> Result<UntrustedEvidenceChunk, KnowledgeError> {
        let cap = request
            .effective_max_bytes()
            .clamp(1, MAX_WEB_EVIDENCE_BYTES);
        let max_hops = request.max_redirects.min(5);

        let mut parsed = parse_and_validate_https_url(&request.url)?;
        for hop in 0..=max_hops {
            let pinned_addrs =
                resolve_and_validate_host(&parsed.host, parsed.port).map_err(|err| {
                    if hop == 0 {
                        err
                    } else {
                        KnowledgeError::RedirectBlocked {
                            location: parsed.raw.clone(),
                            reason: err.to_string(),
                        }
                    }
                })?;
            let agent = self.build_agent(request.timeout_ms, pinned_addrs);

            let resp = agent
                .get(&parsed.raw)
                .header("User-Agent", &self.user_agent)
                .header(
                    "Accept",
                    "application/rss+xml, application/atom+xml, application/xml;q=0.9, application/json;q=0.9, text/plain;q=0.8, text/html;q=0.5",
                )
                .call()
                .map_err(|err| {
                    let msg = err.to_string();
                    if msg.to_ascii_lowercase().contains("timeout") {
                        KnowledgeError::Timeout(request.timeout_ms)
                    } else {
                        KnowledgeError::NetworkFailure(msg)
                    }
                })?;

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == max_hops {
                    return Err(KnowledgeError::RedirectBlocked {
                        location: parsed.raw.clone(),
                        reason: format!("exceeded maximum redirect hops ({max_hops})"),
                    });
                }
                let location = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| KnowledgeError::RedirectBlocked {
                        location: String::new(),
                        reason: String::from("redirect missing valid Location header"),
                    })?;
                parsed = resolve_redirect_url(&parsed, location)?;
                continue;
            }

            if !(200..300).contains(&status) {
                return Err(KnowledgeError::NetworkFailure(format!(
                    "HTTP status {status} from `{}`",
                    parsed.host
                )));
            }

            if let Some(cl_val) = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                && cl_val > MAX_ADVERTISED_CONTENT_LENGTH
            {
                return Err(KnowledgeError::ResponseTooLarge {
                    limit_bytes: MAX_ADVERTISED_CONTENT_LENGTH,
                    actual_bytes: cl_val,
                });
            }

            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("text/plain")
                .to_owned();

            let raw_limit = if content_type.to_ascii_lowercase().contains("html") {
                MAX_RAW_HTML_READ_BYTES
            } else {
                cap
            };
            let mut raw = Vec::with_capacity(raw_limit.min(MAX_WEB_EVIDENCE_BYTES));
            resp.into_body()
                .into_reader()
                .take(raw_limit as u64)
                .read_to_end(&mut raw)
                .map_err(|e| KnowledgeError::NetworkFailure(format!("body read failed: {e}")))?;

            let sanitized_bytes = sanitize_payload(&raw, &content_type, cap);
            if sanitized_bytes.is_empty() {
                return Err(KnowledgeError::EmptyEvidence);
            }
            let doc_sha256 = sha256_bytes(&sanitized_bytes);
            let fetched_at_epoch_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let (_, classified_tier) = classify_primary_source(&parsed.raw);
            let source_tier = if request.expected_tier.rank() > classified_tier.rank() {
                request.expected_tier
            } else {
                classified_tier
            };

            return Ok(UntrustedEvidenceChunk {
                source_url: request.url.clone(),
                final_url: parsed.raw,
                source_tier,
                content_type,
                sanitized_bytes,
                doc_sha256,
                fetched_at_epoch_s,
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
