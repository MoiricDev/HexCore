#![forbid(unsafe_code)]

//! Deterministic public HTTPS discovery URL builder and RFC 3986 query encoder (`O(|q|)`).
//!
//! Translates bare natural-language queries, `arxiv:<id>` references, or direct `https://`
//! URLs into bounded, unauthenticated public HTTPS endpoints without ambient credentials.
//!
//! Time complexity: `O(|q|)` worst-case and amortized.
//! Space complexity: `O(|q|)` for the encoded query and bounded discovery list (`<= 4` URLs).

/// Percent-encodes `q` for HTTPS query parameters using RFC 3986 unreserved bytes (`O(|q|)`).
///
/// Leading/trailing whitespace is trimmed and internal ASCII whitespace runs are collapsed
/// into single `%20` separators so natural-language queries produce clean search URLs.
#[must_use]
pub fn url_encode_query(q: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let trimmed = q.trim();
    let mut out = String::with_capacity(trimmed.len().saturating_mul(2));
    let mut pending_space = false;

    for &b in trimmed.as_bytes() {
        if b.is_ascii_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push_str("%20");
            pending_space = false;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

/// Returns `true` when `query` references AI models, weights, or checkpoint identifiers (`O(|q|)`).
#[must_use]
fn is_model_related_query(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    const MODEL_KEYWORDS: &[&str] = &[
        "model", "llm", "deepseek", "qwen", "llama", "flash", "v4", "gguf", "weights",
    ];
    MODEL_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// Builds a bounded, prioritized list of unauthenticated public HTTPS discovery URLs (`O(|q|)`).
///
/// - Direct `https://...` URLs return `[url]`.
/// - `arxiv:<id>` queries return `[https://export.arxiv.org/api/query?id_list=<id>]`.
/// - Bare natural-language queries return 4 prioritized public HTTPS endpoints (Wikipedia API,
///   HuggingFace model search, arXiv Atom search, and DuckDuckGo Instant Answer JSON).
#[must_use]
pub fn build_discovery_urls(query: &str) -> Vec<String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        return vec![trimmed.to_owned()];
    }

    if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("arxiv:") {
        let id = trimmed[6..].trim();
        if !id.is_empty() {
            let enc_id = url_encode_query(id);
            return vec![format!(
                "https://export.arxiv.org/api/query?id_list={enc_id}"
            )];
        }
    }

    let enc = url_encode_query(trimmed);
    let wiki = format!(
        "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={enc}&srlimit=3&format=json&utf8=1"
    );
    let hf = format!("https://huggingface.co/api/models?search={enc}&limit=3");
    let arxiv = format!("https://export.arxiv.org/api/query?search_query=all:{enc}&max_results=3");
    let ddg = format!("https://api.duckduckgo.com/?q={enc}&format=json&no_html=1&skip_disambig=1");

    if is_model_related_query(trimmed) {
        vec![wiki, hf, arxiv, ddg]
    } else {
        vec![wiki, arxiv, ddg, hf]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssrf::parse_and_validate_https_url;

    #[test]
    fn url_encode_query_handles_spaces_and_reserved_bytes() {
        assert_eq!(url_encode_query("  DeepSeek   V4  "), "DeepSeek%20V4");
        assert_eq!(url_encode_query("a+b&c=d/e?f"), "a%2Bb%26c%3Dd%2Fe%3Ff");
        assert_eq!(url_encode_query("rust-1.100_0~rc"), "rust-1.100_0~rc");
    }

    #[test]
    fn build_discovery_urls_handles_direct_https_and_arxiv_prefixes() {
        let direct = build_discovery_urls("https://en.wikipedia.org/wiki/DeepSeek");
        assert_eq!(direct, vec!["https://en.wikipedia.org/wiki/DeepSeek"]);

        let arxiv = build_discovery_urls("arxiv:2611.41696");
        assert_eq!(
            arxiv,
            vec!["https://export.arxiv.org/api/query?id_list=2611.41696"]
        );
    }

    #[test]
    fn build_discovery_urls_never_empty_for_natural_language_and_valid_https() {
        let model_urls = build_discovery_urls("DeepSeek V4 release");
        assert_eq!(model_urls.len(), 4);
        assert!(model_urls[0].starts_with("https://en.wikipedia.org/w/api.php?"));
        assert!(model_urls[1].starts_with("https://huggingface.co/api/models?search="));
        assert!(model_urls[2].starts_with("https://export.arxiv.org/api/query?"));
        assert!(model_urls[3].starts_with("https://api.duckduckgo.com/?q="));
        for url in &model_urls {
            assert!(
                parse_and_validate_https_url(url).is_ok(),
                "invalid url: {url}"
            );
        }

        let general_urls = build_discovery_urls("Rust programming language");
        assert_eq!(general_urls.len(), 4);
        assert!(general_urls[0].starts_with("https://en.wikipedia.org/w/api.php?"));
        assert!(general_urls[1].starts_with("https://export.arxiv.org/api/query?"));
        assert!(general_urls[2].starts_with("https://api.duckduckgo.com/?q="));
        assert!(general_urls[3].starts_with("https://huggingface.co/api/models?search="));
    }
}
