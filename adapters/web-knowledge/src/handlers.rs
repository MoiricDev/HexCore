#![forbid(unsafe_code)]

//! Primary structured source classification and URL routing (`O(|url|)`).

use hexcore_ports::knowledge::SourceTier;

/// Structured primary source family recognized by the quarantined web knowledge adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimarySourceKind {
    OpenAiCompatModels,
    HuggingFaceModelApi,
    GitHubReleaseOrReadme,
    ArxivAtom,
    CratesIo,
    WikipediaApi,
    DuckDuckGoInstant,
    GenericWeb,
}

impl PrimarySourceKind {
    /// Canonical lowercase identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiCompatModels => "openai_compat_models",
            Self::HuggingFaceModelApi => "huggingface_model_api",
            Self::GitHubReleaseOrReadme => "github_release_or_readme",
            Self::ArxivAtom => "arxiv_atom",
            Self::CratesIo => "crates_io",
            Self::WikipediaApi => "wikipedia_api",
            Self::DuckDuckGoInstant => "duckduckgo_instant",
            Self::GenericWeb => "generic_web",
        }
    }
}

/// Classifies `url` into a [`PrimarySourceKind`] and authoritative [`SourceTier`] (`O(|url|)`).
///
/// Matches strictly on the parsed HTTPS authority host (never full-URL substring search) so
/// spoofed paths like `https://evil.example/huggingface.co/api/models/x` cannot escalate tier.
#[must_use]
pub fn classify_primary_source(url: &str) -> (PrimarySourceKind, SourceTier) {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
    else {
        return (PrimarySourceKind::GenericWeb, SourceTier::SecondaryWeb);
    };
    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return (PrimarySourceKind::GenericWeb, SourceTier::SecondaryWeb);
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let path_lower = path_and_query.to_ascii_lowercase();
    let path_only = path_lower.split('?').next().unwrap_or("");

    if (host == "huggingface.co" || host == "www.huggingface.co")
        && (path_only == "/api/models" || path_only.starts_with("/api/models/"))
    {
        return (
            PrimarySourceKind::HuggingFaceModelApi,
            SourceTier::PrimaryAuthority,
        );
    }
    if (host == "api.github.com" && path_lower.starts_with("/repos/"))
        || host == "raw.githubusercontent.com"
        || ((host == "github.com" || host == "www.github.com")
            && path_lower.contains("/releases"))
    {
        return (
            PrimarySourceKind::GitHubReleaseOrReadme,
            SourceTier::PrimaryAuthority,
        );
    }
    if host == "crates.io" && path_lower.starts_with("/api/v1/crates/") {
        return (PrimarySourceKind::CratesIo, SourceTier::PrimaryAuthority);
    }
    if (host == "export.arxiv.org" && path_lower.starts_with("/api/query"))
        || ((host == "arxiv.org" || host == "www.arxiv.org") && path_lower.starts_with("/abs/"))
    {
        return (PrimarySourceKind::ArxivAtom, SourceTier::PeerReviewed);
    }
    if host == "en.wikipedia.org"
        && (path_only == "/w/api.php" || path_only.starts_with("/wiki/"))
    {
        return (PrimarySourceKind::WikipediaApi, SourceTier::SecondaryWeb);
    }
    if host == "api.duckduckgo.com" {
        return (
            PrimarySourceKind::DuckDuckGoInstant,
            SourceTier::SecondaryWeb,
        );
    }
    let is_official_inference_host = matches!(
        host.as_str(),
        "api.fireworks.ai"
            | "api.openai.com"
            | "api.anthropic.com"
            | "api.deepseek.com"
            | "openrouter.ai"
    );
    if is_official_inference_host
        && (path_only.ends_with("/v1/models") || path_only.ends_with("/api/v1/models"))
    {
        return (
            PrimarySourceKind::OpenAiCompatModels,
            SourceTier::PrimaryAuthority,
        );
    }
    (PrimarySourceKind::GenericWeb, SourceTier::SecondaryWeb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_wikipedia_duckduckgo_and_hf_search_without_tier_escalation() {
        assert_eq!(
            classify_primary_source(
                "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=DeepSeek"
            ),
            (PrimarySourceKind::WikipediaApi, SourceTier::SecondaryWeb)
        );
        assert_eq!(
            classify_primary_source("https://en.wikipedia.org/wiki/DeepSeek"),
            (PrimarySourceKind::WikipediaApi, SourceTier::SecondaryWeb)
        );
        assert_eq!(
            classify_primary_source("https://api.duckduckgo.com/?q=DeepSeek&format=json"),
            (
                PrimarySourceKind::DuckDuckGoInstant,
                SourceTier::SecondaryWeb
            )
        );
        assert_eq!(
            classify_primary_source("https://huggingface.co/api/models?search=deepseek&limit=3"),
            (
                PrimarySourceKind::HuggingFaceModelApi,
                SourceTier::PrimaryAuthority
            )
        );
        // Spoofed path must not escalate tier
        assert_eq!(
            classify_primary_source("https://evil.example/huggingface.co/api/models?search=x"),
            (PrimarySourceKind::GenericWeb, SourceTier::SecondaryWeb)
        );
    }
}
