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
            Self::GenericWeb => "generic_web",
        }
    }
}

/// Classifies `url` into a [`PrimarySourceKind`] and authoritative [`SourceTier`] (`O(|url|)`).
#[must_use]
pub fn classify_primary_source(url: &str) -> (PrimarySourceKind, SourceTier) {
    let lower = url.to_ascii_lowercase();
    if lower.contains("huggingface.co/api/models/") {
        return (
            PrimarySourceKind::HuggingFaceModelApi,
            SourceTier::PrimaryAuthority,
        );
    }
    if lower.contains("api.github.com/repos/")
        || lower.contains("raw.githubusercontent.com/")
        || (lower.contains("github.com/") && lower.contains("/releases"))
    {
        return (
            PrimarySourceKind::GitHubReleaseOrReadme,
            SourceTier::PrimaryAuthority,
        );
    }
    if lower.contains("crates.io/api/v1/crates/") {
        return (PrimarySourceKind::CratesIo, SourceTier::PrimaryAuthority);
    }
    if lower.contains("export.arxiv.org/api/query") || lower.contains("arxiv.org/abs/") {
        return (PrimarySourceKind::ArxivAtom, SourceTier::PeerReviewed);
    }
    if lower.ends_with("/v1/models")
        || lower.contains("/v1/models?")
        || lower.ends_with("/api/v1/models")
    {
        return (
            PrimarySourceKind::OpenAiCompatModels,
            SourceTier::PrimaryAuthority,
        );
    }
    (PrimarySourceKind::GenericWeb, SourceTier::SecondaryWeb)
}
