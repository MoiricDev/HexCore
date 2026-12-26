#![forbid(unsafe_code)]

//! Room-1 verifier oracles for fresh-tech discovery routing and GitHub JSON
//! extractor noise suppression / priority field ordering.

use hexcore_ports::knowledge::{SourceTier, UntrustedEvidenceChunk};
use hexcore_ports::verification::sha256_bytes;
use hexcore_web_knowledge::{build_discovery_urls, extract_claims_from_chunk};

#[test]
fn discovery_prioritizes_google_news_and_hn_for_new_programming_language_query() {
    let urls = build_discovery_urls("Whats this new blood programming language about?");
    assert_eq!(urls.len(), 4);
    assert!(
        urls[0].starts_with("https://news.google.com/rss/search?"),
        "expected Google News RSS first for fresh query, got: {urls:?}"
    );
    assert!(
        urls[1].starts_with("https://hn.algolia.com/api/v1/"),
        "expected HN Algolia second for fresh query, got: {urls:?}"
    );

    // Substring guard: "renew" must NOT trigger fresh-news routing for "new".
    let renew_urls = build_discovery_urls("renewable energy storage");
    assert!(
        renew_urls[0].starts_with("https://en.wikipedia.org/w/api.php?"),
        "word 'renewable' must not match keyword 'new', got: {renew_urls:?}"
    );
}

#[test]
fn github_repo_search_json_skips_uri_templates_and_keeps_core_metadata() {
    let payload = br#"{
        "total_count": 1,
        "incomplete_results": false,
        "items": [{
            "id": 123456,
            "node_id": "R_kgDOxxxxxx",
            "archive_url": "https://api.github.com/repos/blood-lang/blood/{archive_format}{/ref}",
            "assignees_url": "https://api.github.com/repos/blood-lang/blood/assignees{/user}",
            "blobs_url": "https://api.github.com/repos/blood-lang/blood/git/blobs{/sha}",
            "branches_url": "https://api.github.com/repos/blood-lang/blood/branches{/branch}",
            "clone_url": "https://github.com/blood-lang/blood.git",
            "collaborators_url": "https://api.github.com/repos/blood-lang/blood/collaborators{/collaborator}",
            "comments_url": "https://api.github.com/repos/blood-lang/blood/comments{/number}",
            "commits_url": "https://api.github.com/repos/blood-lang/blood/commits{/sha}",
            "compare_url": "https://api.github.com/repos/blood-lang/blood/compare/{base}...{head}",
            "contents_url": "https://api.github.com/repos/blood-lang/blood/contents/{+path}",
            "contributors_url": "https://api.github.com/repos/blood-lang/blood/contributors",
            "deployments_url": "https://api.github.com/repos/blood-lang/blood/deployments",
            "downloads_url": "https://api.github.com/repos/blood-lang/blood/downloads",
            "events_url": "https://api.github.com/repos/blood-lang/blood/events",
            "git_url": "git://github.com/blood-lang/blood.git",
            "ssh_url": "git@github.com:blood-lang/blood.git",
            "svn_url": "https://github.com/blood-lang/blood",
            "avatar_url": "https://avatars.githubusercontent.com/u/1?v=4",
            "full_name": "blood-lang/blood",
            "description": "Blood is a systems programming language with algebraic effects and generational memory safety.",
            "html_url": "https://github.com/blood-lang/blood",
            "homepage": "https://blood-lang.org",
            "language": "Rust",
            "stargazers_count": 4820,
            "updated_at": "2026-12-24T12:00:00Z"
        }]
    }"#;
    let url = "https://api.github.com/search/repositories?q=blood+language";
    let chunk = UntrustedEvidenceChunk {
        source_url: String::from(url),
        final_url: String::from(url),
        content_type: String::from("application/json"),
        fetched_at_epoch_s: 1_798_260_000,
        source_tier: SourceTier::SecondaryWeb,
        sanitized_bytes: payload.to_vec(),
        doc_sha256: sha256_bytes(payload),
    };
    let claims = extract_claims_from_chunk(&chunk).expect("extract claims");
    let preds: Vec<&str> = claims.iter().map(|c| c.triple.predicate.as_str()).collect();

    for banned in [
        "archive_url",
        "assignees_url",
        "blobs_url",
        "branches_url",
        "clone_url",
        "collaborators_url",
        "comments_url",
        "commits_url",
        "compare_url",
        "contents_url",
        "contributors_url",
        "deployments_url",
        "downloads_url",
        "events_url",
        "git_url",
        "ssh_url",
        "svn_url",
        "avatar_url",
        "node_id",
    ] {
        assert!(
            !preds.contains(&banned),
            "must filter noise key `{banned}`, got preds={preds:?}"
        );
    }
    assert!(
        claims.iter().all(|c| !c.triple.object.contains("{/")),
        "must not emit URI template placeholders: {preds:?}"
    );
    for required in [
        "full_name",
        "description",
        "html_url",
        "language",
        "stargazers_count",
    ] {
        assert!(
            preds.contains(&required),
            "must extract priority key `{required}`, got preds={preds:?}"
        );
    }
}
