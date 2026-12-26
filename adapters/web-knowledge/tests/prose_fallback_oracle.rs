#![forbid(unsafe_code)]

//! Room-1 verifier oracle ensuring prose claims are still extracted when a sanitized
//! HTML or Markdown page has `< 6` `:` metadata lines alongside real prose sentences.

use hexcore_ports::verification::sha256_bytes;
use hexcore_web_knowledge::{
    FakeResponse, FakeWebKnowledgeAdapter, SourceTier, WebFetchRequest, WebKnowledgePort,
};

#[test]
fn html_article_with_fewer_than_six_colon_metadata_lines_extracts_prose_claims() {
    for meta_count in [4usize, 5usize] {
        let mut fake = FakeWebKnowledgeAdapter::new();
        let url = format!("https://docs.example.org/architecture/looped-depth-{meta_count}");
        let all_meta = [
            "<p>Author: Jane Doe</p>",
            "<p>Published: 2026-11-20</p>",
            "<p>Category: Inference Systems</p>",
            "<p>Reading time: 6 minutes</p>",
            "<p>Status: Verified</p>",
        ];
        let meta_block = all_meta[..meta_count].join("\n");
        let html = format!(
            "<html><body><article>\n{meta_block}\n\
            <p>Looped transformer architectures reuse middle attention blocks across recurrent passes to expand reasoning depth without multiplying parameter memory.</p>\n\
            <p>Preserving reasoning history across turns keeps prefix KV cache hit rates above ninety percent during multi-step verification.</p>\n\
            </article></body></html>"
        );
        fake.insert(
            &url,
            FakeResponse::ok("text/html", html.into_bytes(), 1_795_200_000),
        );

        let chunk = fake
            .fetch(&WebFetchRequest::new(
                &url,
                "looped transformer KV cache",
                SourceTier::SecondaryWeb,
            ))
            .expect("fetch html article");
        let claims = fake.extract_claims(&chunk).expect("extract claims");
        let digest = sha256_bytes(&chunk.sanitized_bytes);
        for claim in &claims {
            assert!(
                claim
                    .verify_into_kernel(&chunk.sanitized_bytes, digest)
                    .is_ok(),
                "every claim must carry a valid SpanInclusionProof: {claim:?}"
            );
        }

        let has_prose_first = claims.iter().any(|c| {
            c.verbatim_quote
                .contains("Looped transformer architectures reuse middle attention blocks")
        });
        let has_prose_second = claims.iter().any(|c| {
            c.verbatim_quote
                .contains("Preserving reasoning history across turns keeps prefix KV cache")
        });
        assert!(
            has_prose_first && has_prose_second,
            "page with {meta_count} (< 6) `:` metadata lines must extract prose sentences rather than returning metadata-only spans; got {claims:?}"
        );
    }
}

#[test]
fn github_readme_with_five_colon_frontmatter_lines_still_extracts_prose_sentences() {
    let mut fake = FakeWebKnowledgeAdapter::new();
    let url = "https://raw.githubusercontent.com/MoiricDev/HexCore/main/README.md";
    let md = "\
Crate: hexcore-kernel
Edition: 2024
License: Apache-2.0
Custody: sovereign
Posture: no_std

HexCore isolates pure state-machine transitions from network sockets, clocks, and operating-system sandboxes through typed capability ports.
Every external web claim carries a cryptographic span inclusion proof verified against the sanitized evidence buffer before promotion.
";
    fake.insert(
        url,
        FakeResponse::ok("text/plain", md.as_bytes().to_vec(), 1_795_200_000),
    );

    let chunk = fake
        .fetch(&WebFetchRequest::new(
            url,
            "HexCore capability ports",
            SourceTier::PrimaryAuthority,
        ))
        .expect("fetch readme");
    let claims = fake.extract_claims(&chunk).expect("extract readme claims");
    let digest = sha256_bytes(&chunk.sanitized_bytes);
    for claim in &claims {
        assert!(
            claim
                .verify_into_kernel(&chunk.sanitized_bytes, digest)
                .is_ok(),
            "README claim failed span proof: {claim:?}"
        );
    }

    let prose_claims: Vec<_> = claims
        .iter()
        .filter(|c| {
            c.triple.predicate == "excerpt"
                || c.verbatim_quote
                    .contains("HexCore isolates pure state-machine transitions")
        })
        .collect();
    assert!(
        !prose_claims.is_empty(),
        "README with 5 (< 6) `:` header lines must extract prose claims instead of returning metadata-only spans; got {claims:?}"
    );
}
