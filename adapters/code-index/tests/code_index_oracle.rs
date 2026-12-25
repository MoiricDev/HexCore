use hexcore_code_index::{PureCodeIndex, chunk_rust_source};
use hexcore_ports::composite::{AstChunkMeta, CodeIndexPort};

#[test]
fn chunker_handles_raw_strings_nested_comments_and_attrs() {
    let src = r##"
/// Doc comment for alpha
#[inline]
pub fn alpha() -> &'static str {
    /* outer /* nested { brace } */ still comment */
    // line comment with }
    let s = r#"raw { string } "#;
    s
}

pub struct Beta {
    pub value: u32,
}
"##;
    let chunks = chunk_rust_source("my_mod", src);
    assert_eq!(chunks.len(), 2, "expected 2 items, got {chunks:?}");
    assert_eq!(chunks[0].symbol_path, "my_mod::fn::alpha");
    assert!(chunks[0].text.contains("/// Doc comment for alpha"));
    assert!(chunks[0].text.contains("raw { string }"));
    assert_eq!(chunks[1].symbol_path, "my_mod::struct::Beta");
}

#[test]
fn pure_code_index_wal_roundtrip_hybrid_recall_and_rerank_lru() {
    let mut idx = PureCodeIndex::new();
    let v1 = vec![1.0, 0.0, 0.0, 0.0];
    let v2 = vec![0.0, 1.0, 0.0, 0.0];
    let v3 = vec![0.9, 0.1, 0.0, 0.0];

    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 1,
            repo_rev: String::from("revA"),
            file_path: String::from("src/cache.rs"),
            symbol_path: String::from("cache::prefix_anchor"),
            byte_start: 0,
            byte_end: 20,
            content_sha256: [1u8; 32],
            token_count: 8,
        },
        "fn prefix_anchor() { immutable zone2 }",
        &v1,
    )
    .expect("upsert 1");
    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 2,
            repo_rev: String::from("revA"),
            file_path: String::from("src/math.rs"),
            symbol_path: String::from("math::dot_product"),
            byte_start: 0,
            byte_end: 20,
            content_sha256: [2u8; 32],
            token_count: 8,
        },
        "fn dot_product() { simd }",
        &v2,
    )
    .expect("upsert 2");
    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 3,
            repo_rev: String::from("revB"),
            file_path: String::from("src/other.rs"),
            symbol_path: String::from("other::prefix_anchor"),
            byte_start: 0,
            byte_end: 20,
            content_sha256: [3u8; 32],
            token_count: 8,
        },
        "fn prefix_anchor() { wrong rev }",
        &v3,
    )
    .expect("upsert 3");

    let scratch = if std::path::Path::new("/data/tmp").is_dir() {
        std::path::PathBuf::from("/data/tmp")
    } else if let Ok(home) = std::env::var("HOME") {
        let p = std::path::PathBuf::from(home).join(".hexcore-ci-tmp");
        let _ = std::fs::create_dir_all(&p);
        p
    } else {
        std::env::temp_dir()
    };
    let wal_path = scratch.join("hexcore_code_index_oracle.wal");
    idx.persist_wal(&wal_path).expect("persist wal");
    let loaded = PureCodeIndex::load_wal(&wal_path).expect("load wal");
    let _ = std::fs::remove_file(&wal_path);
    assert_eq!(loaded.len(), 3);

    let hits = loaded
        .recall_hybrid("revA", "cache::prefix_anchor", &[1.0, 0.0, 0.0, 0.0], 5)
        .expect("recall");
    assert!(!hits.is_empty());
    assert_eq!(hits[0].meta.chunk_id, 1);
    assert!(hits.iter().all(|h| h.meta.repo_rev == "revA"));

    let promoted = PureCodeIndex::promote_enclosing_files(&hits, 2);
    assert_eq!(promoted[0].0, "src/cache.rs");

    idx.store_rerank_cache([9u8; 32], [8u8; 32], 1, 0.92);
    assert_eq!(idx.lookup_rerank_cache([9u8; 32], [8u8; 32], 1), Some(0.92));
    assert_eq!(idx.lookup_rerank_cache([9u8; 32], [8u8; 32], 2), None);
}

#[test]
fn multi_rev_identical_content_reupsert_and_lexical_blend() {
    let mut idx = PureCodeIndex::new();
    let shared_hash = [0x42u8; 32];
    let vec_a = vec![0.0, 1.0, 0.0, 0.0];
    let vec_b = vec![1.0, 0.0, 0.0, 0.0];

    // Identical content_sha256 in two different repo_revs must both be indexed.
    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 10,
            repo_rev: String::from("rev1"),
            file_path: String::from("src/a.rs"),
            symbol_path: String::from("a::unique_needle"),
            byte_start: 0,
            byte_end: 20,
            content_sha256: shared_hash,
            token_count: 4,
        },
        "fn unique_needle() {}",
        &vec_a,
    )
    .expect("upsert rev1");
    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 11,
            repo_rev: String::from("rev2"),
            file_path: String::from("src/a.rs"),
            symbol_path: String::from("a::unique_needle"),
            byte_start: 0,
            byte_end: 20,
            content_sha256: shared_hash,
            token_count: 4,
        },
        "fn unique_needle() {}",
        &vec_a,
    )
    .expect("upsert rev2");
    assert_eq!(idx.len(), 2);

    // Re-upsert same chunk_id with new hash replaces cleanly without stale inverted postings.
    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 10,
            repo_rev: String::from("rev1"),
            file_path: String::from("src/a.rs"),
            symbol_path: String::from("a::replaced_symbol"),
            byte_start: 0,
            byte_end: 20,
            content_sha256: [0x55u8; 32],
            token_count: 4,
        },
        "fn replaced_symbol() {}",
        &vec_b,
    )
    .expect("re-upsert chunk 10");
    assert_eq!(idx.len(), 2);

    let hits = idx
        .recall_hybrid("rev1", "unique_needle", &[1.0, 0.0, 0.0, 0.0], 5)
        .expect("recall old token");
    assert!(
        hits.iter()
            .all(|h| h.meta.symbol_path != "a::unique_needle"),
        "stale token posting leaked after re-upsert: {hits:?}"
    );

    // Add a lexical-match chunk with slightly lower cosine; RRF blend keeps it ranked above weak noise.
    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 20,
            repo_rev: String::from("rev1"),
            file_path: String::from("src/exact.rs"),
            symbol_path: String::from("exact::rustc_error_anchor"),
            byte_start: 0,
            byte_end: 30,
            content_sha256: [0x77u8; 32],
            token_count: 6,
        },
        "fn rustc_error_anchor() { E0382 }",
        &[0.85, 0.52, 0.0, 0.0],
    )
    .expect("upsert lexical anchor");
    idx.upsert_chunk(
        AstChunkMeta {
            chunk_id: 21,
            repo_rev: String::from("rev1"),
            file_path: String::from("src/noise.rs"),
            symbol_path: String::from("noise::unrelated"),
            byte_start: 0,
            byte_end: 20,
            content_sha256: [0x88u8; 32],
            token_count: 4,
        },
        "fn unrelated() {}",
        &[0.90, 0.43, 0.0, 0.0],
    )
    .expect("upsert noise");

    let blended = idx
        .recall_hybrid("rev1", "rustc_error_anchor", &[1.0, 0.0, 0.0, 0.0], 2)
        .expect("recall blended");
    assert_eq!(blended[0].meta.chunk_id, 20);
}
