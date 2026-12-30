use hexcore_kernel::context::{AnchoredFile, ContextDelta, ContextPackAnchor};
use hexcore_kernel::retrieval_funnel::{
    DrexGateConfig, LocalProposalText, RoutePolicy, TypedAnswerDist, detect_cache_miss_anomaly,
    evaluate_gate1, evaluate_gate3_deadlock, select_gate2_winner,
};

#[test]
fn context_pack_anchor_sorts_dedupes_and_locks_zone2_head() {
    let f_b = AnchoredFile {
        file_path: String::from("src/b.rs"),
        content_sha256: [2u8; 32],
        content_utf8: String::from("fn b() {}"),
    };
    let f_a = AnchoredFile {
        file_path: String::from("src/a.rs"),
        content_sha256: [1u8; 32],
        content_utf8: String::from("fn a() {}"),
    };
    let f_dup = AnchoredFile {
        file_path: String::from("src/z_copy_of_a.rs"),
        content_sha256: [1u8; 32],
        content_utf8: String::from("fn a() {}"),
    };

    let anchor_1 = ContextPackAnchor::from_files(vec![f_b.clone(), f_a.clone(), f_dup.clone()]);
    let anchor_2 = ContextPackAnchor::from_files(vec![f_a.clone(), f_dup, f_b.clone()]);
    assert_eq!(anchor_1.encoded_bytes(), anchor_2.encoded_bytes());
    assert_eq!(anchor_1.digest_fnv1a(), anchor_2.digest_fnv1a());
    assert_eq!(anchor_1.files().len(), 2);
    assert_eq!(anchor_1.files()[0].file_path, "src/a.rs");
    assert_eq!(anchor_1.files()[1].file_path, "src/b.rs");
    assert_eq!(
        anchor_1.sealed_prefix_floor(),
        anchor_1.encoded_bytes().len()
    );

    let mut delta = ContextDelta::default();
    assert!(!delta.append_if_new(&anchor_1, f_a));
    let f_c = AnchoredFile {
        file_path: String::from("src/c.rs"),
        content_sha256: [3u8; 32],
        content_utf8: String::from("fn c() {}"),
    };
    assert!(delta.append_if_new(&anchor_1, f_c.clone()));
    assert!(!delta.append_if_new(&anchor_1, f_c));
    let bytes_1 = delta.encode_bytes();
    let f_d = AnchoredFile {
        file_path: String::from("src/d.rs"),
        content_sha256: [4u8; 32],
        content_utf8: String::from("fn d() {}"),
    };
    assert!(delta.append_if_new(&anchor_1, f_d));
    let bytes_2 = delta.encode_bytes();
    // Skip 12-byte header (4B magic + 8B count) to verify append-only entry preservation.
    assert!(bytes_2[12..].starts_with(&bytes_1[12..]));
}

#[test]
fn drex_gates_and_cache_miss_anomaly_behave_deterministically() {
    let cfg = DrexGateConfig::default();
    let low_ctx = TypedAnswerDist {
        id: String::from("ctx"),
        probs: vec![0.6, 0.4],
    };
    let ok_ctx = TypedAnswerDist {
        id: String::from("ctx"),
        probs: vec![0.1, 0.9],
    };
    let direct = TypedAnswerDist {
        id: String::from("route"),
        probs: vec![0.8, 0.2],
    };
    let low_blast = TypedAnswerDist {
        id: String::from("blast"),
        probs: vec![0.7, 0.3, 0.0, 0.0, 0.0],
    };
    let high_blast = TypedAnswerDist {
        id: String::from("blast"),
        probs: vec![0.0, 0.0, 0.2, 0.5, 0.3],
    };

    assert_eq!(
        evaluate_gate1(&cfg, &low_ctx, &direct, &low_blast),
        RoutePolicy::ExpandLocalRetrieval
    );
    assert_eq!(
        evaluate_gate1(&cfg, &ok_ctx, &direct, &low_blast),
        RoutePolicy::DirectDispatch
    );
    assert_eq!(
        evaluate_gate1(&cfg, &ok_ctx, &direct, &high_blast),
        RoutePolicy::StagedSynthesis
    );

    let c0 = TypedAnswerDist {
        id: String::from("c0"),
        probs: vec![0.5, 0.3, 0.2],
    };
    let c1 = TypedAnswerDist {
        id: String::from("c1"),
        probs: vec![0.1, 0.2, 0.7],
    };
    assert_eq!(select_gate2_winner(&[c0, c1], 1).map(|(i, _)| i), Some(1));

    let deadlock_yes = TypedAnswerDist {
        id: String::from("deadlock"),
        probs: vec![0.2, 0.8],
    };
    assert!(evaluate_gate3_deadlock(&cfg, &deadlock_yes));

    assert!(detect_cache_miss_anomaly("ep-primary", 1, 1000, 0, 0.75).is_none());
    let alert = detect_cache_miss_anomaly("ep-primary", 2, 1000, 400, 0.75).expect("anomaly");
    assert!((alert.observed_ratio - 0.4).abs() < 1e-6);
    assert!(detect_cache_miss_anomaly("ep-primary", 2, 1000, 800, 0.75).is_none());

    let prop = LocalProposalText::from_raw(String::from("`foo::bar`, baz_qux!"), 4);
    assert_eq!(prop.extract_anchor_terms(4), vec!["foo::bar", "baz_qux"]);
}
