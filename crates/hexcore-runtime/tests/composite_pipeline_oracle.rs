use std::collections::BTreeMap;

use hexcore_app::composite_profile::{ComputeTopology, CustodyMode};
use hexcore_kernel::retrieval_funnel::{
    AstChunkMeta, DrexGateConfig, LocalProposalText, RoutePolicy, ScoredChunk, TypedAnswerDist,
    TypedQuestion,
};
use hexcore_ports::composite::{
    CodeIndexPort, ProposalExpansionPort, RerankPort, TypedDecisionPort,
};
use hexcore_ports::model::{ModelDialect, ModelPortError, StratifiedPrompt};
use hexcore_runtime::{
    CompositeOrchestrator, CompositeRetrievalPipeline, FunnelServices,
    parse_rustc_json_diagnostics, query_has_concrete_code_anchors,
};

struct MemIndex {
    chunks: Vec<(AstChunkMeta, String)>,
    lru: BTreeMap<([u8; 32], [u8; 32], u8), f32>,
}

impl CodeIndexPort for MemIndex {
    fn upsert_chunk(&mut self, meta: AstChunkMeta, text: &str, _v: &[f32]) -> Result<(), String> {
        self.chunks.push((meta, String::from(text)));
        Ok(())
    }
    fn recall_hybrid(
        &self,
        repo_rev: &str,
        _q: &str,
        _qv: &[f32],
        top_k: usize,
    ) -> Result<Vec<ScoredChunk>, String> {
        Ok(self
            .chunks
            .iter()
            .filter(|(m, _)| m.repo_rev == repo_rev)
            .take(top_k)
            .map(|(m, t)| ScoredChunk {
                meta: m.clone(),
                score: 0.5,
                text: t.clone(),
            })
            .collect())
    }
    fn lookup_rerank_cache(&self, qh: [u8; 32], dh: [u8; 32], stage: u8) -> Option<f32> {
        self.lru.get(&(qh, dh, stage)).copied()
    }
    fn store_rerank_cache(&mut self, qh: [u8; 32], dh: [u8; 32], stage: u8, score: f32) {
        self.lru.insert((qh, dh, stage), score);
    }
}

struct FakeReranker {
    calls: usize,
}
impl RerankPort for FakeReranker {
    fn rerank(
        &mut self,
        _i: &str,
        _q: &str,
        docs: &[String],
        _stage: &str,
    ) -> Result<Vec<f32>, ModelPortError> {
        self.calls += 1;
        Ok(docs
            .iter()
            .map(|d| if d.contains("anchor") { 0.95 } else { 0.25 })
            .collect())
    }
}

struct FakeExpander;
impl ProposalExpansionPort for FakeExpander {
    fn expand_proposal(&mut self, _p: &str, _b: u8) -> Result<LocalProposalText, ModelPortError> {
        Ok(LocalProposalText::from_raw(
            String::from("anchor prefix_cache"),
            2,
        ))
    }
}

struct FakeDecider;
impl TypedDecisionPort for FakeDecider {
    fn decide_typed(
        &mut self,
        _p: &StratifiedPrompt,
        qs: &[TypedQuestion],
    ) -> Result<Vec<TypedAnswerDist>, ModelPortError> {
        Ok(qs
            .iter()
            .map(|q| match q.id() {
                "context_sufficient" => TypedAnswerDist {
                    id: String::from("context_sufficient"),
                    probs: vec![0.05, 0.95],
                },
                "route_class" => TypedAnswerDist {
                    id: String::from("route_class"),
                    probs: vec![0.92, 0.08],
                },
                "blast_radius" => TypedAnswerDist {
                    id: String::from("blast_radius"),
                    probs: vec![0.8, 0.2, 0.0, 0.0, 0.0],
                },
                _ => TypedAnswerDist {
                    id: String::from("deadlock"),
                    probs: vec![0.1, 0.9],
                },
            })
            .collect())
    }
}

#[test]
fn composite_pipeline_runs_4_stage_funnel_lru_cache_and_gates() {
    assert!(query_has_concrete_code_anchors("fix `src/lib.rs`"));
    assert!(query_has_concrete_code_anchors("error at foo.rs:42"));
    assert!(!query_has_concrete_code_anchors(
        "how does prefix caching stay immutable"
    ));

    let mut idx = MemIndex {
        chunks: vec![
            (
                AstChunkMeta {
                    chunk_id: 1,
                    repo_rev: String::from("rev1"),
                    file_path: String::from("src/b.rs"),
                    symbol_path: String::from("b::anchor"),
                    byte_start: 0,
                    byte_end: 10,
                    content_sha256: [1u8; 32],
                    token_count: 5,
                },
                String::from("fn anchor() {}"),
            ),
            (
                AstChunkMeta {
                    chunk_id: 2,
                    repo_rev: String::from("rev1"),
                    file_path: String::from("src/a.rs"),
                    symbol_path: String::from("a::helper"),
                    byte_start: 0,
                    byte_end: 10,
                    content_sha256: [2u8; 32],
                    token_count: 5,
                },
                String::from("fn helper() {}"),
            ),
        ],
        lru: BTreeMap::new(),
    };
    let mut files = BTreeMap::new();
    files.insert(String::from("src/b.rs"), String::from("pub fn anchor() {}"));
    files.insert(String::from("src/a.rs"), String::from("pub fn helper() {}"));

    let orch = CompositeOrchestrator::new(
        CustodyMode::EgressPermitted,
        ComputeTopology::SingleNode6G,
        DrexGateConfig::default(),
    )
    .expect("orch");
    let mut pipe = CompositeRetrievalPipeline::new(orch);
    let mut reranker = FakeReranker { calls: 0 };
    let mut expander = FakeExpander;

    // Turn 1: conceptual query triggers expansion + populates anchor (sorted a.rs, b.rs).
    let r1 = pipe
        .run_turn_funnel(
            "rev1",
            "how does prefix caching stay immutable",
            &[1.0, 0.0],
            FunnelServices {
                index: &mut idx,
                reranker: &mut reranker,
                expander: Some(&mut expander),
                file_texts: &files,
            },
        )
        .expect("turn 1");
    assert!(r1.used_expansion);
    assert_eq!(r1.l1_cache_hits, 0);
    assert_eq!(r1.anchor.files()[0].file_path, "src/a.rs");
    assert_eq!(r1.anchor.files()[1].file_path, "src/b.rs");
    let calls_after_t1 = reranker.calls;

    // Turn 2: identical query hits BOTH L1 and L2 LRU memoization (0 new rerank calls).
    let r2 = pipe
        .run_turn_funnel(
            "rev1",
            "how does prefix caching stay immutable",
            &[1.0, 0.0],
            FunnelServices {
                index: &mut idx,
                reranker: &mut reranker,
                expander: Some(&mut expander),
                file_texts: &files,
            },
        )
        .expect("turn 2");
    assert_eq!(r2.l1_cache_hits, 2);
    assert_eq!(r2.l2_cache_hits, 2);
    assert_eq!(reranker.calls, calls_after_t1);
    assert_eq!(r2.appended_delta_files, 0);
    assert_eq!(r2.anchor.encoded_bytes(), r1.anchor.encoded_bytes());
    assert!(r1.stage_timings_us.within_gate0_fast_path_budget());

    // Turn 3: concrete code-anchored query short-circuits local expander and records saved tokens.
    let r3 = pipe
        .run_turn_funnel(
            "rev1",
            "fix E0382 in `src/a.rs:1`",
            &[1.0, 0.0],
            FunnelServices {
                index: &mut idx,
                reranker: &mut reranker,
                expander: Some(&mut expander),
                file_texts: &files,
            },
        )
        .expect("turn 3");
    assert!(!r3.used_expansion);
    assert_eq!(r3.stage_timings_us.deterministic_shortcircuits, 1);
    assert!(r3.stage_timings_us.neural_tokens_saved >= 20);

    let prompt = StratifiedPrompt {
        zone1_immutable_prefix: b"Z1".to_vec(),
        zone2_event_surface: r1.anchor.encoded_bytes().to_vec(),
        zone3_volatile_tail: b"task".to_vec(),
        cache_breakpoint_id: 1,
        active_turn_id: Some(1),
        sealed_zone2_bytes_len: r1.anchor.sealed_prefix_floor(),
        max_output_tokens: 0,
        attempt_id: 1,
        dialect: ModelDialect::generic(),
        session_affinity_key: Some(String::from("s1:drex")),
        structured: None,
    };
    let mut dec = FakeDecider;
    assert_eq!(
        pipe.evaluate_preflight_gate1(&prompt, Some(&mut dec))
            .expect("gate 1"),
        RoutePolicy::DirectDispatch
    );
    let diags = parse_rustc_json_diagnostics(
        r#"{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0382"},"message":"moved","spans":[{"file_name":"src/a.rs","line_start":1,"line_end":1,"is_primary":true}]}}"#,
    );
    assert!(
        pipe.evaluate_deadlock_gate3(&prompt, &diags, &mut dec)
            .expect("gate 3")
    );
}
