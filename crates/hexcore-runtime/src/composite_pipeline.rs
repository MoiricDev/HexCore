//! End-to-end 4-stage composite retrieval pipeline (`Expand -> Hybrid Recall -> L1 -> L2`)
//! binding `CodeIndexPort`, `RerankPort`, `ProposalExpansionPort`, `TypedDecisionPort`,
//! `ContextPackAnchor`/`ContextDelta`, and `CompositeOrchestrator`.

use std::collections::BTreeMap;

use hexcore_kernel::context::{AnchoredFile, ContextDelta, ContextPackAnchor};
use hexcore_kernel::council::sha256_digest;
use hexcore_kernel::retrieval_funnel::{
    CacheMissAnomaly, DrexGateConfig, RoutePolicy, ScoredChunk, TypedQuestion,
};
use hexcore_ports::composite::{CodeIndexPort, ProposalExpansionPort, RerankPort, TypedDecisionPort};
use hexcore_ports::model::{ModelPortError, StratifiedPrompt};

use crate::composite_lanes::CompositeOrchestrator;
use crate::rustc_diag::RustcDiagnosticSpan;

pub const L1_TOP_K: usize = 12;
pub const L2_MAX_FILES: usize = 8;
pub const HYBRID_TOP_K: usize = 96;

/// Returns `true` when `query` already contains concrete Rust file paths or line spans,
/// allowing the funnel to skip local diffusion query expansion automatically.
#[must_use]
pub fn query_has_concrete_code_anchors(query: &str) -> bool {
    if query.contains(".rs:") {
        return true;
    }
    let mut in_tick = false;
    let mut seg = String::new();
    for ch in query.chars() {
        if ch == '`' {
            if in_tick && (seg.ends_with(".rs") || seg.contains('/')) {
                return true;
            }
            seg.clear();
            in_tick = !in_tick;
        } else if in_tick {
            seg.push(ch);
        }
    }
    false
}

/// Output receipt of a single turn through [`CompositeRetrievalPipeline::run_turn_funnel`].
#[derive(Clone, Debug)]
pub struct RetrievalTurnReceipt {
    pub used_expansion: bool,
    pub hybrid_candidates: usize,
    pub l1_cache_hits: usize,
    pub l2_cache_hits: usize,
    pub anchor: ContextPackAnchor,
    pub appended_delta_files: usize,
}

/// Stateful per-session retrieval funnel enforcing immutable Zone-2 Turn-1 anchoring
/// and bounded stage-1/stage-2 rerank LRU memoization.
pub struct CompositeRetrievalPipeline {
    anchor: Option<ContextPackAnchor>,
    delta: ContextDelta,
    orchestrator: CompositeOrchestrator,
}

/// Bundled services passed to [`CompositeRetrievalPipeline::run_turn_funnel`].
pub struct FunnelServices<'a> {
    pub index: &'a mut dyn CodeIndexPort,
    pub reranker: &'a mut dyn RerankPort,
    pub expander: Option<&'a mut dyn ProposalExpansionPort>,
    pub file_texts: &'a BTreeMap<String, String>,
}

struct RerankStage<'a> {
    instruction: &'a str,
    query: &'a str,
    query_hash: [u8; 32],
    stage_name: &'a str,
    stage_id: u8,
}

impl CompositeRetrievalPipeline {
    #[must_use]
    pub fn new(orchestrator: CompositeOrchestrator) -> Self {
        Self {
            anchor: None,
            delta: ContextDelta::default(),
            orchestrator,
        }
    }

    #[must_use]
    pub fn anchor(&self) -> Option<&ContextPackAnchor> {
        self.anchor.as_ref()
    }

    #[must_use]
    pub fn delta(&self) -> &ContextDelta {
        &self.delta
    }

    #[must_use]
    pub fn gate_cfg(&self) -> &DrexGateConfig {
        &self.orchestrator.gate_cfg
    }

    /// Runs the 4-stage funnel (`Expand -> Hybrid Recall -> L1 -> L2`) for one user query.
    pub fn run_turn_funnel(
        &mut self,
        repo_rev: &str,
        raw_query: &str,
        query_vec_1024: &[f32],
        svc: FunnelServices<'_>,
    ) -> Result<RetrievalTurnReceipt, String> {
        let (effective_query, used_expansion) = if !query_has_concrete_code_anchors(raw_query)
            && let Some(exp) = svc.expander
        {
            match exp.expand_proposal(raw_query, 2) {
                Ok(prop) => {
                    let terms = prop.extract_anchor_terms(12);
                    if terms.is_empty() {
                        (String::from(raw_query), false)
                    } else {
                        (format!("{raw_query} {}", terms.join(" ")), true)
                    }
                }
                Err(err) => return Err(format!("local expansion failed: {err:?}")),
            }
        } else {
            (String::from(raw_query), false)
        };

        let recalled = svc.index.recall_hybrid(repo_rev, &effective_query, query_vec_1024, HYBRID_TOP_K)?;
        let hybrid_candidates = recalled.len();
        let query_hash = sha256_digest(effective_query.as_bytes());

        let (mut top_l1, l1_cache_hits) = score_with_lru(
            svc.index,
            svc.reranker,
            &RerankStage {
                instruction: "Score Rust AST chunk relevance to query",
                query: &effective_query,
                query_hash,
                stage_name: "l1",
                stage_id: 1,
            },
            &recalled,
        )?;
        top_l1.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.meta.chunk_id.cmp(&b.meta.chunk_id)));
        top_l1.truncate(L1_TOP_K);

        let mut promoted: Vec<ScoredChunk> = Vec::new();
        let mut seen_paths = BTreeMap::new();
        for c in &top_l1 {
            if seen_paths.contains_key(&c.meta.file_path) {
                continue;
            }
            seen_paths.insert(c.meta.file_path.clone(), true);
            let full_text = svc
                .file_texts
                .get(&c.meta.file_path)
                .cloned()
                .unwrap_or_else(|| c.text.clone());
            let mut meta = c.meta.clone();
            meta.content_sha256 = sha256_digest(full_text.as_bytes());
            promoted.push(ScoredChunk {
                meta,
                score: c.score,
                text: full_text,
            });
        }

        let (mut l2_scored, l2_cache_hits) = score_with_lru(
            svc.index,
            svc.reranker,
            &RerankStage {
                instruction: "Determine whether this Rust module defines types, trait bounds, or call sites required for the task",
                query: &effective_query,
                query_hash,
                stage_name: "l2",
                stage_id: 2,
            },
            &promoted,
        )?;
        l2_scored.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.meta.file_path.cmp(&b.meta.file_path)));
        l2_scored.truncate(L2_MAX_FILES);

        let anchored_files: Vec<AnchoredFile> = l2_scored
            .into_iter()
            .map(|c| AnchoredFile {
                file_path: c.meta.file_path,
                content_sha256: c.meta.content_sha256,
                content_utf8: c.text,
            })
            .collect();

        let mut appended_delta_files = 0usize;
        let anchor = match &self.anchor {
            None => {
                let built = ContextPackAnchor::from_files(anchored_files);
                self.anchor = Some(built.clone());
                built
            }
            Some(existing) => {
                for file in anchored_files {
                    if self.delta.append_if_new(existing, file) {
                        appended_delta_files += 1;
                    }
                }
                existing.clone()
            }
        };

        Ok(RetrievalTurnReceipt {
            used_expansion,
            hybrid_candidates,
            l1_cache_hits,
            l2_cache_hits,
            anchor,
            appended_delta_files,
        })
    }

    /// Executes Gate 1 pre-flight arbitration through `TypedDecisionPort` (`drex`) when cloud
    /// egress is allowed, or short-circuits to [`RoutePolicy::LocalOnly`] under `Sovereign`.
    pub fn evaluate_preflight_gate1(
        &self,
        prompt: &StratifiedPrompt,
        decider: Option<&mut dyn TypedDecisionPort>,
    ) -> Result<RoutePolicy, ModelPortError> {
        let Some(dec) = decider else {
            return Ok(RoutePolicy::LocalOnly);
        };
        let questions = vec![
            TypedQuestion::TrueFalse {
                id: String::from("context_sufficient"),
                prompt: String::from(
                    "Do the provided files define every struct, enum, and trait referenced by the task?",
                ),
            },
            TypedQuestion::MultiChoice {
                id: String::from("route_class"),
                prompt: String::from("Select the execution route for this Rust edit."),
                options: vec![
                    String::from("DirectRunner"),
                    String::from("ArchitectThenRunner"),
                ],
            },
            TypedQuestion::GradedScale {
                id: String::from("blast_radius"),
                prompt: String::from("Rate API, unsafe, and concurrency blast radius."),
                min: 1,
                max: 5,
            },
        ];
        let answers = dec.decide_typed(prompt, &questions)?;
        if answers.len() != 3 {
            return Err(ModelPortError::MalformedProtocolFrame(String::from(
                "Gate 1 expected exactly 3 answers",
            )));
        }
        Ok(self
            .orchestrator
            .route_preflight(&answers[0], &answers[1], &answers[2]))
    }

    /// Executes Gate 3 failure-#1 compiler deadlock arbitration from structured `rustc` spans.
    pub fn evaluate_deadlock_gate3(
        &self,
        base_prompt: &StratifiedPrompt,
        diags: &[RustcDiagnosticSpan],
        decider: &mut dyn TypedDecisionPort,
    ) -> Result<bool, ModelPortError> {
        let mut diag_prompt = base_prompt.clone();
        let mut tail = String::from_utf8_lossy(&diag_prompt.zone3_volatile_tail).into_owned();
        for d in diags.iter().take(8) {
            tail.push('\n');
            tail.push_str(&d.to_summary_line());
        }
        diag_prompt.zone3_volatile_tail = tail.into_bytes();
        let questions = vec![TypedQuestion::TrueFalse {
            id: String::from("deadlock"),
            prompt: String::from(
                "Is this compiler error caused by a cross-module lifetime, ownership, or trait-coherence conflict rather than a local typo?",
            ),
        }];
        let answers = decider.decide_typed(&diag_prompt, &questions)?;
        let Some(first) = answers.first() else {
            return Err(ModelPortError::MalformedProtocolFrame(String::from(
                "Gate 3 expected 1 answer",
            )));
        };
        Ok(self.orchestrator.should_escalate_deadlock(first))
    }

    #[must_use]
    pub fn check_turn_cache_health(
        &self,
        lane: &str,
        turn_number: u32,
        prompt_tokens: u64,
        cached_tokens: u64,
    ) -> Option<CacheMissAnomaly> {
        self.orchestrator
            .check_cache_health(lane, turn_number, prompt_tokens, cached_tokens)
    }
}

fn score_with_lru(
    index: &mut dyn CodeIndexPort,
    reranker: &mut dyn RerankPort,
    stage: &RerankStage<'_>,
    items: &[ScoredChunk],
) -> Result<(Vec<ScoredChunk>, usize), String> {
    let mut results = items.to_vec();
    let mut miss_indices = Vec::new();
    let mut miss_docs = Vec::new();
    let mut hits = 0usize;
    for (idx, item) in items.iter().enumerate() {
        if let Some(cached) = index.lookup_rerank_cache(stage.query_hash, item.meta.content_sha256, stage.stage_id) {
            results[idx].score = cached;
            hits += 1;
        } else {
            miss_indices.push(idx);
            miss_docs.push(item.text.clone());
        }
    }
    if !miss_docs.is_empty() {
        let scores = reranker
            .rerank(stage.instruction, stage.query, &miss_docs, stage.stage_name)
            .map_err(|e| format!("{} rerank failed: {e:?}", stage.stage_name))?;
        if scores.len() != miss_indices.len() {
            return Err(format!(
                "{} rerank returned {} scores for {} docs",
                stage.stage_name,
                scores.len(),
                miss_indices.len()
            ));
        }
        for (idx, score) in miss_indices.into_iter().zip(scores) {
            results[idx].score = score;
            index.store_rerank_cache(stage.query_hash, results[idx].meta.content_sha256, stage.stage_id, score);
        }
    }
    Ok((results, hits))
}
