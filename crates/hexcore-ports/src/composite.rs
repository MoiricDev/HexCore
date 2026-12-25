//! Driven ports for typed decisions, ragged reranking, local expansion, and pure-Rust code indexing.
use alloc::{string::String, vec::Vec};
pub use hexcore_kernel::retrieval_funnel::{AstChunkMeta, CacheMissAnomaly, DrexGateConfig, LocalProposalText, RoutePolicy, ScoredChunk, TypedAnswerDist, TypedQuestion};
use crate::model::{ModelPortError, StratifiedPrompt};
pub trait TypedDecisionPort: Send { fn decide_typed(&mut self, prompt: &StratifiedPrompt, questions: &[TypedQuestion]) -> Result<Vec<TypedAnswerDist>, ModelPortError>; }
pub trait RerankPort: Send { fn rerank(&mut self, instruction: &str, query: &str, documents: &[String], stage: &str) -> Result<Vec<f32>, ModelPortError>; }
pub trait ProposalExpansionPort: Send { fn expand_proposal(&mut self, prompt: &str, max_blocks: u8) -> Result<LocalProposalText, ModelPortError>; }
pub trait CodeIndexPort: Send {
    fn upsert_chunk(&mut self, meta: AstChunkMeta, text: &str, vec_1024: &[f32]) -> Result<(), String>;
    fn recall_hybrid(&self, repo_rev: &str, query: &str, query_vec_1024: &[f32], top_k: usize) -> Result<Vec<ScoredChunk>, String>;
    fn lookup_rerank_cache(&self, query_hash: [u8; 32], doc_hash: [u8; 32], stage: u8) -> Option<f32>;
    fn store_rerank_cache(&mut self, query_hash: [u8; 32], doc_hash: [u8; 32], stage: u8, score: f32);
}
