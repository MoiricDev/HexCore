//! Driven ports for typed decisions, ragged reranking, local expansion, and pure-Rust code indexing.
use crate::model::{ModelPortError, StratifiedPrompt};
use alloc::{string::String, vec::Vec};
pub use hexcore_kernel::retrieval_funnel::*;

pub trait TypedDecisionPort: Send {
    fn decide_typed(
        &mut self,
        p: &StratifiedPrompt,
        q: &[TypedQuestion],
    ) -> Result<Vec<TypedAnswerDist>, ModelPortError>;
}
pub trait RerankPort: Send {
    fn rerank(
        &mut self,
        inst: &str,
        q: &str,
        docs: &[String],
        stage: &str,
    ) -> Result<Vec<f32>, ModelPortError>;
}
pub trait ProposalExpansionPort: Send {
    fn expand_proposal(&mut self, p: &str, max: u8) -> Result<LocalProposalText, ModelPortError>;
}
pub trait CodeIndexPort: Send {
    fn upsert_chunk(&mut self, meta: AstChunkMeta, text: &str, v: &[f32]) -> Result<(), String>;
    fn recall_hybrid(
        &self,
        rev: &str,
        q: &str,
        qv: &[f32],
        k: usize,
    ) -> Result<Vec<ScoredChunk>, String>;
    fn lookup_rerank_cache(&self, qh: [u8; 32], dh: [u8; 32], stage: u8) -> Option<f32>;
    fn store_rerank_cache(&mut self, qh: [u8; 32], dh: [u8; 32], stage: u8, score: f32);
}
