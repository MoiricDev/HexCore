//! Pure-Rust WAL-backed hybrid code index: BM25 lexical inverted index (`_` / `::`),
//! exact `256-d` L2-normalized MRL slab scan, RRF fusion, exact `1024-d f32` rescore,
//! enclosing-file promotion, and bounded rerank score memoization LRU (`<= 4,096`).

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use hexcore_ports::composite::{AstChunkMeta, CodeIndexPort, ScoredChunk};

use crate::chunker::tokenize_code;
use crate::wal::{append_wal_record, persist_wal_bytes, read_wal_records};

pub const MRL_DIM: usize = 256;
pub const FULL_DIM: usize = 1024;
pub const MAX_RERANK_CACHE_ENTRIES: usize = 4_096;

#[derive(Clone, Debug)]
struct StoredChunk {
    meta: AstChunkMeta,
    text: String,
    tokens: BTreeMap<String, u32>,
    doc_len: usize,
    vec_256_l2: Vec<f32>,
    vec_1024_l2: Vec<f32>,
}

/// Pure-Rust hybrid code index implementing [`CodeIndexPort`] with optional append-only WAL persistence.
#[derive(Debug, Default)]
pub struct PureCodeIndex {
    chunks: BTreeMap<u64, StoredChunk>,
    by_hash: BTreeMap<(String, [u8; 32]), u64>,
    inverted: BTreeMap<String, Vec<u64>>,
    total_doc_len: usize,
    rerank_cache: BTreeMap<([u8; 32], [u8; 32], u8), f32>,
    rerank_order: VecDeque<([u8; 32], [u8; 32], u8)>,
    wal_bytes: Vec<u8>,
}

impl PureCodeIndex {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of indexed chunks (`O(1)`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    /// Returns `true` when zero chunks are indexed (`O(1)`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Returns the number of memoized rerank entries (`O(1)`).
    #[must_use]
    pub fn rerank_cache_len(&self) -> usize {
        self.rerank_cache.len()
    }

    /// Flushes the encoded append-only WAL buffer atomically to `path` (`O(B_wal)`).
    pub fn persist_wal(&self, path: &Path) -> Result<(), String> {
        persist_wal_bytes(&self.wal_bytes, path)
    }

    /// Replays a previously persisted WAL file into a fresh [`PureCodeIndex`] (`O(N * D)`).
    pub fn load_wal(path: &Path) -> Result<Self, String> {
        let mut idx = Self::new();
        for (meta, text, vec_1024) in read_wal_records(path)? {
            idx.upsert_chunk(meta, &text, &vec_1024)?;
        }
        Ok(idx)
    }

    /// Promotes top-scoring chunks to deduplicated enclosing `file_path` entries preserving best score (`O(K log K)`).
    #[must_use]
    pub fn promote_enclosing_files(chunks: &[ScoredChunk], max_files: usize) -> Vec<(String, f32)> {
        let mut best: BTreeMap<String, f32> = BTreeMap::new();
        for c in chunks {
            match best.get_mut(&c.meta.file_path) {
                Some(s) if c.score > *s => *s = c.score,
                None => {
                    best.insert(c.meta.file_path.clone(), c.score);
                }
                Some(_) => {}
            }
        }
        let mut out: Vec<(String, f32)> = best.into_iter().collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.truncate(max_files);
        out
    }

    fn bm25_top(&self, repo_rev: &str, query: &str, top_k: usize) -> Vec<(u64, f32)> {
        let q_toks = tokenize_code(query);
        let mut n_docs_u = 0usize;
        let mut rev_doc_len = 0usize;
        for entry in self.chunks.values() {
            if entry.meta.repo_rev == repo_rev {
                n_docs_u += 1;
                rev_doc_len += entry.doc_len;
            }
        }
        let n_docs = n_docs_u.max(1) as f32;
        let avg_dl = (rev_doc_len as f32 / n_docs).max(1.0);
        let mut scores: BTreeMap<u64, f32> = BTreeMap::new();
        for tok in q_toks {
            let Some(postings) = self.inverted.get(&tok) else {
                continue;
            };
            let mut df_u = 0usize;
            for &cid in postings {
                if self
                    .chunks
                    .get(&cid)
                    .is_some_and(|e| e.meta.repo_rev == repo_rev)
                {
                    df_u += 1;
                }
            }
            if df_u == 0 {
                continue;
            }
            let df = df_u as f32;
            let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();
            for &cid in postings {
                let Some(entry) = self.chunks.get(&cid) else {
                    continue;
                };
                if entry.meta.repo_rev != repo_rev {
                    continue;
                }
                let tf = entry.tokens.get(&tok).map_or(0, |&v| v) as f32;
                let k1 = 1.2f32;
                let b = 0.75f32;
                let dl = entry.doc_len as f32;
                let numer = tf * (k1 + 1.0);
                let denom = tf + k1 * (1.0 - b + b * dl / avg_dl);
                let entry_score = scores.entry(cid).or_insert(0.0);
                *entry_score += idf * numer / denom;
            }
        }
        let mut out: Vec<(u64, f32)> = scores.into_iter().collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.truncate(top_k);
        out
    }

    fn mrl_top(&self, repo_rev: &str, q_256: &[f32], top_k: usize) -> Vec<(u64, f32)> {
        let mut out: Vec<(u64, f32)> = self
            .chunks
            .iter()
            .filter(|(_, c)| c.meta.repo_rev == repo_rev)
            .map(|(&cid, c)| (cid, dot_f32(q_256, &c.vec_256_l2)))
            .collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.truncate(top_k);
        out
    }
}

impl CodeIndexPort for PureCodeIndex {
    fn upsert_chunk(
        &mut self,
        meta: AstChunkMeta,
        text: &str,
        vec_1024: &[f32],
    ) -> Result<(), String> {
        if vec_1024.is_empty() {
            return Err(String::from("embedding vector must be non-empty"));
        }
        let hash_key = (meta.repo_rev.clone(), meta.content_sha256);
        if self.by_hash.contains_key(&hash_key) {
            return Ok(());
        }
        if let Some(old) = self.chunks.remove(&meta.chunk_id) {
            self.total_doc_len = self.total_doc_len.saturating_sub(old.doc_len);
            let old_key = (old.meta.repo_rev, old.meta.content_sha256);
            self.by_hash.remove(&old_key);
            for tok in old.tokens.keys() {
                if let Some(postings) = self.inverted.get_mut(tok) {
                    postings.retain(|&id| id != meta.chunk_id);
                }
            }
        }
        let mut tf_map: BTreeMap<String, u32> = BTreeMap::new();
        let toks = tokenize_code(&format!("{} {text}", meta.symbol_path));
        let doc_len = toks.len();
        for tok in toks {
            let count = tf_map.entry(tok).or_insert(0);
            *count = count.saturating_add(1);
        }
        for tok in tf_map.keys() {
            self.inverted
                .entry(tok.clone())
                .or_default()
                .push(meta.chunk_id);
        }
        let vec_1024_l2 = l2_norm(vec_1024);
        let mrl_len = vec_1024_l2.len().min(MRL_DIM);
        let vec_256_l2 = l2_norm(&vec_1024_l2[..mrl_len]);
        append_wal_record(&mut self.wal_bytes, &meta, text, &vec_1024_l2);
        self.total_doc_len = self.total_doc_len.saturating_add(doc_len);
        self.by_hash.insert(hash_key, meta.chunk_id);
        self.chunks.insert(
            meta.chunk_id,
            StoredChunk {
                meta,
                text: text.to_owned(),
                tokens: tf_map,
                doc_len,
                vec_256_l2,
                vec_1024_l2,
            },
        );
        Ok(())
    }

    fn recall_hybrid(
        &self,
        repo_rev: &str,
        query: &str,
        query_vec_1024: &[f32],
        top_k: usize,
    ) -> Result<Vec<ScoredChunk>, String> {
        if query_vec_1024.is_empty() {
            return Err(String::from("query embedding vector must be non-empty"));
        }
        let q_1024 = l2_norm(query_vec_1024);
        let mrl_len = q_1024.len().min(MRL_DIM);
        let q_256 = l2_norm(&q_1024[..mrl_len]);
        let bm25 = self.bm25_top(repo_rev, query, 80);
        let dense = self.mrl_top(repo_rev, &q_256, 80);
        let mut rrf: BTreeMap<u64, f32> = BTreeMap::new();
        for (rank, (cid, _)) in bm25.into_iter().enumerate() {
            let entry = rrf.entry(cid).or_insert(0.0);
            *entry += 1.0 / (60.0 + rank as f32 + 1.0);
        }
        for (rank, (cid, _)) in dense.into_iter().enumerate() {
            let entry = rrf.entry(cid).or_insert(0.0);
            *entry += 1.0 / (60.0 + rank as f32 + 1.0);
        }
        let mut fused: Vec<(u64, f32)> = rrf.into_iter().collect();
        fused.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        fused.truncate(110);
        let max_rrf = fused.first().map_or(1.0f32, |&(_, r)| r).max(f32::EPSILON);
        let mut rescored = Vec::with_capacity(fused.len());
        for (cid, rrf_score) in fused {
            if let Some(chunk) = self.chunks.get(&cid) {
                let exact = dot_f32(&q_1024, &chunk.vec_1024_l2);
                let norm_rrf = rrf_score / max_rrf;
                let blended = 0.75 * exact + 0.25 * norm_rrf;
                rescored.push(ScoredChunk {
                    meta: chunk.meta.clone(),
                    score: blended,
                    text: chunk.text.clone(),
                });
            }
        }
        rescored.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.meta.chunk_id.cmp(&b.meta.chunk_id))
        });
        rescored.truncate(top_k);
        Ok(rescored)
    }

    fn lookup_rerank_cache(
        &self,
        query_hash: [u8; 32],
        doc_hash: [u8; 32],
        stage: u8,
    ) -> Option<f32> {
        self.rerank_cache
            .get(&(query_hash, doc_hash, stage))
            .copied()
    }

    fn store_rerank_cache(
        &mut self,
        query_hash: [u8; 32],
        doc_hash: [u8; 32],
        stage: u8,
        score: f32,
    ) {
        let key = (query_hash, doc_hash, stage);
        if let std::collections::btree_map::Entry::Occupied(mut e) = self.rerank_cache.entry(key) {
            e.insert(score);
            return;
        }
        if self.rerank_cache.len() >= MAX_RERANK_CACHE_ENTRIES
            && let Some(old) = self.rerank_order.pop_front()
        {
            self.rerank_cache.remove(&old);
        }
        self.rerank_cache.insert(key, score);
        self.rerank_order.push_back(key);
    }
}

fn l2_norm(v: &[f32]) -> Vec<f32> {
    let mut sum_sq = 0.0f64;
    for &x in v {
        sum_sq += f64::from(x) * f64::from(x);
    }
    let norm = sum_sq.sqrt();
    if norm == 0.0 {
        return vec![0.0f32; v.len()];
    }
    v.iter().map(|&x| (f64::from(x) / norm) as f32).collect()
}

fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc += f64::from(x) * f64::from(y);
    }
    acc as f32
}
