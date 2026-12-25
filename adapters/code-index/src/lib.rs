#![forbid(unsafe_code)]

//! Sovereign pure-Rust code index adapter replacing external C/C++ `usearch` and `tree-sitter`
//! dependencies inside HexCore's TCB.

pub mod chunker;
pub mod store;
mod wal;

pub use chunker::{RustItemChunk, chunk_rust_source, tokenize_code};
pub use store::{FULL_DIM, MAX_RERANK_CACHE_ENTRIES, MRL_DIM, PureCodeIndex};
