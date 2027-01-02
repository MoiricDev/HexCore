//! Incremental 1 KiB Bao/BLAKE3 domain-separated Merkle CAS streamer and verifier.

use crate::QuicMeshError;

/// Fixed chunk size in bytes for Bao-verified CAS streaming.
pub const BAO_CHUNK_BYTES: usize = 1024;

/// Single 1 KiB CAS chunk accompanied by its `O(log(B/1024))` Merkle sibling path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaoChunkProof {
    /// Zero-based chunk index within the CAS blob.
    pub chunk_index: u32,
    /// Declared total byte length of the full CAS blob.
    pub total_len: u64,
    /// Raw chunk payload (`<= 1024` bytes).
    pub payload: Vec<u8>,
    /// Sibling hashes from leaf upward: `(sibling_is_left, hash)`.
    pub siblings: Vec<(bool, [u8; 32])>,
}

/// Domain-separated root commitment and per-chunk proofs for a CAS blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaoManifest {
    /// Length-bound BLAKE3 root commitment (`H(0x02 || total_len_le || merkle_root)`).
    pub root: [u8; 32],
    /// Exact total blob byte length.
    pub total_len: u64,
    /// Total number of 1 KiB chunks (`>= 1`, empty blob has 1 empty chunk).
    pub chunk_count: u32,
    /// Self-verifying chunk proofs indexed `0..chunk_count`.
    pub chunks: Vec<BaoChunkProof>,
}

/// Splits `data` into 1 KiB chunks and builds a domain-separated BLAKE3 Merkle manifest.
pub fn build_bao_manifest(_data: &[u8]) -> BaoManifest {
    BaoManifest {
        root: [0u8; 32],
        total_len: 0,
        chunk_count: 0,
        chunks: Vec::new(),
    }
}

/// Verifies one received 1 KiB chunk immediately on arrival against `(expected_root, total_len)`.
pub fn verify_bao_chunk(
    _expected_root: &[u8; 32],
    _total_len: u64,
    _chunk: &BaoChunkProof,
) -> Result<(), QuicMeshError> {
    Err(QuicMeshError::Unimplemented("verify_bao_chunk"))
}
