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

fn domain_hash(tag: u8, a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[tag]);
    h.update(a);
    h.update(b);
    *h.finalize().as_bytes()
}

/// Splits `data` into 1 KiB chunks and builds a domain-separated BLAKE3 Merkle manifest.
pub fn build_bao_manifest(data: &[u8]) -> BaoManifest {
    let slices: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(BAO_CHUNK_BYTES).collect()
    };
    assert!(
        slices.len() <= u32::MAX as usize,
        "Bao chunk count exceeds u32::MAX"
    );
    let leaves: Vec<[u8; 32]> = (0u32..)
        .zip(&slices)
        .map(|(idx, payload)| domain_hash(0x00, &idx.to_le_bytes(), payload))
        .collect();
    let mut levels = vec![leaves];
    while let Some(prev) = levels.last() {
        if prev.len() <= 1 {
            break;
        }
        let mut next = Vec::with_capacity(prev.len().div_ceil(2));
        for pair in prev.chunks(2) {
            if let [l, r] = pair {
                next.push(domain_hash(0x01, l, r));
            } else if let [sole] = pair {
                next.push(*sole);
            }
        }
        levels.push(next);
    }
    let total_len = data.len() as u64;
    let merkle_root = match levels.last().and_then(|top| top.first()) {
        Some(hash) => *hash,
        None => domain_hash(0x00, &0u32.to_le_bytes(), &[]),
    };
    let proof_levels = &levels[..levels.len().saturating_sub(1)];
    let chunks = (0u32..)
        .zip(slices)
        .map(|(chunk_index, slice)| {
            let mut siblings = Vec::with_capacity(proof_levels.len());
            let mut pos = chunk_index as usize;
            for level in proof_levels {
                if (pos ^ 1) < level.len() {
                    siblings.push((pos & 1 == 1, level[pos ^ 1]));
                }
                pos >>= 1;
            }
            BaoChunkProof {
                chunk_index,
                total_len,
                payload: slice.to_vec(),
                siblings,
            }
        })
        .collect();
    BaoManifest {
        root: domain_hash(0x02, &total_len.to_le_bytes(), &merkle_root),
        total_len,
        chunk_count: levels[0].len() as u32,
        chunks,
    }
}

/// Verifies one received 1 KiB chunk immediately on arrival against `(expected_root, total_len)`.
pub fn verify_bao_chunk(
    expected_root: &[u8; 32],
    total_len: u64,
    chunk: &BaoChunkProof,
) -> Result<(), QuicMeshError> {
    let chunk_size = BAO_CHUNK_BYTES as u64;
    let chunk_count = total_len.max(1).div_ceil(chunk_size);
    let idx = u64::from(chunk.chunk_index);
    let expected_len = if total_len == 0 {
        0
    } else if idx + 1 < chunk_count {
        chunk_size
    } else {
        (total_len - 1) % chunk_size + 1
    };
    if chunk.total_len != total_len
        || chunk_count > u64::from(u32::MAX)
        || idx >= chunk_count
        || chunk.payload.len() as u64 != expected_len
    {
        return Err(QuicMeshError::BaoLengthMismatch);
    }
    let corrupted = QuicMeshError::BaoChunkCorrupted {
        chunk_index: chunk.chunk_index,
    };
    let mut cur = domain_hash(0x00, &chunk.chunk_index.to_le_bytes(), &chunk.payload);
    let mut pos = chunk.chunk_index as usize;
    let mut level_len = chunk_count as usize;
    let mut sib_iter = chunk.siblings.iter();
    while level_len > 1 {
        if (pos ^ 1) < level_len {
            let (sib_is_left, sib) = sib_iter.next().ok_or_else(|| corrupted.clone())?;
            if *sib_is_left != (pos & 1 == 1) {
                return Err(corrupted);
            }
            cur = if *sib_is_left {
                domain_hash(0x01, sib, &cur)
            } else {
                domain_hash(0x01, &cur, sib)
            };
        }
        pos >>= 1;
        level_len = level_len.div_ceil(2);
    }
    if sib_iter.next().is_some() {
        return Err(corrupted);
    }
    let computed = domain_hash(0x02, &total_len.to_le_bytes(), &cur);
    if blake3::Hash::from_bytes(computed) == blake3::Hash::from_bytes(*expected_root) {
        Ok(())
    } else {
        Err(corrupted)
    }
}
