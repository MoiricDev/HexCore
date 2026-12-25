//! Immutable Zone-2 head context pack anchor and append-only delta log.
//!
//! Files selected at Turn 1 are sorted lexicographically by `file_path` and deduplicated
//! by `content_sha256` inside [`ContextPackAnchor`] so rerank score shifts on Turn 2+ never
//! re-order leading bytes or invalidate provider KV prefix caches. Newly discovered files
//! are appended strictly to [`ContextDelta`].

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::zones::fnv1a_64;

/// Single source file anchored into Zone 2 with its content digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchoredFile {
    pub file_path: String,
    pub content_sha256: [u8; 32],
    pub content_utf8: String,
}

/// Immutable Turn-1 file pack pinned at the head of Zone 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextPackAnchor {
    files: Vec<AnchoredFile>,
    encoded_bytes: Vec<u8>,
    digest_fnv1a: u64,
}

impl ContextPackAnchor {
    /// Constructs a canonical anchor sorted strictly by `file_path` and deduplicated by
    /// `content_sha256` (keeping the lexicographically first path on duplicate content).
    /// Complexity: Time O(F log F + B), Aux Space O(B).
    #[must_use]
    pub fn from_files(mut files: Vec<AnchoredFile>) -> Self {
        files.sort_by(|a, b| a.file_path.cmp(&b.file_path));
        let mut seen_hashes = BTreeSet::new();
        let mut seen_paths = BTreeSet::new();
        let mut deduped = Vec::with_capacity(files.len());
        for f in files {
            if seen_hashes.contains(&f.content_sha256) || seen_paths.contains(&f.file_path) {
                continue;
            }
            seen_hashes.insert(f.content_sha256);
            seen_paths.insert(f.file_path.clone());
            deduped.push(f);
        }
        let encoded_bytes = encode_file_list(b"CPK1", &deduped);
        let digest_fnv1a = fnv1a_64(&encoded_bytes);
        Self {
            files: deduped,
            encoded_bytes,
            digest_fnv1a,
        }
    }

    /// Borrows the canonical anchored files (`O(1)`).
    #[must_use]
    pub fn files(&self) -> &[AnchoredFile] {
        &self.files
    }

    /// Returns the deterministic Zone-2 head byte representation (`O(1)`).
    #[must_use]
    pub fn encoded_bytes(&self) -> &[u8] {
        &self.encoded_bytes
    }

    /// Returns the FNV-1a 64-bit digest over [`Self::encoded_bytes`] (`O(1)`).
    #[must_use]
    pub const fn digest_fnv1a(&self) -> u64 {
        self.digest_fnv1a
    }

    /// Returns `true` when `content_sha256` or `file_path` is already pinned in this anchor (`O(F)`).
    #[must_use]
    pub fn contains_file(&self, file_path: &str, content_sha256: &[u8; 32]) -> bool {
        self.files
            .iter()
            .any(|f| f.file_path == file_path || &f.content_sha256 == content_sha256)
    }

    /// Byte length that must remain locked in `sealed_zone2_bytes_len` across reasoning folds (`O(1)`).
    #[must_use]
    pub fn sealed_prefix_floor(&self) -> usize {
        self.encoded_bytes.len()
    }
}

/// Append-only trailing Zone-2 delta log storing newly retrieved files after Turn 1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextDelta {
    appended: Vec<AnchoredFile>,
}

impl ContextDelta {
    /// Appends `file` only if absent from both `anchor` and previously appended entries (`O(F + D)`).
    /// Returns `true` when appended, `false` when deduplicated.
    pub fn append_if_new(&mut self, anchor: &ContextPackAnchor, file: AnchoredFile) -> bool {
        if anchor.contains_file(&file.file_path, &file.content_sha256) {
            return false;
        }
        let already = self
            .appended
            .iter()
            .any(|f| f.file_path == file.file_path || f.content_sha256 == file.content_sha256);
        if already {
            return false;
        }
        self.appended.push(file);
        true
    }

    /// Borrows all appended files in insertion order (`O(1)`).
    #[must_use]
    pub fn files(&self) -> &[AnchoredFile] {
        &self.appended
    }

    /// Encodes the trailing delta bytes strictly preserving prior entry order (`O(B)`).
    #[must_use]
    pub fn encode_bytes(&self) -> Vec<u8> {
        encode_file_list(b"CDL1", &self.appended)
    }
}

fn encode_file_list(tag: &[u8; 4], files: &[AnchoredFile]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(tag);
    out.extend_from_slice(&(files.len() as u64).to_le_bytes());
    for f in files {
        out.extend_from_slice(&(f.file_path.len() as u64).to_le_bytes());
        out.extend_from_slice(f.file_path.as_bytes());
        out.extend_from_slice(&f.content_sha256);
        out.extend_from_slice(&(f.content_utf8.len() as u64).to_le_bytes());
        out.extend_from_slice(f.content_utf8.as_bytes());
    }
    out
}
