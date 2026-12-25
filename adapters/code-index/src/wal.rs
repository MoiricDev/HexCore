//! Append-only binary WAL codec for [`PureCodeIndex`](crate::store::PureCodeIndex).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use hexcore_ports::composite::AstChunkMeta;

/// Encodes one content-addressed chunk record into `wal_bytes` (`O(|text| + |vec|)`).
pub(crate) fn append_wal_record(
    wal_bytes: &mut Vec<u8>,
    meta: &AstChunkMeta,
    text: &str,
    vec_1024: &[f32],
) {
    wal_bytes.extend_from_slice(b"CID1");
    wal_bytes.extend_from_slice(&meta.chunk_id.to_le_bytes());
    write_str(wal_bytes, &meta.repo_rev);
    write_str(wal_bytes, &meta.file_path);
    write_str(wal_bytes, &meta.symbol_path);
    wal_bytes.extend_from_slice(&meta.byte_start.to_le_bytes());
    wal_bytes.extend_from_slice(&meta.byte_end.to_le_bytes());
    wal_bytes.extend_from_slice(&meta.content_sha256);
    wal_bytes.extend_from_slice(&meta.token_count.to_le_bytes());
    write_str(wal_bytes, text);
    wal_bytes.extend_from_slice(&(vec_1024.len() as u32).to_le_bytes());
    for &v in vec_1024 {
        wal_bytes.extend_from_slice(&v.to_bits().to_le_bytes());
    }
}

/// Flushes the encoded WAL buffer atomically to `path` (`O(B_wal)`).
pub(crate) fn persist_wal_bytes(wal_bytes: &[u8], path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create WAL dir: {e}"))?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open WAL {}: {e}", path.display()))?;
    f.write_all(wal_bytes)
        .map_err(|e| format!("write WAL: {e}"))?;
    f.sync_all().map_err(|e| format!("sync WAL: {e}"))
}

/// Decodes all WAL records from `path` into `(meta, text, vec_1024)` tuples (`O(B_wal)`).
pub(crate) fn read_wal_records(
    path: &Path,
) -> Result<Vec<(AstChunkMeta, String, Vec<f32>)>, String> {
    let bytes = fs::read(path).map_err(|e| format!("read WAL {}: {e}", path.display()))?;
    let mut out = Vec::new();
    let mut cur = 0usize;
    while cur + 4 <= bytes.len() {
        if &bytes[cur..cur + 4] != b"CID1" {
            return Err(String::from("corrupt code-index WAL magic"));
        }
        cur += 4;
        let chunk_id = read_u64(&bytes, &mut cur)?;
        let repo_rev = read_str(&bytes, &mut cur)?;
        let file_path = read_str(&bytes, &mut cur)?;
        let symbol_path = read_str(&bytes, &mut cur)?;
        let byte_start = read_u32(&bytes, &mut cur)?;
        let byte_end = read_u32(&bytes, &mut cur)?;
        if cur + 32 > bytes.len() {
            return Err(String::from("truncated WAL hash"));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[cur..cur + 32]);
        cur += 32;
        let token_count = read_u32(&bytes, &mut cur)?;
        let text = read_str(&bytes, &mut cur)?;
        let vec_len = read_u32(&bytes, &mut cur)? as usize;
        let mut vec_1024 = Vec::with_capacity(vec_len);
        for _ in 0..vec_len {
            let bits = read_u32(&bytes, &mut cur)?;
            vec_1024.push(f32::from_bits(bits));
        }
        out.push((
            AstChunkMeta {
                chunk_id,
                repo_rev,
                file_path,
                symbol_path,
                byte_start,
                byte_end,
                content_sha256: hash,
                token_count,
            },
            text,
            vec_1024,
        ));
    }
    Ok(out)
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn read_u32(bytes: &[u8], cur: &mut usize) -> Result<u32, String> {
    if *cur + 4 > bytes.len() {
        return Err(String::from("truncated WAL u32"));
    }
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&bytes[*cur..*cur + 4]);
    *cur += 4;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(bytes: &[u8], cur: &mut usize) -> Result<u64, String> {
    if *cur + 8 > bytes.len() {
        return Err(String::from("truncated WAL u64"));
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&bytes[*cur..*cur + 8]);
    *cur += 8;
    Ok(u64::from_le_bytes(arr))
}

fn read_str(bytes: &[u8], cur: &mut usize) -> Result<String, String> {
    let len = read_u32(bytes, cur)? as usize;
    if *cur + len > bytes.len() {
        return Err(String::from("truncated WAL string"));
    }
    let s = String::from_utf8(bytes[*cur..*cur + len].to_vec())
        .map_err(|e| format!("invalid UTF-8 in WAL: {e}"))?;
    *cur += len;
    Ok(s)
}
