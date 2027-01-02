//! Fixed 16-byte `HXIP` binary frame header codec.
//!
//! Wire layout (little-endian, 16 bytes exact):
//! - `[0..4]`: magic `b"HXIP"`
//! - `[4]`: version (`1`)
//! - `[5]`: [`FrameKind`] discriminant
//! - `[6]`: flags (`FLAG_HAS_SEALED_FD = 1 << 0`)
//! - `[7]`: reserved (must be `0`)
//! - `[8..12]`: `payload_len: u32`
//! - `[12..16]`: `epoch_id: u32`

use crate::{IpcError as E, check};

/// Protocol magic bytes for host-local HexCore IPC frames.
pub const FRAME_MAGIC: [u8; 4] = *b"HXIP";
/// Current wire format version.
pub const FRAME_VERSION: u8 = 1;
/// Exact fixed byte length of an `HXIP` frame header.
pub const HEADER_LEN: usize = 16;
/// Threshold above which payloads automatically switch to sealed `memfd` (`SCM_RIGHTS`).
pub const SEALED_BLOB_THRESHOLD_BYTES: usize = 16 * 1024;
/// Hard bound on inline `SOCK_SEQPACKET` payload bytes per frame (256 KiB).
pub const MAX_INLINE_PAYLOAD_BYTES: usize = 256 * 1024;
/// Hard bound on sealed `memfd` blob size (16 MiB).
pub const MAX_SEALED_BLOB_BYTES: usize = 16 * 1024 * 1024;
/// Header flag indicating zero inline bytes and one sealed `SCM_RIGHTS` FD.
pub const FLAG_HAS_SEALED_FD: u8 = 1 << 0;

/// Discriminant for host-local `HXIP` frames.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// Worker-to-supervisor model request envelope.
    Request = 1,
    /// Supervisor-to-worker reasoning token delta.
    ReasoningDelta = 2,
    /// Supervisor-to-worker visible text delta.
    VisibleTextDelta = 3,
    /// Supervisor-to-worker structured tool-call fragment.
    ToolCallFragment = 4,
    /// Supervisor-to-worker usage/cost receipt.
    UsageReceipt = 5,
    /// Bidirectional control or cancellation frame.
    Control = 6,
}

/// Decoded 16-byte `HXIP` frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Frame payload kind.
    pub kind: FrameKind,
    /// Bitflags (`0` or `FLAG_HAS_SEALED_FD`).
    pub flags: u8,
    /// Inline payload length, or sealed `memfd` byte length when `FLAG_HAS_SEALED_FD` is set.
    pub payload_len: u32,
    /// Cache epoch identifier binding repeated turns to shared Zone-1 prefixes.
    pub epoch_id: u32,
}

fn check_len(flags: u8, len: usize) -> Result<(), E> {
    check(flags & !FLAG_HAS_SEALED_FD == 0, E::InvalidFlags(flags))?;
    let max = [MAX_INLINE_PAYLOAD_BYTES, MAX_SEALED_BLOB_BYTES][usize::from(flags != 0)];
    check(len <= max, E::PayloadTooLarge { len, max })
}

pub(crate) fn encode_parts(k: FrameKind, fl: u8, len: usize, ep: u32) -> Result<[u8; 16], E> {
    check_len(fl, len)?;
    let mut out = [0u8; HEADER_LEN];
    out[0..4].copy_from_slice(&FRAME_MAGIC);
    out[4..8].copy_from_slice(&[FRAME_VERSION, k as u8, fl, 0]);
    out[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    out[12..16].copy_from_slice(&ep.to_le_bytes());
    Ok(out)
}

/// Encode a validated [`FrameHeader`] into a stack-allocated 16-byte array.
pub fn encode_header(h: &FrameHeader) -> Result<[u8; HEADER_LEN], E> {
    encode_parts(h.kind, h.flags, h.payload_len as usize, h.epoch_id)
}

/// Decode and strictly validate a 16-byte `HXIP` frame header.
pub fn decode_header(b: &[u8; HEADER_LEN]) -> Result<FrameHeader, E> {
    check(b[0..4] == FRAME_MAGIC, E::InvalidMagic)?;
    check(b[4] == FRAME_VERSION, E::UnsupportedVersion(b[4]))?;
    let kind = match b[5] {
        1 => FrameKind::Request,
        2 => FrameKind::ReasoningDelta,
        3 => FrameKind::VisibleTextDelta,
        4 => FrameKind::ToolCallFragment,
        5 => FrameKind::UsageReceipt,
        6 => FrameKind::Control,
        k => return Err(E::InvalidFrameKind(k)),
    };
    let flags = b[6];
    check(flags & !FLAG_HAS_SEALED_FD == 0, E::InvalidFlags(flags))?;
    check(b[7] == 0, E::NonZeroReserved(b[7]))?;
    let payload_len = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    let epoch_id = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
    check_len(flags, payload_len as usize)?;
    Ok(FrameHeader {
        kind,
        flags,
        payload_len,
        epoch_id,
    })
}
