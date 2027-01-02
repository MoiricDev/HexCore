//! Fixed 16-byte `HXIP` binary frame header codec.

use crate::IpcError as E;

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

/// Encode a validated [`FrameHeader`] into a stack-allocated 16-byte array.
pub fn encode_header(_h: &FrameHeader) -> Result<[u8; HEADER_LEN], E> {
    Err(E::Unimplemented("encode_header"))
}

/// Decode and strictly validate a 16-byte `HXIP` frame header.
pub fn decode_header(_b: &[u8; HEADER_LEN]) -> Result<FrameHeader, E> {
    Err(E::Unimplemented("decode_header"))
}
