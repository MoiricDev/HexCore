//! Host-local `AF_UNIX` `SOCK_SEQPACKET` IPC adapter with `SO_PEERCRED` peer
//! attestation and sealed `memfd` (`SCM_RIGHTS`) zero-copy prompt passing.
//!
//! # Time and Space Complexity
//! - Header encode/decode: `O(1)` time, `O(1)` stack space (`[u8; 16]`).
//! - Inline send/recv: `O(L)` time and exact peek-sized heap allocation for `L <= 256 KiB`.
//! - Sealed `memfd` create/receive: `O(L)` write or `8 KiB`-buffered streaming digest,
//!   `O(1)` kernel FD transfer (`SCM_RIGHTS`), and `O(1)` seal check (`fcntl_get_seals`).
//! - `Zone1BlobCache::get_or_create`: `O(L + log K)` (`FNV-1a` + `SHA-256` + `BTreeMap`
//!   over `K <= max_entries`), reusing the exact immutable FD on hit.
//!
//! # Driving Complexity Lower
//! Lower bound is `Omega(L)` for initially materializing and hashing an unseen blob.
//! The next lowering writes canonical prompt bytes directly into a pre-allocated
//! `memfd` mapping before sealing, avoiding the initial `write_all` copy, paired
//! with `io_uring` registered fixed buffers on Linux.

#![forbid(unsafe_code)]

pub mod frame_codec;
pub mod sealed_blob;
pub mod seqpacket;

use core::fmt;

pub use frame_codec::*;
pub use sealed_blob::*;
pub use seqpacket::*;

/// Explicit error type for host-local `SOCK_SEQPACKET` and sealed `memfd` IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    /// Skeleton placeholder returned prior to Stage 4 implementation.
    Unimplemented(&'static str),
    /// Frame magic did not equal `b"HXIP"`.
    InvalidMagic,
    /// Frame version byte is unsupported.
    UnsupportedVersion(u8),
    /// Frame kind discriminant is unknown.
    InvalidFrameKind(u8),
    /// Reserved header byte was non-zero.
    NonZeroReserved(u8),
    /// Unknown flag bit set in header flags byte.
    InvalidFlags(u8),
    /// Payload exceeded the configured frame or sealed-blob ceiling.
    PayloadTooLarge { len: usize, max: usize },
    /// Kernel reported `MSG_TRUNC`, indicating a truncated packet.
    FrameTruncated,
    /// Peer closed the socket cleanly (`EOF`) or lacks valid peer credentials.
    PeerClosed,
    /// Non-blocking socket operation would block (`EAGAIN` / `EWOULDBLOCK`).
    WouldBlock,
    /// Cache capacity must be greater than zero.
    InvalidCapacity,
    /// Unix domain socket path failed runtime-directory hygiene validation.
    InvalidSocketPath(&'static str),
    /// Peer UID reported by `SO_PEERCRED` did not match expected UID.
    PeerUidMismatch { expected: u32, actual: u32 },
    /// Worktree capability token did not match or was empty.
    PeerTokenMismatch,
    /// Received `SCM_RIGHTS` file descriptor lacked required immutability seals.
    UnsealedFd,
    /// Frame header set `FLAG_HAS_SEALED_FD` but no file descriptor arrived.
    SealedFdMissing,
    /// Frame header cleared `FLAG_HAS_SEALED_FD` or carried more than one FD.
    UnexpectedSealedFd,
    /// Sealed `memfd` length did not equal `header.payload_len`.
    SealedFdLengthMismatch { expected: u64, actual: u64 },
    /// Underlying OS syscall error.
    Io(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for IpcError {}

pub(crate) fn check(ok: bool, err: IpcError) -> Result<(), IpcError> {
    if ok { Ok(()) } else { Err(err) }
}

#[cfg(target_os = "linux")]
pub(crate) fn io_err(err: impl fmt::Display) -> IpcError {
    IpcError::Io(err.to_string())
}
