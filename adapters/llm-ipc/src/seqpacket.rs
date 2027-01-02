//! `AF_UNIX` `SOCK_SEQPACKET` transport with `SO_PEERCRED` auth and `SCM_RIGHTS`.

use crate::{
    IpcError as E,
    frame_codec::{FrameHeader, FrameKind},
};
use std::path::Path;
#[cfg(target_os = "linux")]
use {crate::sealed_blob::SealedBlob, std::os::fd::OwnedFd};

/// Kernel-attested peer credentials retrieved from `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Effective UID of the peer process.
    pub uid: u32,
    /// Effective GID of the peer process.
    pub gid: u32,
    /// PID of the peer process when visible in this PID namespace (`None` if `<= 0`).
    pub pid: Option<u32>,
}

/// Payload delivered by `SeqpacketChannel::recv_frame`.
#[derive(Debug)]
pub enum ReceivedPayload {
    /// Inline packet payload bounded by `MAX_INLINE_PAYLOAD_BYTES`.
    Inline(Vec<u8>),
    /// Verified sealed `memfd` file descriptor delivered via `SCM_RIGHTS`.
    #[cfg(target_os = "linux")]
    Sealed { fd: OwnedFd, len: usize },
}

/// Decoded `HXIP` frame and validated payload.
#[derive(Debug)]
pub struct ReceivedFrame {
    /// Validated 16-byte frame header.
    pub header: FrameHeader,
    /// Inline payload bytes or verified sealed `memfd`.
    pub payload: ReceivedPayload,
}

/// Validate that a Unix domain socket path is absolute, fits `sun_path`, avoids NUL/symlinks
/// into `/tmp`, `/dev/shm`, `/run/shm`, `/var/run/shm`, and `/proc`, and names a file.
pub fn validate_socket_path(_path: &Path) -> Result<(), E> {
    Err(E::Unimplemented("validate_socket_path"))
}

/// Connected Linux `AF_UNIX` `SOCK_SEQPACKET` channel.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct SeqpacketChannel(OwnedFd);

#[cfg(target_os = "linux")]
impl SeqpacketChannel {
    /// Create a connected `AF_UNIX` `SOCK_SEQPACKET | SOCK_CLOEXEC` socket pair.
    pub fn pair() -> Result<(Self, Self), E> {
        Err(E::Unimplemented("SeqpacketChannel::pair"))
    }
    /// Wrap an existing connected `SOCK_SEQPACKET` file descriptor.
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self(fd)
    }
    /// Borrow the underlying socket file descriptor.
    pub fn as_fd(&self) -> &OwnedFd {
        &self.0
    }
    /// Query kernel-attested peer credentials via `SO_PEERCRED` (safe across `pid == 0`).
    pub fn peer_identity(&self) -> Result<PeerIdentity, E> {
        Err(E::Unimplemented("SeqpacketChannel::peer_identity"))
    }
    /// Enforce peer UID and constant-time capability token matching.
    pub fn authorize_peer(
        &self,
        _expected: u32,
        _tok: &[u8],
        _got: &[u8],
    ) -> Result<PeerIdentity, E> {
        Err(E::Unimplemented("SeqpacketChannel::authorize_peer"))
    }
    /// Send an atomic inline `HXIP` frame (`payload.len() <= MAX_INLINE_PAYLOAD_BYTES`).
    pub fn send_inline(&self, _kind: FrameKind, _epoch: u32, _payload: &[u8]) -> Result<(), E> {
        Err(E::Unimplemented("SeqpacketChannel::send_inline"))
    }
    /// Send a zero-copy sealed `memfd` descriptor with a 16-byte `HXIP` header.
    pub fn send_sealed(&self, _kind: FrameKind, _epoch: u32, _blob: &SealedBlob) -> Result<(), E> {
        Err(E::Unimplemented("SeqpacketChannel::send_sealed"))
    }
    /// Send `payload` inline up to `SEALED_BLOB_THRESHOLD_BYTES` or via sealed `memfd`.
    pub fn send_auto(&self, _kind: FrameKind, _epoch: u32, _payload: &[u8]) -> Result<bool, E> {
        Err(E::Unimplemented("SeqpacketChannel::send_auto"))
    }
    /// Receive a single atomic `HXIP` frame using exact peek-sized allocation.
    pub fn recv_frame(&self) -> Result<ReceivedFrame, E> {
        Err(E::Unimplemented("SeqpacketChannel::recv_frame"))
    }
}
