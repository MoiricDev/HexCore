//! `AF_UNIX` `SOCK_SEQPACKET` transport with `SO_PEERCRED` auth and `SCM_RIGHTS`.

use crate::{IpcError as E, check, frame_codec::FrameHeader};
use std::path::{Component, Path};
#[cfg(target_os = "linux")]
use {
    crate::{frame_codec::*, io_err, sealed_blob::*},
    nix::sys::socket::{getsockopt as nix_getsockopt, sockopt::PeerCredentials},
    rustix::io::Errno,
    rustix::net::{self, AddressFamily as Af, SocketFlags as Sf, SocketType as St, sockopt, *},
    std::{io::IoSlice, io::IoSliceMut, mem::MaybeUninit, os::fd::AsFd, os::fd::OwnedFd},
};

const DENY_PREFIXES: [&str; 5] = ["/tmp", "/dev/shm", "/run/shm", "/var/run/shm", "/proc"];
const MAX_SUN_PATH_BYTES: usize = 107;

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

fn path_allowed(path: &Path) -> bool {
    !DENY_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// Validate that a Unix domain socket path is absolute, fits `sun_path`, avoids NUL/symlinks
/// into `/tmp`, `/dev/shm`, `/run/shm`, `/var/run/shm`, and `/proc`, and names a file.
pub fn validate_socket_path(path: &Path) -> Result<(), E> {
    let raw = path.as_os_str().as_encoded_bytes();
    check(!raw.is_empty(), E::InvalidSocketPath("empty"))?;
    check(
        raw.len() <= MAX_SUN_PATH_BYTES,
        E::InvalidSocketPath("too long"),
    )?;
    check(
        !raw.contains(&0) && !raw.ends_with(b"/") && !raw.ends_with(b"/."),
        E::InvalidSocketPath("bad byte"),
    )?;
    check(path.is_absolute(), E::InvalidSocketPath("relative"))?;
    let clean = !path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir));
    check(clean, E::InvalidSocketPath("traversal"))?;
    check(
        path.file_name().is_some(),
        E::InvalidSocketPath("no filename"),
    )?;
    check(
        path_allowed(path),
        E::InvalidSocketPath("tmp/shm/proc prefix"),
    )?;
    if let Some(anc) = path
        .ancestors()
        .find(|a| !a.as_os_str().is_empty() && std::fs::symlink_metadata(a).is_ok())
    {
        if let Ok(canon) = std::fs::canonicalize(anc) {
            check(
                path_allowed(&canon),
                E::InvalidSocketPath("symlink into tmp/shm/proc"),
            )?;
        } else if let Ok(target) = std::fs::read_link(anc) {
            let resolved = if target.is_absolute() {
                target
            } else if let Some(parent) = anc.parent() {
                parent.join(target)
            } else {
                target
            };
            check(
                path_allowed(&resolved),
                E::InvalidSocketPath("symlink into tmp/shm/proc"),
            )?;
            if let Some(canon) = resolved
                .ancestors()
                .filter(|a| !a.as_os_str().is_empty())
                .find_map(|a| std::fs::canonicalize(a).ok())
            {
                check(
                    path_allowed(&canon),
                    E::InvalidSocketPath("symlink into tmp/shm/proc"),
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn map_errno(e: Errno) -> E {
    if e == Errno::AGAIN || e == Errno::WOULDBLOCK {
        E::WouldBlock
    } else {
        io_err(e)
    }
}

#[cfg(target_os = "linux")]
fn tune_buffers(fd: &OwnedFd) -> Result<(), E> {
    let sz = HEADER_LEN + MAX_INLINE_PAYLOAD_BYTES + 4096;
    sockopt::set_socket_send_buffer_size(fd, sz).map_err(io_err)?;
    sockopt::set_socket_recv_buffer_size(fd, sz).map_err(io_err)
}

#[cfg(target_os = "linux")]
fn retry_recv(
    fd: &OwnedFd,
    buf: &mut [u8],
    flags: RecvFlags,
) -> Result<(RecvMsg, Vec<OwnedFd>), E> {
    loop {
        let mut cbuf = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut ctl = RecvAncillaryBuffer::new(&mut cbuf);
        let mut iov = [IoSliceMut::new(buf)];
        match net::recvmsg(fd, &mut iov, &mut ctl, flags) {
            Ok(msg) => {
                let mut fds = Vec::new();
                for m in ctl.drain() {
                    if let RecvAncillaryMessage::ScmRights(it) = m {
                        fds.extend(it);
                    }
                }
                return Ok((msg, fds));
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(map_errno(e)),
        }
    }
}

/// Connected Linux `AF_UNIX` `SOCK_SEQPACKET` channel.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct SeqpacketChannel(OwnedFd);

#[cfg(target_os = "linux")]
impl SeqpacketChannel {
    /// Create a connected `AF_UNIX` `SOCK_SEQPACKET | SOCK_CLOEXEC` socket pair.
    pub fn pair() -> Result<(Self, Self), E> {
        let (a, b) = net::socketpair(Af::UNIX, St::SEQPACKET, Sf::CLOEXEC, None).map_err(io_err)?;
        tune_buffers(&a)?;
        tune_buffers(&b)?;
        Ok((Self(a), Self(b)))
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
        let c = nix_getsockopt(&self.0, PeerCredentials).map_err(io_err)?;
        check(c.uid() != u32::MAX, E::PeerClosed)?;
        let pid = (c.pid() > 0).then(|| c.pid() as u32);
        Ok(PeerIdentity {
            uid: c.uid(),
            gid: c.gid(),
            pid,
        })
    }

    /// Enforce peer UID and constant-time capability token matching.
    pub fn authorize_peer(&self, expected: u32, tok: &[u8], got: &[u8]) -> Result<PeerIdentity, E> {
        let id = self.peer_identity()?;
        let actual = id.uid;
        check(actual == expected, E::PeerUidMismatch { expected, actual })?;
        let mut diff = tok.len() ^ got.len();
        for (i, &tb) in tok.iter().enumerate() {
            let gb = match got.get(i) {
                Some(&b) => b,
                None => 0,
            };
            diff |= usize::from(tb ^ gb);
        }
        let ok = !tok.is_empty() && core::hint::black_box(diff) == 0;
        check(ok, E::PeerTokenMismatch)?;
        Ok(id)
    }

    fn send_raw(&self, k: FrameKind, ep: u32, b: &[u8], fd: Option<&SealedBlob>) -> Result<(), E> {
        let (flags, len) = fd.map_or((0, b.len()), |blob| (FLAG_HAS_SEALED_FD, blob.len()));
        let hdr = encode_parts(k, flags, len, ep)?;
        if HEADER_LEN + b.len() > 65_536 {
            tune_buffers(&self.0)?;
        }
        let sent = loop {
            let mut cbuf = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut ctl = SendAncillaryBuffer::new(&mut cbuf);
            let fds = fd.map(|blob| [blob.fd().as_fd()]);
            if let Some(ref fds) = fds {
                check(
                    ctl.push(SendAncillaryMessage::ScmRights(fds)),
                    E::Io("cmsg".into()),
                )?;
            }
            let iov = [IoSlice::new(&hdr), IoSlice::new(b)];
            match net::sendmsg(&self.0, &iov, &mut ctl, SendFlags::NOSIGNAL) {
                Ok(n) => break n,
                Err(Errno::INTR) => continue,
                Err(e) => return Err(map_errno(e)),
            }
        };
        check(sent == HEADER_LEN + b.len(), E::FrameTruncated)
    }

    /// Send an atomic inline `HXIP` frame (`payload.len() <= MAX_INLINE_PAYLOAD_BYTES`).
    pub fn send_inline(&self, kind: FrameKind, epoch: u32, payload: &[u8]) -> Result<(), E> {
        self.send_raw(kind, epoch, payload, None)
    }

    /// Send a zero-copy sealed `memfd` descriptor with a 16-byte `HXIP` header.
    pub fn send_sealed(&self, kind: FrameKind, epoch: u32, blob: &SealedBlob) -> Result<(), E> {
        self.send_raw(kind, epoch, &[], Some(blob))
    }

    /// Send `payload` inline up to `SEALED_BLOB_THRESHOLD_BYTES` or via sealed `memfd`.
    pub fn send_auto(&self, kind: FrameKind, epoch: u32, payload: &[u8]) -> Result<bool, E> {
        if payload.len() > SEALED_BLOB_THRESHOLD_BYTES {
            self.send_sealed(kind, epoch, &SealedBlob::create(payload)?)?;
            return Ok(true);
        }
        self.send_inline(kind, epoch, payload)?;
        Ok(false)
    }

    /// Receive a single atomic `HXIP` frame using exact peek-sized allocation.
    pub fn recv_frame(&self) -> Result<ReceivedFrame, E> {
        let (peek, _) = retry_recv(
            &self.0,
            &mut [],
            RecvFlags::PEEK | RecvFlags::TRUNC | RecvFlags::CMSG_CLOEXEC,
        )?;
        check(
            peek.bytes > 0 || peek.flags.contains(ReturnFlags::TRUNC),
            E::PeerClosed,
        )?;
        let cap = peek.bytes.min(HEADER_LEN + MAX_INLINE_PAYLOAD_BYTES);
        let mut buf = vec![0u8; cap];
        let (msg, fds) = retry_recv(
            &self.0,
            &mut buf,
            RecvFlags::TRUNC | RecvFlags::CMSG_CLOEXEC,
        )?;
        check(
            msg.bytes > 0 || msg.flags.contains(ReturnFlags::TRUNC),
            E::PeerClosed,
        )?;
        check(
            !msg.flags.contains(ReturnFlags::TRUNC) && msg.bytes >= HEADER_LEN,
            E::FrameTruncated,
        )?;
        check(
            !msg.flags.contains(ReturnFlags::CTRUNC),
            E::UnexpectedSealedFd,
        )?;
        let header = decode_header(buf[..HEADER_LEN].try_into().map_err(io_err)?)?;
        let payload = if header.flags & FLAG_HAS_SEALED_FD != 0 {
            let mut it = fds.into_iter();
            let fd = it.next().ok_or(E::SealedFdMissing)?;
            check(it.next().is_none(), E::UnexpectedSealedFd)?;
            check(msg.bytes == HEADER_LEN, E::FrameTruncated)?;
            let actual = verify_sealed_fd(&fd, MAX_SEALED_BLOB_BYTES)?;
            let expected = u64::from(header.payload_len);
            check(
                actual == expected,
                E::SealedFdLengthMismatch { expected, actual },
            )?;
            ReceivedPayload::Sealed {
                fd,
                len: usize::try_from(actual).map_err(io_err)?,
            }
        } else {
            check(fds.is_empty(), E::UnexpectedSealedFd)?;
            check(
                msg.bytes - HEADER_LEN == header.payload_len as usize,
                E::FrameTruncated,
            )?;
            buf.truncate(msg.bytes);
            buf.drain(..HEADER_LEN);
            ReceivedPayload::Inline(buf)
        };
        Ok(ReceivedFrame { header, payload })
    }
}
