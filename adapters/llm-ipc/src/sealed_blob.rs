//! Sealed `memfd` creation, kernel seal verification, and Zone-1 epoch FD cache.

#[cfg(target_os = "linux")]
use {
    crate::{IpcError as E, check, frame_codec::MAX_SEALED_BLOB_BYTES, io_err},
    hexcore_protocol::sha256,
    rustix::fs::{self, MemfdFlags, SealFlags},
    rustix::io::Errno,
    std::io::{Seek, SeekFrom, Write},
    std::{collections::*, fs::File, os::fd::OwnedFd, os::unix::fs::FileExt},
};

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// Key identifying an immutable Zone-1 prompt prefix blob within a cache epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EpochBlobKey {
    /// Caller-assigned Zone-1 breakpoint identifier.
    pub breakpoint_id: u64,
    /// Exact byte length of the prompt blob.
    pub len: usize,
    /// 64-bit FNV-1a content fingerprint.
    pub fnv1a64: u64,
}

/// Return whether the current compilation target supports Linux sealed `memfd`.
pub const fn is_sealed_fd_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Compute a deterministic 64-bit FNV-1a digest over `bytes`.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(FNV_OFFSET, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(FNV_PRIME)
    })
}

#[cfg(target_os = "linux")]
fn check_fd_len(fd: &OwnedFd, expected: u64) -> Result<usize, E> {
    let actual = verify_sealed_fd(fd, MAX_SEALED_BLOB_BYTES)?;
    check(
        actual == expected,
        E::SealedFdLengthMismatch { expected, actual },
    )?;
    usize::try_from(actual).map_err(io_err)
}

#[cfg(target_os = "linux")]
fn stream_fnv1a64(fd: &OwnedFd, len: usize) -> Result<u64, E> {
    let f = File::from(fd.try_clone().map_err(io_err)?);
    let (mut buf, mut off, mut hash) = ([0u8; 8192], 0usize, FNV_OFFSET);
    while off < len {
        let take = (len - off).min(buf.len());
        let n = f
            .read_at(&mut buf[..take], u64::try_from(off).map_err(io_err)?)
            .map_err(io_err)?;
        check(n > 0, E::FrameTruncated)?;
        hash = buf[..n]
            .iter()
            .fold(hash, |h, &b| (h ^ u64::from(b)).wrapping_mul(FNV_PRIME));
        off += n;
    }
    Ok(hash)
}

#[cfg(target_os = "linux")]
fn create_memfd() -> Result<OwnedFd, E> {
    let base = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    match fs::memfd_create("hexcore-zone", base | MemfdFlags::NOEXEC_SEAL) {
        Ok(fd) => Ok(fd),
        Err(Errno::INVAL) => fs::memfd_create("hexcore-zone", base).map_err(io_err),
        Err(e) => Err(io_err(e)),
    }
}

/// Immutable Linux `memfd` holding sealed prompt bytes (`WRITE | SHRINK | GROW | SEAL`).
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct SealedBlob(OwnedFd, usize, u64);

#[cfg(target_os = "linux")]
impl SealedBlob {
    /// Allocate an anonymous `memfd`, copy `bytes`, rewind, and apply immutability seals.
    pub fn create(bytes: &[u8]) -> Result<Self, E> {
        let (len, max) = (bytes.len(), MAX_SEALED_BLOB_BYTES);
        check(len <= max, E::PayloadTooLarge { len, max })?;
        let mut f = File::from(create_memfd()?);
        f.write_all(bytes).map_err(io_err)?;
        f.seek(SeekFrom::Start(0)).map_err(io_err)?;
        let fd = OwnedFd::from(f);
        let seals = SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
        fs::fcntl_add_seals(&fd, seals).map_err(io_err)?;
        Ok(Self(fd, len, fnv1a64(bytes)))
    }

    /// Validate seals, exact byte length, and streaming FNV-1a digest (`O(1)` stack space).
    pub fn from_received_fd(fd: OwnedFd, expected: u64) -> Result<Self, E> {
        let len = check_fd_len(&fd, expected)?;
        let digest = stream_fnv1a64(&fd, len)?;
        Ok(Self(fd, len, digest))
    }

    /// Borrow the sealed file descriptor for `SCM_RIGHTS` transmission.
    pub fn fd(&self) -> &OwnedFd {
        &self.0
    }
    /// Consume this wrapper and return the underlying sealed file descriptor.
    pub fn into_fd(self) -> OwnedFd {
        self.0
    }
    /// Exact byte length stored in the sealed `memfd`.
    pub fn len(&self) -> usize {
        self.1
    }
    /// Return whether the sealed blob is empty.
    pub fn is_empty(&self) -> bool {
        self.1 == 0
    }
    /// FNV-1a 64-bit digest computed at creation or receipt.
    pub fn fnv1a64(&self) -> u64 {
        self.2
    }
    /// Read all bytes from the sealed `memfd` after verifying seals.
    pub fn read_all(&self) -> Result<Vec<u8>, E> {
        let len = check_fd_len(&self.0, u64::try_from(self.1).map_err(io_err)?)?;
        let mut buf = vec![0u8; len];
        if len > 0 {
            let f = File::from(self.0.try_clone().map_err(io_err)?);
            f.read_exact_at(&mut buf, 0).map_err(io_err)?;
        }
        Ok(buf)
    }
}

/// Verify that `fd` carries `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`
/// and does not exceed `max_len`.
#[cfg(target_os = "linux")]
pub fn verify_sealed_fd(fd: &OwnedFd, max: usize) -> Result<u64, E> {
    let seals = fs::fcntl_get_seals(fd).map_err(|_| E::UnsealedFd)?;
    let req = SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
    check(seals.contains(req), E::UnsealedFd)?;
    let actual = u64::try_from(fs::fstat(fd).map_err(io_err)?.st_size).map_err(io_err)?;
    let len = usize::try_from(actual).map_err(io_err)?;
    check(len <= max, E::PayloadTooLarge { len, max })?;
    Ok(actual)
}

#[cfg(target_os = "linux")]
type K = (EpochBlobKey, [u8; 32]);

/// Bounded FIFO cache reusing immutable sealed `memfd` FDs across Zone-1 turns.
/// Internally pairs `EpochBlobKey` with SHA-256 to prevent FNV-1a collision poisoning.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct Zone1BlobCache(usize, BTreeMap<K, SealedBlob>, VecDeque<K>);

#[cfg(target_os = "linux")]
impl Zone1BlobCache {
    /// Construct a bounded cache holding at most `max_entries > 0` sealed blobs.
    pub fn new(max_entries: usize) -> Result<Self, E> {
        check(max_entries > 0, E::InvalidCapacity)?;
        Ok(Self(max_entries, BTreeMap::new(), VecDeque::new()))
    }

    /// Return an existing sealed blob for `(breakpoint_id, bytes)` or create and cache one.
    pub fn get_or_create(&mut self, bp: u64, bytes: &[u8]) -> Result<(&SealedBlob, bool), E> {
        let key = (
            EpochBlobKey {
                breakpoint_id: bp,
                len: bytes.len(),
                fnv1a64: fnv1a64(bytes),
            },
            sha256(bytes),
        );
        let hit = self.1.contains_key(&key);
        if !hit {
            let blob = SealedBlob::create(bytes)?;
            while self.1.len() >= self.0
                && let Some(old) = self.2.pop_front()
            {
                self.1.remove(&old);
            }
            self.1.insert(key, blob);
            self.2.push_back(key);
        }
        let blob = self.1.get(&key).ok_or_else(|| E::Io("miss".into()))?;
        Ok((blob, hit))
    }

    /// Current number of cached sealed blobs.
    pub fn len(&self) -> usize {
        self.1.len()
    }
    /// Return whether the cache holds no blobs.
    pub fn is_empty(&self) -> bool {
        self.1.is_empty() && self.2.is_empty()
    }
}
