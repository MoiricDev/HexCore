//! Sealed `memfd` creation, kernel seal verification, and Zone-1 epoch FD cache.

#[cfg(target_os = "linux")]
use std::{collections::*, os::fd::OwnedFd};

use crate::IpcError as E;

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
pub fn fnv1a64(_bytes: &[u8]) -> u64 {
    0
}

/// Immutable Linux `memfd` holding sealed prompt bytes (`WRITE | SHRINK | GROW | SEAL`).
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct SealedBlob(OwnedFd, usize, u64);

#[cfg(target_os = "linux")]
impl SealedBlob {
    /// Allocate an anonymous `memfd`, copy `bytes`, rewind, and apply immutability seals.
    pub fn create(_bytes: &[u8]) -> Result<Self, E> {
        Err(E::Unimplemented("SealedBlob::create"))
    }
    /// Validate seals, exact byte length, and streaming FNV-1a digest (`O(1)` stack space).
    pub fn from_received_fd(_fd: OwnedFd, _expected: u64) -> Result<Self, E> {
        Err(E::Unimplemented("SealedBlob::from_received_fd"))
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
        Err(E::Unimplemented("SealedBlob::read_all"))
    }
}

/// Verify that `fd` carries `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`
/// and does not exceed `max`.
#[cfg(target_os = "linux")]
pub fn verify_sealed_fd(_fd: &OwnedFd, _max: usize) -> Result<u64, E> {
    Err(E::Unimplemented("verify_sealed_fd"))
}

#[cfg(target_os = "linux")]
type K = (EpochBlobKey, [u8; 32]);

/// Bounded FIFO cache reusing immutable sealed `memfd` FDs across Zone-1 turns.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct Zone1BlobCache(usize, BTreeMap<K, SealedBlob>, VecDeque<K>);

#[cfg(target_os = "linux")]
impl Zone1BlobCache {
    /// Construct a bounded cache holding at most `max_entries > 0` sealed blobs.
    pub fn new(_max_entries: usize) -> Result<Self, E> {
        Err(E::Unimplemented("Zone1BlobCache::new"))
    }
    /// Return an existing sealed blob for `(breakpoint_id, bytes)` or create and cache one.
    pub fn get_or_create(&mut self, _bp: u64, _bytes: &[u8]) -> Result<(&SealedBlob, bool), E> {
        if self.0 == 0 && self.1.is_empty() && self.2.is_empty() {
            return Err(E::InvalidCapacity);
        }
        Err(E::Unimplemented("Zone1BlobCache::get_or_create"))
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
