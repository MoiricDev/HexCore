//! Linux `SO_PEERCRED` peer-UID verification and effective-UID lookup without `libc`.

use std::os::unix::net::UnixStream;

/// Returns the process effective user ID (`geteuid(2)` on Linux).
#[must_use]
pub fn effective_uid() -> u32 {
    sys::effective_uid()
}

/// Verifies via `getsockopt(SOL_SOCKET, SO_PEERCRED)` that the peer connected to
/// `stream` shares this daemon's effective UID.
pub fn verify_same_euid(stream: &UnixStream) -> Result<(), String> {
    sys::verify_same_euid(stream)
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
#[allow(unsafe_code)]
mod sys {
    use std::ffi::{c_int, c_void};
    use std::io;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;

    const SOL_SOCKET: c_int = 1;
    const SO_PEERCRED: c_int = 17;

    #[repr(C)]
    struct Ucred {
        pid: i32,
        uid: u32,
        gid: u32,
    }

    unsafe extern "C" {
        fn getsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> c_int;
        fn geteuid() -> u32;
    }

    pub fn effective_uid() -> u32 {
        // SAFETY: `geteuid(2)` is thread-safe, takes no pointers, and never fails on Linux.
        unsafe { geteuid() }
    }

    pub fn verify_same_euid(stream: &UnixStream) -> Result<(), String> {
        let fd = stream.as_raw_fd();
        let mut cred = Ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let expected_len = core::mem::size_of::<Ucred>() as u32;
        let mut optlen = expected_len;
        // SAFETY: `fd` is an open Unix stream socket descriptor, `cred` is writable
        // `size_of::<Ucred>()` stack storage, and `optlen` holds that exact byte length.
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_PEERCRED,
                (&raw mut cred).cast::<c_void>(),
                &raw mut optlen,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err(format!("SO_PEERCRED getsockopt failed: {err}"));
        }
        if optlen != expected_len {
            return Err(format!(
                "SO_PEERCRED returned unexpected optlen {optlen} (expected {expected_len})"
            ));
        }
        let euid = effective_uid();
        if cred.uid != euid {
            return Err(format!(
                "UDS peer uid {} rejected (expected euid {euid})",
                cred.uid
            ));
        }
        Ok(())
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
)))]
mod sys {
    use std::os::unix::net::UnixStream;

    pub fn effective_uid() -> u32 {
        u32::MAX
    }

    pub fn verify_same_euid(_stream: &UnixStream) -> Result<(), String> {
        Err(String::from(
            "SO_PEERCRED peer verification is unsupported on this target",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_stream_pair_passes_same_euid_peercred_check() {
        let (a, _b) = UnixStream::pair().expect("unix stream pair");
        verify_same_euid(&a).expect("same-process UnixStream::pair shares euid");
    }
}
