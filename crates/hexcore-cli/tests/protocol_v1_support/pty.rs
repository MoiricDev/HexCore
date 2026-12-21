//! Minimal Linux PTY allocator (`posix_openpt` / `ptsname_r`) for testing
//! `hexcore attach --socket <sock>` against a real raw-TTY `TerminalGuard`.

#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int, c_ulong};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

const O_RDWR: c_int = 2;
const O_NOCTTY: c_int = 0x100;
const TIOCSCTTY: c_ulong = 0x540E;

unsafe extern "C" {
    fn posix_openpt(flags: c_int) -> c_int;
    fn grantpt(fd: c_int) -> c_int;
    fn unlockpt(fd: c_int) -> c_int;
    fn ptsname_r(fd: c_int, buf: *mut c_char, buflen: usize) -> c_int;
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn setsid() -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

pub struct PtyChild {
    pub master: File,
    pub child: Child,
}

impl Drop for PtyChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn spawn_in_pty(mut cmd: Command) -> io::Result<PtyChild> {
    // SAFETY: POSIX PTY allocation with valid flags and fd checks.
    let master_fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
    if master_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `master_fd` is a newly opened valid file descriptor.
    let master_owned = unsafe { OwnedFd::from_raw_fd(master_fd) };
    // SAFETY: valid master PTY fd passed to `grantpt`/`unlockpt`/`ptsname_r`.
    unsafe {
        if grantpt(master_owned.as_raw_fd()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if unlockpt(master_owned.as_raw_fd()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut name_buf = [0 as c_char; 128];
    // SAFETY: `name_buf` is 128 writable bytes.
    let rc = unsafe {
        ptsname_r(
            master_owned.as_raw_fd(),
            name_buf.as_mut_ptr(),
            name_buf.len(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    // SAFETY: `ptsname_r` NUL-terminates `name_buf` on success.
    let slave_path = unsafe { CStr::from_ptr(name_buf.as_ptr()) }.to_owned();
    let master_raw = master_owned.as_raw_fd();

    // SAFETY: `pre_exec` runs between `fork` and `exec` using async-signal-safe calls.
    unsafe {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .pre_exec(move || {
                if setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                let slave_fd = open(slave_path.as_ptr(), O_RDWR);
                if slave_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let _ = ioctl(slave_fd, TIOCSCTTY, 0 as c_int);
                for target in [0, 1] {
                    if dup2(slave_fd, target) < 0 {
                        let err = io::Error::last_os_error();
                        let _ = close(slave_fd);
                        return Err(err);
                    }
                }
                if slave_fd > 2 {
                    let _ = close(slave_fd);
                }
                if master_raw > 2 {
                    let _ = close(master_raw);
                }
                Ok(())
            });
    }

    let child = cmd.spawn()?;
    let master = File::from(master_owned);
    Ok(PtyChild { master, child })
}
