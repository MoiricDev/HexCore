//! Zero-thread non-blocking `ppoll(2)` + `pidfd_open(434)` child pipe draining
//! and exact-deadline termination on Linux.

#![allow(unsafe_code)]

use core::ffi::{c_int, c_long, c_void};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const SYS_PIDFD_SEND_SIGNAL: c_long = 424;
const SYS_PIDFD_OPEN: c_long = 434;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const O_NONBLOCK: c_int = 0o4000;
const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const EAGAIN_ERR: i32 = 11;
const EINTR_ERR: i32 = 4;
pub(crate) const SIGKILL_NUM: c_int = 9;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn ppoll(
        fds: *mut PollFd,
        nfds: usize,
        tmo_p: *const Timespec,
        sigmask: *const c_void,
    ) -> c_int;
}

fn set_nonblocking(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: `fd` is a valid open pipe descriptor owned by caller.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: Setting `O_NONBLOCK` on an open pipe descriptor owned by caller.
    if unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn open_pidfd(pid: u32) -> Option<OwnedFd> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    // SAFETY: `pidfd_open(pid, 0)` returns a new fd or `-1` with errno set.
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_int, 0u32) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd >= 0` is a freshly opened pidfd descriptor.
    Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn kill_pid_or_pidfd(pidfd: Option<&OwnedFd>, child: &mut std::process::Child) {
    if let Some(pfd) = pidfd {
        // SAFETY: Valid open pidfd sending `SIGKILL` with null siginfo and flags 0.
        let rc = unsafe {
            syscall(
                SYS_PIDFD_SEND_SIGNAL,
                pfd.as_raw_fd(),
                SIGKILL_NUM,
                core::ptr::null::<c_void>(),
                0u32,
            )
        };
        if rc == 0 {
            return;
        }
    }
    if let Err(err) = child.kill()
        && err.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("sandbox pipe_poll kill fallback failed: {err}");
    }
}

fn drain_nonblocking_pipe(
    reader: &mut dyn Read,
    buf: &mut Vec<u8>,
    cap: usize,
    exceeded: &mut bool,
    drain_overflow_to_eof: bool,
) -> std::io::Result<bool> {
    let mut scratch = [0u8; 8192];
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                let rem = cap.saturating_sub(buf.len());
                if rem > 0 {
                    let copy_n = n.min(rem);
                    buf.extend_from_slice(&scratch[..copy_n]);
                    if n > copy_n {
                        *exceeded = true;
                        if !drain_overflow_to_eof {
                            return Ok(false);
                        }
                    }
                } else {
                    *exceeded = true;
                    if !drain_overflow_to_eof {
                        return Ok(false);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.raw_os_error() == Some(EAGAIN_ERR) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
}

pub(crate) struct PipePollResult {
    pub(crate) stdout: (Vec<u8>, bool),
    pub(crate) stderr: (Vec<u8>, bool),
    pub(crate) exit_status: Option<std::process::ExitStatus>,
    pub(crate) did_timeout: bool,
}

/// Drives `child`'s stdout/stderr pipes and exit notification in one zero-thread
/// `ppoll(2)` + `pidfd_open(434)` loop (`~5-15 us` exit wakeup, exact deadline).
pub(crate) fn wait_child_ppoll_pidfd(
    child: &mut std::process::Child,
    mut stdout: std::process::ChildStdout,
    mut stderr: std::process::ChildStderr,
    max_output_bytes: usize,
    deadline: std::time::Instant,
    fail_on_overflow: bool,
) -> std::io::Result<PipePollResult> {
    set_nonblocking(stdout.as_raw_fd())?;
    set_nonblocking(stderr.as_raw_fd())?;
    let pidfd = open_pidfd(child.id());

    let drain_overflow = !fail_on_overflow;
    let mut out_buf = Vec::with_capacity(max_output_bytes.min(8192));
    let mut err_buf = Vec::with_capacity(max_output_bytes.min(8192));
    let mut out_exceeded = false;
    let mut err_exceeded = false;
    let mut out_eof = false;
    let mut err_eof = false;
    let mut exit_status: Option<std::process::ExitStatus> = None;
    let mut did_timeout = false;

    while !out_eof || !err_eof || exit_status.is_none() {
        let now = std::time::Instant::now();
        if now >= deadline {
            did_timeout = true;
            kill_pid_or_pidfd(pidfd.as_ref(), child);
            exit_status = Some(child.wait()?);
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let wait_cap = if pidfd.is_some() {
            remaining
        } else {
            remaining.min(std::time::Duration::from_millis(1))
        };
        let tmo = Timespec {
            tv_sec: wait_cap.as_secs() as i64,
            tv_nsec: wait_cap.subsec_nanos() as i64,
        };

        let mut fds = [
            PollFd {
                fd: if out_eof { -1 } else { stdout.as_raw_fd() },
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: if err_eof { -1 } else { stderr.as_raw_fd() },
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: match (&pidfd, exit_status) {
                    (Some(pfd), None) => pfd.as_raw_fd(),
                    _ => -1,
                },
                events: POLLIN,
                revents: 0,
            },
        ];

        // SAFETY: `fds` holds 3 valid initialized `PollFd` entries (`-1` ignored by kernel),
        // `tmo` points to initialized `Timespec`, and `sigmask` is null.
        let rc = unsafe {
            ppoll(
                fds.as_mut_ptr(),
                fds.len(),
                &raw const tmo,
                core::ptr::null(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR_ERR) {
                continue;
            }
            kill_pid_or_pidfd(pidfd.as_ref(), child);
            if let Err(wait_err) = child.wait() {
                eprintln!("sandbox pipe_poll wait cleanup failed: {wait_err}");
            }
            return Err(err);
        }

        if !out_eof && (fds[0].revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
            out_eof = drain_nonblocking_pipe(
                &mut stdout,
                &mut out_buf,
                max_output_bytes,
                &mut out_exceeded,
                drain_overflow,
            )?;
        }
        if !err_eof && (fds[1].revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
            err_eof = drain_nonblocking_pipe(
                &mut stderr,
                &mut err_buf,
                max_output_bytes,
                &mut err_exceeded,
                drain_overflow,
            )?;
        }

        if fail_on_overflow && (out_exceeded || err_exceeded) {
            kill_pid_or_pidfd(pidfd.as_ref(), child);
            exit_status = Some(child.wait()?);
            break;
        }

        if exit_status.is_none()
            && ((fds[2].revents & (POLLIN | POLLERR | POLLHUP)) != 0 || pidfd.is_none())
            && let Some(st) = child.try_wait()?
        {
            exit_status = Some(st);
        }
    }

    if !out_eof
        && let Err(err) = drain_nonblocking_pipe(
            &mut stdout,
            &mut out_buf,
            max_output_bytes,
            &mut out_exceeded,
            drain_overflow,
        )
        && err.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("sandbox pipe_poll final stdout drain failed: {err}");
    }
    if !err_eof
        && let Err(err) = drain_nonblocking_pipe(
            &mut stderr,
            &mut err_buf,
            max_output_bytes,
            &mut err_exceeded,
            drain_overflow,
        )
        && err.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("sandbox pipe_poll final stderr drain failed: {err}");
    }

    Ok(PipePollResult {
        stdout: (out_buf, out_exceeded),
        stderr: (err_buf, err_exceeded),
        exit_status,
        did_timeout,
    })
}
