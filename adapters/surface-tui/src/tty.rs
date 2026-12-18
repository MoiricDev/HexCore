#![allow(unsafe_code)]

//! Minimal audited POSIX `termios` raw mode RAII guard, `TIOCGWINSZ` size query,
//! and `poll(2)` non-blocking stdin reader without `libc`.
//!
//! Supported native raw-TTY target: Linux (`x86_64`, `aarch64`, `riscv64`).
//! Other targets fail closed with [`io::ErrorKind::Unsupported`].

use std::io::{self, Write};

/// Result of a single non-blocking stdin poll/read step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollReadResult {
    /// Poll timed out with no available input bytes.
    Timeout,
    /// One or more raw input bytes were read from stdin.
    Bytes(Vec<u8>),
    /// Stdin reached EOF or the controlling PTY hung up / errored (`POLLHUP`/`POLLERR`/`POLLNVAL`).
    Eof,
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
mod sys {
    use std::ffi::{c_int, c_short, c_ulong, c_void};
    use std::io;
    use std::mem::MaybeUninit;

    use super::PollReadResult;

    pub const STDIN_FILENO: c_int = 0;
    pub const STDOUT_FILENO: c_int = 1;
    pub const TCSANOW: c_int = 0;
    pub const TIOCGWINSZ: c_ulong = 0x5413;
    pub const POLLIN: c_short = 0x0001;
    pub const POLLERR: c_short = 0x0008;
    pub const POLLHUP: c_short = 0x0010;
    pub const POLLNVAL: c_short = 0x0020;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Termios {
        pub c_iflag: u32,
        pub c_oflag: u32,
        pub c_cflag: u32,
        pub c_lflag: u32,
        pub c_line: u8,
        pub c_cc: [u8; 32],
        pub c_ispeed: u32,
        pub c_ospeed: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Winsize {
        pub ws_row: u16,
        pub ws_col: u16,
        pub ws_xpixel: u16,
        pub ws_ypixel: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct PollFd {
        pub fd: c_int,
        pub events: c_short,
        pub revents: c_short,
    }

    unsafe extern "C" {
        fn cfmakeraw(termios_p: *mut Termios);
        fn tcgetattr(fd: c_int, termios_p: *mut Termios) -> c_int;
        fn tcsetattr(fd: c_int, optional_actions: c_int, termios_p: *const Termios) -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    }

    pub fn enter_raw_mode() -> io::Result<Termios> {
        let mut orig = MaybeUninit::<Termios>::zeroed();
        // SAFETY: `orig` points to zero-initialized writable `Termios` storage on the stack.
        let rc = unsafe { tcgetattr(STDIN_FILENO, orig.as_mut_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `orig` was zero-initialized and populated by `tcgetattr`.
        let orig = unsafe { orig.assume_init() };
        let mut raw = orig;
        // SAFETY: `raw` is a valid initialized `Termios` struct.
        unsafe {
            cfmakeraw(&mut raw);
        }
        // SAFETY: `raw` is a valid `Termios` struct for `STDIN_FILENO`.
        let set_rc = unsafe { tcsetattr(STDIN_FILENO, TCSANOW, &raw) };
        if set_rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(orig)
    }

    pub fn restore_termios(orig: &Termios) {
        // SAFETY: `orig` is a valid `Termios` captured from `tcgetattr`.
        let _ = unsafe { tcsetattr(STDIN_FILENO, TCSANOW, orig) };
    }

    pub fn query_winsize() -> (u16, u16) {
        let mut ws = Winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `TIOCGWINSZ` writes a `Winsize` struct to `&mut ws`.
        let rc = unsafe { ioctl(STDOUT_FILENO, TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return (ws.ws_col, ws.ws_row);
        }
        // SAFETY: Fallback query against `STDIN_FILENO` with valid `Winsize` pointer.
        let rc_in = unsafe { ioctl(STDIN_FILENO, TIOCGWINSZ, &mut ws) };
        if rc_in == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            (ws.ws_col, ws.ws_row)
        } else {
            (80, 24)
        }
    }

    pub fn poll_fd(fd: c_int, timeout_ms: i32) -> io::Result<PollReadResult> {
        let mut pfd = PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid 1-element `PollFd` array.
        let ready = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(PollReadResult::Timeout);
            }
            return Err(err);
        }
        if ready == 0 {
            return Ok(PollReadResult::Timeout);
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) != 0 {
            return Ok(PollReadResult::Eof);
        }
        if (pfd.revents & POLLIN) != 0 {
            let mut buf = [0u8; 1024];
            // SAFETY: `buf` is a valid writable byte slice of length 1024.
            let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(PollReadResult::Timeout);
                }
                return Err(err);
            }
            if n == 0 {
                return Ok(PollReadResult::Eof);
            }
            return Ok(PollReadResult::Bytes(buf[..n as usize].to_vec()));
        }
        if (pfd.revents & POLLHUP) != 0 {
            return Ok(PollReadResult::Eof);
        }
        Ok(PollReadResult::Timeout)
    }

    pub fn poll_stdin(timeout_ms: i32) -> io::Result<PollReadResult> {
        poll_fd(STDIN_FILENO, timeout_ms)
    }
}

/// RAII guard for raw mode, alternate screen, SGR mouse capture, and cursor visibility.
pub struct TerminalGuard {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    orig_termios: sys::Termios,
    stdout: io::Stdout,
}

impl TerminalGuard {
    /// Enters raw mode, alternate screen, SGR 1006 mouse tracking, and hides the cursor.
    ///
    /// Fails closed with [`io::ErrorKind::Unsupported`] on non-Linux targets.
    pub fn enter() -> io::Result<Self> {
        #[cfg(not(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw POSIX termios TUI requires Linux (x86_64/aarch64/riscv64)",
            ))
        }

        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        {
            let orig_termios = sys::enter_raw_mode()?;
            let mut stdout = io::stdout();
            if let Err(err) = stdout
                .write_all(b"\x1b[?1049h\x1b[?1000h\x1b[?1003h\x1b[?1006h\x1b[?2004h\x1b[?25l")
                .and_then(|()| stdout.flush())
            {
                sys::restore_termios(&orig_termios);
                return Err(err);
            }

            Ok(Self {
                orig_termios,
                stdout,
            })
        }
    }

    /// Queries the current terminal `(width, height)` in columns and rows.
    #[must_use]
    pub fn terminal_size(&self) -> (u16, u16) {
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        {
            sys::query_winsize()
        }
        #[cfg(not(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )))]
        {
            (80, 24)
        }
    }

    /// Writes a rendered ANSI frame to stdout and flushes immediately.
    pub fn write_frame(&mut self, ansi: &str) -> io::Result<()> {
        self.stdout.write_all(ansi.as_bytes())?;
        self.stdout.flush()
    }

    /// Waits up to `timeout_ms` for stdin bytes and detects EOF / PTY hangup cleanly.
    pub fn poll_read(&mut self, timeout_ms: i32) -> io::Result<PollReadResult> {
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        {
            sys::poll_stdin(timeout_ms)
        }
        #[cfg(not(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )))]
        {
            let _ = timeout_ms;
            Ok(PollReadResult::Eof)
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self
            .stdout
            .write_all(b"\x1b[0 q\x1b[?25h\x1b[?2004l\x1b[?1006l\x1b[?1003l\x1b[?1000l\x1b[?1049l");
        let _ = self.stdout.flush();
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        sys::restore_termios(&self.orig_termios);
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
mod tests {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    use super::{PollReadResult, sys};

    #[test]
    fn poll_fd_drains_bytes_then_returns_eof_on_peer_hangup() {
        let (mut writer, reader) = UnixStream::pair().expect("UnixStream::pair succeeds");
        writer.write_all(b"hi").expect("write bytes");
        drop(writer);

        let first = sys::poll_fd(reader.as_raw_fd(), 50).expect("poll first");
        assert_eq!(first, PollReadResult::Bytes(b"hi".to_vec()));

        let second = sys::poll_fd(reader.as_raw_fd(), 50).expect("poll eof");
        assert_eq!(second, PollReadResult::Eof);
    }
}
