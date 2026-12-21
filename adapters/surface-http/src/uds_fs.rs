#![forbid(unsafe_code)]

//! Private UDS socket path validation, `0700` directory verification, and `daemon.lock` `flock`.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::Duration;

use hexcore_protocol::{ResponseResult, WireError};

use crate::peercred::effective_uid;

/// Maximum Linux `sockaddr_un.sun_path` capacity including trailing NUL byte.
pub const MAX_SUN_PATH_BYTES: usize = 108;

/// Resolves the default `0600` Unix Domain Socket path (`$XDG_RUNTIME_DIR/hexcore/daemon.sock`).
/// Fails cleanly if `XDG_RUNTIME_DIR` is unset or empty (no `/tmp` fallback).
pub fn default_daemon_socket_path() -> Result<std::path::PathBuf, String> {
    let xdg = std::env::var("XDG_RUNTIME_DIR").map_err(|_| {
        String::from(
            "XDG_RUNTIME_DIR is unset; cannot resolve $XDG_RUNTIME_DIR/hexcore/daemon.sock",
        )
    })?;
    let trimmed = xdg.trim();
    if trimmed.is_empty() {
        return Err(String::from(
            "XDG_RUNTIME_DIR is empty; cannot resolve $XDG_RUNTIME_DIR/hexcore/daemon.sock",
        ));
    }
    Ok(Path::new(trimmed).join("hexcore").join("daemon.sock"))
}

/// Resolves either an explicit `--socket` override or [`default_daemon_socket_path`].
pub fn resolve_daemon_socket_path(
    socket_override: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    match socket_override {
        Some(path) => Ok(std::path::PathBuf::from(path)),
        None => default_daemon_socket_path(),
    }
}

/// Rejects socket paths whose byte length is `>= 108` before `bind`/`connect`.
pub(crate) fn validate_sun_path(path: &Path) -> Result<(), String> {
    let len = path.as_os_str().as_bytes().len();
    if len >= MAX_SUN_PATH_BYTES {
        return Err(format!(
            "Unix socket path `{}` is {len} bytes (>= {MAX_SUN_PATH_BYTES} byte sun_path limit)",
            path.display()
        ));
    }
    Ok(())
}

fn ensure_private_dir(parent: &Path) -> Result<(), String> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|err| {
                    format!("failed to create socket dir `{}`: {err}", parent.display())
                })?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|err| format!("failed to chmod 0700 `{}`: {err}", parent.display()))?;
        }
        Err(e) => {
            return Err(format!(
                "failed to stat socket dir `{}`: {e}",
                parent.display()
            ));
        }
    }
    let meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("failed to stat socket dir `{}`: {e}", parent.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "socket parent `{}` must be a real directory (not a symlink)",
            parent.display()
        ));
    }
    let euid = effective_uid();
    if meta.uid() != euid {
        return Err(format!(
            "socket dir `{}` owned by uid {} (expected effective uid {euid})",
            parent.display(),
            meta.uid()
        ));
    }
    let perm_bits = meta.mode() & 0o777;
    if (perm_bits & 0o077) != 0 {
        return Err(format!(
            "socket dir `{}` has unsafe group/other permissions ({perm_bits:04o}; require 0700)",
            parent.display()
        ));
    }
    Ok(())
}

/// Verifies `sun_path < 108`, validates/creates the `0700` parent dir, acquires a
/// non-blocking exclusive `flock` on `daemon.lock`, unlinks any stale socket under lock,
/// binds the `UnixListener`, and sets socket permissions to `0600`.
pub(crate) fn prepare_private_uds_listener(
    sock_path: &Path,
) -> Result<(UnixListener, File), String> {
    validate_sun_path(sock_path)?;
    let parent = sock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let lock_path = parent.join("daemon.lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink lock file `{}`",
            lock_path.display()
        ));
    }
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("failed to open lock file `{}`: {e}", lock_path.display()))?;
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(format!(
                "daemon already running (lock held on {})",
                lock_path.display()
            ));
        }
        Err(TryLockError::Error(e)) => {
            return Err(format!("failed to lock `{}`: {e}", lock_path.display()));
        }
    }

    if fs::symlink_metadata(sock_path).is_ok() {
        fs::remove_file(sock_path).map_err(|e| {
            format!(
                "failed to unlink stale socket `{}`: {e}",
                sock_path.display()
            )
        })?;
    }
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("failed to bind Unix socket `{}`: {e}", sock_path.display()))?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to chmod 0600 `{}`: {e}", sock_path.display()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set UDS nonblocking: {e}"))?;
    Ok((listener, lock_file))
}

/// Polls `is_ready` briefly (up to ~200 ms) before running `dispatch` so startup WAL sync finishes.
pub fn dispatch_when_ready<R, D>(
    is_ready: R,
    dispatch: D,
) -> Option<Result<ResponseResult, WireError>>
where
    R: Fn() -> bool,
    D: FnOnce() -> Option<Result<ResponseResult, WireError>>,
{
    if !is_ready() {
        for _ in 0..100 {
            if is_ready() {
                std::thread::sleep(Duration::from_millis(2));
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    dispatch()
}

pub(crate) enum LineRead {
    Line,
    TooLong,
    Eof,
    Timeout,
}

fn read_err_map(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Reads a single `\n`-terminated line up to `max_bytes` content bytes, stopping immediately
/// at `max_bytes + 1` bytes without buffering unboundedly.
pub(crate) fn read_uds_line_bounded<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineRead> {
    buf.clear();
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if read_err_map(&e) => return Ok(LineRead::Timeout),
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok(if buf.is_empty() {
                LineRead::Eof
            } else {
                LineRead::Line
            });
        }
        let avail_len = avail.len();
        let nl = avail.iter().position(|&b| b == b'\n');
        let check_len = nl.unwrap_or(avail_len);
        if buf.len().saturating_add(check_len) > max_bytes {
            let take = max_bytes.saturating_sub(buf.len()).saturating_add(1);
            reader.consume(take.min(avail_len));
            return Ok(LineRead::TooLong);
        }
        if let Some(pos) = nl {
            buf.extend_from_slice(&avail[..pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(LineRead::Line);
        }
        buf.extend_from_slice(avail);
        reader.consume(avail_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn rejects_overlong_sun_path_and_non_private_dir_and_second_lock() {
        let long_path = PathBuf::from(format!("/{}/daemon.sock", "a".repeat(100)));
        let err = validate_sun_path(&long_path).unwrap_err();
        assert!(err.contains("108"));
        assert!(err.contains("daemon.sock"));

        let base = std::env::temp_dir().join(format!("hx-udsfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        let bad_sock = base.join("daemon.sock");
        let perm_err = prepare_private_uds_listener(&bad_sock).unwrap_err();
        assert!(perm_err.contains("0700"), "got: {perm_err}");

        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let (listener, lock) = prepare_private_uds_listener(&bad_sock).expect("first lock");
        let second_err = prepare_private_uds_listener(&bad_sock).unwrap_err();
        assert!(
            second_err.contains("daemon already running"),
            "got: {second_err}"
        );
        drop(listener);
        drop(lock);
        let _ = fs::remove_dir_all(&base);
    }
}
