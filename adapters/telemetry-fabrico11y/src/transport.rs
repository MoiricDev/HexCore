//! Direct `UnixStream` 4-byte BE framed transport and socket-path guard for FabricO11y Spindle.
//!
//! Time complexity: `O(D)` socket-path validation; `O(B)` frame write/read.
//! Space complexity: `O(B)` bounded by `MAX_SPINDLE_REPLY_BYTES`.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Maximum wire payload length permitted by FabricO11y Spindle (`65,536 B`).
pub const MAX_SPINDLE_FRAME_BYTES: usize = 65_536;

/// Maximum reply payload length permitted from FabricO11y Spindle (`MAX_FRAME + 8,192 B`).
pub const MAX_SPINDLE_REPLY_BYTES: usize = MAX_SPINDLE_FRAME_BYTES + 8_192;

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Validates a Spindle Unix socket path, rejecting relative, empty, `/tmp`, `/dev/shm`, and `/run/shm`.
///
/// Complexity: `O(D)` time and auxiliary space over path component depth `D`.
pub fn validate_spindle_socket_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(String::from("Spindle socket path must not be empty"));
    }
    if !path.is_absolute() {
        return Err(format!(
            "Spindle socket path `{}` must be absolute",
            path.display()
        ));
    }
    let normalized = lexical_normalize(path);
    for forbidden in ["/tmp", "/dev/shm", "/run/shm"] {
        if normalized.starts_with(forbidden) {
            return Err(format!(
                "forbidden ephemeral Spindle socket directory `{forbidden}` in `{}`",
                path.display()
            ));
        }
        if let Some(parent) = normalized.parent()
            && let Ok(canon) = std::fs::canonicalize(parent)
            && canon.starts_with(forbidden)
        {
            return Err(format!(
                "Spindle socket parent resolves into forbidden `{forbidden}`"
            ));
        }
    }
    Ok(())
}

/// Binary 4-byte BE length-prefixed Spindle frame transport (`UnixStream` or offline fake).
pub trait SpindleFrameTransport: Send {
    /// Sends one raw `StoredObservation` JSON payload (`<= 65,536 B`, no trailing `\n`).
    fn send_frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, String>;
}

pub(crate) struct UnixSpindleTransport {
    socket: PathBuf,
    stream: Option<UnixStream>,
    timeout: Duration,
}

impl UnixSpindleTransport {
    /// Connects directly to `socket` over `UnixStream` without spawning any child process (`O(1)`).
    pub(crate) fn connect(socket: &Path) -> Result<Self, String> {
        validate_spindle_socket_path(socket)?;
        let timeout = Duration::from_secs(3);
        let stream = open_stream(socket, timeout)?;
        Ok(Self {
            socket: socket.to_path_buf(),
            stream: Some(stream),
            timeout,
        })
    }

    fn exchange_once(&mut self, payload: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        if self.stream.is_none() {
            let s = open_stream(&self.socket, self.timeout)
                .map_err(|e| std::io::Error::new(ErrorKind::NotConnected, e))?;
            self.stream = Some(s);
        }
        let stream = self.stream.as_mut().expect("stream initialized");
        stream.write_all(&(payload.len() as u32).to_be_bytes())?;
        stream.write_all(payload)?;
        stream.flush()?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr)?;
        let reply_len = u32::from_be_bytes(hdr) as usize;
        if reply_len == 0 || reply_len > MAX_SPINDLE_REPLY_BYTES {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("spindle reply size {reply_len} out of bounds"),
            ));
        }
        let mut body = vec![0u8; reply_len];
        stream.read_exact(&mut body)?;
        Ok(body)
    }
}

fn open_stream(socket: &Path, timeout: Duration) -> Result<UnixStream, String> {
    let stream = UnixStream::connect(socket)
        .map_err(|e| format!("spindle UnixStream connect `{}`: {e}", socket.display()))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

impl SpindleFrameTransport for UnixSpindleTransport {
    /// Writes a 4-byte BE length prefix + `StoredObservation` v2 JSON payload (`O(B)`).
    fn send_frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if payload.is_empty() || payload.len() > MAX_SPINDLE_FRAME_BYTES {
            return Err(format!(
                "invalid spindle frame length {} (max {MAX_SPINDLE_FRAME_BYTES})",
                payload.len()
            ));
        }
        if payload.ends_with(b"\n") {
            return Err(String::from(
                "spindle frame must never use trailing newline",
            ));
        }
        match self.exchange_once(payload) {
            Ok(body) => Ok(body),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof
                ) =>
            {
                self.stream = None;
                self.exchange_once(payload)
                    .map_err(|e2| format!("spindle UnixStream exchange failed after retry: {e2}"))
            }
            Err(e) => {
                self.stream = None;
                Err(format!("spindle UnixStream exchange failed: {e}"))
            }
        }
    }
}
