#![forbid(unsafe_code)]

//! Private Unix Domain Socket (`0600`) daemon listener speaking strictly `hexcore-protocol` v1
//! with `0700` parent directory checks, `daemon.lock` `flock`, and `SO_PEERCRED` peer verification.

use std::fs::{self, File};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::peercred::verify_same_euid;
use crate::uds_fs::prepare_private_uds_listener;
use crate::uds_server::{ProtocolV1Port, serve_uds_connection};

pub use crate::uds_fs::{default_daemon_socket_path, resolve_daemon_socket_path};

/// Configuration for [`SurfaceDaemonHandle::start_v1`].
#[derive(Clone, Debug)]
pub struct SurfaceDaemonConfig {
    pub unix_socket_path: PathBuf,
}

/// Resolved bound UDS endpoint of a running daemon.
#[derive(Clone, Debug)]
pub struct DaemonEndpoints {
    pub unix_socket: PathBuf,
}

/// Running UDS-only daemon handle with clean RAII shutdown.
pub struct SurfaceDaemonHandle {
    endpoints: DaemonEndpoints,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    _lock_file: Option<File>,
}

impl SurfaceDaemonHandle {
    /// Binds the private Unix Domain Socket (`0600`) with `hexcore-protocol` v1 dispatch.
    pub fn start_v1<V>(cfg: SurfaceDaemonConfig, v1_port: Arc<V>) -> Result<Self, String>
    where
        V: ProtocolV1Port + 'static,
    {
        let (listener, lock_file) = prepare_private_uds_listener(&cfg.unix_socket_path)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let uds_shutdown = Arc::clone(&shutdown);
        let uds_port: Arc<dyn ProtocolV1Port> = v1_port;
        let thread = thread::spawn(move || {
            run_unix_accept_loop(listener, uds_port, uds_shutdown);
        });

        Ok(Self {
            endpoints: DaemonEndpoints {
                unix_socket: cfg.unix_socket_path,
            },
            shutdown,
            threads: vec![thread],
            _lock_file: Some(lock_file),
        })
    }

    /// Bound UDS endpoint.
    #[must_use]
    pub const fn endpoints(&self) -> &DaemonEndpoints {
        &self.endpoints
    }

    /// Signals the accept loop to stop and cleans up the Unix socket file.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if self.endpoints.unix_socket.exists() {
            let _wake_connected = UnixStream::connect(&self.endpoints.unix_socket).is_ok();
        }
        for handle in self.threads.drain(..) {
            if let Err(err) = handle.join() {
                eprintln!("hexcore daemon thread panic: {err:?}");
            }
        }
        if self.endpoints.unix_socket.exists()
            && let Err(err) = fs::remove_file(&self.endpoints.unix_socket)
        {
            eprintln!(
                "hexcore daemon unlink {}: {err}",
                self.endpoints.unix_socket.display()
            );
        }
        self._lock_file = None;
    }
}

impl Drop for SurfaceDaemonHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_unix_accept_loop(
    listener: UnixListener,
    v1_port: Arc<dyn ProtocolV1Port>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                if verify_same_euid(&stream).is_err() {
                    continue;
                }
                let client_v1 = Arc::clone(&v1_port);
                thread::spawn(move || {
                    let res = serve_uds_connection(stream, &*client_v1);
                    log_io_err("UDS", res);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) if !shutdown.load(Ordering::SeqCst) => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }
}

fn log_io_err(tag: &str, res: std::io::Result<()>) {
    if let Err(err) = res
        && !matches!(
            err.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
        )
    {
        eprintln!("hexcore daemon {tag} error: {err}");
    }
}
