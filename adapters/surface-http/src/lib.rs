#![deny(unsafe_code)]

//! Self-contained Unix Domain Socket (`0600`) daemon surface adapter (`hexcore-surface-http`)
//! with zero third-party networking or async runtime dependencies:
//! - [`server`]: Private `0600` Linux Unix Domain Socket listener with `0700` directory
//!   verification, `daemon.lock` `flock`, `SO_PEERCRED` same-UID check, and `hexcore-protocol` v1 dispatch.

mod peercred;
pub mod server;
mod uds_fs;
mod uds_server;

pub use server::{
    DaemonEndpoints, SurfaceDaemonConfig, SurfaceDaemonHandle, default_daemon_socket_path,
    resolve_daemon_socket_path,
};
pub use uds_fs::dispatch_when_ready;
pub use uds_server::{FnV1Port, ProtocolV1Port};
