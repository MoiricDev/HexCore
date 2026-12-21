#![deny(unsafe_code)]

//! Self-contained native daemon surface adapter (`hexcore-surface-http`) with
//! zero third-party networking or async runtime dependencies:
//! - [`auth`]: Pure-Rust RFC 2104 HMAC-SHA256 pairing & constant-time session token
//!   verifier built directly over `hexcore_ports::verification::sha256_bytes`.
//! - [`server`]: Dual-listener daemon (`0600` Linux Unix Domain Socket + standard
//!   `std::net::TcpListener` HTTP/1.1 + `text/event-stream` SSE with `Last-Event-ID`
//!   delta resync and static Desktop/PWA asset serving).
//! - [`client`]: [`client::UnixSurfaceClient`] implementing `SubmissionPort` and
//!   `EventStreamPort` over the local Unix Domain Socket (`hexcore-protocol` v1).

pub mod auth;
pub mod client;
mod http_routes;
pub mod p256;
mod peercred;
mod registry_store;
pub mod server;
mod uds_fs;
mod uds_v1;
mod v1_events_map;
mod v1_map;
mod warrant_routes;
pub mod webauthn;

pub use auth::{PairingAuth, hmac_sha256};
pub use client::UnixSurfaceClient;
pub use p256::{validate_p256_pubkey_sec1, verify_p256_sha256};
pub use server::{
    DaemonEndpoints, StaticWebAsset, SurfaceDaemonConfig, SurfaceDaemonHandle,
    default_daemon_socket_path, resolve_daemon_socket_path,
};
pub use uds_fs::dispatch_when_ready;
pub use uds_v1::{FnV1Port, ProtocolV1Port};
pub use webauthn::{
    WarrantScope, WarrantVerifyError, WebAuthnAssertion, compute_nobars_warrant_challenge,
    decode_base64url, encode_base64url, verify_webauthn_warrant,
};
