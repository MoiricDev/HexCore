#![forbid(unsafe_code)]

//! Dual-transport native daemon listener (`UnixListener` `0600` + `TcpListener`
//! HTTP/1.1 + SSE) exposing any `SubmissionPort + EventStreamPort` handle to
//! local CLI/TUI/Desktop clients and remote/mobile PWA surfaces with reverse-proxy
//! auth hardening, bounded concurrency, and WebAuthn `P-256` Passkey warrants.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::surface::{EventStreamPort, SubmissionPort, WorkItemId, wire};

use crate::auth::PairingAuth;
use crate::http_routes::dispatch_http_route;
use crate::warrant_routes::{encode_devices_json, json_err_detail};

const MAX_ACTIVE_HTTP_CONNS: usize = 32;
const MAX_LINE_BYTES: u64 = 8 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Immutable web asset entry (`content_type`, `body`) served by the HTTP listener.
#[derive(Clone, Debug)]
pub struct StaticWebAsset {
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Configuration for [`SurfaceDaemonHandle::start`].
pub struct SurfaceDaemonConfig {
    pub unix_socket_path: Option<PathBuf>,
    pub tcp_bind_addr: Option<String>,
    pub auth: Arc<PairingAuth>,
    pub static_assets: BTreeMap<String, StaticWebAsset>,
    pub render_index_html: Arc<dyn Fn() -> String + Send + Sync>,
}

/// Resolved bound addresses of a running daemon.
#[derive(Clone, Debug)]
pub struct DaemonEndpoints {
    pub unix_socket: Option<PathBuf>,
    pub tcp_addr: Option<SocketAddr>,
}

/// Running dual-listener daemon handle with clean RAII shutdown.
pub struct SurfaceDaemonHandle {
    endpoints: DaemonEndpoints,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

struct ConnSlotGuard(Arc<AtomicUsize>);

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SurfaceDaemonHandle {
    /// Binds the configured Unix Domain Socket (`0600`) and/or TCP HTTP+SSE listener.
    pub fn start<P>(cfg: SurfaceDaemonConfig, surface: P) -> Result<Self, String>
    where
        P: SubmissionPort + EventStreamPort + Clone + Send + Sync + 'static,
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        let mut bound_unix = None;
        let mut bound_tcp = None;

        if let Some(sock_path) = cfg.unix_socket_path {
            if let Some(parent) = sock_path.parent()
                && !parent.exists()
            {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create socket dir {}: {e}", parent.display())
                })?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("failed to chmod 0700 {}: {e}", parent.display()))?;
            }
            if sock_path.exists() {
                fs::remove_file(&sock_path).map_err(|e| {
                    format!("failed to unlink stale socket {}: {e}", sock_path.display())
                })?;
            }
            let listener = UnixListener::bind(&sock_path)
                .map_err(|e| format!("failed to bind Unix socket {}: {e}", sock_path.display()))?;
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to chmod 0600 {}: {e}", sock_path.display()))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("failed to set UDS nonblocking: {e}"))?;

            let uds_shutdown = Arc::clone(&shutdown);
            let uds_surface = surface.clone();
            let uds_auth = Arc::clone(&cfg.auth);
            threads.push(thread::spawn(move || {
                run_unix_accept_loop(listener, uds_surface, uds_auth, uds_shutdown);
            }));
            bound_unix = Some(sock_path);
        }

        if let Some(bind_str) = cfg.tcp_bind_addr {
            let listener = TcpListener::bind(&bind_str)
                .map_err(|e| format!("failed to bind TCP {bind_str}: {e}"))?;
            let local_addr = listener
                .local_addr()
                .map_err(|e| format!("failed to query TCP local_addr: {e}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("failed to set TCP nonblocking: {e}"))?;

            let tcp_shutdown = Arc::clone(&shutdown);
            let tcp_auth = Arc::clone(&cfg.auth);
            let assets = Arc::new(cfg.static_assets);
            let render_index = Arc::clone(&cfg.render_index_html);
            threads.push(thread::spawn(move || {
                run_tcp_accept_loop(
                    listener,
                    surface,
                    tcp_auth,
                    assets,
                    render_index,
                    tcp_shutdown,
                );
            }));
            bound_tcp = Some(local_addr);
        }

        Ok(Self {
            endpoints: DaemonEndpoints {
                unix_socket: bound_unix,
                tcp_addr: bound_tcp,
            },
            shutdown,
            threads,
        })
    }

    /// Bound socket / TCP endpoints.
    #[must_use]
    pub const fn endpoints(&self) -> &DaemonEndpoints {
        &self.endpoints
    }

    /// Signals listener threads to stop and cleans up the Unix socket file.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for handle in self.threads.drain(..) {
            if let Err(err) = handle.join() {
                eprintln!("hexcore daemon thread panic: {err:?}");
            }
        }
        if let Some(ref sock) = self.endpoints.unix_socket
            && sock.exists()
            && let Err(err) = fs::remove_file(sock)
        {
            eprintln!("hexcore daemon unlink {}: {err}", sock.display());
        }
    }
}

impl Drop for SurfaceDaemonHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_unix_accept_loop<P>(
    listener: UnixListener,
    surface: P,
    auth: Arc<PairingAuth>,
    shutdown: Arc<AtomicBool>,
) where
    P: SubmissionPort + EventStreamPort + Clone + Send + Sync + 'static,
{
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let mut client_surface = surface.clone();
                let client_auth = Arc::clone(&auth);
                thread::spawn(move || {
                    log_io_err(
                        "UDS",
                        handle_unix_client(stream, &mut client_surface, &client_auth),
                    );
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn handle_unix_client<P>(
    stream: UnixStream,
    surface: &mut P,
    auth: &PairingAuth,
) -> std::io::Result<()>
where
    P: SubmissionPort + EventStreamPort,
{
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let resp = dispatch_uds_json_line(line.trim(), surface, auth);
        writer.write_all(resp.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

fn dispatch_uds_json_line<P>(raw: &str, surface: &mut P, auth: &PairingAuth) -> String
where
    P: SubmissionPort + EventStreamPort,
{
    let Ok(doc) = Json::parse(raw) else {
        return String::from("{\"ok\":false,\"error\":\"invalid_json\"}");
    };
    match doc.field("op").and_then(Json::as_str).unwrap_or("") {
        "submit" => {
            let Some(payload) = doc.field("submission_json").and_then(Json::as_str) else {
                return String::from("{\"ok\":false,\"error\":\"missing_submission_json\"}");
            };
            match wire::decode_submission(payload) {
                Ok(sub) => match surface.submit(sub) {
                    Ok(receipt) => wire::encode_receipt(&receipt),
                    Err(err) => wire::encode_submission_error(&err),
                },
                Err(e) => json_err_detail("transport", &e),
            }
        }
        "snapshot" => match surface.snapshot(parse_work_item_field(&doc)) {
            Ok(snap) => wire::encode_snapshot(&snap),
            Err(e) => format!("{{\"ok\":false,\"error\":\"{e:?}\"}}"),
        },
        "poll_deltas" => {
            let wid = parse_work_item_field(&doc);
            let mut since_seq = 0u64;
            if let Some(n) = doc.field("since_seq").and_then(Json::as_u64_lenient) {
                since_seq = n;
            }
            let max_batch = doc
                .field("max_batch")
                .and_then(Json::as_u64_lenient)
                .unwrap_or(32) as usize;
            match surface.poll_deltas(wid, since_seq, max_batch.max(1)) {
                Ok(batch) => wire::encode_delta_batch(&batch),
                Err(e) => format!("{{\"ok\":false,\"error\":\"{e:?}\"}}"),
            }
        }
        "mint_pair" => {
            let code = auth.mint_pair_code(Duration::from_secs(300));
            let mut out = String::from("{\"ok\":true,\"code\":");
            push_json_escaped(&mut out, &code);
            out.push('}');
            out
        }
        "list_devices" => encode_devices_json(auth),
        "revoke_device" => {
            let subj = doc.field("subject").and_then(Json::as_str).unwrap_or("");
            format!("{{\"ok\":true,\"revoked\":{}}}", auth.revoke_device(subj))
        }
        _ => String::from("{\"ok\":false,\"error\":\"unknown_op\"}"),
    }
}

fn parse_work_item_field(doc: &Json) -> WorkItemId {
    let id = doc
        .field("work_item_id")
        .and_then(|v| {
            v.as_str()
                .and_then(|s| s.parse::<u128>().ok())
                .or_else(|| v.as_u64().map(u128::from))
        })
        .unwrap_or(1);
    WorkItemId(id)
}

fn run_tcp_accept_loop<P>(
    listener: TcpListener,
    surface: P,
    auth: Arc<PairingAuth>,
    assets: Arc<BTreeMap<String, StaticWebAsset>>,
    render_index: Arc<dyn Fn() -> String + Send + Sync>,
    shutdown: Arc<AtomicBool>,
) where
    P: SubmissionPort + EventStreamPort + Clone + Send + Sync + 'static,
{
    let active_conns = Arc::new(AtomicUsize::new(0));
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_ACTIVE_HTTP_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    log_io_err(
                        "HTTP 503",
                        write_http_response(
                            &mut stream,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"ok\":false,\"error\":\"connection_limit_reached\"}",
                        ),
                    );
                    continue;
                }
                let guard = ConnSlotGuard(Arc::clone(&active_conns));
                let mut client_surface = surface.clone();
                let client_auth = Arc::clone(&auth);
                let client_assets = Arc::clone(&assets);
                let client_index = Arc::clone(&render_index);
                let client_shutdown = Arc::clone(&shutdown);
                thread::spawn(move || {
                    let _slot = guard;
                    log_io_err(
                        "HTTP",
                        handle_http_client(
                            stream,
                            peer,
                            &mut client_surface,
                            &client_auth,
                            &client_assets,
                            &*client_index,
                            &client_shutdown,
                        ),
                    );
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
}

#[derive(Default)]
pub(crate) struct ParsedHeaders {
    pub(crate) content_len: usize,
    pub(crate) body_too_large: bool,
    pub(crate) host: Option<String>,
    pub(crate) origin: Option<String>,
    pub(crate) auth_token: Option<String>,
    pub(crate) warrant: Option<String>,
    pub(crate) last_event_id: Option<u64>,
    pub(crate) forwarded: bool,
    pub(crate) https_proto: bool,
}

fn read_headers<R: BufRead>(reader: &mut R) -> std::io::Result<ParsedHeaders> {
    let mut h = ParsedHeaders::default();
    for _ in 0..MAX_HEADERS {
        let mut hdr = String::new();
        let n = read_line_bounded(reader, &mut hdr)?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
        let Some((k, v)) = hdr.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "content-length" => match val.parse::<usize>() {
                Ok(len) if len <= MAX_BODY_BYTES => h.content_len = len,
                Ok(_) => h.body_too_large = true,
                Err(_) => {}
            },
            "host" => h.host = Some(val.to_owned()),
            "origin" => {
                if val.starts_with("https://") {
                    h.https_proto = true;
                }
                h.origin = Some(val.to_owned());
            }
            "authorization" => {
                if let Some(b) = val.strip_prefix("Bearer ") {
                    h.auth_token = Some(b.trim().to_owned());
                }
            }
            "cookie" => {
                if h.auth_token.is_none() {
                    for part in val.split(';') {
                        if let Some(tok) = part.trim().strip_prefix("hx_session=") {
                            h.auth_token = Some(tok.trim().to_owned());
                        }
                    }
                }
            }
            "x-hexcore-warrant" => h.warrant = Some(val.to_owned()),
            "last-event-id" => h.last_event_id = val.parse::<u64>().ok(),
            "x-forwarded-for" | "forwarded" | "cf-connecting-ip" | "tailscale-user-login" => {
                h.forwarded = true;
            }
            "x-forwarded-proto" => {
                h.forwarded = true;
                if val.eq_ignore_ascii_case("https") {
                    h.https_proto = true;
                }
            }
            _ => {}
        }
    }
    Ok(h)
}

fn handle_http_client<P>(
    stream: TcpStream,
    peer: SocketAddr,
    surface: &mut P,
    auth: &PairingAuth,
    assets: &BTreeMap<String, StaticWebAsset>,
    render_index: &(dyn Fn() -> String + Send + Sync),
    shutdown: &AtomicBool,
) -> std::io::Result<()>
where
    P: SubmissionPort + EventStreamPort,
{
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    let mut req_line = String::new();
    if read_line_bounded(&mut reader, &mut req_line)? == 0 {
        return Ok(());
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let (path, query_str) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let hdrs = read_headers(&mut reader)?;
    if hdrs.body_too_large {
        return write_http_response(
            &mut writer,
            "413 Payload Too Large",
            "text/plain; charset=utf-8",
            b"payload too large",
        );
    }
    if hdrs.origin.as_deref().is_some_and(|o| {
        hdrs.host
            .as_deref()
            .is_none_or(|h| !origin_matches_host(o, h))
    }) {
        return write_http_response(
            &mut writer,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"cross-origin request refused",
        );
    }

    let mut body = vec![0u8; hdrs.content_len];
    if hdrs.content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    if method == "GET" && path == "/pair" {
        let code = query_param(query_str, "code").unwrap_or("");
        let label = query_param(query_str, "device");
        if let Some(tok) = auth.exchange_pair_code_labeled(code, label) {
            let secure_attr = if hdrs.https_proto { "; Secure" } else { "" };
            let resp = format!(
                "HTTP/1.1 303 See Other\r\nLocation: /\r\nSet-Cookie: hx_session={tok}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Strict{secure_attr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            writer.write_all(resp.as_bytes())?;
            return writer.flush();
        }
        return write_http_response(
            &mut writer,
            "401 Unauthorized",
            "text/plain; charset=utf-8",
            b"Invalid or expired HexCore pairing code.",
        );
    }

    let is_loopback = peer.ip().is_loopback();
    let tokenless_loopback =
        is_loopback && !hdrs.forwarded && hdrs.auth_token.is_none() && !auth.require_on_loopback();
    if tokenless_loopback && !hdrs.host.as_deref().is_some_and(host_is_loopback) {
        return write_http_response(
            &mut writer,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"unexpected Host header",
        );
    }
    let authorized = tokenless_loopback
        || hdrs
            .auth_token
            .as_deref()
            .is_some_and(|t| auth.verify_session_token(t));
    if !authorized {
        return write_http_response(
            &mut writer,
            "401 Unauthorized",
            "application/json",
            b"{\"ok\":false,\"error\":\"unauthorized\",\"hint\":\"run `hexcore pair` on host PC\"}",
        );
    }

    let req = HttpReq {
        method,
        path,
        query_str,
        hdrs: &hdrs,
        body: &body,
    };
    dispatch_http_route(
        &mut writer,
        &req,
        surface,
        auth,
        assets,
        render_index,
        shutdown,
    )
}

pub(crate) struct HttpReq<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) query_str: &'a str,
    pub(crate) hdrs: &'a ParsedHeaders,
    pub(crate) body: &'a [u8],
}

fn read_line_bounded<R: BufRead>(reader: &mut R, buf: &mut String) -> std::io::Result<usize> {
    let n = reader.by_ref().take(MAX_LINE_BYTES).read_line(buf)?;
    if n as u64 == MAX_LINE_BYTES && !buf.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP line too long",
        ));
    }
    Ok(n)
}

pub(crate) fn strip_host_port(host: &str) -> &str {
    match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(ip, _)| ip),
        None => match host.rsplit_once(':') {
            Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host,
        },
    }
}

fn host_is_loopback(host: &str) -> bool {
    let name = strip_host_port(host);
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn origin_matches_host(origin: &str, host: &str) -> bool {
    origin
        .split_once("://")
        .is_some_and(|(_, authority)| authority.eq_ignore_ascii_case(host))
}

pub(crate) fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

pub(crate) fn query_work_item(query: &str) -> WorkItemId {
    let id = query_param(query, "work_item_id")
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(1);
    WorkItemId(id)
}

pub(crate) fn write_http_response(
    writer: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(hdr.as_bytes())?;
    writer.write_all(body)?;
    writer.flush()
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

/// Resolves the default `0600` Unix Domain Socket path (`$XDG_RUNTIME_DIR/hexcore/daemon.sock`
/// or `/tmp/hexcore-<user>/daemon.sock`).
#[must_use]
pub fn default_daemon_socket_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        return Path::new(&xdg).join("hexcore").join("daemon.sock");
    }
    let user = std::env::var("USER").unwrap_or_else(|_| String::from("local"));
    std::env::temp_dir()
        .join(format!("hexcore-{user}"))
        .join("daemon.sock")
}
