//! Zero-dependency stdlib `TcpStream` HTTP/1.1 client for loopback dev-serve
//! and authenticated private-mesh (`100.64.0.0/10`, `fc00::/7`, `10.77.0.0/24`,
//! `*.ts.net`) streaming with `TCP_NODELAY`, true line-by-line incremental SSE
//! decoding, `X-Acumen-*` edge telemetry, and `/health` + `/v1/edge/status` checks.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::containment::SecretLeaseMaterial;
use hexcore_ports::model::{
    CanonicalJsonSchema, DispatchTiming, ModelPortError, ModelStreamDelta, ProjectedMessage,
    StochasticReceipt, StopReason, StratifiedPrompt, TokenBreakdown,
};

const MAX_HEADER_COUNT: usize = 128;
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
const MAX_STATUS_BODY_BYTES: usize = 256 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_ACUMEN_HEADERS: usize = 32;
const MAX_ACUMEN_HEADER_VAL_BYTES: usize = 256;
const MIN_SERVING_VRAM_HEADROOM_MIB: u64 = 256;
const MIN_SERVING_DRAFT_TAU_MICRO: u64 = 1_000_000;

/// Host classification for validated mesh HTTP endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshHostKind {
    LiteralIp(IpAddr),
    Localhost,
    TailscaleHostname,
}

/// Validated, normalized HTTP endpoint for [`crate::AcumenTransportMode::AuthenticatedMeshHttp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMeshEndpoint {
    pub endpoint: String,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub root_prefix: String,
    pub kind: MeshHostKind,
}

impl ParsedMeshEndpoint {
    #[must_use]
    pub fn chat_completions_path(&self) -> String {
        format!("{}/v1/chat/completions", self.root_prefix)
    }

    #[must_use]
    pub fn edge_status_path(&self) -> String {
        format!("{}/v1/edge/status", self.root_prefix)
    }

    #[must_use]
    pub fn health_path(&self) -> String {
        format!("{}/health", self.root_prefix)
    }
}

/// Parsed `X-Acumen-*` HTTP headers and inline SSE edge telemetry metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AcumenEdgeMetadata {
    /// Mean speculative draft acceptance length in micro-units (`1_000_000` == `1.0`).
    pub draft_tau_micro: Option<u64>,
    /// Active hot-swapped `SkillCapsule` epoch reported by the edge server.
    pub capsule_epoch: Option<u64>,
    /// Turn GPU energy in microjoules (`NVML`).
    pub gpu_nvml_uj: Option<u64>,
    /// Turn CPU energy in microjoules (`RAPL`).
    pub cpu_rapl_uj: Option<u64>,
    /// Count of UTF-8 replacement characters (`U+FFFD`) observed in streamed text deltas.
    pub utf8_fffd_count: u64,
    /// Captured `x-acumen-*` response headers (lowercased key -> value, bounded).
    pub headers: BTreeMap<String, String>,
}

impl AcumenEdgeMetadata {
    /// Returns speculative draft acceptance length as `f64` for display (`O(1)`).
    #[must_use]
    pub fn draft_tau(&self) -> Option<f64> {
        self.draft_tau_micro.map(|m| m as f64 / 1_000_000.0)
    }
}

/// Verified edge appliance report assembled from `GET /health` and `GET /v1/edge/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcumenEdgeStatusReport {
    pub endpoint: String,
    pub health_ok: bool,
    pub appliance_state: String,
    pub mesh_bind_scope: Option<String>,
    pub t0_vram_used_mib: u64,
    pub t0_vram_total_mib: u64,
    pub t0_vram_headroom_mib: u64,
    pub t1_ram_used_mib: u64,
    pub t1_ram_total_mib: Option<u64>,
    pub t2_nvme_cold_fetches: u64,
    pub t2_queue_slack_skipped: u64,
    pub active_capsule_epoch: u64,
    pub draft_accepted_tau_micro: u64,
    pub turn_gpu_nvml_uj: u64,
    pub turn_cpu_rapl_uj: u64,
    pub turn_total_uj: u64,
    pub verified: bool,
}

/// Returns `true` strictly for private encrypted mesh IP ranges:
/// `100.64.0.0/10` (Tailscale CGNAT), `fc00::/7` (IPv6 ULA), and `10.77.0.0/24`.
///
/// Rejects wildcards, `192.168.0.0/16`, other RFC 1918 subnets, loopback,
/// public internet IPs, and IPv4-mapped IPv6 bypasses (`O(1)`).
#[must_use]
pub fn is_allowed_mesh_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_loopback() {
                return false;
            }
            let [a, b, c, _] = v4.octets();
            (a == 100 && (64..=127).contains(&b)) || (a == 10 && b == 77 && c == 0)
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() {
                return false;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_allowed_mesh_ip(IpAddr::V4(mapped_v4));
            }
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Returns `true` strictly for loopback (`127.0.0.0/8`, `::1`) or private encrypted
/// mesh IP ranges ([`is_allowed_mesh_ip`]). Refuses `0.0.0.0`, `[::]`, `192.168.0.0/16`,
/// and public internet IPs (`O(1)`).
#[must_use]
pub fn is_allowed_mesh_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return false;
            }
            v4.is_loopback() || is_allowed_mesh_ip(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return false;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_allowed_mesh_or_loopback_ip(IpAddr::V4(mapped_v4));
            }
            v6.is_loopback() || is_allowed_mesh_ip(IpAddr::V6(v6))
        }
    }
}

fn is_valid_ts_net_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let Some(prefix) = lower.strip_suffix(".ts.net") else {
        return false;
    };
    if prefix.is_empty() || prefix.starts_with('.') || prefix.ends_with('.') {
        return false;
    }
    for label in prefix.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

fn parse_canonical_port(raw: &str) -> Result<u16, ModelPortError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "invalid port `{raw}`"
        )));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "leading zero forbidden in port `{raw}`"
        )));
    }
    let port = raw.parse::<u16>().map_err(|_| {
        ModelPortError::MalformedProtocolFrame(format!("port out of range `{raw}`"))
    })?;
    if port == 0 {
        return Err(ModelPortError::MalformedProtocolFrame(
            "port must be non-zero".into(),
        ));
    }
    Ok(port)
}

/// Validates and parses an authenticated mesh or loopback HTTP endpoint (`O(|endpoint|)`).
///
/// Refuses wildcards (`0.0.0.0`, `[::]`), `192.168.0.0/16`, public internet IPs,
/// non-`http://` schemes, embedded credentials (`user:pass@`), query/fragment
/// suffixes, and control characters / CRLF injection.
pub fn validate_mesh_http_endpoint(endpoint: &str) -> Result<ParsedMeshEndpoint, ModelPortError> {
    let raw = endpoint.trim();
    if raw.is_empty() {
        return Err(ModelPortError::MalformedProtocolFrame(
            "empty Acumen HTTP endpoint".into(),
        ));
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
    {
        return Err(ModelPortError::MalformedProtocolFrame(
            "Acumen HTTP endpoint contains forbidden whitespace, control, or query/fragment bytes"
                .into(),
        ));
    }

    let (has_http_scheme, without_scheme) = if let Some(rest) = raw.strip_prefix("http://") {
        (true, rest)
    } else if raw.contains("://") {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "unsupported scheme in Acumen mesh endpoint `{raw}`; only `http://` over loopback or encrypted mesh is permitted"
        )));
    } else {
        (false, raw)
    };

    let (authority, path_part) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "invalid or credential-bearing authority in endpoint `{raw}`"
        )));
    }

    let (host, port, is_ipv6_bracketed) = if let Some(rest) = authority.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "unterminated IPv6 bracket in `{raw}`"
            )));
        };
        let ip_str = &rest[..close_idx];
        let after = &rest[close_idx + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            parse_canonical_port(port_str)?
        } else if after.is_empty() && has_http_scheme {
            80
        } else {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "invalid IPv6 host:port `{authority}`"
            )));
        };
        (ip_str.to_owned(), port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "unbracketed IPv6 literal `{authority}`"
            )));
        }
        (h.to_owned(), parse_canonical_port(p)?, false)
    } else if has_http_scheme {
        (authority.to_owned(), 80, false)
    } else {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "missing `:port` in endpoint `{raw}`"
        )));
    };

    if host.is_empty() {
        return Err(ModelPortError::MalformedProtocolFrame(
            "empty host in Acumen endpoint".into(),
        ));
    }

    let kind = if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_allowed_mesh_or_loopback_ip(ip) {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "refusing non-loopback / non-mesh HTTP IP `{ip}` fail-closed"
            )));
        }
        MeshHostKind::LiteralIp(ip)
    } else if is_ipv6_bracketed {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "invalid bracketed IPv6 literal `{host}`"
        )));
    } else if host.eq_ignore_ascii_case("localhost") {
        MeshHostKind::Localhost
    } else if is_valid_ts_net_hostname(&host) {
        MeshHostKind::TailscaleHostname
    } else {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "refusing unencrypted HTTP host `{host}`; permitted: loopback, 100.64.0.0/10, fc00::/7, 10.77.0.0/24, or *.ts.net"
        )));
    };

    let trimmed_path = path_part.trim_end_matches('/');
    let root_prefix = trimmed_path
        .strip_suffix("/v1")
        .unwrap_or(trimmed_path)
        .to_owned();
    let host_header = if is_ipv6_bracketed {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let canonical_endpoint = format!("http://{host_header}{trimmed_path}");

    Ok(ParsedMeshEndpoint {
        endpoint: canonical_endpoint,
        host,
        port,
        host_header,
        root_prefix,
        kind,
    })
}

/// Validates a [`SecretLeaseMaterial`] bearer header without ever leaking its contents (`O(B)`).
pub fn validate_bearer_material(secret: &SecretLeaseMaterial) -> Result<(), ModelPortError> {
    if secret.header_name.is_empty()
        || !secret
            .header_name
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && b != b':')
    {
        return Err(ModelPortError::CredentialBoundaryViolation(
            "invalid bearer header name".into(),
        ));
    }
    if secret.raw_value.is_empty() {
        return Err(ModelPortError::CredentialBoundaryViolation(
            "empty bearer token material".into(),
        ));
    }
    if secret.raw_value.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(ModelPortError::CredentialBoundaryViolation(
            "bearer token material contains forbidden control or CRLF bytes".into(),
        ));
    }
    let as_str = std::str::from_utf8(&secret.raw_value).map_err(|_| {
        ModelPortError::CredentialBoundaryViolation(
            "bearer token material is not valid UTF-8".into(),
        )
    })?;
    let trimmed = as_str.trim();
    if trimmed.is_empty() {
        return Err(ModelPortError::CredentialBoundaryViolation(
            "blank bearer token material".into(),
        ));
    }
    if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bearer") {
        let rest = trimmed[6..].trim();
        if rest.is_empty() {
            return Err(ModelPortError::CredentialBoundaryViolation(
                "missing token value after `Bearer` prefix".into(),
            ));
        }
    }
    Ok(())
}

/// Resolves and verifies the target `SocketAddr` against the loopback/mesh IP policy
/// BEFORE connecting, then enables `TCP_NODELAY` and socket timeouts (`O(R)`).
fn connect_validated(
    parsed: &ParsedMeshEndpoint,
    timeout_ms: u64,
) -> Result<TcpStream, ModelPortError> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let resolved_addrs: Vec<SocketAddr> = match parsed.kind {
        MeshHostKind::LiteralIp(ip) => {
            if !is_allowed_mesh_or_loopback_ip(ip) {
                return Err(ModelPortError::MalformedProtocolFrame(format!(
                    "refusing disallowed IP `{ip}`"
                )));
            }
            vec![SocketAddr::new(ip, parsed.port)]
        }
        MeshHostKind::Localhost => {
            let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
                .to_socket_addrs()
                .map_err(|e| ModelPortError::ProviderFault {
                    status: 0,
                    message: format!("resolve `{}`: {e}", parsed.host),
                })?
                .collect();
            if addrs.is_empty() {
                return Err(ModelPortError::ProviderFault {
                    status: 0,
                    message: format!("no addresses resolved for `{}`", parsed.host),
                });
            }
            for addr in &addrs {
                if !addr.ip().is_loopback() {
                    return Err(ModelPortError::MalformedProtocolFrame(format!(
                        "`localhost` resolved to non-loopback IP `{}`; rejected fail-closed",
                        addr.ip()
                    )));
                }
            }
            addrs
        }
        MeshHostKind::TailscaleHostname => {
            let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
                .to_socket_addrs()
                .map_err(|e| ModelPortError::ProviderFault {
                    status: 0,
                    message: format!("resolve `{}`: {e}", parsed.host),
                })?
                .collect();
            if addrs.is_empty() {
                return Err(ModelPortError::ProviderFault {
                    status: 0,
                    message: format!("no mesh addresses resolved for `{}`", parsed.host),
                });
            }
            for addr in &addrs {
                if !is_allowed_mesh_ip(addr.ip()) {
                    return Err(ModelPortError::MalformedProtocolFrame(format!(
                        "mesh hostname `{}` resolved to non-mesh IP `{}`; rejected fail-closed",
                        parsed.host,
                        addr.ip()
                    )));
                }
            }
            addrs
        }
    };

    let mut last_err = None;
    let mut connected = None;
    for sock_addr in resolved_addrs {
        match TcpStream::connect_timeout(&sock_addr, timeout) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let stream = connected.ok_or_else(|| ModelPortError::ProviderFault {
        status: 0,
        message: format!(
            "connect {}: {}",
            parsed.host_header,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| String::from("no reachable address"))
        ),
    })?;
    stream
        .set_nodelay(true)
        .map_err(|e| ModelPortError::ProviderFault {
            status: 0,
            message: format!("set TCP_NODELAY on {}: {e}", parsed.host_header),
        })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

fn disc(partial_visible_bytes: usize) -> ModelPortError {
    ModelPortError::StreamDisconnected {
        partial_visible_bytes,
    }
}

struct ResponseHead {
    status: u16,
    content_len: Option<usize>,
    is_chunked: bool,
    is_sse: bool,
    retry_after_ms: u64,
    edge_meta: AcumenEdgeMetadata,
}

fn read_bounded_line_bytes(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
    partial_visible: usize,
) -> Result<Option<Vec<u8>>, ModelPortError> {
    let mut out = Vec::new();
    loop {
        let avail = reader.fill_buf().map_err(|_| disc(partial_visible))?;
        if avail.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(out))
            };
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                return Err(ModelPortError::MalformedProtocolFrame(format!(
                    "HTTP line exceeds {max_bytes}-byte cap"
                )));
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(Some(out));
        }
        let avail_len = avail.len();
        if out.len().saturating_add(avail_len) > max_bytes {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "HTTP line exceeds {max_bytes}-byte cap"
            )));
        }
        out.extend_from_slice(avail);
        reader.consume(avail_len);
    }
}

fn read_response_head(reader: &mut BufReader<TcpStream>) -> Result<ResponseHead, ModelPortError> {
    let Some(status_bytes) = read_bounded_line_bytes(reader, MAX_HEADER_LINE_BYTES, 0)? else {
        return Err(disc(0));
    };
    let status_line = std::str::from_utf8(&status_bytes)
        .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 status line: {e}")))?;
    let status = parse_status(status_line)?;
    let mut content_len = None;
    let mut is_chunked = false;
    let mut is_sse = false;
    let mut retry_after_ms = 1_000u64;
    let mut edge_meta = AcumenEdgeMetadata::default();

    for _ in 0..MAX_HEADER_COUNT {
        let Some(line_bytes) = read_bounded_line_bytes(reader, MAX_HEADER_LINE_BYTES, 0)? else {
            break;
        };
        let line = std::str::from_utf8(&line_bytes)
            .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 header: {e}")))?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key_lower.as_str() {
                "content-length" => content_len = val.parse::<usize>().ok(),
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    is_chunked = true;
                }
                "content-type" if val.to_ascii_lowercase().contains("text/event-stream") => {
                    is_sse = true;
                }
                "retry-after" => {
                    if let Ok(secs) = val.parse::<u64>() {
                        retry_after_ms = secs.saturating_mul(1_000).max(100);
                    }
                }
                hdr if hdr.starts_with("x-acumen-") => {
                    if edge_meta.headers.len() < MAX_ACUMEN_HEADERS
                        && val.len() <= MAX_ACUMEN_HEADER_VAL_BYTES
                    {
                        edge_meta.headers.insert(hdr.to_owned(), val.to_owned());
                    }
                    ingest_acumen_header(&mut edge_meta, hdr, val);
                }
                _ => {}
            }
        }
    }

    Ok(ResponseHead {
        status,
        content_len,
        is_chunked,
        is_sse,
        retry_after_ms,
        edge_meta,
    })
}

fn ingest_acumen_header(meta: &mut AcumenEdgeMetadata, key_lower: &str, val: &str) {
    match key_lower {
        "x-acumen-draft-tau" => {
            if let Some(micro) = parse_decimal_to_micro(val) {
                meta.draft_tau_micro = Some(micro);
            }
        }
        "x-acumen-draft-tau-micro" | "x-acumen-draft-accepted-tau-micro" => {
            if let Ok(n) = val.parse::<u64>() {
                meta.draft_tau_micro = Some(n);
            }
        }
        "x-acumen-capsule-epoch" | "x-acumen-active-capsule-epoch" => {
            if let Ok(n) = val.parse::<u64>() {
                meta.capsule_epoch = Some(n);
            }
        }
        "x-acumen-gpu-nvml-uj" | "x-acumen-turn-gpu-nvml-uj" => {
            if let Ok(n) = val.parse::<u64>() {
                meta.gpu_nvml_uj = Some(n);
            }
        }
        "x-acumen-cpu-rapl-uj" | "x-acumen-turn-cpu-rapl-uj" => {
            if let Ok(n) = val.parse::<u64>() {
                meta.cpu_rapl_uj = Some(n);
            }
        }
        _ => {}
    }
}

/// Parses a non-negative decimal string (e.g. `"2.75"`) into exact micro-units (`2_750_000`) (`O(|s|)`).
fn parse_decimal_to_micro(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return None;
    }
    let (int_part, frac_part) = match trimmed.split_once('.') {
        Some((i, f)) => (i, f),
        None => (trimmed, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole = int_part.parse::<u64>().ok()?;
    let mut frac_micro = 0u64;
    let mut scale = 100_000u64;
    for b in frac_part.bytes().take(6) {
        frac_micro += u64::from(b - b'0') * scale;
        scale /= 10;
    }
    whole.checked_mul(1_000_000)?.checked_add(frac_micro)
}

fn json_number_to_micro(val: &Json) -> Option<u64> {
    match val {
        Json::Uint(n) => n.checked_mul(1_000_000),
        Json::Int(n) if *n >= 0 => (*n as u64).checked_mul(1_000_000),
        Json::Float(f) if f.is_finite() && *f >= 0.0 => {
            let scaled = (*f * 1_000_000.0).round();
            if scaled.is_finite() && scaled >= 0.0 && scaled <= (u64::MAX as f64) {
                Some(scaled as u64)
            } else {
                None
            }
        }
        Json::Str(s) => parse_decimal_to_micro(s),
        _ => None,
    }
}

fn ingest_edge_json_fields(meta: &mut AcumenEdgeMetadata, obj: &Json) {
    if let Some(m) = obj
        .field("draft_accepted_tau_micro")
        .or_else(|| obj.field("draft_tau_micro"))
        .and_then(Json::as_u64)
    {
        meta.draft_tau_micro = Some(m);
    } else if let Some(v) = obj.field("draft_tau").and_then(json_number_to_micro) {
        meta.draft_tau_micro = Some(v);
    }
    if let Some(ep) = obj
        .field("active_capsule_epoch")
        .or_else(|| obj.field("capsule_epoch"))
        .and_then(Json::as_u64)
    {
        meta.capsule_epoch = Some(ep);
    }
    if let Some(g) = obj
        .field("turn_gpu_nvml_uj")
        .or_else(|| obj.field("gpu_nvml_uj"))
        .and_then(Json::as_u64)
    {
        meta.gpu_nvml_uj = Some(g);
    }
    if let Some(c) = obj
        .field("turn_cpu_rapl_uj")
        .or_else(|| obj.field("cpu_rapl_uj"))
        .and_then(Json::as_u64)
    {
        meta.cpu_rapl_uj = Some(c);
    }
}

/// Incremental HTTP/1.1 body line reader supporting raw streaming, `Content-Length`,
/// and `Transfer-Encoding: chunked` without buffering the response to EOF.
struct HttpLineReader {
    reader: BufReader<TcpStream>,
    is_chunked: bool,
    content_remaining: Option<usize>,
    chunk_remaining: usize,
    eof: bool,
}

impl HttpLineReader {
    fn new(reader: BufReader<TcpStream>, is_chunked: bool, content_len: Option<usize>) -> Self {
        Self {
            reader,
            is_chunked,
            content_remaining: if is_chunked { None } else { content_len },
            chunk_remaining: 0,
            eof: false,
        }
    }

    /// Reads the next `\n`-terminated line strictly as UTF-8 as soon as it arrives (`O(|line|)`).
    fn read_next_line(&mut self, partial_visible: usize) -> Result<Option<String>, ModelPortError> {
        if self.eof {
            return Ok(None);
        }
        let bytes = if self.is_chunked {
            self.read_chunked_line(partial_visible)?
        } else {
            self.read_plain_line(partial_visible)?
        };
        let Some(raw) = bytes else {
            return Ok(None);
        };
        let line = String::from_utf8(raw).map_err(|e| {
            ModelPortError::MalformedProtocolFrame(format!("invalid UTF-8 in SSE stream: {e}"))
        })?;
        Ok(Some(line))
    }

    fn read_plain_line(
        &mut self,
        partial_visible: usize,
    ) -> Result<Option<Vec<u8>>, ModelPortError> {
        let mut out = Vec::new();
        loop {
            if let Some(rem) = self.content_remaining
                && rem == 0
            {
                self.eof = true;
                return if out.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(out))
                };
            }
            let avail = self.reader.fill_buf().map_err(|_| disc(partial_visible))?;
            if avail.is_empty() {
                self.eof = true;
                return if out.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(out))
                };
            }
            let max_from_buf = match self.content_remaining {
                Some(rem) => avail.len().min(rem),
                None => avail.len(),
            };
            let slice = &avail[..max_from_buf];
            if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if out.len().saturating_add(take) > MAX_SSE_LINE_BYTES {
                    return Err(ModelPortError::MalformedProtocolFrame(
                        "SSE line exceeds cap".into(),
                    ));
                }
                out.extend_from_slice(&slice[..take]);
                self.reader.consume(take);
                if let Some(rem) = self.content_remaining.as_mut() {
                    *rem = rem.saturating_sub(take);
                }
                return Ok(Some(out));
            }
            if out.len().saturating_add(max_from_buf) > MAX_SSE_LINE_BYTES {
                return Err(ModelPortError::MalformedProtocolFrame(
                    "SSE line exceeds cap".into(),
                ));
            }
            out.extend_from_slice(slice);
            self.reader.consume(max_from_buf);
            if let Some(rem) = self.content_remaining.as_mut() {
                *rem = rem.saturating_sub(max_from_buf);
            }
        }
    }

    fn read_chunked_line(
        &mut self,
        partial_visible: usize,
    ) -> Result<Option<Vec<u8>>, ModelPortError> {
        let mut out = Vec::new();
        loop {
            if self.chunk_remaining == 0 {
                let Some(size_bytes) = read_bounded_line_bytes(
                    &mut self.reader,
                    MAX_HEADER_LINE_BYTES,
                    partial_visible,
                )?
                else {
                    self.eof = true;
                    return if out.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(out))
                    };
                };
                let size_str = std::str::from_utf8(&size_bytes).map_err(|e| {
                    ModelPortError::MalformedProtocolFrame(format!("utf8 chunk size: {e}"))
                })?;
                let hex = size_str.split(';').next().unwrap_or("").trim();
                let len = usize::from_str_radix(hex, 16).map_err(|_| {
                    ModelPortError::MalformedProtocolFrame(format!("bad hex chunk size `{hex}`"))
                })?;
                if len == 0 {
                    self.eof = true;
                    return if out.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(out))
                    };
                }
                if len > crate::wire::MAX_UDS_FRAME_BYTES {
                    return Err(ModelPortError::MalformedProtocolFrame(
                        "HTTP chunk size exceeds cap".into(),
                    ));
                }
                self.chunk_remaining = len;
            }

            let avail = self.reader.fill_buf().map_err(|_| disc(partial_visible))?;
            if avail.is_empty() {
                self.eof = true;
                return Err(disc(partial_visible));
            }
            let max_from_buf = avail.len().min(self.chunk_remaining);
            let slice = &avail[..max_from_buf];
            if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if out.len().saturating_add(take) > MAX_SSE_LINE_BYTES {
                    return Err(ModelPortError::MalformedProtocolFrame(
                        "SSE chunked line exceeds cap".into(),
                    ));
                }
                out.extend_from_slice(&slice[..take]);
                self.reader.consume(take);
                self.chunk_remaining -= take;
                if self.chunk_remaining == 0 {
                    self.consume_chunk_crlf(partial_visible)?;
                }
                return Ok(Some(out));
            }
            if out.len().saturating_add(max_from_buf) > MAX_SSE_LINE_BYTES {
                return Err(ModelPortError::MalformedProtocolFrame(
                    "SSE chunked line exceeds cap".into(),
                ));
            }
            out.extend_from_slice(slice);
            self.reader.consume(max_from_buf);
            self.chunk_remaining -= max_from_buf;
            if self.chunk_remaining == 0 {
                self.consume_chunk_crlf(partial_visible)?;
            }
        }
    }

    fn consume_chunk_crlf(&mut self, partial_visible: usize) -> Result<(), ModelPortError> {
        let mut crlf = [0u8; 2];
        self.reader
            .read_exact(&mut crlf)
            .map_err(|_| disc(partial_visible))
    }
}

/// True lazy line-by-line incremental SSE [`Iterator`] over `BufReader<TcpStream>`.
///
/// Never buffers the HTTP body to EOF: each `next()` call yields deltas from the
/// arriving SSE `data:` line immediately upon TCP receipt.
pub struct IncrementalSseStream {
    line_reader: HttpLineReader,
    model_id: String,
    started_at: Instant,
    ttft_ns: Option<u64>,
    sse_frames: u32,
    visible_bytes: usize,
    stop_reason: StopReason,
    usage: TokenBreakdown,
    edge_meta: AcumenEdgeMetadata,
    shared_meta: Arc<Mutex<AcumenEdgeMetadata>>,
    pending: VecDeque<ModelStreamDelta>,
    current_event: Option<String>,
    finished: bool,
}

impl IncrementalSseStream {
    fn sync_meta(&self) {
        if let Ok(mut guard) = self.shared_meta.lock() {
            *guard = self.edge_meta.clone();
        }
    }

    fn seal_stream(&mut self) {
        self.finished = true;
        self.sync_meta();
        let stream_ns = self
            .started_at
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64;
        let ttft_ns = self.ttft_ns.unwrap_or(stream_ns);
        let timing = DispatchTiming {
            ttft_ns,
            stream_ns,
            sse_frames: self.sse_frames,
            capacity_retries: 0,
        };
        self.pending.push_back(ModelStreamDelta::StreamTiming {
            ttft_ns,
            stream_ns,
            sse_frames: self.sse_frames,
            capacity_retries: 0,
        });
        self.pending
            .push_back(ModelStreamDelta::TurnSealed(StochasticReceipt {
                output: self.stop_reason.clone(),
                usage: self.usage,
                timing,
                cache_hit_bytes: 0,
                model_fingerprint: Box::from(self.model_id.as_str()),
            }));
    }
}

impl Iterator for IncrementalSseStream {
    type Item = Result<ModelStreamDelta, ModelPortError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(delta) = self.pending.pop_front() {
                return Some(Ok(delta));
            }
            if self.finished {
                return None;
            }
            let line = match self.line_reader.read_next_line(self.visible_bytes) {
                Ok(Some(l)) => l,
                Ok(None) => {
                    self.seal_stream();
                    continue;
                }
                Err(e) => {
                    self.finished = true;
                    self.sync_meta();
                    return Some(Err(e));
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                self.current_event = None;
                continue;
            }
            if trimmed.starts_with(':') {
                continue;
            }
            if let Some(ev_name) = trimmed.strip_prefix("event:") {
                self.current_event = Some(ev_name.trim().to_owned());
                continue;
            }
            let Some(data) = trimmed.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() {
                continue;
            }
            if data == "[DONE]" {
                self.current_event = None;
                self.seal_stream();
                continue;
            }
            self.sse_frames = self.sse_frames.saturating_add(1);
            let json = match Json::parse(data) {
                Ok(v) => v,
                Err(e) => {
                    self.finished = true;
                    self.sync_meta();
                    return Some(Err(ModelPortError::MalformedProtocolFrame(e)));
                }
            };
            let active_event = self.current_event.take();
            if active_event.as_deref() == Some("moe_escalate")
                && let Some(sig) = crate::escalation::parse_moe_escalate_json(&json)
            {
                self.pending.push_back(ModelStreamDelta::MoeEscalate(sig));
                continue;
            }

            ingest_edge_json_fields(&mut self.edge_meta, &json);
            for sub in ["usage", "edge_metadata", "acumen", "x_acumen", "metadata"] {
                if let Some(sub_obj) = json.field(sub) {
                    ingest_edge_json_fields(&mut self.edge_meta, sub_obj);
                }
            }

            if let Some(choice) = json
                .field("choices")
                .and_then(Json::as_array)
                .and_then(|a| a.first())
            {
                let mut local = Vec::new();
                push_choice_deltas(choice, "delta", &mut local);
                for delta in local {
                    match &delta {
                        ModelStreamDelta::VisibleTextDelta(s) => {
                            if self.ttft_ns.is_none() {
                                self.ttft_ns = Some(
                                    self.started_at
                                        .elapsed()
                                        .as_nanos()
                                        .min(u128::from(u64::MAX))
                                        as u64,
                                );
                            }
                            self.visible_bytes = self.visible_bytes.saturating_add(s.len());
                            self.edge_meta.utf8_fffd_count =
                                self.edge_meta.utf8_fffd_count.saturating_add(
                                    s.chars().filter(|&c| c == '\u{FFFD}').count() as u64,
                                );
                        }
                        ModelStreamDelta::ReasoningDelta(s) => {
                            if self.ttft_ns.is_none() {
                                self.ttft_ns = Some(
                                    self.started_at
                                        .elapsed()
                                        .as_nanos()
                                        .min(u128::from(u64::MAX))
                                        as u64,
                                );
                            }
                            self.edge_meta.utf8_fffd_count =
                                self.edge_meta.utf8_fffd_count.saturating_add(
                                    s.chars().filter(|&c| c == '\u{FFFD}').count() as u64,
                                );
                        }
                        _ => {}
                    }
                    self.pending.push_back(delta);
                }
                if let Some(fr) = choice.field("finish_reason").and_then(Json::as_str) {
                    self.stop_reason = map_finish_reason(fr);
                }
            }
            if let Some(u) = json.field("usage") {
                let mut local = Vec::new();
                self.usage = push_usage(u, &mut local);
                for d in local {
                    self.pending.push_back(d);
                }
            }
            self.sync_meta();
        }
    }
}

/// Unified stream iterator returned by HTTP chat endpoints: either lazy incremental SSE
/// or a pre-parsed single JSON completion.
pub enum HttpChatStream {
    IncrementalSse(Box<IncrementalSseStream>),
    Buffered(std::vec::IntoIter<Result<ModelStreamDelta, ModelPortError>>),
}

impl Iterator for HttpChatStream {
    type Item = Result<ModelStreamDelta, ModelPortError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::IncrementalSse(s) => s.next(),
            Self::Buffered(iter) => iter.next(),
        }
    }
}

/// Opens an incremental HTTP/1.1 streaming chat request to `parsed` (`O(B_req)`).
///
/// For `text/event-stream` responses, returns [`HttpChatStream::IncrementalSse`]
/// immediately after parsing headers without reading the body to EOF.
pub fn open_http_chat_stream(
    parsed: &ParsedMeshEndpoint,
    bearer_token: Option<&SecretLeaseMaterial>,
    timeout_ms: u64,
    model_id: &str,
    prompt: &StratifiedPrompt,
    schema: Option<&CanonicalJsonSchema>,
    shared_meta: Arc<Mutex<AcumenEdgeMetadata>>,
) -> Result<HttpChatStream, ModelPortError> {
    let body = encode_chat_body(model_id, prompt, schema);
    let started_at = Instant::now();
    let mut stream = connect_validated(parsed, timeout_ms)?;

    let path = parsed.chat_completions_path();
    write_http_request(
        &mut stream,
        "POST",
        &path,
        &parsed.host_header,
        bearer_token,
        Some(body.as_bytes()),
    )?;

    let mut reader = BufReader::new(stream);
    let head = read_response_head(&mut reader)?;
    if let Ok(mut guard) = shared_meta.lock() {
        *guard = head.edge_meta.clone();
    }

    if head.status == 429 {
        return Err(ModelPortError::RateLimited {
            retry_after_ms: head.retry_after_ms,
        });
    }
    if head.status >= 400 {
        let err_bytes = read_bounded_body(
            &mut reader,
            head.is_chunked,
            head.content_len,
            MAX_ERROR_BODY_BYTES,
        )
        .unwrap_or_default();
        let err_msg = String::from_utf8_lossy(&err_bytes).into_owned();
        return Err(ModelPortError::ProviderFault {
            status: head.status,
            message: err_msg,
        });
    }

    if head.is_sse {
        let line_reader = HttpLineReader::new(reader, head.is_chunked, head.content_len);
        return Ok(HttpChatStream::IncrementalSse(Box::new(
            IncrementalSseStream {
                line_reader,
                model_id: model_id.to_owned(),
                started_at,
                ttft_ns: None,
                sse_frames: 0,
                visible_bytes: 0,
                stop_reason: StopReason::EndTurn,
                usage: TokenBreakdown::default(),
                edge_meta: head.edge_meta,
                shared_meta,
                pending: VecDeque::new(),
                current_event: None,
                finished: false,
            },
        )));
    }

    // Non-SSE response: read bounded body and decode JSON completion (or fallback SSE)
    let body_bytes = read_bounded_body(
        &mut reader,
        head.is_chunked,
        head.content_len,
        crate::wire::MAX_UDS_FRAME_BYTES,
    )?;
    let body_str = String::from_utf8(body_bytes)
        .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 http body: {e}")))?;
    let mut edge_meta = head.edge_meta;
    let deltas = if body_str.trim_start().starts_with("data:")
        || body_str.trim_start().starts_with("event:")
    {
        parse_sse_stream_buffered(&body_str, model_id, &mut edge_meta)?
    } else {
        parse_json_completion(&body_str, model_id, &mut edge_meta)?
    };
    if let Ok(mut guard) = shared_meta.lock() {
        *guard = edge_meta;
    }
    let items: Vec<Result<ModelStreamDelta, ModelPortError>> = deltas.into_iter().map(Ok).collect();
    Ok(HttpChatStream::Buffered(items.into_iter()))
}

/// Streams a chat turn over validated loopback/mesh HTTP invoking `on_delta`
/// incrementally for every arriving SSE delta (`O(B_req + B_resp)`).
#[allow(clippy::too_many_arguments)]
pub fn stream_chat<F>(
    parsed: &ParsedMeshEndpoint,
    bearer_token: Option<&SecretLeaseMaterial>,
    timeout_ms: u64,
    model_id: &str,
    prompt: &StratifiedPrompt,
    schema: Option<&CanonicalJsonSchema>,
    shared_meta: Arc<Mutex<AcumenEdgeMetadata>>,
    mut on_delta: F,
) -> Result<AcumenEdgeMetadata, ModelPortError>
where
    F: FnMut(ModelStreamDelta) -> Result<(), ModelPortError>,
{
    let stream = open_http_chat_stream(
        parsed,
        bearer_token,
        timeout_ms,
        model_id,
        prompt,
        schema,
        Arc::clone(&shared_meta),
    )?;
    for item in stream {
        let delta = item?;
        on_delta(delta)?;
    }
    let meta = shared_meta.lock().map(|g| g.clone()).unwrap_or_default();
    Ok(meta)
}

/// Executes a `POST /v1/chat/completions` request over loopback TCP (`O(B_req + B_resp)`).
pub fn exchange_loopback_http(
    addr: &str,
    timeout_ms: u64,
    model_id: &str,
    prompt: &StratifiedPrompt,
    schema: Option<&CanonicalJsonSchema>,
) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
    let parsed = validate_mesh_http_endpoint(addr)?;
    let shared_meta = Arc::new(Mutex::new(AcumenEdgeMetadata::default()));
    let mut deltas = Vec::new();
    stream_chat(
        &parsed,
        None,
        timeout_ms,
        model_id,
        prompt,
        schema,
        shared_meta,
        |d| {
            deltas.push(d);
            Ok(())
        },
    )?;
    Ok(deltas)
}

/// Queries `GET /health` and `GET /v1/edge/status` over validated loopback/mesh HTTP
/// and enforces strict JSON + 3-pipe VRAM/RAM/NVMe + epoch + draft tau + dual-rail invariants.
pub fn verify_edge_status(
    parsed: &ParsedMeshEndpoint,
    bearer_token: Option<&SecretLeaseMaterial>,
    timeout_ms: u64,
) -> Result<AcumenEdgeStatusReport, ModelPortError> {
    // 1. GET /health
    let health_json =
        http_get_strict_json(parsed, &parsed.health_path(), bearer_token, timeout_ms)?;
    let health_obj = health_json.as_object().ok_or_else(|| {
        ModelPortError::MalformedProtocolFrame("/health response must be a JSON object".into())
    })?;
    let health_ok_bool = health_obj.get("ok").and_then(Json::as_bool);
    let health_status_str = health_obj.get("status").and_then(Json::as_str);
    let health_ok = match (health_ok_bool, health_status_str) {
        (Some(false), _) => false,
        (Some(true), None) => true,
        (Some(true), Some(s)) => matches!(s, "ok" | "healthy" | "serving" | "idle_parked"),
        (None, Some(s)) => matches!(s, "ok" | "healthy" | "serving" | "idle_parked"),
        (None, None) => false,
    };
    if !health_ok {
        return Err(ModelPortError::ProviderFault {
            status: 503,
            message: String::from("edge /health check reported unhealthy state"),
        });
    }

    // 2. GET /v1/edge/status
    let status_json =
        http_get_strict_json(parsed, &parsed.edge_status_path(), bearer_token, timeout_ms)?;
    let status_obj = status_json.as_object().ok_or_else(|| {
        ModelPortError::MalformedProtocolFrame(
            "/v1/edge/status response must be a JSON object".into(),
        )
    })?;

    let appliance_state = status_obj
        .get("appliance_state")
        .or_else(|| status_obj.get("status"))
        .and_then(Json::as_str)
        .ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(
                "/v1/edge/status missing string `appliance_state`".into(),
            )
        })?
        .to_owned();
    let mesh_bind_scope = status_obj
        .get("mesh_bind_scope")
        .and_then(Json::as_str)
        .map(str::to_owned);

    let t0_vram_used_mib = extract_req_u64(
        &status_json,
        &["t0_vram_used_mib", "vram_used_mib"],
        Some(("pipes", "vram", "used_mib")),
    )?;
    let t0_vram_total_mib = extract_req_u64(
        &status_json,
        &["t0_vram_total_mib", "vram_total_mib"],
        Some(("pipes", "vram", "total_mib")),
    )?;
    let t1_ram_used_mib = extract_req_u64(
        &status_json,
        &["t1_ram_used_mib", "ram_used_mib"],
        Some(("pipes", "ram", "used_mib")),
    )?;
    let t1_ram_total_mib = status_obj
        .get("t1_ram_total_mib")
        .or_else(|| status_obj.get("ram_total_mib"))
        .and_then(Json::as_u64);
    let t2_nvme_cold_fetches = extract_req_u64(
        &status_json,
        &["t2_nvme_cold_fetches", "nvme_cold_fetches"],
        Some(("pipes", "nvme", "cold_fetches")),
    )?;
    let t2_queue_slack_skipped = status_obj
        .get("t2_queue_slack_skipped")
        .or_else(|| status_obj.get("nvme_queue_slack_skipped"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let active_capsule_epoch = extract_req_u64(
        &status_json,
        &["active_capsule_epoch", "capsule_epoch"],
        None,
    )?;
    let draft_accepted_tau_micro = status_obj
        .get("draft_accepted_tau_micro")
        .or_else(|| status_obj.get("draft_tau_micro"))
        .and_then(Json::as_u64)
        .or_else(|| status_obj.get("draft_tau").and_then(json_number_to_micro))
        .ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(
                "/v1/edge/status missing `draft_accepted_tau_micro` / `draft_tau`".into(),
            )
        })?;
    let turn_gpu_nvml_uj =
        extract_req_u64(&status_json, &["turn_gpu_nvml_uj", "gpu_nvml_uj"], None)?;
    let turn_cpu_rapl_uj =
        extract_req_u64(&status_json, &["turn_cpu_rapl_uj", "cpu_rapl_uj"], None)?;
    let turn_total_uj = turn_gpu_nvml_uj
        .checked_add(turn_cpu_rapl_uj)
        .ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(
                "dual-rail energy summation overflowed u64".into(),
            )
        })?;

    if t0_vram_used_mib > t0_vram_total_mib {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "invalid VRAM telemetry: used {t0_vram_used_mib} MiB > total {t0_vram_total_mib} MiB"
        )));
    }
    let t0_vram_headroom_mib = t0_vram_total_mib - t0_vram_used_mib;

    match appliance_state.as_str() {
        "serving" => {
            if t0_vram_headroom_mib < MIN_SERVING_VRAM_HEADROOM_MIB {
                return Err(ModelPortError::ProviderFault {
                    status: 503,
                    message: format!(
                        "serving VRAM headroom {t0_vram_headroom_mib} MiB below {MIN_SERVING_VRAM_HEADROOM_MIB} MiB safety floor"
                    ),
                });
            }
            if draft_accepted_tau_micro < MIN_SERVING_DRAFT_TAU_MICRO {
                return Err(ModelPortError::ProviderFault {
                    status: 503,
                    message: format!(
                        "serving draft_accepted_tau_micro {draft_accepted_tau_micro} below {MIN_SERVING_DRAFT_TAU_MICRO}"
                    ),
                });
            }
            if turn_gpu_nvml_uj == 0 || turn_cpu_rapl_uj == 0 {
                return Err(ModelPortError::ProviderFault {
                    status: 503,
                    message: String::from(
                        "serving dual-rail energy must report non-zero GPU NVML and CPU RAPL uJ",
                    ),
                });
            }
        }
        "idle_parked" => {
            if t0_vram_used_mib != 0 {
                return Err(ModelPortError::ProviderFault {
                    status: 503,
                    message: format!(
                        "idle_parked appliance retained {t0_vram_used_mib} MiB VRAM (expected 0)"
                    ),
                });
            }
        }
        other => {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "unsupported appliance_state `{other}`; expected `serving` or `idle_parked`"
            )));
        }
    }

    Ok(AcumenEdgeStatusReport {
        endpoint: parsed.endpoint.clone(),
        health_ok,
        appliance_state,
        mesh_bind_scope,
        t0_vram_used_mib,
        t0_vram_total_mib,
        t0_vram_headroom_mib,
        t1_ram_used_mib,
        t1_ram_total_mib,
        t2_nvme_cold_fetches,
        t2_queue_slack_skipped,
        active_capsule_epoch,
        draft_accepted_tau_micro,
        turn_gpu_nvml_uj,
        turn_cpu_rapl_uj,
        turn_total_uj,
        verified: true,
    })
}

fn extract_req_u64(
    root: &Json,
    top_keys: &[&str],
    nested: Option<(&str, &str, &str)>,
) -> Result<u64, ModelPortError> {
    for key in top_keys {
        if let Some(val) = root.field(key) {
            return val.as_u64().ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(format!(
                    "field `{key}` must be a lossless non-negative u64"
                ))
            });
        }
    }
    if let Some((a, b, c)) = nested
        && let Some(val) = root
            .field(a)
            .and_then(|x| x.field(b))
            .and_then(|x| x.field(c))
    {
        return val.as_u64().ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(format!(
                "field `{a}.{b}.{c}` must be a lossless non-negative u64"
            ))
        });
    }
    Err(ModelPortError::MalformedProtocolFrame(format!(
        "/v1/edge/status missing required u64 field `{}`",
        top_keys.first().copied().unwrap_or("unknown")
    )))
}

fn validate_strict_json_value(val: &Json) -> Result<(), ModelPortError> {
    match val {
        Json::Null => Err(ModelPortError::MalformedProtocolFrame(
            "strict JSON response forbids `null`".into(),
        )),
        Json::Float(f) => {
            if !f.is_finite()
                || !(*f as f32).is_finite()
                || (*f == 0.0 && f.is_sign_negative())
                || (*f < 0.0 && (*f as f32) == 0.0)
            {
                return Err(ModelPortError::MalformedProtocolFrame(
                    "strict JSON response forbids non-finite, f32-overflow, or negative-zero/underflow floats"
                        .into(),
                ));
            }
            Ok(())
        }
        Json::Array(items) => {
            for item in items {
                validate_strict_json_value(item)?;
            }
            Ok(())
        }
        Json::Object(map) => {
            for v in map.values() {
                validate_strict_json_value(v)?;
            }
            Ok(())
        }
        Json::Bool(_) | Json::Uint(_) | Json::Int(_) | Json::Str(_) => Ok(()),
    }
}

fn http_get_strict_json(
    parsed: &ParsedMeshEndpoint,
    path: &str,
    bearer_token: Option<&SecretLeaseMaterial>,
    timeout_ms: u64,
) -> Result<Json, ModelPortError> {
    let mut stream = connect_validated(parsed, timeout_ms)?;
    write_http_request(
        &mut stream,
        "GET",
        path,
        &parsed.host_header,
        bearer_token,
        None,
    )?;
    let mut reader = BufReader::new(stream);
    let head = read_response_head(&mut reader)?;
    if head.status == 429 {
        return Err(ModelPortError::RateLimited {
            retry_after_ms: head.retry_after_ms,
        });
    }
    let body_bytes = read_bounded_body(
        &mut reader,
        head.is_chunked,
        head.content_len,
        MAX_STATUS_BODY_BYTES,
    )?;
    if head.status >= 400 {
        return Err(ModelPortError::ProviderFault {
            status: head.status,
            message: String::from_utf8_lossy(&body_bytes).into_owned(),
        });
    }
    let body_str = std::str::from_utf8(&body_bytes)
        .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 status body: {e}")))?;
    let json = Json::parse_strict(body_str).map_err(ModelPortError::MalformedProtocolFrame)?;
    validate_strict_json_value(&json)?;
    Ok(json)
}

fn write_http_request(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    host_header: &str,
    bearer_token: Option<&SecretLeaseMaterial>,
    body: Option<&[u8]>,
) -> Result<(), ModelPortError> {
    let mut req = Vec::with_capacity(256 + body.map_or(0, <[u8]>::len));
    let _ = write!(
        &mut req,
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n"
    );
    if let Some(secret) = bearer_token {
        req.extend_from_slice(secret.header_name.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(&secret.raw_value);
        req.extend_from_slice(b"\r\n");
    }
    if let Some(payload) = body {
        let _ = write!(
            &mut req,
            "Content-Type: application/json\r\nAccept: text/event-stream, application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        req.extend_from_slice(payload);
    } else {
        req.extend_from_slice(b"Accept: application/json\r\nConnection: close\r\n\r\n");
    }
    let write_res = stream.write_all(&req).and_then(|()| stream.flush());
    // Zeroize request buffer containing bearer header before dropping
    for byte in &mut req {
        *byte = core::hint::black_box(0);
    }
    core::hint::black_box(req.as_mut_slice());
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    write_res.map_err(|_| disc(0))
}

fn read_bounded_body(
    reader: &mut BufReader<TcpStream>,
    is_chunked: bool,
    content_len: Option<usize>,
    max_bytes: usize,
) -> Result<Vec<u8>, ModelPortError> {
    if is_chunked {
        return read_chunked_body(reader, max_bytes);
    }
    if let Some(len) = content_len {
        if len > max_bytes {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "HTTP body length {len} exceeds {max_bytes}-byte cap"
            )));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| disc(0))?;
        return Ok(buf);
    }
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).map_err(|_| disc(out.len()))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "HTTP body exceeds {max_bytes}-byte cap"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn read_chunked_body(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> Result<Vec<u8>, ModelPortError> {
    let mut out = Vec::new();
    while let Some(size_bytes) = read_bounded_line_bytes(reader, MAX_HEADER_LINE_BYTES, out.len())?
    {
        let size_line = std::str::from_utf8(&size_bytes)
            .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 chunk size: {e}")))?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| ModelPortError::MalformedProtocolFrame("bad hex chunk size".into()))?;
        if len == 0 {
            break;
        }
        if out.len().saturating_add(len) > max_bytes {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "chunked HTTP body exceeds {max_bytes}-byte cap"
            )));
        }
        let mut chunk = vec![0u8; len];
        reader.read_exact(&mut chunk).map_err(|_| disc(out.len()))?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

fn encode_chat_body(
    model_id: &str,
    prompt: &StratifiedPrompt,
    schema: Option<&CanonicalJsonSchema>,
) -> String {
    let mut out = String::with_capacity(prompt.total_bytes() + 256);
    out.push_str("{\"model\":");
    push_json_escaped(&mut out, model_id);
    if prompt.max_output_tokens > 0 {
        out.push_str(&format!(",\"max_tokens\":{}", prompt.max_output_tokens));
    }
    out.push_str(",\"stream\":true,\"messages\":[");
    if let Some(structured) = &prompt.structured {
        for (i, msg) in structured.messages.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            match msg {
                ProjectedMessage::System(s) => push_role_msg(&mut out, "system", s),
                ProjectedMessage::User(s) => push_role_msg(&mut out, "user", s),
                ProjectedMessage::Assistant { content, .. } => {
                    push_role_msg(&mut out, "assistant", content)
                }
                ProjectedMessage::Tool { content, .. } => push_role_msg(&mut out, "tool", content),
            }
        }
    } else {
        push_role_msg(
            &mut out,
            "system",
            &String::from_utf8_lossy(&prompt.zone1_immutable_prefix),
        );
        out.push(',');
        let mut user = String::from_utf8_lossy(&prompt.zone2_event_surface).into_owned();
        if !prompt.zone3_volatile_tail.is_empty() {
            user.push('\n');
            user.push_str(&String::from_utf8_lossy(&prompt.zone3_volatile_tail));
        }
        push_role_msg(&mut out, "user", &user);
    }
    out.push(']');
    if let Some(s) = schema {
        out.push_str(",\"response_format\":{\"type\":\"json_schema\",\"json_schema\":{\"name\":");
        push_json_escaped(&mut out, &s.name);
        out.push_str(",\"schema\":");
        out.push_str(&s.schema_json);
        out.push_str("}}");
    }
    out.push('}');
    out
}

fn push_role_msg(out: &mut String, role: &str, content: &str) {
    out.push_str("{\"role\":");
    push_json_escaped(out, role);
    out.push_str(",\"content\":");
    push_json_escaped(out, content);
    out.push('}');
}

fn parse_status(headers: &str) -> Result<u16, ModelPortError> {
    let first = headers.lines().next().unwrap_or("");
    let code = first.split_whitespace().nth(1).unwrap_or("");
    code.parse::<u16>().map_err(|_| {
        ModelPortError::MalformedProtocolFrame(format!("invalid HTTP status `{first}`"))
    })
}

fn push_choice_deltas(choice: &Json, field: &str, deltas: &mut Vec<ModelStreamDelta>) {
    if let Some(obj) = choice.field(field) {
        if let Some(r) = obj
            .field("reasoning_content")
            .and_then(Json::as_str)
            .filter(|s| !s.is_empty())
        {
            deltas.push(ModelStreamDelta::ReasoningDelta(r.to_owned()));
        }
        if let Some(c) = obj
            .field("content")
            .and_then(Json::as_str)
            .filter(|s| !s.is_empty())
        {
            deltas.push(ModelStreamDelta::VisibleTextDelta(c.to_owned()));
        }
        if let Some(tool_calls) = obj.field("tool_calls").and_then(Json::as_array) {
            for tc in tool_calls {
                let index = tc.field("index").and_then(Json::as_u64).unwrap_or(0) as u16;
                let call_id = tc
                    .field("id")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_owned();
                let func = tc.field("function");
                let tool_name = func
                    .and_then(|f| f.field("name"))
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_owned();
                let json_args_fragment = func
                    .and_then(|f| f.field("arguments"))
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_owned();
                if !call_id.is_empty() || !tool_name.is_empty() || !json_args_fragment.is_empty() {
                    deltas.push(ModelStreamDelta::ToolCallFragment {
                        index,
                        call_id,
                        tool_name,
                        json_args_fragment,
                    });
                }
            }
        }
    }
}

fn push_usage(u: &Json, deltas: &mut Vec<ModelStreamDelta>) -> TokenBreakdown {
    let inp = u.field("prompt_tokens").and_then(Json::as_u64).unwrap_or(0);
    let cached = u
        .field("cached_tokens")
        .and_then(Json::as_u64)
        .or_else(|| {
            u.field("prompt_tokens_details")
                .and_then(|d| d.field("cached_tokens"))
                .and_then(Json::as_u64)
        })
        .unwrap_or(0);
    let outp = u
        .field("completion_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let reasoning = u
        .field("reasoning_tokens")
        .and_then(Json::as_u64)
        .or_else(|| {
            u.field("completion_tokens_details")
                .and_then(|d| d.field("reasoning_tokens"))
                .and_then(Json::as_u64)
        })
        .unwrap_or(0);
    deltas.push(ModelStreamDelta::UsageTelemetry {
        input_tokens: inp,
        cached_input_tokens: cached,
        output_tokens: outp,
        reasoning_tokens: reasoning,
        pressure_tokens: 0,
    });
    TokenBreakdown::from_provider_usage(inp, cached, outp, reasoning)
}

fn push_sealed(
    deltas: &mut Vec<ModelStreamDelta>,
    output: StopReason,
    usage: TokenBreakdown,
    model_id: &str,
) {
    deltas.push(ModelStreamDelta::TurnSealed(StochasticReceipt {
        output,
        usage,
        timing: DispatchTiming::default(),
        cache_hit_bytes: 0,
        model_fingerprint: Box::from(model_id),
    }));
}

fn parse_sse_stream_buffered(
    body: &str,
    model_id: &str,
    edge_meta: &mut AcumenEdgeMetadata,
) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
    let mut deltas = Vec::new();
    let mut stop_reason = StopReason::EndTurn;
    let mut usage = TokenBreakdown::default();
    let mut current_event: Option<String> = None;
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            current_event = None;
            continue;
        }
        if let Some(ev_name) = trimmed.strip_prefix("event:") {
            current_event = Some(ev_name.trim().to_owned());
            continue;
        }
        let Some(data) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if data == "[DONE]" {
            break;
        }
        let json = Json::parse(data).map_err(ModelPortError::MalformedProtocolFrame)?;
        if current_event.take().as_deref() == Some("moe_escalate")
            && let Some(sig) = crate::escalation::parse_moe_escalate_json(&json)
        {
            deltas.push(ModelStreamDelta::MoeEscalate(sig));
            continue;
        }
        ingest_edge_json_fields(edge_meta, &json);
        for sub in ["usage", "edge_metadata", "acumen", "x_acumen", "metadata"] {
            if let Some(sub_obj) = json.field(sub) {
                ingest_edge_json_fields(edge_meta, sub_obj);
            }
        }
        if let Some(choice) = json
            .field("choices")
            .and_then(Json::as_array)
            .and_then(|a| a.first())
        {
            let before = deltas.len();
            push_choice_deltas(choice, "delta", &mut deltas);
            for d in &deltas[before..] {
                if let ModelStreamDelta::VisibleTextDelta(s) | ModelStreamDelta::ReasoningDelta(s) =
                    d
                {
                    edge_meta.utf8_fffd_count = edge_meta
                        .utf8_fffd_count
                        .saturating_add(s.chars().filter(|&c| c == '\u{FFFD}').count() as u64);
                }
            }
            if let Some(fr) = choice.field("finish_reason").and_then(Json::as_str) {
                stop_reason = map_finish_reason(fr);
            }
        }
        if let Some(u) = json.field("usage") {
            usage = push_usage(u, &mut deltas);
        }
    }
    push_sealed(&mut deltas, stop_reason, usage, model_id);
    Ok(deltas)
}

fn parse_json_completion(
    body: &str,
    model_id: &str,
    edge_meta: &mut AcumenEdgeMetadata,
) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
    let json = Json::parse(body).map_err(ModelPortError::MalformedProtocolFrame)?;
    ingest_edge_json_fields(edge_meta, &json);
    for sub in ["usage", "edge_metadata", "acumen", "x_acumen", "metadata"] {
        if let Some(sub_obj) = json.field(sub) {
            ingest_edge_json_fields(edge_meta, sub_obj);
        }
    }
    let mut deltas = Vec::new();
    let mut stop_reason = StopReason::EndTurn;
    if let Some(choice) = json
        .field("choices")
        .and_then(Json::as_array)
        .and_then(|a| a.first())
    {
        push_choice_deltas(choice, "message", &mut deltas);
        for d in &deltas {
            if let ModelStreamDelta::VisibleTextDelta(s) | ModelStreamDelta::ReasoningDelta(s) = d {
                edge_meta.utf8_fffd_count = edge_meta
                    .utf8_fffd_count
                    .saturating_add(s.chars().filter(|&c| c == '\u{FFFD}').count() as u64);
            }
        }
        if let Some(fr) = choice.field("finish_reason").and_then(Json::as_str) {
            stop_reason = map_finish_reason(fr);
        }
    }
    let usage = json
        .field("usage")
        .map(|u| push_usage(u, &mut deltas))
        .unwrap_or_else(|| {
            deltas.push(ModelStreamDelta::UsageTelemetry {
                input_tokens: 0,
                cached_input_tokens: 0,
                output_tokens: 0,
                reasoning_tokens: 0,
                pressure_tokens: 0,
            });
            TokenBreakdown::default()
        });
    push_sealed(&mut deltas, stop_reason, usage, model_id);
    Ok(deltas)
}

fn map_finish_reason(raw: &str) -> StopReason {
    match raw {
        "stop" | "end_turn" => StopReason::EndTurn,
        "tool_calls" | "tool_use" => StopReason::ToolUse,
        "length" | "max_tokens" => StopReason::MaxTokens,
        other => StopReason::Fault(other.to_owned()),
    }
}
