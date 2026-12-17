#![forbid(unsafe_code)]

//! Strict SSRF IP guard and HTTPS-only URL validator (`HX1-H1`).
//!
//! Blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, link-local and
//! cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT/Tailscale (`100.64.0.0/10`),
//! IPv6 ULA (`fc00::/7`), IPv4-mapped IPv6 bypasses, non-HTTPS schemes, userinfo
//! credentials, and private-IP redirects.
//!
//! Time complexity: `O(1)` for IP classification, `O(|url|)` for URL parsing,
//! `O(A)` for validating `A` DNS-resolved socket addresses.
//! Space complexity: `O(|url| + A)`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use hexcore_ports::knowledge::KnowledgeError;

/// Validated `https://` URL with parsed host, port, and path/query components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    pub raw: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Returns `true` iff `ip` is a globally routable public IP address (`O(1)`).
///
/// Explicitly rejects loopback, RFC1918, CGNAT/Tailscale (`100.64.0.0/10`),
/// link-local / cloud metadata (`169.254.0.0/16`), IPv6 ULA (`fc00::/7`),
/// IPv6 link-local (`fe80::/10`), multicast, unspecified, documentation,
/// benchmarking, and IPv4-mapped/NAT64-embedded private addresses.
#[must_use]
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_routable_ipv4(v4),
        IpAddr::V6(v6) => is_public_routable_ipv6(v6),
    }
}

#[must_use]
fn is_public_routable_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if a == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC1918)
    if a == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC6598 CGNAT / Tailscale)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC1918)
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments) and 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false;
    }
    // 192.168.0.0/16 (RFC1918)
    if a == 192 && b == 168 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if a == 198 && (18..=19).contains(&b) {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
    if a >= 224 {
        return false;
    }
    true
}

#[must_use]
fn is_public_routable_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_public_routable_ipv4(mapped_v4);
    }
    let seg = v6.segments();
    // Unspecified (::), loopback (::1), and deprecated IPv4-compatible (::/96)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> validate embedded IPv4
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_public_routable_ipv4(embedded);
    }
    // IPv6 ULA (fc00::/7)
    if (seg[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local (fe80::/10) and deprecated site-local (fec0::/10)
    if (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Multicast (ff00::/8)
    if (seg[0] & 0xff00) == 0xff00 {
        return false;
    }
    // Documentation (2001:db8::/32), Teredo (2001::/32), and benchmarking (2001:2::/48)
    if seg[0] == 0x2001
        && (seg[1] == 0x0db8 || seg[1] == 0x0000 || (seg[1] == 0x0002 && seg[2] == 0x0000))
    {
        return false;
    }
    // 6to4 (2002::/16) -> validate embedded IPv4
    if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        );
        return is_public_routable_ipv4(embedded);
    }
    // Require global unicast 2000::/3
    (seg[0] & 0xe000) == 0x2000
}

fn is_forbidden_hostname(host_lower: &str) -> Option<&'static str> {
    let trimmed = host_lower.trim_end_matches('.');
    if trimmed.is_empty() {
        return Some("empty host");
    }
    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".home.arpa")
        || trimmed == "metadata.google.internal"
        || trimmed == "metadata"
    {
        return Some("reserved local or cloud metadata hostname");
    }
    None
}

fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    // Reject single-integer IPv4 forms such as `2130706433` or `0x7f000001`.
    if let Some(hex) = host
        .strip_prefix("0x")
        .or_else(|| host.strip_prefix("0X"))
        && let Ok(val) = u32::from_str_radix(hex, 16)
    {
        return Some(Ipv4Addr::from(val));
    }
    if host.bytes().all(|b| b.is_ascii_digit())
        && let Ok(val) = host.parse::<u32>()
    {
        return Some(Ipv4Addr::from(val));
    }
    // Reject dotted octal (`0177.0.0.1`), hex-octet (`0x7f.0.0.1`), and shorthand (`127.1`, `10.0.1`).
    let parts: Vec<&str> = host.split('.').collect();
    if (2..=4).contains(&parts.len()) && parts.iter().all(|p| !p.is_empty()) {
        let mut parsed_parts = Vec::with_capacity(parts.len());
        let mut is_obfuscated = parts.len() < 4;
        for part in &parts {
            let val = if let Some(hex) = part
                .strip_prefix("0x")
                .or_else(|| part.strip_prefix("0X"))
            {
                is_obfuscated = true;
                u32::from_str_radix(hex, 16).ok()?
            } else if part.len() > 1 && part.starts_with('0') {
                is_obfuscated = true;
                u32::from_str_radix(&part[1..], 8).ok()?
            } else {
                part.parse::<u32>().ok()?
            };
            parsed_parts.push(val);
        }
        if !is_obfuscated {
            return None;
        }
        let ip_u32 = match parsed_parts.as_slice() {
            [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
            [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (*a << 24) | (*b << 16) | *c,
            [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
                (*a << 24) | (*b << 16) | (*c << 8) | *d
            }
            _ => return None,
        };
        return Some(Ipv4Addr::from(ip_u32));
    }
    None
}

/// Parses `raw_url`, requiring strict `https://` scheme, zero userinfo credentials,
/// and non-private literal IP / hostname checks (`O(|raw_url|)`).
pub fn parse_and_validate_https_url(raw_url: &str) -> Result<ParsedHttpsUrl, KnowledgeError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(KnowledgeError::InvalidUrl(String::from("empty URL")));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(KnowledgeError::InvalidUrl(String::from(
            "URL contains whitespace or control bytes",
        )));
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(KnowledgeError::InvalidUrl(String::from(
            "missing URI scheme (`https://` required)",
        )));
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(KnowledgeError::UnsupportedScheme(
            scheme.to_ascii_lowercase(),
        ));
    }
    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let clean_tail = tail.split('#').next().unwrap_or(tail);
            let normalized = if clean_tail.is_empty() {
                String::from("/")
            } else if clean_tail.starts_with('/') {
                clean_tail.to_owned()
            } else {
                format!("/{clean_tail}")
            };
            (auth, normalized)
        }
        None => (rest, String::from("/")),
    };
    if authority.is_empty() {
        return Err(KnowledgeError::InvalidUrl(String::from(
            "missing authority host",
        )));
    }
    if authority.contains('@') {
        return Err(KnowledgeError::InvalidUrl(String::from(
            "userinfo credentials are forbidden in knowledge URLs",
        )));
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((v6_host, tail)) = after_bracket.split_once(']') else {
            return Err(KnowledgeError::InvalidUrl(String::from(
                "unterminated IPv6 bracket in host",
            )));
        };
        let port = if tail.is_empty() {
            443
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| KnowledgeError::InvalidUrl(format!("invalid port `{p_str}`")))?
        } else {
            return Err(KnowledgeError::InvalidUrl(String::from(
                "unexpected characters after IPv6 host bracket",
            )));
        };
        (v6_host.to_ascii_lowercase(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(KnowledgeError::InvalidUrl(String::from(
                "unbracketed IPv6 literal in URL",
            )));
        }
        let port = p_str
            .parse::<u16>()
            .map_err(|_| KnowledgeError::InvalidUrl(format!("invalid port `{p_str}`")))?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), 443)
    };

    if port == 0 {
        return Err(KnowledgeError::InvalidUrl(String::from(
            "port 0 is not permitted",
        )));
    }

    if let Some(reason) = is_forbidden_hostname(&host) {
        return Err(KnowledgeError::SsrfBlocked {
            host,
            reason: String::from(reason),
        });
    }

    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_public_routable_ip(ip)
    {
        return Err(KnowledgeError::SsrfBlocked {
            host,
            reason: format!("non-public IP address `{ip}`"),
        });
    }
    if let Some(obf_v4) = parse_obfuscated_ipv4(&host)
        && !is_public_routable_ip(IpAddr::V4(obf_v4))
    {
        return Err(KnowledgeError::SsrfBlocked {
            host,
            reason: format!("obfuscated non-public IPv4 `{obf_v4}`"),
        });
    }

    Ok(ParsedHttpsUrl {
        raw: trimmed.to_owned(),
        host,
        port,
        path_and_query,
    })
}

/// Resolves `host:port` via system DNS and enforces [`is_public_routable_ip`] on EVERY
/// returned IP address (`O(A)`).
pub fn resolve_and_validate_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, KnowledgeError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_routable_ip(ip) {
            return Err(KnowledgeError::SsrfBlocked {
                host: host.to_owned(),
                reason: format!("non-public IP address `{ip}`"),
            });
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| KnowledgeError::NetworkFailure(format!("DNS resolution failed for `{host}`: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(KnowledgeError::NetworkFailure(format!(
            "DNS returned no addresses for `{host}`"
        )));
    }
    for addr in &addrs {
        if !is_public_routable_ip(addr.ip()) {
            return Err(KnowledgeError::SsrfBlocked {
                host: host.to_owned(),
                reason: format!("DNS resolved to non-public IP `{}`", addr.ip()),
            });
        }
    }
    Ok(addrs)
}

/// Resolves an HTTP `Location` header against `base` and re-applies the HTTPS + SSRF guard.
pub fn resolve_redirect_url(
    base: &ParsedHttpsUrl,
    location: &str,
) -> Result<ParsedHttpsUrl, KnowledgeError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(KnowledgeError::RedirectBlocked {
            location: String::new(),
            reason: String::from("empty redirect Location header"),
        });
    }
    let candidate = if loc.starts_with("//") {
        format!("https:{loc}")
    } else if loc.contains("://") {
        loc.to_owned()
    } else if loc.starts_with('/') {
        let host_part = if base.host.contains(':') {
            format!("[{}]", base.host)
        } else {
            base.host.clone()
        };
        if base.port == 443 {
            format!("https://{host_part}{loc}")
        } else {
            format!("https://{host_part}:{}{loc}", base.port)
        }
    } else {
        let host_part = if base.host.contains(':') {
            format!("[{}]", base.host)
        } else {
            base.host.clone()
        };
        let prefix = base
            .path_and_query
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or("");
        if base.port == 443 {
            format!("https://{host_part}{prefix}/{loc}")
        } else {
            format!("https://{host_part}:{}{prefix}/{loc}", base.port)
        }
    };

    parse_and_validate_https_url(&candidate).map_err(|err| KnowledgeError::RedirectBlocked {
        location: loc.to_owned(),
        reason: err.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_loopback_rfc1918_metadata_tailscale_and_ula() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.78.218.56",
            "100.127.255.254",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.78.218.56",
            "64:ff9b::169.254.169.254",
            "2001:db8::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_public_routable_ip(ip), "expected {raw} to be blocked");
        }

        let allowed = ["1.1.1.1", "8.8.8.8", "140.82.112.4", "2606:4700:4700::1111"];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_public_routable_ip(ip), "expected {raw} to be allowed");
        }
    }

    #[test]
    fn rejects_non_https_and_private_redirects() {
        assert!(matches!(
            parse_and_validate_https_url("http://arxiv.org/abs/2611.41696"),
            Err(KnowledgeError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            parse_and_validate_https_url("https://169.254.169.254/latest/meta-data/"),
            Err(KnowledgeError::SsrfBlocked { .. })
        ));
        assert!(matches!(
            parse_and_validate_https_url("https://[::1]/secret"),
            Err(KnowledgeError::SsrfBlocked { .. })
        ));

        let base = parse_and_validate_https_url("https://huggingface.co/api/models/test").unwrap();
        assert!(matches!(
            resolve_redirect_url(&base, "https://127.0.0.1/admin"),
            Err(KnowledgeError::RedirectBlocked { .. })
        ));
        assert!(matches!(
            resolve_redirect_url(&base, "http://huggingface.co/downgrade"),
            Err(KnowledgeError::RedirectBlocked { .. })
        ));
    }
}
