//! Single-pass `O(B_cfg)` TOML primitive codec and bounds validation for `config.toml`.
//!
//! Time complexity: `O(B_cfg)` total across bounded file read, comment stripping, and scalar decode.
//! Space complexity: `O(B_cfg)` bounded by `MAX_CONFIG_BYTES` (`256 KiB`).
//! Driving complexity lower: memory-mapped or fixed-size binary config cache eliminates UTF-8 scan overhead on repeat starts.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use hexcore_ports::egress_policy::RequestCompressionPolicy;

pub(crate) fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> Result<String, String> {
    let pre_meta =
        fs::metadata(path).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let ft = pre_meta.file_type();
        if ft.is_fifo() || ft.is_socket() {
            return Err(format!(
                "refusing non-regular FIFO/socket config file {}",
                path.display()
            ));
        }
    }
    if pre_meta.is_file() && pre_meta.len() > max_bytes as u64 {
        return Err(format!(
            "config file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if meta.is_file() && meta.len() > max_bytes as u64 {
        return Err(format!(
            "config file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "config file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("config file {} is not valid UTF-8: {e}", path.display()))
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

pub(crate) fn parse_toml_string(raw: &str, key: &str, path: &Path) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(format!(
            "key `{key}` in {} must be a double-quoted TOML string",
            path.display()
        ));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                other => {
                    return Err(format!(
                        "invalid escape `{other:?}` in `{key}` in {}",
                        path.display()
                    ));
                }
            }
        } else if ch == '"' {
            return Err(format!(
                "unescaped quote forbidden in `{key}` in {}",
                path.display()
            ));
        } else if (ch as u32) < 0x20 || ch == '\x7f' {
            return Err(format!(
                "control character forbidden in `{key}` in {}",
                path.display()
            ));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

pub(crate) fn parse_canonical_u32_toml(raw: &str, key: &str, path: &Path) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid canonical integer `{trimmed}` for `{key}` in {}",
            path.display()
        ));
    }
    if trimmed.len() > 1 && trimmed.starts_with('0') {
        return Err(format!(
            "leading zero forbidden for `{key}` (`{trimmed}`) in {}",
            path.display()
        ));
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| format!("invalid `{key}` `{trimmed}` in {}", path.display()))
}

pub(crate) fn parse_bool_toml(raw: &str, key: &str, path: &Path) -> Result<bool, String> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!(
            "invalid boolean `{other}` for `{key}` in {}",
            path.display()
        )),
    }
}

pub(crate) fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Parses a validated `RequestCompressionPolicy` TOML string literal (`O(|raw|)`).
pub(crate) fn parse_request_compression_toml(
    raw: &str,
    key: &str,
    path: &Path,
) -> Result<RequestCompressionPolicy, String> {
    RequestCompressionPolicy::parse(&parse_toml_string(raw, key, path)?)
}

/// Parses a non-blank, control-character-free TOML string value (`O(|raw|)`).
pub(crate) fn parse_clean_toml_string(
    raw: &str,
    key: &str,
    path: &Path,
    scope: &str,
) -> Result<String, String> {
    let s = parse_toml_string(raw, key, path)?;
    if s.trim().is_empty() || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("invalid or empty `{key}` in {scope}"));
    }
    Ok(s)
}

/// Validates optional backoff/dimension/timeout bounds on a loaded profile section (`O(1)`).
pub(crate) fn validate_profile_runtime_bounds(
    timeout_secs: Option<u32>,
    base_backoff_ms: Option<u32>,
    max_backoff_ms: Option<u32>,
    embedding_dimensions: Option<u32>,
    scope: &str,
) -> Result<(), String> {
    if timeout_secs == Some(0) {
        return Err(format!("timeout_secs must be >= 1 in {scope}"));
    }
    if let Some(d) = embedding_dimensions
        && !(1..=16_384).contains(&d)
    {
        return Err(format!(
            "embedding_dimensions must be in 1..=16384 in {scope}"
        ));
    }
    if let (Some(base), Some(max)) = (base_backoff_ms, max_backoff_ms)
        && max < base
    {
        return Err(format!(
            "max_backoff_ms must be >= base_backoff_ms in {scope}"
        ));
    }
    Ok(())
}

/// Validates resolved runtime bounds against `RetryPolicy::default()` when one backoff side is omitted.
pub(crate) fn validate_effective_runtime_bounds(
    resolved: &crate::config::ResolvedUserConfig,
    scope: &str,
) -> Result<(), String> {
    let def = hexcore_ports::provider::RetryPolicy::default();
    validate_profile_runtime_bounds(
        resolved.timeout_secs,
        resolved
            .base_backoff_ms
            .or(Some(def.base_backoff_ms as u32)),
        resolved.max_backoff_ms.or(Some(def.max_backoff_ms as u32)),
        resolved.embedding_dimensions,
        scope,
    )
}

/// Validates top-level and all named profile runtime bounds inside `cfg` (`O(P)`).
pub(crate) fn validate_user_runtime_bounds(cfg: &crate::config::UserConfig) -> Result<(), String> {
    validate_profile_runtime_bounds(
        cfg.timeout_secs,
        cfg.base_backoff_ms,
        cfg.max_backoff_ms,
        cfg.embedding_dimensions,
        "top-level config",
    )?;
    for (name, p) in &cfg.profiles {
        validate_profile_runtime_bounds(
            p.timeout_secs,
            p.base_backoff_ms,
            p.max_backoff_ms,
            p.embedding_dimensions,
            &format!("profile `{name}`"),
        )?;
    }
    Ok(())
}
