//! Strict Unix-pipeable I/O, auto-TTY format selection, exit-code mapping,
//! and lexical JSON helpers for composable `hexcore` subcommands.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal as _, Read as _, Write as _};

use hexcore_app::{Json, parse_json_document_strict, push_json_escaped};

/// Output encoding for composable `hexcore` subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    Json,
    Ndjson,
    Text,
    Binary,
}

impl OutputFormat {
    pub(crate) fn parse(raw: &str) -> Result<Self, PipeError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "ndjson" => Ok(Self::Ndjson),
            "text" => Ok(Self::Text),
            "binary" => Ok(Self::Binary),
            other => Err(PipeError::Usage(format!(
                "invalid --format `{other}`; expected `json`, `ndjson`, `text`, or `binary`"
            ))),
        }
    }

    /// Selects `text` on an interactive stdout TTY and `json` when piped or writing to a file.
    pub(crate) fn auto_for(output_path: Option<&str>) -> Self {
        match output_path {
            None | Some("-") => {
                if io::stdout().is_terminal() {
                    Self::Text
                } else {
                    Self::Json
                }
            }
            Some(_) => Self::Json,
        }
    }
}

/// Deterministic error classes mapping strictly to exit codes `1`, `2`, and `3`.
#[derive(Debug)]
pub(crate) enum PipeError {
    /// Exit `2`: CLI usage, flag, or input JSON/hex parse error (concise message on `stderr`).
    Usage(String),
    /// Exit `1`: Host filesystem or stream I/O fault (concise message on `stderr`).
    Io(String),
    /// Exit `3`: Formal gate, warrant, syntax, or council rejection (structured JSON on `stdout`, zero `stderr`).
    Rejected {
        code: &'static str,
        reason: String,
        extra_fields_json: Option<String>,
        format: OutputFormat,
        output_path: Option<String>,
    },
}

pub(crate) fn next_arg<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, PipeError> {
    let next = *idx + 1;
    let Some(val) = args.get(next) else {
        return Err(PipeError::Usage(format!("{flag} requires a value")));
    };
    if val == "--" || val.starts_with("--") {
        return Err(PipeError::Usage(format!(
            "{flag} requires a value before `{val}`"
        )));
    }
    *idx = next;
    Ok(val.as_str())
}

pub(crate) fn set_once<T>(slot: &mut Option<T>, val: T, flag: &str) -> Result<(), PipeError> {
    if slot.is_some() {
        return Err(PipeError::Usage(format!("duplicate flag `{flag}`")));
    }
    *slot = Some(val);
    Ok(())
}

pub(crate) fn set_bool_once(slot: &mut bool, flag: &str) -> Result<(), PipeError> {
    if *slot {
        return Err(PipeError::Usage(format!("duplicate flag `{flag}`")));
    }
    *slot = true;
    Ok(())
}

/// Parses a canonical unsigned decimal integer for CLI flags: rejects empty strings,
/// `+`/`-` signs, non-ASCII digits, and leading zeros (`00`, `07`).
pub(crate) fn parse_canonical_u64(raw: &str, flag: &str) -> Result<u64, PipeError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PipeError::Usage(format!(
            "invalid canonical u64 for `{flag}`: `{raw}`"
        )));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(PipeError::Usage(format!(
            "leading zero forbidden for `{flag}`: `{raw}`"
        )));
    }
    raw.parse::<u64>()
        .map_err(|_| PipeError::Usage(format!("u64 overflow for `{flag}`: `{raw}`")))
}

/// Maximum CLI stdin/file input payload size (`4 MiB`, `ulimit -v 524288` safe).
pub(crate) const MAX_CLI_INPUT_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn read_input_bytes(path: Option<&str>) -> Result<Vec<u8>, PipeError> {
    let limit = MAX_CLI_INPUT_BYTES;
    match path {
        None | Some("-") => {
            let mut buf = Vec::new();
            io::stdin()
                .lock()
                .take((limit + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| PipeError::Io(format!("failed to read stdin: {e}")))?;
            if buf.len() > limit {
                return Err(PipeError::Usage(format!(
                    "stdin input exceeds maximum size ({limit} bytes)"
                )));
            }
            Ok(buf)
        }
        Some(p) => {
            let pre_meta =
                fs::metadata(p).map_err(|e| PipeError::Io(format!("failed to stat `{p}`: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                let ft = pre_meta.file_type();
                if ft.is_fifo() || ft.is_socket() {
                    return Err(PipeError::Io(format!(
                        "refusing non-regular FIFO/socket input `{p}`"
                    )));
                }
            }
            if pre_meta.is_file() && pre_meta.len() > limit as u64 {
                return Err(PipeError::Usage(format!(
                    "input `{p}` exceeds maximum size ({limit} bytes)"
                )));
            }
            let file = fs::File::open(p)
                .map_err(|e| PipeError::Io(format!("failed to open `{p}`: {e}")))?;
            let meta = file
                .metadata()
                .map_err(|e| PipeError::Io(format!("failed to stat `{p}`: {e}")))?;
            if meta.is_file() && meta.len() > limit as u64 {
                return Err(PipeError::Usage(format!(
                    "input `{p}` exceeds maximum size ({limit} bytes)"
                )));
            }
            let mut buf = Vec::new();
            file.take((limit + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| PipeError::Io(format!("failed to read `{p}`: {e}")))?;
            if buf.len() > limit {
                return Err(PipeError::Usage(format!(
                    "input `{p}` exceeds maximum size ({limit} bytes)"
                )));
            }
            Ok(buf)
        }
    }
}

pub(crate) fn read_input_utf8(path: Option<&str>) -> Result<String, PipeError> {
    let bytes = read_input_bytes(path)?;
    String::from_utf8(bytes)
        .map_err(|e| PipeError::Usage(format!("input must be valid UTF-8: {e}")))
}

pub(crate) fn write_output_bytes(path: Option<&str>, bytes: &[u8]) -> Result<(), PipeError> {
    match path {
        None | Some("-") => {
            let mut out = io::stdout().lock();
            out.write_all(bytes)
                .and_then(|()| out.flush())
                .map_err(|e| PipeError::Io(format!("failed to write stdout: {e}")))
        }
        Some(p) => {
            fs::write(p, bytes).map_err(|e| PipeError::Io(format!("failed to write `{p}`: {e}")))
        }
    }
}

pub(crate) fn write_output_line(path: Option<&str>, text: &str) -> Result<(), PipeError> {
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    if !text.ends_with('\n') {
        bytes.push(b'\n');
    }
    write_output_bytes(path, &bytes)
}

pub(crate) fn emit_rejection(
    output_path: Option<&str>,
    format: OutputFormat,
    code: &str,
    reason: &str,
    extra_fields_json: Option<&str>,
) -> Result<(), PipeError> {
    let rendered = match format {
        OutputFormat::Text => format!("rejected [{code}]: {reason}"),
        OutputFormat::Json | OutputFormat::Ndjson | OutputFormat::Binary => {
            let mut out = String::from("{\"ok\":false,\"status\":\"rejected\",\"code\":");
            push_json_escaped(&mut out, code);
            out.push_str(",\"reason\":");
            push_json_escaped(&mut out, reason);
            if let Some(extra) = extra_fields_json
                && !extra.is_empty()
            {
                out.push(',');
                out.push_str(extra);
            }
            out.push('}');
            out
        }
    };
    write_output_line(output_path, &rendered)
}

/// Recursively rejects `null`, non-finite floats, `-0`/`-0.0`, and negative floats that
/// underflow IEEE-754 `f32`/`f64` to `-0.0` (such as `-1e-60` and `-1e-400`).
pub(crate) fn validate_strict_json_ast(val: &Json, path: &str) -> Result<(), PipeError> {
    match val {
        Json::Null => Err(PipeError::Usage(format!(
            "strict JSON forbids `null` at `{path}`"
        ))),
        Json::Float(f) => {
            if !f.is_finite()
                || !(*f as f32).is_finite()
                || (*f == 0.0 && f.is_sign_negative())
                || (*f < 0.0 && (*f as f32) == 0.0)
            {
                return Err(PipeError::Usage(format!(
                    "strict JSON forbids non-finite, f32-overflow, or negative-zero/underflow float at `{path}`"
                )));
            }
            Ok(())
        }
        Json::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                validate_strict_json_ast(item, &format!("{path}[{idx}]"))?;
            }
            Ok(())
        }
        Json::Object(map) => {
            for (k, v) in map {
                validate_strict_json_ast(v, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        Json::Bool(_) | Json::Uint(_) | Json::Int(_) | Json::Str(_) => Ok(()),
    }
}

pub(crate) fn parse_json_object(raw: &str) -> Result<BTreeMap<String, Json>, PipeError> {
    if raw.trim().is_empty() {
        return Err(PipeError::Usage(String::from("empty JSON input")));
    }
    let doc = parse_json_document_strict(raw)
        .map_err(|e| PipeError::Usage(format!("invalid strict JSON input: {e}")))?;
    validate_strict_json_ast(&doc, "$")?;
    match doc {
        Json::Object(map) => Ok(map),
        _ => Err(PipeError::Usage(String::from(
            "expected a JSON object at document root",
        ))),
    }
}

pub(crate) fn check_allowed_keys(
    map: &BTreeMap<String, Json>,
    allowed: &[&str],
    context: &str,
) -> Result<(), PipeError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(PipeError::Usage(format!(
                "unknown JSON field `{key}` in {context}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn req_str<'a>(
    map: &'a BTreeMap<String, Json>,
    key: &str,
) -> Result<&'a str, PipeError> {
    match map.get(key) {
        Some(Json::Str(s)) => Ok(s.as_str()),
        Some(_) => Err(PipeError::Usage(format!("field `{key}` must be a string"))),
        None => Err(PipeError::Usage(format!(
            "missing required string field `{key}`"
        ))),
    }
}

pub(crate) fn opt_str<'a>(
    map: &'a BTreeMap<String, Json>,
    key: &str,
) -> Result<Option<&'a str>, PipeError> {
    match map.get(key) {
        None => Ok(None),
        Some(Json::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(PipeError::Usage(format!("field `{key}` must be a string"))),
    }
}

pub(crate) fn opt_u64(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<u64>, PipeError> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            PipeError::Usage(format!("field `{key}` must be a non-negative integer"))
        }),
    }
}

pub(crate) fn req_u64(map: &BTreeMap<String, Json>, key: &str) -> Result<u64, PipeError> {
    opt_u64(map, key)?
        .ok_or_else(|| PipeError::Usage(format!("missing required integer field `{key}`")))
}

pub(crate) fn opt_u32(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<u32>, PipeError> {
    opt_u64(map, key)?
        .map(|n| {
            u32::try_from(n)
                .map_err(|_| PipeError::Usage(format!("field `{key}` exceeds u32::MAX")))
        })
        .transpose()
}

pub(crate) fn opt_u16(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<u16>, PipeError> {
    opt_u64(map, key)?
        .map(|n| {
            u16::try_from(n)
                .map_err(|_| PipeError::Usage(format!("field `{key}` exceeds u16::MAX")))
        })
        .transpose()
}

pub(crate) fn opt_bool(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<bool>, PipeError> {
    match map.get(key) {
        None => Ok(None),
        Some(Json::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(PipeError::Usage(format!("field `{key}` must be a boolean"))),
    }
}

pub(crate) fn opt_str_list(
    map: &BTreeMap<String, Json>,
    key: &str,
) -> Result<Vec<String>, PipeError> {
    match map.get(key) {
        None => Ok(Vec::new()),
        Some(Json::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    PipeError::Usage(format!("every element of `{key}` must be a string"))
                })?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(PipeError::Usage(format!("field `{key}` must be an array"))),
    }
}

pub(crate) fn req_array<'a>(
    map: &'a BTreeMap<String, Json>,
    key: &str,
) -> Result<&'a [Json], PipeError> {
    match map.get(key) {
        Some(Json::Array(items)) => Ok(items.as_slice()),
        Some(_) => Err(PipeError::Usage(format!("field `{key}` must be an array"))),
        None => Err(PipeError::Usage(format!(
            "missing required array field `{key}`"
        ))),
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], PipeError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(PipeError::Usage(format!(
            "expected 64-char hex SHA-256 digest, got {} bytes",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| PipeError::Usage(String::from("non-ASCII hex digest")))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| PipeError::Usage(format!("invalid hex byte `{s}` in SHA-256 digest")))?;
    }
    Ok(out)
}

pub(crate) fn push_str_array_json(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_escaped(out, s);
    }
    out.push(']');
}
