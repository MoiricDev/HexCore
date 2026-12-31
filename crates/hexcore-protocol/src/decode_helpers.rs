use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::MAX_JSON_SAFE_INT;
use crate::error::CodecError;
use crate::json::Json;
use crate::sha256::{decode_hex_16, decode_hex_32};

pub(crate) fn req_field<'a>(obj: &'a Json, key: &str) -> Result<&'a Json, CodecError> {
    obj.field(key)
        .ok_or_else(|| CodecError::bad_request(format!("missing required field `{key}`")))
}

pub(crate) fn opt_field<'a>(obj: &'a Json, key: &str) -> Option<&'a Json> {
    match obj.field(key) {
        None | Some(Json::Null) => None,
        Some(v) => Some(v),
    }
}

pub(crate) fn req_obj<'a>(obj: &'a Json, key: &str) -> Result<&'a Json, CodecError> {
    let v = req_field(obj, key)?;
    if v.as_object().is_some() {
        Ok(v)
    } else {
        Err(CodecError::bad_request(format!(
            "field `{key}` must be a JSON object"
        )))
    }
}

pub(crate) fn req_arr<'a>(obj: &'a Json, key: &str) -> Result<&'a [Json], CodecError> {
    req_field(obj, key)?
        .as_array()
        .ok_or_else(|| CodecError::bad_request(format!("field `{key}` must be a JSON array")))
}

pub(crate) fn req_str(obj: &Json, key: &str) -> Result<String, CodecError> {
    req_field(obj, key)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| CodecError::bad_request(format!("field `{key}` must be a JSON string")))
}

pub(crate) fn opt_str(obj: &Json, key: &str) -> Result<Option<String>, CodecError> {
    match opt_field(obj, key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| CodecError::bad_request(format!("field `{key}` must be a JSON string"))),
    }
}

pub(crate) fn req_bool(obj: &Json, key: &str) -> Result<bool, CodecError> {
    req_field(obj, key)?
        .as_bool()
        .ok_or_else(|| CodecError::bad_request(format!("field `{key}` must be a JSON boolean")))
}

pub(crate) fn parse_safe_u64(val: &Json, key: &str) -> Result<u64, CodecError> {
    match val {
        Json::Uint(n) if *n <= MAX_JSON_SAFE_INT => Ok(*n),
        Json::Uint(n) => Err(CodecError::bad_request(format!(
            "field `{key}` value {n} exceeds MAX_JSON_SAFE_INT"
        ))),
        _ => Err(CodecError::bad_request(format!(
            "field `{key}` must be a non-negative integer <= 2^53 - 1"
        ))),
    }
}

pub(crate) fn req_u64(obj: &Json, key: &str) -> Result<u64, CodecError> {
    parse_safe_u64(req_field(obj, key)?, key)
}

pub(crate) fn opt_u64(obj: &Json, key: &str) -> Result<Option<u64>, CodecError> {
    match opt_field(obj, key) {
        None => Ok(None),
        Some(v) => parse_safe_u64(v, key).map(Some),
    }
}

pub(crate) fn req_u32(obj: &Json, key: &str) -> Result<u32, CodecError> {
    let n = req_u64(obj, key)?;
    u32::try_from(n)
        .map_err(|_| CodecError::bad_request(format!("field `{key}` value {n} overflows u32")))
}

pub(crate) fn opt_nullable_u32(obj: &Json, key: &str) -> Result<Option<u32>, CodecError> {
    match opt_field(obj, key) {
        None => Ok(None),
        Some(v) => {
            let n = parse_safe_u64(v, key)?;
            u32::try_from(n).map(Some).map_err(|_| {
                CodecError::bad_request(format!("field `{key}` value {n} overflows u32"))
            })
        }
    }
}

pub(crate) fn req_u16(obj: &Json, key: &str) -> Result<u16, CodecError> {
    let n = req_u64(obj, key)?;
    u16::try_from(n)
        .map_err(|_| CodecError::bad_request(format!("field `{key}` value {n} overflows u16")))
}

pub(crate) fn req_u8(obj: &Json, key: &str) -> Result<u8, CodecError> {
    let n = req_u64(obj, key)?;
    u8::try_from(n)
        .map_err(|_| CodecError::bad_request(format!("field `{key}` value {n} overflows u8")))
}

pub(crate) fn opt_u8(obj: &Json, key: &str) -> Result<Option<u8>, CodecError> {
    match opt_field(obj, key) {
        None => Ok(None),
        Some(v) => {
            let n = parse_safe_u64(v, key)?;
            u8::try_from(n)
                .map(Some)
                .map_err(|_| CodecError::bad_request(format!("field `{key}` overflows u8")))
        }
    }
}

pub(crate) fn parse_i32_val(val: &Json, key: &str) -> Result<i32, CodecError> {
    match val {
        Json::Uint(u) => i32::try_from(*u)
            .map_err(|_| CodecError::bad_request(format!("field `{key}` overflows i32"))),
        Json::Int(i) => i32::try_from(*i)
            .map_err(|_| CodecError::bad_request(format!("field `{key}` overflows i32"))),
        _ => Err(CodecError::bad_request(format!(
            "field `{key}` must be an i32 integer"
        ))),
    }
}

pub(crate) fn opt_i32(obj: &Json, key: &str) -> Result<Option<i32>, CodecError> {
    match opt_field(obj, key) {
        None => Ok(None),
        Some(v) => parse_i32_val(v, key).map(Some),
    }
}

pub(crate) fn parse_u128_str(raw: &str, key: &str) -> Result<u128, CodecError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CodecError::bad_request(format!(
            "field `{key}` must be a decimal u128 string"
        )));
    }
    raw.parse::<u128>()
        .map_err(|_| CodecError::bad_request(format!("field `{key}` u128 overflow")))
}

pub(crate) fn req_u128_str(obj: &Json, key: &str) -> Result<u128, CodecError> {
    let raw = req_str(obj, key)?;
    parse_u128_str(&raw, key)
}

pub(crate) fn req_hex16(obj: &Json, key: &str) -> Result<String, CodecError> {
    let raw = req_str(obj, key)?;
    decode_hex_16(&raw)?;
    Ok(raw)
}

pub(crate) fn req_hex32(obj: &Json, key: &str) -> Result<String, CodecError> {
    let raw = req_str(obj, key)?;
    decode_hex_32(&raw)?;
    Ok(raw)
}

pub(crate) fn opt_hex32(obj: &Json, key: &str) -> Result<Option<String>, CodecError> {
    match opt_str(obj, key)? {
        None => Ok(None),
        Some(raw) => {
            decode_hex_32(&raw)?;
            Ok(Some(raw))
        }
    }
}

pub(crate) fn req_str_array(obj: &Json, key: &str) -> Result<Vec<String>, CodecError> {
    let items = req_arr(obj, key)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item.as_str().ok_or_else(|| {
            CodecError::bad_request(format!("element of `{key}` must be a JSON string"))
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

pub(crate) fn decode_head_seq_map(
    obj: &Json,
    key: &str,
) -> Result<BTreeMap<u128, u64>, CodecError> {
    let map = req_field(obj, key)?
        .as_object()
        .ok_or_else(|| CodecError::bad_request(format!("field `{key}` must be a JSON object")))?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let wid = parse_u128_str(k, key)?;
        let seq = parse_safe_u64(v, key)?;
        out.insert(wid, seq);
    }
    Ok(out)
}
