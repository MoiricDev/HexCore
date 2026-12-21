#![forbid(unsafe_code)]

//! Independent black-box conformance oracle for `hexcore-protocol`.
//!
//! Executes all FIPS 180-4 SHA-256 + §8.5 `confirm_prompt_digest` vectors in
//! `vectors/digest.json` (10 vectors) and all 183 codec vectors across the 8
//! files in `vectors/codec/*.json` without any external dependencies.

use std::collections::BTreeMap;

use hexcore_protocol::{
    ErrorCode, LINE_TOO_LONG_WIRE, MAX_JSON_SAFE_INT, MAX_REQUEST_LINE_BYTES,
    MAX_RESPONSE_LINE_BYTES, PROTOCOL_MAJOR, PROTOCOL_MINOR, WireFrame, confirm_prompt_digest,
    confirm_prompt_digest_hex, decode_event, decode_frame, decode_hex_16, decode_hex_32,
    decode_request, decode_response, encode_event, encode_frame, encode_request, encode_response,
    hex_encode_lower, push_json_escaped, sha256, sha256_hex,
};

#[derive(Debug, Clone)]
enum Val {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Val>),
    Obj(BTreeMap<String, Val>),
}

impl Val {
    fn as_obj(&self) -> &BTreeMap<String, Val> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Val] {
        match self {
            Self::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn field(&self, k: &str) -> Option<&Val> {
        self.as_obj().get(k)
    }

    fn req_str(&self, k: &str) -> &str {
        self.field(k)
            .unwrap_or_else(|| panic!("missing field `{k}`"))
            .as_str()
    }
}

struct MiniJson<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> MiniJson<'a> {
    fn parse(s: &'a str) -> Result<Val, String> {
        let mut p = Self {
            b: s.as_bytes(),
            i: 0,
        };
        let v = p.val()?;
        p.ws();
        if p.i != p.b.len() {
            return Err(format!("trailing bytes at {}", p.i));
        }
        Ok(v)
    }

    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.i).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        self.ws();
        if self.b.get(self.i) == Some(&byte) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at {}", byte as char, self.i))
        }
    }

    fn val(&mut self) -> Result<Val, String> {
        match self.peek() {
            Some(b'n') => {
                if self.b[self.i..].starts_with(b"null") {
                    self.i += 4;
                    Ok(Val::Null)
                } else {
                    Err("bad null".into())
                }
            }
            Some(b't') => {
                if self.b[self.i..].starts_with(b"true") {
                    self.i += 4;
                    Ok(Val::Bool(true))
                } else {
                    Err("bad true".into())
                }
            }
            Some(b'f') => {
                if self.b[self.i..].starts_with(b"false") {
                    self.i += 5;
                    Ok(Val::Bool(false))
                } else {
                    Err("bad false".into())
                }
            }
            Some(b'"') => self.str_lit().map(Val::Str),
            Some(b'[') => self.arr(),
            Some(b'{') => self.obj(),
            Some(b'-' | b'0'..=b'9') => self.num(),
            other => Err(format!("unexpected byte {other:?} at {}", self.i)),
        }
    }

    fn num(&mut self) -> Result<Val, String> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        let s = core::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        s.parse::<i64>().map(Val::Num).map_err(|e| e.to_string())
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .b
            .get(self.i..self.i + 4)
            .ok_or_else(|| String::from("truncated \\u escape"))?;
        let s = core::str::from_utf8(slice).map_err(|e| e.to_string())?;
        self.i += 4;
        u16::from_str_radix(s, 16).map_err(|e| e.to_string())
    }

    fn str_lit(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.i < self.b.len() {
            let byte = self.b[self.i];
            if byte == b'"' {
                self.i += 1;
                return Ok(out);
            }
            if byte == b'\\' {
                self.i += 1;
                let esc = *self
                    .b
                    .get(self.i)
                    .ok_or_else(|| String::from("truncated escape"))?;
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.b[self.i..].starts_with(b"\\u") {
                                return Err("unpaired high surrogate".into());
                            }
                            self.i += 2;
                            let low = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate".into());
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp).ok_or("bad surrogate scalar")?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or("bad \\u scalar")?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("bad escape \\{}", other as char)),
                }
            } else {
                let rest = core::str::from_utf8(&self.b[self.i..]).map_err(|e| e.to_string())?;
                let ch = rest.chars().next().ok_or("eof in string")?;
                out.push(ch);
                self.i += ch.len_utf8();
            }
        }
        Err("unterminated string".into())
    }

    fn arr(&mut self) -> Result<Val, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Val::Arr(items));
        }
        loop {
            items.push(self.val()?);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Val::Arr(items));
                }
                other => return Err(format!("bad array sep {other:?}")),
            }
        }
    }

    fn obj(&mut self) -> Result<Val, String> {
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Val::Obj(map));
        }
        loop {
            let key = self.str_lit()?;
            self.expect(b':')?;
            let val = self.val()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Val::Obj(map));
                }
                other => return Err(format!("bad object sep {other:?}")),
            }
        }
    }
}

const FRAME_FILES: &[(&str, &str)] = &[
    (
        "device_admin.json",
        include_str!("../vectors/codec/device_admin.json"),
    ),
    (
        "envelope.json",
        include_str!("../vectors/codec/envelope.json"),
    ),
    ("errors.json", include_str!("../vectors/codec/errors.json")),
    ("hello.json", include_str!("../vectors/codec/hello.json")),
    (
        "queries.json",
        include_str!("../vectors/codec/queries.json"),
    ),
    (
        "resolve_park.json",
        include_str!("../vectors/codec/resolve_park.json"),
    ),
    ("submit.json", include_str!("../vectors/codec/submit.json")),
];

const EVENTS_JSON: &str = include_str!("../vectors/codec/events.json");
const DIGEST_JSON: &str = include_str!("../vectors/digest.json");

#[test]
fn digest_vectors_match_fips_180_4_and_confirm_v1() {
    let doc = MiniJson::parse(DIGEST_JSON).expect("parse digest.json");

    let refs = doc
        .field("sha256_reference")
        .expect("sha256_reference")
        .as_arr();
    assert_eq!(refs.len(), 3, "expected 3 FIPS 180-4 reference vectors");
    for entry in refs {
        let name = entry.req_str("name");
        let input = entry.req_str("input");
        let expected = entry.req_str("digest");
        let actual_hex = sha256_hex(input.as_bytes());
        assert_eq!(actual_hex, expected, "sha256_reference `{name}` mismatch");
        assert_eq!(hex_encode_lower(&sha256(input.as_bytes())), expected);
    }

    let cases = doc.field("cases").expect("cases").as_arr();
    assert_eq!(cases.len(), 7, "expected 7 confirm digest cases");
    for entry in cases {
        let name = entry.req_str("name");
        let rule_id = entry.req_str("rule_id");
        let tool_name = entry.req_str("tool_name");
        let canonical_args_json = entry.req_str("canonical_args_json");
        let confirm_prompt = entry.req_str("confirm_prompt");
        let expected = entry.req_str("digest");

        let actual =
            confirm_prompt_digest_hex(rule_id, tool_name, canonical_args_json, confirm_prompt);
        assert_eq!(actual, expected, "digest case `{name}` mismatch");
        let raw = confirm_prompt_digest(rule_id, tool_name, canonical_args_json, confirm_prompt);
        assert_eq!(hex_encode_lower(&raw), expected);
    }
}

#[test]
fn codec_vectors_pass_all_183_roundtrip_and_reject_cases() {
    let mut total_cases = 0usize;

    for (file_name, raw) in FRAME_FILES {
        let doc = MiniJson::parse(raw).unwrap_or_else(|e| panic!("parse {file_name}: {e}"));
        let cases = doc.field("cases").expect("cases").as_arr();
        for case in cases {
            total_cases += 1;
            let name = case.req_str("name");
            let json_str = case.req_str("json");
            let expect = case.req_str("expect");
            match expect {
                "roundtrip" => {
                    let expected = case.field("canonical").map(Val::as_str).unwrap_or(json_str);
                    let frame = decode_frame(json_str).unwrap_or_else(|e| {
                        panic!("{file_name}::{name} expected roundtrip, got err: {e}")
                    });
                    let encoded = encode_frame(&frame);
                    assert_eq!(
                        encoded, expected,
                        "{file_name}::{name} roundtrip byte mismatch"
                    );
                }
                "reject" => {
                    let expected_code = case.req_str("error_code");
                    let err = decode_frame(json_str).unwrap_err();
                    assert_eq!(
                        err.code.as_str(),
                        expected_code,
                        "{file_name}::{name} error_code mismatch (detail: {})",
                        err.detail
                    );
                }
                other => panic!("{file_name}::{name} unknown expect `{other}`"),
            }
        }
    }

    let ev_doc = MiniJson::parse(EVENTS_JSON).expect("parse events.json");
    let ev_cases = ev_doc.field("cases").expect("cases").as_arr();
    for case in ev_cases {
        total_cases += 1;
        let name = case.req_str("name");
        let json_str = case.req_str("json");
        let expect = case.req_str("expect");
        match expect {
            "roundtrip" => {
                let expected = case.field("canonical").map(Val::as_str).unwrap_or(json_str);
                let ev = decode_event(json_str).unwrap_or_else(|e| {
                    panic!("events.json::{name} expected roundtrip, got err: {e}")
                });
                let encoded = encode_event(&ev);
                assert_eq!(
                    encoded, expected,
                    "events.json::{name} roundtrip byte mismatch"
                );
            }
            "reject" => {
                let expected_code = case.req_str("error_code");
                let err = decode_event(json_str).unwrap_err();
                assert_eq!(
                    err.code.as_str(),
                    expected_code,
                    "events.json::{name} error_code mismatch (detail: {})",
                    err.detail
                );
            }
            other => panic!("events.json::{name} unknown expect `{other}`"),
        }
    }

    assert_eq!(total_cases, 183, "expected exactly 183 codec vector cases");
}

#[test]
fn constants_hex_escaping_and_request_response_entrypoints_conform() {
    assert_eq!(PROTOCOL_MAJOR, 1);
    assert_eq!(PROTOCOL_MINOR, 0);
    assert_eq!(MAX_REQUEST_LINE_BYTES, 1_048_576);
    assert_eq!(MAX_RESPONSE_LINE_BYTES, 8 * 1_048_576);
    assert_eq!(MAX_JSON_SAFE_INT, 9_007_199_254_740_991);
    assert_eq!(
        LINE_TOO_LONG_WIRE,
        "{\"ok\":false,\"error\":{\"code\":\"line_too_long\"}}"
    );

    // Lowercase-only hex without trimming.
    assert!(decode_hex_32(&"a".repeat(64)).is_ok());
    assert_eq!(
        decode_hex_32(&"A".repeat(64)).unwrap_err().code,
        ErrorCode::BadRequest
    );
    assert_eq!(
        decode_hex_32(&format!(" {}", "a".repeat(63)))
            .unwrap_err()
            .code,
        ErrorCode::BadRequest
    );
    assert!(decode_hex_16(&"0123456789abcdef".repeat(2)).is_ok());
    assert_eq!(
        decode_hex_16("0123456789abcdef0123456789abcdeF")
            .unwrap_err()
            .code,
        ErrorCode::BadRequest
    );

    // Escaping matches push_json_escaped rules (`/` and UTF-8 raw, control chars `\u00xx`).
    let mut esc = String::new();
    push_json_escaped(&mut esc, "a/b\"\\ \n\r\t\u{0008}\u{000c}\u{0000}🚀");
    assert_eq!(esc, "a/b\\\"\\\\ \\n\\r\\t\\u0008\\u000c\\u0000🚀");

    // Request / Response dedicated entrypoints reject cross-direction frames.
    let req_line = "{\"v\":1,\"id\":1,\"op\":\"list_sessions\"}";
    let resp_line = "{\"v\":1,\"id\":1,\"ok\":true,\"revoked\":true}";
    let req = decode_request(req_line).expect("decode_request");
    assert_eq!(encode_request(&req), req_line);
    assert_eq!(
        decode_request(resp_line).unwrap_err().code,
        ErrorCode::BadRequest
    );

    let resp = decode_response(resp_line).expect("decode_response");
    assert_eq!(encode_response(&resp), resp_line);
    assert_eq!(
        decode_response(req_line).unwrap_err().code,
        ErrorCode::BadRequest
    );

    assert!(matches!(
        decode_frame(req_line).unwrap(),
        WireFrame::Request(_)
    ));
    assert!(matches!(
        decode_frame(resp_line).unwrap(),
        WireFrame::Response(_)
    ));
    assert!(matches!(MiniJson::parse("null"), Ok(Val::Null)));
    assert!(matches!(MiniJson::parse("true"), Ok(Val::Bool(true))));
    assert!(matches!(MiniJson::parse("-42"), Ok(Val::Num(-42))));
}

#[test]
fn snapshot_in_flight_iff_turn_status_active_or_parked() {
    let parked_fields = r#","parked":{"seq":140,"work_item_id":"1","type":"turn_parked","turn_id":12,"reason_summary":"confirm","approval":{"tool_name":"write_file","rule_id":"r","canonical_args_json":"{}","confirm_prompt":"Allow?","digest":"170d421b597a90fc88731ae33b7f072e537c66c9a36cef1aee125be5b42f9128"}}"#;
    let in_flight = r#","in_flight":{"turn_id":12,"text":"working"}"#;
    let mk = |status: &str, with_in_flight: bool| {
        let extra_in = if with_in_flight { in_flight } else { "" };
        let extra_pk = if status == "parked" {
            parked_fields
        } else {
            ""
        };
        format!(
            r#"{{"v":1,"id":1,"ok":true,"snapshot_seq":140,"stream_epoch":"9a41b2c3d4e5f60718293a4b5c6d7e8f","work_item_id":"1","turn_status":"{status}","active_head":null,"visible_records":[]{extra_in}{extra_pk}}}"#
        )
    };

    for status in ["active", "parked"] {
        assert!(
            decode_response(&mk(status, true)).is_ok(),
            "expected valid snapshot for `{status}` with in_flight"
        );
        let err = decode_response(&mk(status, false)).unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::BadRequest,
            "expected BadRequest for `{status}` without in_flight"
        );
    }

    for status in ["idle", "sealed", "interrupted"] {
        assert!(
            decode_response(&mk(status, false)).is_ok(),
            "expected valid snapshot for `{status}` without in_flight"
        );
        let err = decode_response(&mk(status, true)).unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::BadRequest,
            "expected BadRequest for `{status}` with in_flight"
        );
    }
}
