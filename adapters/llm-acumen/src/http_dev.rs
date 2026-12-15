//! Zero-dependency stdlib `TcpStream` HTTP/1.1 client for loopback dev-serve.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::model::{
    CanonicalJsonSchema, DispatchTiming, ModelPortError, ModelStreamDelta, ProjectedMessage,
    StochasticReceipt, StopReason, StratifiedPrompt, TokenBreakdown,
};

/// Executes a `POST /v1/chat/completions` request over loopback TCP (`O(B_req + B_resp)`).
pub fn exchange_loopback_http(
    addr: &str,
    timeout_ms: u64,
    model_id: &str,
    prompt: &StratifiedPrompt,
    schema: Option<&CanonicalJsonSchema>,
) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
    let body = encode_chat_body(model_id, prompt, schema);
    let mut stream = TcpStream::connect(addr).map_err(|e| ModelPortError::ProviderFault {
        status: 0,
        message: format!("loopback connect {addr}: {e}"),
    })?;
    let timeout = Some(Duration::from_millis(timeout_ms.max(1)));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|_| ModelPortError::StreamDisconnected {
            partial_visible_bytes: 0,
        })?;
    stream
        .write_all(body.as_bytes())
        .map_err(|_| ModelPortError::StreamDisconnected {
            partial_visible_bytes: 0,
        })?;

    let (status, is_sse, body_str) = read_http_response(stream)?;

    if status == 429 {
        return Err(ModelPortError::RateLimited {
            retry_after_ms: 1_000,
        });
    }
    if status >= 400 {
        return Err(ModelPortError::ProviderFault {
            status,
            message: body_str,
        });
    }

    if is_sse || body_str.trim_start().starts_with("data:") {
        parse_sse_stream(&body_str, model_id)
    } else {
        parse_json_completion(&body_str, model_id)
    }
}

fn disc(partial_visible_bytes: usize) -> ModelPortError {
    ModelPortError::StreamDisconnected {
        partial_visible_bytes,
    }
}

fn read_http_response(stream: TcpStream) -> Result<(u16, bool, String), ModelPortError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).map_err(|_| disc(0))? == 0 {
        return Err(disc(0));
    }
    let status = parse_status(&status_line)?;
    let (mut content_len, mut is_chunked, mut is_sse) = (None, false, false);
    for _ in 0..128 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(|_| disc(0))?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_len = val.parse::<usize>().ok(),
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    is_chunked = true;
                }
                "content-type" if val.to_ascii_lowercase().contains("text/event-stream") => {
                    is_sse = true;
                }
                _ => {}
            }
        }
    }
    let body_bytes = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_len {
        if len > crate::wire::MAX_UDS_FRAME_BYTES {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "HTTP body length {len} exceeds cap"
            )));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| disc(0))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).map_err(|_| disc(0))?;
        buf
    };
    let body_str = String::from_utf8(body_bytes)
        .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 http body: {e}")))?;
    Ok((status, is_sse, body_str))
}

fn read_chunked_body(reader: &mut BufReader<TcpStream>) -> Result<Vec<u8>, ModelPortError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader
            .read_line(&mut size_line)
            .map_err(|_| disc(out.len()))?
            == 0
        {
            break;
        }
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| ModelPortError::MalformedProtocolFrame("bad hex chunk size".into()))?;
        if len == 0 {
            break;
        }
        if out.len().saturating_add(len) > crate::wire::MAX_UDS_FRAME_BYTES {
            return Err(ModelPortError::MalformedProtocolFrame(
                "chunked HTTP body exceeds cap".into(),
            ));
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
    out.push_str(&format!(
        ",\"max_tokens\":{},\"stream\":true,\"messages\":[",
        prompt.max_output_tokens
    ));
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
    }
}

fn push_usage(u: &Json, deltas: &mut Vec<ModelStreamDelta>) -> TokenBreakdown {
    let inp = u.field("prompt_tokens").and_then(Json::as_u64).unwrap_or(0);
    let outp = u
        .field("completion_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    deltas.push(ModelStreamDelta::UsageTelemetry {
        input_tokens: inp,
        cached_input_tokens: 0,
        output_tokens: outp,
        reasoning_tokens: 0,
        pressure_tokens: 0,
    });
    TokenBreakdown::from_provider_usage(inp, 0, outp, 0)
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

fn parse_sse_stream(body: &str, model_id: &str) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
    let mut deltas = Vec::new();
    let mut stop_reason = StopReason::EndTurn;
    let mut usage = TokenBreakdown::default();
    for raw_line in body.lines() {
        let Some(data) = raw_line.trim().strip_prefix("data:") else {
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
        if let Some(choice) = json
            .field("choices")
            .and_then(Json::as_array)
            .and_then(|a| a.first())
        {
            push_choice_deltas(choice, "delta", &mut deltas);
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
) -> Result<Vec<ModelStreamDelta>, ModelPortError> {
    let json = Json::parse(body).map_err(ModelPortError::MalformedProtocolFrame)?;
    let mut deltas = Vec::new();
    let mut stop_reason = StopReason::EndTurn;
    if let Some(choice) = json
        .field("choices")
        .and_then(Json::as_array)
        .and_then(|a| a.first())
    {
        push_choice_deltas(choice, "message", &mut deltas);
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
