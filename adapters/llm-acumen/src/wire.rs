//! Length-prefixed UnixStream wire framing for `llm-acumen`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::voc::{EPISTEMIC_STEP_FRAME_BYTES, EpistemicStepFrame};
use hexcore_ports::model::{
    CanonicalJsonSchema, DispatchTiming, ModelPortError, ModelStreamDelta, StochasticReceipt,
    StopReason, StratifiedPrompt, TokenBreakdown,
};

pub const UDS_FRAME_TAG_DELTA: u8 = 0x01;
pub const UDS_FRAME_TAG_TERMINAL: u8 = 0x02;
pub const UDS_FRAME_TAG_ERROR: u8 = 0x03;
pub const MAX_UDS_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Formats a 32-byte digest as 64 lowercase hex characters (`O(1)` time & aux space).
pub(crate) fn hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes a `StratifiedPrompt` into a 4-byte BE length-prefixed JSON request (`O(B)` time & space).
pub fn encode_uds_request(
    prompt: &StratifiedPrompt,
    model_id: &str,
    keys: ([u8; 32], [u8; 32]),
    schema: Option<&CanonicalJsonSchema>,
) -> Result<Vec<u8>, ModelPortError> {
    let mut json = String::with_capacity(prompt.total_bytes() + 256);
    json.push_str("{\"zone1_sha256\":");
    push_json_escaped(&mut json, &hex32(&keys.0));
    json.push_str(",\"zone2_sha256\":");
    push_json_escaped(&mut json, &hex32(&keys.1));
    json.push_str(",\"zone1\":");
    push_json_escaped(
        &mut json,
        &String::from_utf8_lossy(&prompt.zone1_immutable_prefix),
    );
    json.push_str(",\"zone2\":");
    push_json_escaped(
        &mut json,
        &String::from_utf8_lossy(&prompt.zone2_event_surface),
    );
    json.push_str(",\"zone3\":");
    push_json_escaped(
        &mut json,
        &String::from_utf8_lossy(&prompt.zone3_volatile_tail),
    );
    json.push_str(&format!(
        ",\"max_output_tokens\":{},\"model\":",
        prompt.max_output_tokens
    ));
    push_json_escaped(&mut json, model_id);
    json.push_str(",\"stream\":true");
    if let Some(s) = schema {
        json.push_str(",\"schema\":");
        json.push_str(&s.schema_json);
    }
    json.push('}');
    if json.len() > MAX_UDS_FRAME_BYTES {
        return Err(ModelPortError::MalformedProtocolFrame(
            "UDS request exceeds MAX_UDS_FRAME_BYTES".into(),
        ));
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(json.as_bytes());
    Ok(out)
}

/// Sends a request over UnixStream and decodes all delta/terminal frames (`O(B_req + B_resp)`).
pub fn exchange_uds(
    socket_path: &Path,
    timeout_ms: u64,
    model_id: &str,
    prompt: &StratifiedPrompt,
    keys: ([u8; 32], [u8; 32]),
    schema: Option<&CanonicalJsonSchema>,
) -> Result<(Vec<ModelStreamDelta>, Vec<EpistemicStepFrame>), ModelPortError> {
    let req_bytes = encode_uds_request(prompt, model_id, keys, schema)?;
    let mut stream =
        UnixStream::connect(socket_path).map_err(|e| ModelPortError::ProviderFault {
            status: 0,
            message: format!("uds connect: {e}"),
        })?;
    let timeout = Some(Duration::from_millis(timeout_ms.max(1)));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    stream.write_all(&req_bytes).map_err(|e| {
        ModelPortError::StreamDisconnected {
            partial_visible_bytes: 0,
        }
        .into_fault_or_self(format!("uds write: {e}"))
    })?;

    let mut deltas = Vec::new();
    let mut frames = Vec::new();
    let mut visible_bytes = 0usize;
    loop {
        let mut tag_buf = [0u8; 1];
        if let Err(e) = stream.read_exact(&mut tag_buf) {
            if e.kind() == std::io::ErrorKind::UnexpectedEof && !deltas.is_empty() {
                break;
            }
            return Err(ModelPortError::StreamDisconnected {
                partial_visible_bytes: visible_bytes,
            });
        }
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .map_err(|_| ModelPortError::StreamDisconnected {
                partial_visible_bytes: visible_bytes,
            })?;
        let payload_len = u32::from_be_bytes(len_buf) as usize;
        if payload_len > MAX_UDS_FRAME_BYTES {
            return Err(ModelPortError::MalformedProtocolFrame(format!(
                "UDS frame length {payload_len} exceeds cap"
            )));
        }
        let mut payload = vec![0u8; payload_len];
        stream
            .read_exact(&mut payload)
            .map_err(|_| ModelPortError::StreamDisconnected {
                partial_visible_bytes: visible_bytes,
            })?;

        match tag_buf[0] {
            UDS_FRAME_TAG_DELTA => {
                let mut trailer = [0u8; EPISTEMIC_STEP_FRAME_BYTES];
                stream.read_exact(&mut trailer).map_err(|_| {
                    ModelPortError::StreamDisconnected {
                        partial_visible_bytes: visible_bytes,
                    }
                })?;
                frames.push(EpistemicStepFrame::from_le_bytes(&trailer));
                let delta = parse_uds_delta(&payload, &mut visible_bytes)?;
                deltas.push(delta);
            }
            UDS_FRAME_TAG_TERMINAL => {
                let (usage, receipt) = parse_uds_terminal(&payload, model_id)?;
                deltas.push(usage);
                deltas.push(receipt);
                break;
            }
            UDS_FRAME_TAG_ERROR => {
                let msg = String::from_utf8_lossy(&payload).into_owned();
                return Err(ModelPortError::ProviderFault {
                    status: 500,
                    message: msg,
                });
            }
            other => {
                return Err(ModelPortError::MalformedProtocolFrame(format!(
                    "unknown UDS frame tag 0x{other:02x}"
                )));
            }
        }
    }
    Ok((deltas, frames))
}

trait FaultExt {
    fn into_fault_or_self(self, _msg: String) -> Self;
}
impl FaultExt for ModelPortError {
    fn into_fault_or_self(self, _msg: String) -> Self {
        self
    }
}

fn parse_uds_delta(
    payload: &[u8],
    visible_bytes: &mut usize,
) -> Result<ModelStreamDelta, ModelPortError> {
    let text = std::str::from_utf8(payload)
        .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 delta: {e}")))?;
    let json = Json::parse(text).map_err(ModelPortError::MalformedProtocolFrame)?;
    let kind = json
        .field("kind")
        .and_then(Json::as_str)
        .unwrap_or("visible");
    let body = json
        .field("text")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned();
    match kind {
        "visible" => {
            *visible_bytes += body.len();
            Ok(ModelStreamDelta::VisibleTextDelta(body))
        }
        "reasoning" => Ok(ModelStreamDelta::ReasoningDelta(body)),
        "tool_call" => Ok(ModelStreamDelta::ToolCallFragment {
            index: json.field("index").and_then(Json::as_u64).unwrap_or(0) as u16,
            call_id: json
                .field("call_id")
                .and_then(Json::as_str)
                .unwrap_or("call_0")
                .to_owned(),
            tool_name: json
                .field("tool_name")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned(),
            json_args_fragment: body,
        }),
        other => Err(ModelPortError::MalformedProtocolFrame(format!(
            "unknown delta kind `{other}`"
        ))),
    }
}

fn parse_uds_terminal(
    payload: &[u8],
    model_id: &str,
) -> Result<(ModelStreamDelta, ModelStreamDelta), ModelPortError> {
    let text = std::str::from_utf8(payload)
        .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 terminal: {e}")))?;
    let json = Json::parse(text).map_err(ModelPortError::MalformedProtocolFrame)?;
    let stop_reason = match json
        .field("stop_reason")
        .and_then(Json::as_str)
        .unwrap_or("end_turn")
    {
        "end_turn" | "stop" => StopReason::EndTurn,
        "tool_use" | "tool_calls" => StopReason::ToolUse,
        "max_tokens" | "length" => StopReason::MaxTokens,
        "user_aborted" => StopReason::UserAborted,
        other => StopReason::Fault(other.to_owned()),
    };
    let input_tokens = json
        .field("prompt_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let cached_input_tokens = json
        .field("cached_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let output_tokens = json
        .field("completion_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let reasoning_tokens = json
        .field("reasoning_tokens")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let prefix_hit = json
        .field("prefix_slot_hit")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let usage_delta = ModelStreamDelta::UsageTelemetry {
        input_tokens,
        cached_input_tokens,
        output_tokens,
        reasoning_tokens,
        pressure_tokens: 0,
    };
    let receipt = ModelStreamDelta::TurnSealed(StochasticReceipt {
        output: stop_reason,
        usage: TokenBreakdown::from_provider_usage(
            input_tokens,
            cached_input_tokens,
            output_tokens,
            reasoning_tokens,
        ),
        timing: DispatchTiming::default(),
        cache_hit_bytes: if prefix_hit { 1 } else { 0 },
        model_fingerprint: Box::from(model_id),
    });
    Ok((usage_delta, receipt))
}
