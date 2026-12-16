//! Length-prefixed UnixStream wire framing for `llm-acumen`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::voc::{EPISTEMIC_STEP_FRAME_BYTES, EpistemicStepFrame};
use hexcore_ports::model::{
    CanonicalJsonSchema, DispatchTiming, ModelPortError, ModelStreamDelta, PrefixSlotReceipt,
    StochasticReceipt, StopReason, StratifiedPrompt, TokenBreakdown,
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
    encode_uds_request_with_options(prompt, model_id, keys, schema, false)
}

/// Encodes a `StratifiedPrompt` into a 4-byte BE length-prefixed JSON request with optional
/// `voc_force_close_think` (`O(B)` time & space).
pub fn encode_uds_request_with_options(
    prompt: &StratifiedPrompt,
    model_id: &str,
    keys: ([u8; 32], [u8; 32]),
    schema: Option<&CanonicalJsonSchema>,
    voc_force_close_think: bool,
) -> Result<Vec<u8>, ModelPortError> {
    encode_uds_request_with_slot(prompt, model_id, keys, schema, voc_force_close_think, None)
}

/// Encodes a `StratifiedPrompt` into a 4-byte BE length-prefixed JSON request with optional
/// `voc_force_close_think` and physical GPU `PrefixSlotTable` restore hint (`O(B)` time & space).
pub fn encode_uds_request_with_slot(
    prompt: &StratifiedPrompt,
    model_id: &str,
    keys: ([u8; 32], [u8; 32]),
    schema: Option<&CanonicalJsonSchema>,
    voc_force_close_think: bool,
    restore_slot: Option<(u32, u64)>,
) -> Result<Vec<u8>, ModelPortError> {
    let mut json = String::with_capacity(prompt.total_bytes() + 336);
    json.push_str("{\"zone1_sha256\":");
    push_json_escaped(&mut json, &hex32(&keys.0));
    json.push_str(",\"zone2_sha256\":");
    push_json_escaped(&mut json, &hex32(&keys.1));
    if let Some((slot_id, kv_epoch)) = restore_slot {
        json.push_str(&format!(
            ",\"restore_prefix_slot\":{slot_id},\"restore_kv_epoch\":{kv_epoch}"
        ));
    }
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
    if voc_force_close_think {
        json.push_str(",\"voc_force_close_think\":true");
    }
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
    let (deltas, frames, _, _) = exchange_uds_with_voc(
        socket_path,
        timeout_ms,
        model_id,
        prompt,
        keys,
        schema,
        false,
        |_| true,
    )?;
    Ok((deltas, frames))
}

/// Streams a request over UnixStream, invoking `on_step` on every `32 B` `EpistemicStepFrame`
/// trailer and halting the stream early if `on_step` returns `false` (`O(B_req + B_resp)`).
#[allow(clippy::too_many_arguments)]
pub fn exchange_uds_with_voc<F>(
    socket_path: &Path,
    timeout_ms: u64,
    model_id: &str,
    prompt: &StratifiedPrompt,
    keys: ([u8; 32], [u8; 32]),
    schema: Option<&CanonicalJsonSchema>,
    voc_force_close_think: bool,
    on_step: F,
) -> Result<(Vec<ModelStreamDelta>, Vec<EpistemicStepFrame>, bool, bool), ModelPortError>
where
    F: FnMut(&EpistemicStepFrame) -> bool,
{
    let (deltas, frames, halted, receipt) = exchange_uds_with_slot(
        socket_path,
        timeout_ms,
        model_id,
        prompt,
        keys,
        schema,
        voc_force_close_think,
        None,
        on_step,
    )?;
    Ok((deltas, frames, halted, receipt.hit))
}

/// Streams a request over UnixStream with optional physical GPU `PrefixSlotTable` restore hint,
/// returning `(deltas, step_frames, halted_by_voc, prefix_slot_receipt)` (`O(B_req + B_resp)`).
#[allow(clippy::too_many_arguments)]
pub fn exchange_uds_with_slot<F>(
    socket_path: &Path,
    timeout_ms: u64,
    model_id: &str,
    prompt: &StratifiedPrompt,
    keys: ([u8; 32], [u8; 32]),
    schema: Option<&CanonicalJsonSchema>,
    voc_force_close_think: bool,
    restore_slot: Option<(u32, u64)>,
    mut on_step: F,
) -> Result<
    (
        Vec<ModelStreamDelta>,
        Vec<EpistemicStepFrame>,
        bool,
        PrefixSlotReceipt,
    ),
    ModelPortError,
>
where
    F: FnMut(&EpistemicStepFrame) -> bool,
{
    let req_bytes = encode_uds_request_with_slot(
        prompt,
        model_id,
        keys,
        schema,
        voc_force_close_think,
        restore_slot,
    )?;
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
    let mut halted_by_voc = false;
    let mut prefix_receipt = PrefixSlotReceipt::default();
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
                let frame = EpistemicStepFrame::from_le_bytes(&trailer);
                frames.push(frame);
                let delta = parse_uds_delta(&payload, &mut visible_bytes)?;
                deltas.push(delta);
                if !on_step(&frame) {
                    halted_by_voc = true;
                    break;
                }
            }
            UDS_FRAME_TAG_TERMINAL => {
                let (usage, receipt, slot_receipt) = parse_uds_terminal(&payload, model_id)?;
                prefix_receipt = slot_receipt;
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
    Ok((deltas, frames, halted_by_voc, prefix_receipt))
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
) -> Result<(ModelStreamDelta, ModelStreamDelta, PrefixSlotReceipt), ModelPortError> {
    let text = std::str::from_utf8(payload)
        .map_err(|e| ModelPortError::MalformedProtocolFrame(format!("utf8 terminal: {e}")))?;
    let json = Json::parse(text).map_err(ModelPortError::MalformedProtocolFrame)?;
    let stop_reason = match json
        .field("stop_reason")
        .and_then(Json::as_str)
        .unwrap_or("end_turn")
    {
        "end_turn" | "stop" | "voc_halt" => StopReason::EndTurn,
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
    let slot_id = json
        .field("prefix_slot")
        .and_then(Json::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let kv_epoch = json.field("kv_epoch").and_then(Json::as_u64).unwrap_or(0);
    let active_lora_epoch = json
        .field("active_lora_epoch")
        .and_then(Json::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let slot_receipt = PrefixSlotReceipt {
        hit: prefix_hit,
        slot_id,
        kv_epoch,
        active_lora_epoch,
        cached_prefix_tokens: cached_input_tokens,
    };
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
        cache_hit_bytes: if prefix_hit {
            cached_input_tokens.max(1) as usize
        } else {
            0
        },
        model_fingerprint: Box::from(model_id),
    });
    Ok((usage_delta, receipt, slot_receipt))
}
