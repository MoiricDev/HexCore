use hexcore_ports::json::Json;
use hexcore_ports::model::StopReason;

use crate::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

pub(crate) fn parse_script_adapter(raw: &str) -> Result<FakeLlmAdapter, String> {
    let root = Json::parse(raw).map_err(|e| format!("invalid fake script JSON: {e}"))?;
    let chunk_size = match root.field("chunk_size_bytes") {
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| String::from("chunk_size_bytes must be a positive integer"))?;
            usize::try_from(n).map_err(|_| String::from("chunk_size_bytes out of range"))?
        }
        None => 16,
    };
    let turns = root
        .field("turns")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("fake script JSON missing `turns` array"))?;
    let mut adapter = FakeLlmAdapter::new(chunk_size.max(1));
    for (idx, item) in turns.iter().enumerate() {
        adapter.push_script(parse_turn(item, idx)?);
    }
    Ok(adapter)
}

fn parse_turn(item: &Json, idx: usize) -> Result<FakeTurnScript, String> {
    let reasoning = opt_str(item, "reasoning", idx)?;
    let visible = opt_str(item, "visible", idx)?;
    let mut tool_calls = Vec::new();
    if let Some(arr_val) = item.field("tool_calls") {
        let arr = arr_val
            .as_array()
            .ok_or_else(|| format!("turns[{idx}].tool_calls must be an array"))?;
        for (tc_idx, tc_val) in arr.iter().enumerate() {
            tool_calls.push(parse_tool_call(tc_val, idx, tc_idx)?);
        }
    }
    let pressure_tokens_override = match item.field("pressure_tokens_override") {
        Some(Json::Null) | None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| format!("turns[{idx}].pressure_tokens_override must be integer"))?,
        ),
    };
    let stop_reason = match opt_str(item, "stop_reason", idx)?.as_deref() {
        None => {
            if tool_calls.is_empty() {
                StopReason::EndTurn
            } else {
                StopReason::ToolUse
            }
        }
        Some("end_turn") => StopReason::EndTurn,
        Some("tool_use") | Some("tool_calls") => StopReason::ToolUse,
        Some("max_tokens") => StopReason::MaxTokens,
        Some("user_aborted") => StopReason::UserAborted,
        Some(other) => return Err(format!("turns[{idx}].stop_reason unsupported: `{other}`")),
    };
    Ok(FakeTurnScript {
        reasoning,
        visible,
        tool_calls,
        pressure_tokens_override,
        stop_reason,
        fault: None,
    })
}

fn parse_tool_call(val: &Json, turn_idx: usize, tc_idx: usize) -> Result<FakeToolCall, String> {
    let call_id = val
        .field("call_id")
        .and_then(Json::as_str)
        .ok_or_else(|| format!("turns[{turn_idx}].tool_calls[{tc_idx}].call_id missing"))?
        .to_owned();
    let tool_name = val
        .field("tool_name")
        .and_then(Json::as_str)
        .ok_or_else(|| format!("turns[{turn_idx}].tool_calls[{tc_idx}].tool_name missing"))?
        .to_owned();
    let args_json = val
        .field("args_json")
        .and_then(Json::as_str)
        .ok_or_else(|| format!("turns[{turn_idx}].tool_calls[{tc_idx}].args_json missing"))?
        .to_owned();
    Ok(FakeToolCall {
        call_id,
        tool_name,
        args_json,
    })
}

fn opt_str(obj: &Json, key: &str, idx: usize) -> Result<Option<String>, String> {
    match obj.field(key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| format!("turns[{idx}].{key} must be a string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_ports::model::{ModelStreamDelta, StratifiedPrompt};
    use hexcore_ports::seam::CapabilitySeam;

    #[test]
    fn parses_multi_turn_script_with_tool_calls_and_chunks() {
        let raw = r#"{"turns":[{"reasoning":"thinking","visible":"hello world across chunks","tool_calls":[{"call_id":"tc-1","tool_name":"write_file","args_json":"{\"path\":\"a.txt\",\"content\":\"hi\"}"}]},{"visible":"done"}]}"#;
        let mut adapter = FakeLlmAdapter::from_script_json(raw).unwrap();
        let p1 = StratifiedPrompt::flat(b"sys".to_vec(), b"u".to_vec(), 1, b"z3".to_vec(), 256, 1);
        let deltas = adapter.invoke(p1).unwrap();
        assert!(
            deltas
                .iter()
                .any(|d| matches!(d, ModelStreamDelta::ReasoningDelta(t) if t == "thinking"))
        );
        assert!(deltas.iter().any(
            |d| matches!(d, ModelStreamDelta::ToolCallFragment { tool_name, .. } if tool_name == "write_file")
        ));
        assert!(
            deltas
                .iter()
                .any(|d| matches!(d, ModelStreamDelta::Terminal(StopReason::ToolUse)))
        );
        let p2 = StratifiedPrompt::flat(
            b"sys".to_vec(),
            b"u|done".to_vec(),
            2,
            b"z3".to_vec(),
            256,
            2,
        );
        let deltas2 = adapter.invoke(p2).unwrap();
        assert!(
            deltas2
                .iter()
                .any(|d| matches!(d, ModelStreamDelta::Terminal(StopReason::EndTurn)))
        );
    }

    #[test]
    fn rejects_invalid_script_json_cleanly() {
        assert!(FakeLlmAdapter::from_script_json("{bad").is_err());
        assert!(FakeLlmAdapter::from_script_json(r#"{"turns":"nope"}"#).is_err());
    }
}
