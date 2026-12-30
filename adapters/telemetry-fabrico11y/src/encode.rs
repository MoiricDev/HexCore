//! Deterministic FabricO11y `StoredObservation` v2 JSON encoding (`<= 65,536 B`, `O(B)`).

use hexcore_kernel::telemetry::{HexCoreStageTimingsUs, TokenBreakdown};
use hexcore_ports::json::push_json_escaped;
use hexcore_ports::telemetry::{SessionObservation, ToolObservation, TurnObservation};

use crate::transport::MAX_SPINDLE_FRAME_BYTES;

/// Maximum flat attribute entries allowed per FabricO11y `json_log` payload.
pub const MAX_JSON_LOG_FIELDS: usize = 64;
/// Maximum key length enforced by FabricO11y `json_log` validation.
pub const MAX_JSON_LOG_KEY_BYTES: usize = 256;
/// Wraps a `data` JSON object in a FabricO11y `StoredObservation` v2 envelope (`O(B)`).
pub fn encode_stored_observation_v2(
    producer: &str,
    generation: &str,
    sequence: u64,
    timestamp_ns: u64,
    resource: &str,
    data_json: &str,
) -> Result<String, String> {
    if sequence == 0 {
        return Err(String::from("StoredObservation sequence must be >= 1"));
    }
    if producer.is_empty() || producer.len() > 128 || producer.contains('\0') {
        return Err(format!("invalid StoredObservation producer `{producer}`"));
    }
    if generation.is_empty() || generation.len() > 128 || generation.contains('\0') {
        return Err(format!(
            "invalid StoredObservation generation `{generation}`"
        ));
    }
    if resource.is_empty() || resource.len() > 256 || resource.contains('\0') {
        return Err(format!("invalid StoredObservation resource `{resource}`"));
    }
    let mut out = String::with_capacity(data_json.len() + 192);
    out.push_str("{\"version\":2,\"registry\":\"fabrico11y/2\",\"identity\":{\"producer\":");
    push_json_escaped(&mut out, producer);
    out.push_str(",\"generation\":");
    push_json_escaped(&mut out, generation);
    out.push_str(&format!(
        ",\"sequence\":{sequence}}},\"timestamp_ns\":{timestamp_ns},\"resource\":"
    ));
    push_json_escaped(&mut out, resource);
    out.push_str(",\"data\":");
    out.push_str(data_json.trim_end());
    out.push('}');
    if out.len() > MAX_SPINDLE_FRAME_BYTES {
        return Err(format!(
            "StoredObservation frame size {} exceeds max {MAX_SPINDLE_FRAME_BYTES}",
            out.len()
        ));
    }
    Ok(out)
}

struct JsonLogBuilder {
    buf: String,
    count: usize,
}

impl JsonLogBuilder {
    fn new() -> Self {
        Self {
            buf: String::from("{\"kind\":\"json_log\",\"fields\":{"),
            count: 0,
        }
    }

    fn push_raw(&mut self, key: &str, raw_val: &str) -> Result<(), String> {
        if key.is_empty() || key.len() > MAX_JSON_LOG_KEY_BYTES || key.contains('\0') {
            return Err(format!("invalid json_log field key `{key}`"));
        }
        if self.count >= MAX_JSON_LOG_FIELDS {
            return Err(format!(
                "json_log field count exceeds FabricO11y max of {MAX_JSON_LOG_FIELDS}"
            ));
        }
        if self.count > 0 {
            self.buf.push(',');
        }
        push_json_escaped(&mut self.buf, key);
        self.buf.push(':');
        self.buf.push_str(raw_val);
        self.count += 1;
        Ok(())
    }

    fn str_field(&mut self, key: &str, val: &str) -> Result<(), String> {
        let sanitized = val.replace('\0', " ");
        let mut encoded = String::with_capacity(sanitized.len() + 2);
        push_json_escaped(&mut encoded, &sanitized);
        self.push_raw(key, &encoded)
    }

    fn u64_field(&mut self, key: &str, val: u64) -> Result<(), String> {
        self.push_raw(key, &val.to_string())
    }

    fn bool_field(&mut self, key: &str, val: bool) -> Result<(), String> {
        self.push_raw(key, if val { "true" } else { "false" })
    }

    fn token_fields(&mut self, t: &TokenBreakdown) -> Result<(), String> {
        self.u64_field("tokens_billed_input", t.billed_input)?;
        self.u64_field("tokens_cached_read", t.cached_read)?;
        self.u64_field("tokens_uncached_input", t.uncached_input)?;
        self.u64_field("tokens_billed_output", t.billed_output)?;
        self.u64_field("tokens_reasoning", t.reasoning_tokens)?;
        self.u64_field("tokens_visible_output", t.visible_output_tokens)?;
        self.u64_field("cache_hit_bps", u64::from(t.cache_hit_bps()))?;
        self.u64_field("reasoning_share_bps", u64::from(t.reasoning_share_bps()))
    }

    fn finish(mut self) -> String {
        self.buf.push_str("}}");
        self.buf
    }
}

/// Encodes a FabricO11y `metric` `Data` payload (`O(|name| + |unit|)`).
pub fn encode_metric_json(
    name: &str,
    unit: &str,
    value: f64,
    metric_type: &str,
) -> Result<String, String> {
    if !value.is_finite() {
        return Err(format!("non-finite metric value for `{name}`"));
    }
    if metric_type == "counter" && value < 0.0 {
        return Err(format!("negative counter metric for `{name}`"));
    }
    let mut out = String::with_capacity(160);
    out.push_str("{\"kind\":\"metric\",\"name\":");
    push_json_escaped(&mut out, name);
    out.push_str(",\"unit\":");
    push_json_escaped(&mut out, unit);
    out.push_str(&format!(",\"value\":{value},\"metric_type\":"));
    push_json_escaped(&mut out, metric_type);
    out.push_str(",\"reset\":false}");
    Ok(out)
}

/// Encodes a `tool_execution` trace `Data` object (`O(|tool| + |run_id|)`).
pub fn encode_tool_trace_json(obs: &ToolObservation) -> String {
    let status = if obs.policy_denied {
        "cancelled"
    } else if obs.ok {
        "ok"
    } else {
        "error"
    };
    let mut out = String::with_capacity(192);
    out.push_str("{\"kind\":\"tool_execution\",\"tool\":");
    push_json_escaped(&mut out, &obs.tool_name);
    out.push_str(",\"run_id\":");
    push_json_escaped(&mut out, &obs.run_id);
    out.push_str(&format!(",\"duration_ns\":{},\"status\":", obs.duration_ns));
    push_json_escaped(&mut out, status);
    out.push('}');
    out
}

/// Encodes an `agent_run` trace `Data` object (`O(|work_item_id| + |run_id|)`).
pub fn encode_session_trace_json(obs: &SessionObservation) -> String {
    let status = if obs.ok { "ok" } else { "error" };
    let mut out = String::with_capacity(192);
    out.push_str("{\"kind\":\"agent_run\",\"agent\":");
    push_json_escaped(&mut out, &obs.work_item_id);
    out.push_str(",\"run_id\":");
    push_json_escaped(&mut out, &obs.run_id);
    out.push_str(&format!(",\"duration_ns\":{},\"status\":", obs.duration_ns));
    push_json_escaped(&mut out, status);
    out.push('}');
    out
}

/// Encodes a tool execution `json_log` `Data` payload (`O(B)`).
pub fn encode_tool_log_json(obs: &ToolObservation) -> Result<String, String> {
    let mut b = JsonLogBuilder::new();
    let level = if obs.ok {
        "info"
    } else if obs.policy_denied {
        "warn"
    } else {
        "error"
    };
    b.str_field("level", level)?;
    b.str_field("message", "hexcore.tool")?;
    b.str_field("correlation_id", &obs.correlation_id)?;
    b.str_field("run_id", &obs.run_id)?;
    b.str_field("work_item_id", &obs.work_item_id)?;
    b.u64_field("turn_index", u64::from(obs.turn_index))?;
    b.u64_field("call_index", u64::from(obs.call_index))?;
    b.str_field("tool_name", &obs.tool_name)?;
    b.bool_field("ok", obs.ok)?;
    b.bool_field("policy_denied", obs.policy_denied)?;
    b.u64_field("duration_ns", obs.duration_ns)?;
    b.u64_field("result_bytes", obs.result_bytes as u64)?;
    if let Some(code) = &obs.error_code {
        b.str_field("error_code", code)?;
    }
    Ok(b.finish())
}

/// Encodes a turn observation `json_log` `Data` payload (`O(B)`).
pub fn encode_turn_log_json(obs: &TurnObservation) -> Result<String, String> {
    encode_turn_log_with_stage_timings_json(obs, &HexCoreStageTimingsUs::default())
}

/// Encodes a turn observation `json_log` `Data` payload including microsecond
/// [`HexCoreStageTimingsUs`] breakdown (`42 <= 64` flat `fabrico11y/2` fields, `O(B)`).
pub fn encode_turn_log_with_stage_timings_json(
    obs: &TurnObservation,
    stages: &HexCoreStageTimingsUs,
) -> Result<String, String> {
    let mut b = JsonLogBuilder::new();
    let level = if obs.harness_inefficiencies.is_empty() {
        "info"
    } else {
        "warn"
    };
    let model_list: Vec<&str> = obs
        .model_inefficiencies
        .iter()
        .map(|c| c.as_str())
        .collect();
    let harness_list: Vec<&str> = obs
        .harness_inefficiencies
        .iter()
        .map(|c| c.as_str())
        .collect();
    b.str_field("level", level)?;
    b.str_field("message", "hexcore.turn")?;
    b.str_field("correlation_id", &obs.correlation_id)?;
    b.str_field("run_id", &obs.run_id)?;
    b.str_field("work_item_id", &obs.work_item_id)?;
    b.str_field("provider", &obs.provider)?;
    b.str_field("model", &obs.model)?;
    b.str_field("service_tier", &obs.service_tier)?;
    b.u64_field("turn_index", u64::from(obs.turn_index))?;
    b.str_field("step_phase", &obs.step_phase)?;
    b.u64_field("prefix_digest", obs.prefix_digest)?;
    b.bool_field("prefix_digest_changed", obs.prefix_digest_changed)?;
    b.token_fields(&obs.tokens)?;
    b.u64_field("ttft_ns", obs.ttft_ns)?;
    b.u64_field("stream_ns", obs.stream_ns)?;
    b.u64_field("sse_frames", u64::from(obs.sse_frames))?;
    b.u64_field("capacity_retries", u64::from(obs.capacity_retries))?;
    b.u64_field("visible_output_chars", obs.visible_output_chars as u64)?;
    b.u64_field("reasoning_chars", obs.reasoning_chars as u64)?;
    b.bool_field("reasoning_preserved", obs.reasoning_preserved_in_payload)?;
    b.u64_field("tool_calls_emitted", u64::from(obs.tool_calls_emitted))?;
    b.str_field("stop_reason", &obs.stop_reason)?;
    b.u64_field("model_inefficiency_count", model_list.len() as u64)?;
    b.u64_field("harness_inefficiency_count", harness_list.len() as u64)?;
    b.str_field("model_inefficiencies", &model_list.join(","))?;
    b.str_field("harness_inefficiencies", &harness_list.join(","))?;
    b.u64_field("hexcore_pre_ground_us", u64::from(stages.pre_ground_us))?;
    b.u64_field(
        "hexcore_anchor_detect_us",
        u64::from(stages.anchor_detect_us),
    )?;
    b.u64_field(
        "hexcore_hybrid_recall_us",
        u64::from(stages.hybrid_recall_us),
    )?;
    b.u64_field("hexcore_rerank_lru_us", u64::from(stages.rerank_lru_us))?;
    b.u64_field(
        "hexcore_warrant_verify_us",
        u64::from(stages.warrant_verify_us),
    )?;
    b.u64_field(
        "hexcore_total_overhead_us",
        stages.total_hexcore_overhead_us(),
    )?;
    let sc = u64::from(stages.deterministic_shortcircuits);
    b.u64_field("hexcore_deterministic_shortcircuits", sc)?;
    b.u64_field(
        "hexcore_neural_tokens_saved",
        u64::from(stages.neural_tokens_saved),
    )?;
    let within_budget = stages.within_gate0_fast_path_budget();
    b.bool_field("hexcore_within_fast_path_budget", within_budget)?;
    Ok(b.finish())
}

/// Encodes per-turn metric `Data` payloads (`O(1)` — fixed 5 metrics).
pub fn encode_turn_metrics_json(obs: &TurnObservation) -> Vec<String> {
    let c = |n: &str, v: u64| encode_metric_json(n, "tokens", v as f64, "counter").ok();
    let ttft = encode_metric_json("hexcore.turn.ttft_ns", "ns", obs.ttft_ns as f64, "gauge").ok();
    [
        c("hexcore.tokens.input", obs.tokens.billed_input),
        c("hexcore.tokens.cached_read", obs.tokens.cached_read),
        c("hexcore.tokens.reasoning", obs.tokens.reasoning_tokens),
        c(
            "hexcore.tokens.visible_output",
            obs.tokens.visible_output_tokens,
        ),
        ttft,
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Encodes a session aggregate `json_log` `Data` payload (`O(B)`).
pub fn encode_session_log_json(obs: &SessionObservation) -> Result<String, String> {
    let mut b = JsonLogBuilder::new();
    let level = if obs.ok { "info" } else { "error" };
    let model_list: Vec<&str> = obs
        .model_inefficiencies
        .iter()
        .map(|c| c.as_str())
        .collect();
    let harness_list: Vec<&str> = obs
        .harness_inefficiencies
        .iter()
        .map(|c| c.as_str())
        .collect();
    b.str_field("level", level)?;
    b.str_field("message", "hexcore.session")?;
    b.str_field("correlation_id", &obs.correlation_id)?;
    b.str_field("run_id", &obs.run_id)?;
    b.str_field("work_item_id", &obs.work_item_id)?;
    if let Some(src) = &obs.source_ref {
        b.str_field("source_ref", src)?;
    }
    b.str_field("domain", &obs.domain)?;
    b.str_field("provider", &obs.provider)?;
    b.str_field("model", &obs.model)?;
    b.bool_field("ok", obs.ok)?;
    b.u64_field("turns", u64::from(obs.turns))?;
    b.u64_field("tool_calls", u64::from(obs.tool_calls))?;
    b.u64_field("duration_ns", obs.duration_ns)?;
    b.token_fields(&obs.tokens)?;
    b.u64_field("verified_citations", u64::from(obs.verified_citations))?;
    b.u64_field("invalid_citations", u64::from(obs.invalid_citations))?;
    b.u64_field("cost_micro_usd", obs.cost_micro_usd)?;
    b.str_field("model_inefficiencies", &model_list.join(","))?;
    b.str_field("harness_inefficiencies", &harness_list.join(","))?;
    Ok(b.finish())
}
