//! Typed zero-output-token control-plane adapter (`TypedDecisionPort`) for Fireworks `drex`.
//!
//! Targets the live-verified `POST /v1/systemone` endpoint (`state` + keyed `questions` map
//! returning `answers[id].probabilities` and `usage.output_tokens == 0`). Preserves Zones 1
//! and 2 byte-for-byte via `enforce_prefix_immutability`.

use hexcore_ports::composite::{TypedAnswerDist, TypedDecisionPort, TypedQuestion};
use hexcore_ports::json::{Json, push_json_escaped};
use hexcore_ports::model::{ModelPortError, StratifiedPrompt};
use hexcore_ports::provider::{is_fireworks_endpoint, resolve_provider_wire_target};

use crate::{OpenAiCompatAdapter, normalize_and_validate_endpoint};

/// Parsed `/v1/systemone` decision response paired with exact token usage accounting.
#[derive(Clone, Debug, PartialEq)]
pub struct TypedDecisionUsageReceipt {
    pub answers: Vec<TypedAnswerDist>,
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub output_tokens: u64,
}

/// Resolves the `POST .../v1/systemone` endpoint URL from an OpenAI-compatible `base_url` (`O(|base_url|)`).
pub fn resolve_systemone_endpoint(
    base_url: &str,
    has_api_key: bool,
) -> Result<String, ModelPortError> {
    let (chat_url, _) = normalize_and_validate_endpoint(base_url, has_api_key)?;
    if let Some(prefix) = chat_url.strip_suffix("/chat/completions") {
        Ok(format!("{prefix}/systemone"))
    } else {
        Ok(format!("{}/systemone", chat_url.trim_end_matches('/')))
    }
}

/// Builds the live Fireworks `/v1/systemone` JSON payload keeping Zones 1+2 immutable at the
/// head of `state` and placing ephemeral Gate 1/2/3 context strictly in Zone 3 (`O(B + Q)`).
#[must_use]
pub fn build_typed_decision_payload(
    model_id: &str,
    prompt: &StratifiedPrompt,
    questions: &[TypedQuestion],
) -> String {
    let z1 = String::from_utf8_lossy(&prompt.zone1_immutable_prefix);
    let z2 = String::from_utf8_lossy(&prompt.zone2_event_surface);
    let z3 = String::from_utf8_lossy(&prompt.zone3_volatile_tail);
    let mut state = String::with_capacity(z1.len() + z2.len() + z3.len() + 4);
    state.push_str(&z1);
    state.push('\n');
    state.push_str(&z2);
    if !z3.is_empty() {
        state.push('\n');
        state.push_str(&z3);
    }

    let mut out = String::with_capacity(state.len() + 512);
    out.push_str("{\"model\":");
    push_json_escaped(&mut out, model_id);
    out.push_str(",\"state\":");
    push_json_escaped(&mut out, &state);
    out.push_str(",\"questions\":{");
    for (idx, q) in questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, q.id());
        out.push(':');
        match q {
            TypedQuestion::TrueFalse { prompt, .. } => {
                out.push_str("{\"type\":\"choice\",\"question\":");
                push_json_escaped(&mut out, prompt);
                out.push_str(",\"criteria\":{\"false\":\"Condition is not met\",\"true\":\"Condition is met\"}}");
            }
            TypedQuestion::MultiChoice {
                prompt, options, ..
            } => {
                out.push_str("{\"type\":\"choice\",\"question\":");
                push_json_escaped(&mut out, prompt);
                out.push_str(",\"criteria\":{");
                for (oi, opt) in options.iter().enumerate() {
                    if oi > 0 {
                        out.push(',');
                    }
                    push_json_escaped(&mut out, opt);
                    out.push(':');
                    push_json_escaped(&mut out, opt);
                }
                out.push_str("}}");
            }
            TypedQuestion::GradedScale {
                prompt, min, max, ..
            } => {
                out.push_str("{\"type\":\"score\",\"question\":");
                push_json_escaped(&mut out, prompt);
                out.push_str(",\"criteria\":[");
                let start = *min;
                let end = (*max).max(start);
                for (li, lvl) in (start..=end).enumerate() {
                    if li > 0 {
                        out.push(',');
                    }
                    push_json_escaped(&mut out, &lvl.to_string());
                }
                out.push_str("]}");
            }
        }
    }
    out.push_str("}}");
    out
}

fn json_as_f32(val: &Json, label: &str) -> Result<f32, ModelPortError> {
    match val {
        Json::Float(f) if f.is_finite() => Ok(*f as f32),
        Json::Uint(u) => Ok(*u as f32),
        Json::Int(i) => Ok(*i as f32),
        _ => Err(ModelPortError::MalformedProtocolFrame(format!(
            "answer `{label}` has non-numeric or non-finite probability"
        ))),
    }
}

/// Parses Fireworks `/v1/systemone` `answers` map and `usage` telemetry, failing closed if
/// `output_tokens != 0` or any requested question probability is missing.
pub fn parse_typed_decision_with_usage(
    raw_json: &str,
    questions: &[TypedQuestion],
) -> Result<TypedDecisionUsageReceipt, ModelPortError> {
    let root = Json::parse(raw_json).map_err(ModelPortError::InvalidSchema)?;
    let answers_obj = root.field("answers").ok_or_else(|| {
        ModelPortError::MalformedProtocolFrame(String::from("missing `answers` object"))
    })?;
    let mut out = Vec::with_capacity(questions.len());
    for q in questions {
        let qid = q.id();
        let entry = answers_obj.field(qid).ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(format!("missing answer for `{qid}`"))
        })?;
        let probs_obj = entry.field("probabilities").ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(format!(
                "answer `{qid}` missing `probabilities` map"
            ))
        })?;
        let probs = match q {
            TypedQuestion::TrueFalse { .. } => {
                let p_false = probs_obj.field("false").ok_or_else(|| {
                    ModelPortError::MalformedProtocolFrame(format!(
                        "answer `{qid}` missing `false` prob"
                    ))
                })?;
                let p_true = probs_obj.field("true").ok_or_else(|| {
                    ModelPortError::MalformedProtocolFrame(format!(
                        "answer `{qid}` missing `true` prob"
                    ))
                })?;
                vec![json_as_f32(p_false, qid)?, json_as_f32(p_true, qid)?]
            }
            TypedQuestion::MultiChoice { options, .. } => {
                let mut vals = Vec::with_capacity(options.len());
                for opt in options {
                    let pv = probs_obj.field(opt).ok_or_else(|| {
                        ModelPortError::MalformedProtocolFrame(format!(
                            "answer `{qid}` missing option `{opt}` prob"
                        ))
                    })?;
                    vals.push(json_as_f32(pv, qid)?);
                }
                vals
            }
            TypedQuestion::GradedScale { min, max, .. } => {
                let count = usize::from((*max).saturating_sub(*min)) + 1;
                let mut vals = Vec::with_capacity(count);
                for idx in 0..count {
                    let key = idx.to_string();
                    let pv = probs_obj.field(&key).ok_or_else(|| {
                        ModelPortError::MalformedProtocolFrame(format!(
                            "answer `{qid}` missing score level `{key}` prob"
                        ))
                    })?;
                    vals.push(json_as_f32(pv, qid)?);
                }
                vals
            }
        };
        out.push(TypedAnswerDist {
            id: qid.to_owned(),
            probs,
        });
    }
    let usage = root.field("usage");
    let input_tokens = usage
        .and_then(|u| u.field("input_tokens"))
        .and_then(Json::as_u64)
        .ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(String::from("missing `usage.input_tokens`"))
        })?;
    let cached_input_tokens = usage
        .and_then(|u| u.field("cached_input_tokens"))
        .and_then(Json::as_u64)
        .ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(String::from(
                "missing `usage.cached_input_tokens`",
            ))
        })?;
    let output_tokens = usage
        .and_then(|u| u.field("output_tokens"))
        .and_then(Json::as_u64)
        .ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(String::from("missing `usage.output_tokens`"))
        })?;
    if output_tokens != 0 {
        return Err(ModelPortError::MalformedProtocolFrame(format!(
            "typed decision expected output_tokens == 0, got {output_tokens}"
        )));
    }
    Ok(TypedDecisionUsageReceipt {
        answers: out,
        input_tokens,
        cached_input_tokens,
        output_tokens,
    })
}

/// Convenience parser returning calibrated [`TypedAnswerDist`] values ordered identically to `questions`.
pub fn parse_typed_decision_response(
    raw_json: &str,
    questions: &[TypedQuestion],
) -> Result<Vec<TypedAnswerDist>, ModelPortError> {
    parse_typed_decision_with_usage(raw_json, questions).map(|r| r.answers)
}

impl TypedDecisionPort for OpenAiCompatAdapter {
    fn decide_typed(
        &mut self,
        prompt: &StratifiedPrompt,
        questions: &[TypedQuestion],
    ) -> Result<Vec<TypedAnswerDist>, ModelPortError> {
        let endpoint =
            resolve_systemone_endpoint(&self.config.base_url, self.config.api_key.is_some())?;
        self.enforce_prefix_immutability(prompt)?;
        let affinity = if prompt.dialect.require_sticky_session_affinity
            || is_fireworks_endpoint(&self.config.base_url)
        {
            prompt.session_affinity_key.as_deref()
        } else {
            None
        };
        let (resp, _instant, _retries) = self.send_http_with_retry(
            &endpoint,
            "application/json",
            prompt.attempt_id,
            affinity,
            |tier| {
                let (wire_model, _wire_tier) =
                    resolve_provider_wire_target(&self.config.base_url, &self.config.model, tier);
                build_typed_decision_payload(&wire_model, prompt, questions)
            },
        )?;
        let body =
            resp.into_body()
                .read_to_string()
                .map_err(|e| ModelPortError::ProviderFault {
                    status: 0,
                    message: format!("read typed decision body: {e}"),
                })?;
        parse_typed_decision_response(&body, questions)
    }
}
