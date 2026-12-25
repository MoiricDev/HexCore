//! Typed zero-output-token control-plane adapter (`TypedDecisionPort`) for Fireworks `drex`.
//!
//! Preserves Zones 1 and 2 byte-for-byte via `enforce_prefix_immutability`; ephemeral
//! Gate 1/2/3 questions and candidate diffs are serialized strictly inside Zone 3.

use hexcore_ports::composite::{TypedAnswerDist, TypedDecisionPort, TypedQuestion};
use hexcore_ports::json::{Json, push_json_escaped};
use hexcore_ports::model::{ModelPortError, StratifiedPrompt};
use hexcore_ports::provider::{is_fireworks_endpoint, resolve_provider_wire_target};

use crate::{OpenAiCompatAdapter, normalize_and_validate_endpoint};

/// Builds the typed-question JSON payload keeping `zone1` + `zone2` prefix immutable
/// and placing ephemeral `questions` strictly inside the trailing Zone-3 message (`O(B + Q)`).
#[must_use]
pub fn build_typed_decision_payload(
    model_id: &str,
    prompt: &StratifiedPrompt,
    questions: &[TypedQuestion],
) -> String {
    let mut out = String::with_capacity(prompt.total_bytes() + 512);
    out.push_str("{\"model\":");
    push_json_escaped(&mut out, model_id);
    out.push_str(",\"max_tokens\":0,\"messages\":[{\"role\":\"system\",\"content\":");
    push_json_escaped(
        &mut out,
        &String::from_utf8_lossy(&prompt.zone1_immutable_prefix),
    );
    out.push_str("},{\"role\":\"user\",\"content\":");
    push_json_escaped(
        &mut out,
        &String::from_utf8_lossy(&prompt.zone2_event_surface),
    );
    out.push_str("},{\"role\":\"user\",\"content\":");
    let z3 = String::from_utf8_lossy(&prompt.zone3_volatile_tail);
    push_json_escaped(&mut out, &z3);
    out.push_str("}],\"questions\":[");
    for (idx, q) in questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        match q {
            TypedQuestion::TrueFalse { id, prompt } => {
                out.push_str("{\"id\":");
                push_json_escaped(&mut out, id);
                out.push_str(",\"type\":\"true_false\",\"prompt\":");
                push_json_escaped(&mut out, prompt);
                out.push('}');
            }
            TypedQuestion::MultiChoice {
                id,
                prompt,
                options,
            } => {
                out.push_str("{\"id\":");
                push_json_escaped(&mut out, id);
                out.push_str(",\"type\":\"multi_choice\",\"prompt\":");
                push_json_escaped(&mut out, prompt);
                out.push_str(",\"options\":[");
                for (oi, opt) in options.iter().enumerate() {
                    if oi > 0 {
                        out.push(',');
                    }
                    push_json_escaped(&mut out, opt);
                }
                out.push_str("]}");
            }
            TypedQuestion::GradedScale {
                id,
                prompt,
                min,
                max,
            } => {
                out.push_str("{\"id\":");
                push_json_escaped(&mut out, id);
                out.push_str(",\"type\":\"graded_scale\",\"prompt\":");
                push_json_escaped(&mut out, prompt);
                out.push_str(&format!(",\"min\":{min},\"max\":{max}}}"));
            }
        }
    }
    out.push_str("]}");
    out
}

/// Parses calibrated probability distributions from a `TypedDecisionPort` JSON response.
pub fn parse_typed_decision_response(
    raw_json: &str,
    questions: &[TypedQuestion],
) -> Result<Vec<TypedAnswerDist>, ModelPortError> {
    let root = Json::parse(raw_json).map_err(ModelPortError::InvalidSchema)?;
    let answers = root
        .field("answers")
        .and_then(Json::as_array)
        .ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(String::from("missing `answers` array"))
        })?;
    let mut out = Vec::with_capacity(answers.len());
    for (idx, item) in answers.iter().enumerate() {
        let id = item
            .field("id")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .or_else(|| questions.get(idx).map(|q| q.id().to_owned()))
            .ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(String::from("answer missing `id`"))
            })?;
        let probs_arr = item
            .field("probs")
            .and_then(Json::as_array)
            .ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(format!("answer `{id}` missing `probs`"))
            })?;
        let probs = probs_arr
            .iter()
            .map(|v| match v {
                Json::Float(f) => Ok(*f as f32),
                Json::Uint(u) => Ok(*u as f32),
                Json::Int(i) => Ok(*i as f32),
                _ => Err(ModelPortError::MalformedProtocolFrame(format!(
                    "answer `{id}` has non-numeric probability"
                ))),
            })
            .collect::<Result<Vec<_>, _>>()?;
        out.push(TypedAnswerDist { id, probs });
    }
    Ok(out)
}

impl TypedDecisionPort for OpenAiCompatAdapter {
    fn decide_typed(
        &mut self,
        prompt: &StratifiedPrompt,
        questions: &[TypedQuestion],
    ) -> Result<Vec<TypedAnswerDist>, ModelPortError> {
        let (endpoint, _) =
            normalize_and_validate_endpoint(&self.config.base_url, self.config.api_key.is_some())?;
        // Verify Zone 1 and Zone 2 remain byte-immutable across repeated Gate 1/2/3 evaluations.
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
        let body = resp.into_body().read_to_string().map_err(|e| {
            ModelPortError::ProviderFault {
                status: 0,
                message: format!("read typed decision body: {e}"),
            }
        })?;
        parse_typed_decision_response(&body, questions)
    }
}
