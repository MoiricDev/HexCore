#![forbid(unsafe_code)]

//! Outer `Qwen 4` model-dialect adapter implementing [`ModelDialectAdapterPort`].
//!
//! Isolates all `Qwen 4` wire specifics (`<tool_call>` XML & XML-JSON syntax,
//! `<think>` / `reasoning_effort` formatting, `983,040` context window metadata,
//! and Qwen 4 council grading) strictly outside `hexcore-kernel`, `hexcore-ports`,
//! and `hexcore-runtime`.

use std::collections::BTreeMap;

use hexcore_kernel::context::{
    ConvergencePolicy, ModelDialect, ReasoningWireMode, ServingCustody, SignatureDomain,
    ToolCallPrior, WeightFidelity,
};
use hexcore_ports::dialect::{
    CouncilDisagreementGrader, CouncilError, CouncilGradeReport, DeterministicVerifierRules,
    ModelDialectAdapterPort, RawToolArgValue, ReasoningEffort, TeacherTrace, ToolCallEnvelope,
    ToolCallParseError, ToolCallParser, ToolCallSyntax, is_valid_tool_identifier,
    parse_structured_json_tool_call,
};

/// Canonical family identifier for `Qwen 4` models.
pub const QWEN4_FAMILY_ID: &str = "qwen4";

/// Conservative usable input token budget for `Qwen 4` (`1,048,576` context minus reserve).
pub const QWEN4_USABLE_INPUT_TOKENS: u64 = 983_040;

const OPEN_TAG: &str = "<tool_call>";
const CLOSE_TAG: &str = "</tool_call>";

/// Strict `Qwen 4` XML and XML-wrapped JSON `<tool_call>` parser implementing [`ToolCallParser`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Qwen4ToolCallParser;

impl ToolCallParser for Qwen4ToolCallParser {
    fn syntax_name(&self) -> &'static str {
        "qwen4_xml_json"
    }

    /// Parses all `<tool_call>...</tool_call>` blocks strictly (`O(B)` time & space).
    ///
    /// Plain assistant prose without `<tool_call>` tags returns `Ok(Vec::new())` so direct
    /// epistemic abstention passes cleanly without error.
    fn parse_tool_calls(&self, raw: &str) -> Result<Vec<ToolCallEnvelope>, ToolCallParseError> {
        let mut calls = Vec::new();
        let mut cursor = 0usize;

        while cursor < raw.len() {
            let rest = &raw[cursor..];
            let next_open = rest.find(OPEN_TAG);
            let next_close = rest.find(CLOSE_TAG);

            match (next_open, next_close) {
                (None, None) => break,
                (None, Some(_)) => return Err(ToolCallParseError::UnexpectedClosingTag),
                (Some(open_rel), Some(close_rel)) if close_rel < open_rel => {
                    return Err(ToolCallParseError::UnexpectedClosingTag);
                }
                (Some(open_rel), _) => {
                    let body_start = cursor + open_rel + OPEN_TAG.len();
                    let after_open = &raw[body_start..];
                    let Some(close_rel) = after_open.find(CLOSE_TAG) else {
                        return Err(ToolCallParseError::UnclosedTag);
                    };
                    let body = &after_open[..close_rel];
                    if body.contains(OPEN_TAG) {
                        return Err(ToolCallParseError::MalformedSyntax(String::from(
                            "nested <tool_call> tag",
                        )));
                    }
                    let trimmed = body.trim();
                    if trimmed.is_empty() {
                        return Err(ToolCallParseError::EmptyBody);
                    }
                    if trimmed.starts_with('{') {
                        calls.push(parse_structured_json_tool_call(trimmed)?);
                    } else if trimmed.starts_with("<function=") {
                        calls.push(parse_xml_function_tool_call(trimmed)?);
                    } else {
                        return Err(ToolCallParseError::MalformedSyntax(String::from(
                            "expected JSON object or <function=NAME> inside <tool_call>",
                        )));
                    }
                    cursor = body_start + close_rel + CLOSE_TAG.len();
                }
            }
        }

        Ok(calls)
    }
}

fn parse_xml_function_tool_call(body: &str) -> Result<ToolCallEnvelope, ToolCallParseError> {
    let rest = body
        .strip_prefix("<function=")
        .ok_or_else(|| ToolCallParseError::MalformedSyntax(String::from("missing <function=")))?;
    let Some(name_end) = rest.find('>') else {
        return Err(ToolCallParseError::MalformedSyntax(String::from(
            "unclosed <function=...> opening tag",
        )));
    };
    let tool_name = rest[..name_end].trim();
    if !is_valid_tool_identifier(tool_name) {
        return Err(ToolCallParseError::InvalidToolName(tool_name.to_owned()));
    }
    let after_name = &rest[name_end + 1..];
    let Some(fn_close) = after_name.find("</function>") else {
        return Err(ToolCallParseError::MalformedSyntax(String::from(
            "missing </function> closing tag",
        )));
    };
    let trailing = after_name[fn_close + "</function>".len()..].trim();
    if !trailing.is_empty() {
        return Err(ToolCallParseError::MalformedSyntax(String::from(
            "unexpected trailing text after </function>",
        )));
    }

    let mut params_str = after_name[..fn_close].trim();
    let mut raw_args = BTreeMap::new();
    while !params_str.is_empty() {
        let after_p = params_str.strip_prefix("<parameter=").ok_or_else(|| {
            ToolCallParseError::MalformedSyntax(String::from(
                "expected <parameter=NAME> inside <function>",
            ))
        })?;
        let Some(key_end) = after_p.find('>') else {
            return Err(ToolCallParseError::MalformedSyntax(String::from(
                "unclosed <parameter=...> opening tag",
            )));
        };
        let key = after_p[..key_end].trim();
        if !is_valid_tool_identifier(key) {
            return Err(ToolCallParseError::MalformedSyntax(format!(
                "invalid parameter name `{key}`"
            )));
        }
        let val_start = &after_p[key_end + 1..];
        let Some(val_end) = val_start.find("</parameter>") else {
            return Err(ToolCallParseError::MalformedSyntax(format!(
                "unclosed </parameter> for `{key}`"
            )));
        };
        let val_text = val_start[..val_end].trim();
        if raw_args.contains_key(key) {
            return Err(ToolCallParseError::DuplicateParameter(key.to_owned()));
        }
        raw_args.insert(
            key.to_owned(),
            RawToolArgValue::ScalarText(val_text.to_owned()),
        );
        params_str = val_start[val_end + "</parameter>".len()..].trim();
    }

    Ok(ToolCallEnvelope {
        tool_name: tool_name.to_owned(),
        syntax: ToolCallSyntax::XmlTagged,
        raw_args,
    })
}

/// Outer `Qwen 4` dialect adapter registered at `hexcore-cli` composition root.
#[derive(Debug, Clone, Copy, Default)]
pub struct Qwen4DialectAdapter {
    parser: Qwen4ToolCallParser,
}

impl Qwen4DialectAdapter {
    /// Creates a new [`Qwen4DialectAdapter`] (`O(1)`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            parser: Qwen4ToolCallParser,
        }
    }
}

impl ModelDialectAdapterPort for Qwen4DialectAdapter {
    fn family_id(&self) -> &'static str {
        QWEN4_FAMILY_ID
    }

    fn matches_model(&self, model_id: &str) -> bool {
        let lower = model_id.to_ascii_lowercase();
        lower.contains("qwen4") || lower.contains("qwen_4")
    }

    fn resolve_dialect(
        &self,
        custody: ServingCustody,
        fidelity: WeightFidelity,
        model_id: &str,
    ) -> ModelDialect {
        let lower = model_id.to_ascii_lowercase();
        let is_non_thinking = lower.contains("instruct");
        let is_pinned = matches!(custody, ServingCustody::PinnedEngine { .. });
        ModelDialect {
            family_id: QWEN4_FAMILY_ID,
            signature_domain: SignatureDomain::None,
            custody,
            fidelity,
            reasoning_wire_mode: if is_non_thinking {
                ReasoningWireMode::None
            } else {
                ReasoningWireMode::SeparateField("reasoning_content")
            },
            user_msg_folds_prior_reasoning: !is_non_thinking,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            tool_call_prior: ToolCallPrior::NativeParallel,
            require_sticky_session_affinity: true,
            omit_temperature_when_thinking: false,
            system_role_name: "system",
            honors_tool_choice_none: is_pinned,
            tool_choice_mutates_prefix: true,
            supports_toolless_synthesis_turn: true,
            execution: hexcore_ports::dialect::ExecutionProfile::linear_hybrid(),
        }
    }

    fn usable_input_tokens(&self, _model_id: &str) -> u64 {
        QWEN4_USABLE_INPUT_TOKENS
    }

    fn format_reasoning_effort(&self, effort: ReasoningEffort) -> &'static str {
        effort.as_str()
    }

    fn format_think_block(&self, effort: ReasoningEffort, think_budget: u32) -> String {
        format!(
            "<think reasoning_effort=\"{}\" max_tokens=\"{think_budget}\">",
            effort.as_str()
        )
    }

    fn tool_call_parser(&self) -> &dyn ToolCallParser {
        &self.parser
    }
}

/// Grades a multi-teacher council using `Qwen 4`'s strict XML/JSON `<tool_call>` parser,
/// emitting Signet `SGNTCOUN`-compatible wire frames and disagreement contrast records.
pub fn grade_qwen4_council(
    prompt_corpus_sha256: [u8; 32],
    candidate_artifact_sha256: [u8; 32],
    timestamp_ns: u64,
    rules: &DeterministicVerifierRules,
    traces: &[TeacherTrace],
) -> Result<CouncilGradeReport, CouncilError> {
    CouncilDisagreementGrader::grade_with_parser(
        prompt_corpus_sha256,
        candidate_artifact_sha256,
        timestamp_ns,
        rules,
        traces,
        &Qwen4ToolCallParser,
    )
}
