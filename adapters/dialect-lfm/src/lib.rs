#![forbid(unsafe_code)]

//! Outer `LFM` model-dialect adapter implementing [`ModelDialectAdapterPort`].
//!
//! Isolates LFM-specific Pythonic tool-call wire syntax
//! (`<|tool_call_start|>[fn_name(k1="v1", k2=123, k3=True)]<|tool_call_end|>`)
//! and model-family dialect metadata strictly outside `hexcore-kernel`,
//! `hexcore-ports`, and `hexcore-runtime`.

use std::collections::BTreeMap;

use hexcore_kernel::context::{
    ConvergencePolicy, ModelDialect, ReasoningWireMode, ServingCustody, SignatureDomain,
    ToolCallPrior, WeightFidelity,
};
use hexcore_kernel::json::Json;
use hexcore_ports::dialect::{
    ModelDialectAdapterPort, RawToolArgValue, ReasoningEffort, ToolCallEnvelope,
    ToolCallParseError, ToolCallParser, ToolCallSyntax, is_valid_tool_identifier,
};

/// Canonical family identifier for `LFM` models.
pub const LFM_FAMILY_ID: &str = "lfm";

/// Conservative usable input token budget for `LFM` models (`32K` minus reserve).
pub const LFM_USABLE_INPUT_TOKENS: u64 = 28_672;

const START_MARKER: &str = "<|tool_call_start|>";
const END_MARKER: &str = "<|tool_call_end|>";

/// Strict LFM Pythonic `<|tool_call_start|>[fn(k="v", n=1)]<|tool_call_end|>` parser
/// implementing [`ToolCallParser`].
#[derive(Debug, Clone, Copy, Default)]
pub struct LfmToolCallParser;

impl ToolCallParser for LfmToolCallParser {
    fn syntax_name(&self) -> &'static str {
        "lfm_pythonic"
    }

    /// Parses Pythonic tool calls inside `<|tool_call_start|>...<|tool_call_end|>` (`O(B)`).
    fn parse_tool_calls(&self, raw: &str) -> Result<Vec<ToolCallEnvelope>, ToolCallParseError> {
        let region = if let Some(s) = raw.find(START_MARKER) {
            let after = &raw[s + START_MARKER.len()..];
            let Some(e) = after.find(END_MARKER) else {
                return Err(ToolCallParseError::UnclosedTag);
            };
            &after[..e]
        } else {
            return Ok(Vec::new());
        };

        let trimmed = region.trim();
        if trimmed.is_empty() {
            return Err(ToolCallParseError::EmptyBody);
        }
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);

        let mut calls = Vec::new();
        let bytes = inner.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'.')
            {
                j += 1;
            }
            let fn_name = &inner[i..j];
            let mut k = j;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k >= bytes.len() || bytes[k] != b'(' {
                i = j;
                continue;
            }
            let Some(close_idx) = find_matching_paren(inner, k) else {
                return Err(ToolCallParseError::MalformedSyntax(String::from(
                    "unclosed '(' in Pythonic tool call",
                )));
            };
            if !is_valid_tool_identifier(fn_name) {
                return Err(ToolCallParseError::InvalidToolName(fn_name.to_owned()));
            }
            let args_str = &inner[k + 1..close_idx];
            let raw_args = parse_python_kwargs(args_str)?;
            calls.push(ToolCallEnvelope {
                tool_name: fn_name.to_owned(),
                syntax: ToolCallSyntax::Custom("lfm_pythonic"),
                raw_args,
            });
            i = close_idx + 1;
        }
        Ok(calls)
    }
}

fn find_matching_paren(text: &str, open_idx: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut esc = false;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn parse_python_kwargs(
    args_str: &str,
) -> Result<BTreeMap<String, RawToolArgValue>, ToolCallParseError> {
    let trimmed = args_str.trim();
    let mut out = BTreeMap::new();
    if trimmed.is_empty() {
        return Ok(out);
    }
    for part in split_top_level_commas(trimmed) {
        let entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        let Some(eq) = entry.find('=') else {
            return Err(ToolCallParseError::MalformedSyntax(format!(
                "expected key=value in `{entry}`"
            )));
        };
        let key = entry[..eq].trim();
        let val = entry[eq + 1..].trim();
        if !is_valid_tool_identifier(key) {
            return Err(ToolCallParseError::MalformedSyntax(format!(
                "invalid parameter name `{key}`"
            )));
        }
        if out.contains_key(key) {
            return Err(ToolCallParseError::DuplicateParameter(key.to_owned()));
        }
        out.insert(key.to_owned(), parse_python_val(val));
    }
    Ok(out)
}

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut esc = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&text[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    parts.push(&text[start..]);
    parts
}

fn parse_python_val(raw: &str) -> RawToolArgValue {
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        RawToolArgValue::JsonValue(Json::Str(unescape_py_str(&raw[1..raw.len() - 1])))
    } else if raw.eq_ignore_ascii_case("true") {
        RawToolArgValue::JsonValue(Json::Bool(true))
    } else if raw.eq_ignore_ascii_case("false") {
        RawToolArgValue::JsonValue(Json::Bool(false))
    } else if raw == "None" || raw == "null" {
        RawToolArgValue::JsonValue(Json::Null)
    } else if let Ok(n) = raw.parse::<u64>() {
        RawToolArgValue::JsonValue(Json::Uint(n))
    } else if let Ok(n) = raw.parse::<i64>() {
        RawToolArgValue::JsonValue(Json::Int(n))
    } else if let Ok(f) = raw.parse::<f64>()
        && f.is_finite()
    {
        RawToolArgValue::JsonValue(Json::Float(f))
    } else {
        RawToolArgValue::ScalarText(raw.to_owned())
    }
}

fn unescape_py_str(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Outer `LFM` dialect adapter registered exclusively at `hexcore-cli`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LfmDialectAdapter {
    parser: LfmToolCallParser,
}

impl LfmDialectAdapter {
    /// Creates a new [`LfmDialectAdapter`] (`O(1)`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            parser: LfmToolCallParser,
        }
    }
}

impl ModelDialectAdapterPort for LfmDialectAdapter {
    fn family_id(&self) -> &'static str {
        LFM_FAMILY_ID
    }

    fn matches_model(&self, model_id: &str) -> bool {
        let lower = model_id.to_ascii_lowercase();
        lower.contains("lfm2") || lower.contains("lfm_2") || lower.contains("lfm-")
    }

    fn resolve_dialect(
        &self,
        custody: ServingCustody,
        fidelity: WeightFidelity,
        _model_id: &str,
    ) -> ModelDialect {
        let is_pinned = matches!(custody, ServingCustody::PinnedEngine { .. });
        ModelDialect {
            family_id: LFM_FAMILY_ID,
            signature_domain: SignatureDomain::None,
            custody,
            fidelity,
            reasoning_wire_mode: ReasoningWireMode::SeparateField("reasoning_content"),
            user_msg_folds_prior_reasoning: true,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            tool_call_prior: ToolCallPrior::SerialPrior,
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
        LFM_USABLE_INPUT_TOKENS
    }

    fn format_reasoning_effort(&self, effort: ReasoningEffort) -> &'static str {
        effort.as_str()
    }

    fn format_think_block(&self, effort: ReasoningEffort, think_budget: u32) -> String {
        format!(
            "<think effort=\"{}\" budget=\"{think_budget}\">",
            effort.as_str()
        )
    }

    fn tool_call_parser(&self) -> &dyn ToolCallParser {
        &self.parser
    }
}
