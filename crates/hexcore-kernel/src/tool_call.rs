//! Model-agnostic tool-call envelope, parser trait, typed grammar validation,
//! and 3-valued slot-warrant enforcement.
//!
//! Pure `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]` and zero external
//! dependencies. Model-specific wire syntaxes implement [`ToolCallParser`] inside
//! outer dialect adapter crates (`adapters/dialect-*`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::json::{Json, push_json_escaped};
use crate::warrant::{
    SlotRequirement, SlotWarrantClass, ToolArgBinding, ToolSlotSpec, assess_slot_warrants,
};

/// Scalar JSON parameter types accepted by strict tool schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolParamType {
    String,
    Integer,
    Number,
    Boolean,
}

impl ToolParamType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
        }
    }
}

/// Single parameter specification inside a [`ToolSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolParamSpec {
    pub name: String,
    pub param_type: ToolParamType,
    pub required: bool,
}

/// Strict tool schema enforced by [`validate_tool_call_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSchema {
    pub name: String,
    pub params: Vec<ToolParamSpec>,
    pub additional_properties: bool,
}

/// Collection of allowed tool schemas for strict grammar validation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ToolGrammar {
    pub tools: Vec<ToolSchema>,
}

impl ToolGrammar {
    /// Constructs a tool grammar from declared schemas (`O(1)`).
    #[must_use]
    pub const fn new(tools: Vec<ToolSchema>) -> Self {
        Self { tools }
    }

    /// Looks up a declared tool schema by exact name (`O(|tools|)`).
    #[must_use]
    pub fn find_tool(&self, name: &str) -> Option<&ToolSchema> {
        self.tools.iter().find(|t| t.name == name)
    }
}

/// Wire syntax family produced by a [`ToolCallParser`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCallSyntax {
    XmlTagged,
    StructuredJson,
    Custom(&'static str),
}

/// Parsed raw argument value captured by a dialect adapter parser.
#[derive(Debug, Clone, PartialEq)]
pub enum RawToolArgValue {
    ScalarText(String),
    JsonValue(Json),
}

/// Model-agnostic parsed tool call prior to schema & grounding verification.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallEnvelope {
    pub tool_name: String,
    pub syntax: ToolCallSyntax,
    pub raw_args: BTreeMap<String, RawToolArgValue>,
}

impl ToolCallEnvelope {
    /// Encodes parsed arguments into canonical sorted JSON (`O(B)` time & space).
    #[must_use]
    pub fn canonical_args_json(&self) -> String {
        let mut out = String::from("{");
        for (idx, (k, v)) in self.raw_args.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, k);
            out.push(':');
            match v {
                RawToolArgValue::ScalarText(text) => push_scalar_text_as_json(&mut out, text),
                RawToolArgValue::JsonValue(j) => push_json_value(&mut out, j),
            }
        }
        out.push('}');
        out
    }
}

/// Strict parser and grammar validation error for tool calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolCallParseError {
    UnclosedTag,
    UnexpectedClosingTag,
    EmptyBody,
    MalformedSyntax(String),
    MalformedJson(String),
    InvalidToolName(String),
    DuplicateParameter(String),
    UnknownTool(String),
    UnknownParameter {
        tool: String,
        param: String,
    },
    InvalidParameterType {
        tool: String,
        param: String,
        expected: &'static str,
    },
    MissingArgumentsObject,
}

/// Verifier-gated execution decision returned by [`validate_tool_call_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolCallDecision {
    Execute {
        tool_name: String,
        sanitized_args_json: String,
        stripped_optional_slots: Vec<String>,
        syntax: ToolCallSyntax,
    },
    AbstainMissingEvidence {
        tool_name: String,
        missing_or_ungrounded_slots: Vec<String>,
        reason: String,
    },
}

/// Pure `#![no_std]` trait implemented by dialect-specific tool-call parsers.
pub trait ToolCallParser: Send + Sync {
    /// Short identifier for this parser syntax (`O(1)`).
    fn syntax_name(&self) -> &'static str;

    /// Parses raw model output into zero or more [`ToolCallEnvelope`] items.
    fn parse_tool_calls(&self, raw: &str) -> Result<Vec<ToolCallEnvelope>, ToolCallParseError>;
}

/// Checks whether `name` is a valid ASCII tool or parameter identifier (`O(|name|)`).
#[must_use]
pub fn is_valid_tool_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn validate_strict_tool_arg_json(val: &Json) -> Result<(), ToolCallParseError> {
    match val {
        Json::Null => Err(ToolCallParseError::MalformedJson(String::from(
            "strict JSON tool arguments forbid `null`",
        ))),
        Json::Float(f) => {
            if !f.is_finite()
                || !(*f as f32).is_finite()
                || (*f == 0.0 && f.is_sign_negative())
                || (*f < 0.0 && (*f as f32) == 0.0)
            {
                return Err(ToolCallParseError::MalformedJson(String::from(
                    "strict JSON tool arguments forbid non-finite, f32-overflow, or negative-zero/underflow floats",
                )));
            }
            Ok(())
        }
        Json::Array(items) => {
            for item in items {
                validate_strict_tool_arg_json(item)?;
            }
            Ok(())
        }
        Json::Object(map) => {
            for v in map.values() {
                validate_strict_tool_arg_json(v)?;
            }
            Ok(())
        }
        Json::Bool(_) | Json::Uint(_) | Json::Int(_) | Json::Str(_) => Ok(()),
    }
}

/// Parses a single strict RFC 8259 JSON tool-call object `{"name":"...","arguments":{...}}` (`O(B)`).
pub fn parse_structured_json_tool_call(body: &str) -> Result<ToolCallEnvelope, ToolCallParseError> {
    let doc = Json::parse_strict(body).map_err(ToolCallParseError::MalformedJson)?;
    let Some(obj) = doc.as_object() else {
        return Err(ToolCallParseError::MalformedJson(String::from(
            "tool call JSON root must be an object",
        )));
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "name" | "arguments") {
            return Err(ToolCallParseError::MalformedJson(format!(
                "unknown root key `{key}` in structured JSON tool call"
            )));
        }
    }
    let Some(name) = obj.get("name").and_then(Json::as_str) else {
        return Err(ToolCallParseError::InvalidToolName(String::from(
            "missing string field `name`",
        )));
    };
    if !is_valid_tool_identifier(name) {
        return Err(ToolCallParseError::InvalidToolName(name.to_string()));
    }
    let Some(args_val) = obj.get("arguments") else {
        return Err(ToolCallParseError::MissingArgumentsObject);
    };
    let Some(args_obj) = args_val.as_object() else {
        return Err(ToolCallParseError::MissingArgumentsObject);
    };
    let mut raw_args = BTreeMap::new();
    for (k, v) in args_obj {
        if !is_valid_tool_identifier(k) {
            return Err(ToolCallParseError::MalformedJson(format!(
                "invalid parameter name `{k}`"
            )));
        }
        validate_strict_tool_arg_json(v)?;
        raw_args.insert(k.clone(), RawToolArgValue::JsonValue(v.clone()));
    }
    Ok(ToolCallEnvelope {
        tool_name: name.to_string(),
        syntax: ToolCallSyntax::StructuredJson,
        raw_args,
    })
}

/// Model-agnostic default parser for standalone RFC 8259 JSON tool-call objects.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonObjectToolCallParser;

impl ToolCallParser for JsonObjectToolCallParser {
    fn syntax_name(&self) -> &'static str {
        "structured_json"
    }

    fn parse_tool_calls(&self, raw: &str) -> Result<Vec<ToolCallEnvelope>, ToolCallParseError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            return Ok(Vec::new());
        }
        Ok(vec![parse_structured_json_tool_call(trimmed)?])
    }
}

fn coerce_and_check_type(
    tool: &str,
    param: &str,
    expected: ToolParamType,
    raw: &RawToolArgValue,
) -> Result<(String, String), ToolCallParseError> {
    let type_err = || ToolCallParseError::InvalidParameterType {
        tool: tool.to_string(),
        param: param.to_string(),
        expected: expected.as_str(),
    };
    match (expected, raw) {
        (ToolParamType::String, RawToolArgValue::ScalarText(s)) => {
            let mut json = String::new();
            push_json_escaped(&mut json, s);
            Ok((s.clone(), json))
        }
        (ToolParamType::String, RawToolArgValue::JsonValue(Json::Str(s))) => {
            let mut json = String::new();
            push_json_escaped(&mut json, s);
            Ok((s.clone(), json))
        }
        (ToolParamType::Integer, RawToolArgValue::ScalarText(s)) => {
            let n = s.trim().parse::<i64>().map_err(|_| type_err())?;
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (ToolParamType::Integer, RawToolArgValue::JsonValue(Json::Uint(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (ToolParamType::Integer, RawToolArgValue::JsonValue(Json::Int(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (ToolParamType::Number, RawToolArgValue::ScalarText(s)) => {
            let trimmed = s.trim();
            let f = trimmed.parse::<f64>().map_err(|_| type_err())?;
            if !f.is_finite() {
                return Err(type_err());
            }
            Ok((trimmed.to_string(), trimmed.to_string()))
        }
        (ToolParamType::Number, RawToolArgValue::JsonValue(Json::Uint(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (ToolParamType::Number, RawToolArgValue::JsonValue(Json::Int(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (ToolParamType::Number, RawToolArgValue::JsonValue(Json::Float(f))) => {
            if !f.is_finite() {
                return Err(type_err());
            }
            let rendered = f.to_string();
            Ok((rendered.clone(), rendered))
        }
        (ToolParamType::Boolean, RawToolArgValue::ScalarText(s)) => match s.trim() {
            "true" => Ok((String::from("true"), String::from("true"))),
            "false" => Ok((String::from("false"), String::from("false"))),
            _ => Err(type_err()),
        },
        (ToolParamType::Boolean, RawToolArgValue::JsonValue(Json::Bool(b))) => {
            let rendered = if *b { "true" } else { "false" };
            Ok((rendered.to_string(), rendered.to_string()))
        }
        _ => Err(type_err()),
    }
}

/// Validates a parsed [`ToolCallEnvelope`] against strict schema grammar AND 3-valued slot grounding.
///
/// Missing or ungrounded required slots yield [`ToolCallDecision::AbstainMissingEvidence`]
/// rather than fabricating defaults.
///
/// Complexity: `O(T + P * (log P + log |F|) + B)` time, `O(P + B)` auxiliary space.
pub fn validate_tool_call_envelope(
    call: &ToolCallEnvelope,
    grammar: &ToolGrammar,
    grounded_facts: &BTreeSet<String>,
    strip_unwarranted_optional: bool,
) -> Result<ToolCallDecision, ToolCallParseError> {
    let Some(schema) = grammar.find_tool(&call.tool_name) else {
        return Err(ToolCallParseError::UnknownTool(call.tool_name.clone()));
    };

    let mut spec_by_name: BTreeMap<&str, &ToolParamSpec> = BTreeMap::new();
    for spec in &schema.params {
        spec_by_name.insert(spec.name.as_str(), spec);
    }

    let mut canonical_grounding_values: BTreeMap<String, String> = BTreeMap::new();
    let mut canonical_json_fragments: BTreeMap<String, String> = BTreeMap::new();

    for (param_name, raw_val) in &call.raw_args {
        if let Some(spec) = spec_by_name.get(param_name.as_str()) {
            let (ground_val, json_frag) =
                coerce_and_check_type(&call.tool_name, param_name, spec.param_type, raw_val)?;
            canonical_grounding_values.insert(param_name.clone(), ground_val);
            canonical_json_fragments.insert(param_name.clone(), json_frag);
        } else if !schema.additional_properties {
            return Err(ToolCallParseError::UnknownParameter {
                tool: call.tool_name.clone(),
                param: param_name.clone(),
            });
        } else {
            let (ground_val, json_frag) = match raw_val {
                RawToolArgValue::ScalarText(s) => {
                    let mut jf = String::new();
                    push_scalar_text_as_json(&mut jf, s);
                    (s.clone(), jf)
                }
                RawToolArgValue::JsonValue(j) => {
                    let mut jf = String::new();
                    push_json_value(&mut jf, j);
                    let gv = match j {
                        Json::Str(s) => s.clone(),
                        _ => jf.clone(),
                    };
                    (gv, jf)
                }
            };
            canonical_grounding_values.insert(param_name.clone(), ground_val);
            canonical_json_fragments.insert(param_name.clone(), json_frag);
        }
    }

    let slot_specs: Vec<ToolSlotSpec<'_>> = schema
        .params
        .iter()
        .map(|p| ToolSlotSpec {
            name: p.name.as_str(),
            requirement: if p.required {
                SlotRequirement::Required
            } else {
                SlotRequirement::Optional
            },
        })
        .collect();
    let arg_bindings: Vec<ToolArgBinding<'_>> = canonical_grounding_values
        .iter()
        .map(|(k, v)| ToolArgBinding {
            name: k.as_str(),
            value: v.as_str(),
        })
        .collect();

    let report = assess_slot_warrants(&slot_specs, &arg_bindings, grounded_facts);
    match report.overall {
        SlotWarrantClass::IndeterminatePremise => Ok(ToolCallDecision::AbstainMissingEvidence {
            tool_name: call.tool_name.clone(),
            missing_or_ungrounded_slots: report.indeterminate_slots,
            reason: String::from("required tool slot missing or ungrounded in observed evidence"),
        }),
        SlotWarrantClass::UnwarrantedOptional if !strip_unwarranted_optional => {
            Ok(ToolCallDecision::AbstainMissingEvidence {
                tool_name: call.tool_name.clone(),
                missing_or_ungrounded_slots: report.stripped_optional_slots,
                reason: String::from(
                    "optional tool slot ungrounded and stripping is disabled by policy",
                ),
            })
        }
        SlotWarrantClass::Warranted | SlotWarrantClass::UnwarrantedOptional => {
            let strip_set: BTreeSet<&str> = report
                .stripped_optional_slots
                .iter()
                .map(String::as_str)
                .collect();
            let mut sanitized = String::from("{");
            let mut first = true;
            for (k, frag) in &canonical_json_fragments {
                if strip_set.contains(k.as_str()) {
                    continue;
                }
                if !first {
                    sanitized.push(',');
                }
                first = false;
                push_json_escaped(&mut sanitized, k);
                sanitized.push(':');
                sanitized.push_str(frag);
            }
            sanitized.push('}');
            Ok(ToolCallDecision::Execute {
                tool_name: call.tool_name.clone(),
                sanitized_args_json: sanitized,
                stripped_optional_slots: report.stripped_optional_slots,
                syntax: call.syntax,
            })
        }
    }
}

fn push_scalar_text_as_json(out: &mut String, raw: &str) {
    let trimmed = raw.trim();
    let is_json_literal = trimmed == "true"
        || trimmed == "false"
        || trimmed == "null"
        || trimmed.parse::<i64>().is_ok()
        || (!trimmed.is_empty() && trimmed.parse::<f64>().is_ok_and(f64::is_finite));
    if is_json_literal {
        out.push_str(trimmed);
    } else {
        push_json_escaped(out, raw);
    }
}

fn push_json_value(out: &mut String, value: &Json) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Uint(n) => out.push_str(&n.to_string()),
        Json::Int(n) => out.push_str(&n.to_string()),
        Json::Float(f) => {
            if f.is_finite() {
                out.push_str(&f.to_string());
            } else {
                out.push_str("null");
            }
        }
        Json::Str(s) => push_json_escaped(out, s),
        Json::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_value(out, item);
            }
            out.push(']');
        }
        Json::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_escaped(out, k);
                out.push(':');
                push_json_value(out, v);
            }
            out.push('}');
        }
    }
}
