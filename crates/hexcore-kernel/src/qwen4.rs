//! Native `Qwen 4` adaptive `reasoning_effort` controller and strict XML/JSON
//! tool-call parser & grammar validator.
//!
//! Pure `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]` and zero external
//! dependencies. Reuses [`crate::json`] and [`crate::warrant`] as single owners
//! of JSON parsing and 3-valued slot-warrant grounding.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::json::{Json, push_json_escaped};
use crate::warrant::{
    SlotRequirement, SlotWarrantClass, ToolArgBinding, ToolSlotSpec, assess_slot_warrants,
};

/// Discrete deliberative reasoning effort levels supported natively by `Qwen 4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Qwen4ReasoningEffort {
    Low,
    Medium,
    High,
}

impl Qwen4ReasoningEffort {
    /// Returns canonical lowercase wire label (`"low"`, `"medium"`, or `"high"`).
    ///
    /// Complexity: `O(1)` time, `O(1)` auxiliary space.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Parses a wire effort label (ASCII case-insensitive).
    ///
    /// Complexity: `O(B)` time where `B = s.len()`, `O(1)` auxiliary space.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("low") {
            Some(Self::Low)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Some(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("high") {
            Some(Self::High)
        } else {
            None
        }
    }

    /// Steps effort up by one level, saturating at [`Self::High`] (`O(1)`).
    #[must_use]
    pub const fn step_up(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium | Self::High => Self::High,
        }
    }

    /// Steps effort down by one level, saturating at [`Self::Low`] (`O(1)`).
    #[must_use]
    pub const fn step_down(self) -> Self {
        match self {
            Self::High => Self::Medium,
            Self::Medium | Self::Low => Self::Low,
        }
    }
}

/// Configuration thresholds for [`Qwen4ReasoningController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qwen4ReasoningConfig {
    pub initial_effort: Qwen4ReasoningEffort,
    pub min_effort: Qwen4ReasoningEffort,
    pub max_effort: Qwen4ReasoningEffort,
    pub verified_streak_to_step_down: u32,
    pub rejections_to_step_up: u32,
    pub low_think_budget: u32,
    pub medium_think_budget: u32,
    pub high_think_budget: u32,
}

impl Default for Qwen4ReasoningConfig {
    /// Default adaptive `Qwen 4` reasoning policy (`Medium` start, 1 rejection -> up, 2 routine passes -> down).
    ///
    /// Complexity: `O(1)` time & aux space.
    fn default() -> Self {
        Self {
            initial_effort: Qwen4ReasoningEffort::Medium,
            min_effort: Qwen4ReasoningEffort::Low,
            max_effort: Qwen4ReasoningEffort::High,
            verified_streak_to_step_down: 2,
            rejections_to_step_up: 1,
            low_think_budget: 256,
            medium_think_budget: 1_024,
            high_think_budget: 4_096,
        }
    }
}

impl Qwen4ReasoningConfig {
    #[must_use]
    const fn clamp_effort(self, effort: Qwen4ReasoningEffort) -> Qwen4ReasoningEffort {
        let min = self.min_effort;
        let max = if (self.max_effort as u8) < (min as u8) {
            min
        } else {
            self.max_effort
        };
        if (effort as u8) < (min as u8) {
            min
        } else if (effort as u8) > (max as u8) {
            max
        } else {
            effort
        }
    }

    /// Maps an effort tier to its configured think-token budget (`O(1)`).
    #[must_use]
    pub const fn budget_for(self, effort: Qwen4ReasoningEffort) -> u32 {
        match effort {
            Qwen4ReasoningEffort::Low => self.low_think_budget,
            Qwen4ReasoningEffort::Medium => self.medium_think_budget,
            Qwen4ReasoningEffort::High => self.high_think_budget,
        }
    }
}

/// Deterministic verifier outcome observed after each turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningTurnSignal {
    /// Verifier accepted the turn (`routine == true` counts toward dialing down effort).
    VerifierPassed { routine: bool },
    /// Verifier rejected the turn (`severe == true` escalates directly to `max_effort`).
    VerifierRejected { severe: bool },
    /// Turn abstained cleanly due to missing evidence (preserves current effort).
    AbstainedMissingEvidence,
}

/// State transition decision emitted by [`Qwen4ReasoningController::observe_turn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReasoningEffortDecision {
    pub previous: Qwen4ReasoningEffort,
    pub next: Qwen4ReasoningEffort,
    pub think_token_budget: u32,
    pub reason: &'static str,
}

/// Zero-allocation adaptive `Qwen 4` `reasoning_effort` controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qwen4ReasoningController {
    config: Qwen4ReasoningConfig,
    current: Qwen4ReasoningEffort,
    verified_streak: u32,
    rejection_streak: u32,
    total_escalations: u64,
    total_deescalations: u64,
}

impl Qwen4ReasoningController {
    /// Creates a new controller initialized to `config.initial_effort` clamped to `[min, max]`.
    ///
    /// Complexity: `O(1)` time & aux space (`0` allocs).
    #[must_use]
    pub const fn new(config: Qwen4ReasoningConfig) -> Self {
        let current = config.clamp_effort(config.initial_effort);
        Self {
            config,
            current,
            verified_streak: 0,
            rejection_streak: 0,
            total_escalations: 0,
            total_deescalations: 0,
        }
    }

    /// Returns the active [`Qwen4ReasoningEffort`] (`O(1)`).
    #[must_use]
    pub const fn current_effort(&self) -> Qwen4ReasoningEffort {
        self.current
    }

    /// Returns the think-token budget for the active effort level (`O(1)`).
    #[must_use]
    pub const fn current_think_budget(&self) -> u32 {
        self.config.budget_for(self.current)
    }

    /// Returns consecutive routine verified turns since the last transition (`O(1)`).
    #[must_use]
    pub const fn verified_streak(&self) -> u32 {
        self.verified_streak
    }

    /// Returns consecutive verifier rejections (`O(1)`).
    #[must_use]
    pub const fn rejection_streak(&self) -> u32 {
        self.rejection_streak
    }

    /// Returns cumulative upward effort transitions (`O(1)`).
    #[must_use]
    pub const fn total_escalations(&self) -> u64 {
        self.total_escalations
    }

    /// Returns cumulative downward effort transitions (`O(1)`).
    #[must_use]
    pub const fn total_deescalations(&self) -> u64 {
        self.total_deescalations
    }

    /// Updates `reasoning_effort` in response to one verifier turn signal (`O(1)`, `0` allocs).
    pub fn observe_turn(&mut self, signal: ReasoningTurnSignal) -> ReasoningEffortDecision {
        let previous = self.current;
        let reason = match signal {
            ReasoningTurnSignal::VerifierRejected { severe } => {
                self.verified_streak = 0;
                self.rejection_streak = self.rejection_streak.saturating_add(1);
                let target = if severe {
                    self.config.clamp_effort(self.config.max_effort)
                } else if self.rejection_streak >= self.config.rejections_to_step_up.max(1) {
                    self.config.clamp_effort(self.current.step_up())
                } else {
                    self.current
                };
                if target != self.current {
                    self.current = target;
                    self.total_escalations = self.total_escalations.saturating_add(1);
                    if severe {
                        "severe_verifier_rejection_max_effort"
                    } else {
                        "verifier_rejection_step_up"
                    }
                } else {
                    "verifier_rejection_at_ceiling"
                }
            }
            ReasoningTurnSignal::VerifierPassed { routine: true } => {
                self.rejection_streak = 0;
                self.verified_streak = self.verified_streak.saturating_add(1);
                let step_threshold = self.config.verified_streak_to_step_down.max(1);
                if self.verified_streak >= step_threshold {
                    self.verified_streak = 0;
                    let target = self.config.clamp_effort(self.current.step_down());
                    if target != self.current {
                        self.current = target;
                        self.total_deescalations = self.total_deescalations.saturating_add(1);
                        "routine_verified_streak_step_down"
                    } else {
                        "routine_verified_at_floor"
                    }
                } else {
                    "routine_verified_accumulating"
                }
            }
            ReasoningTurnSignal::VerifierPassed { routine: false } => {
                self.rejection_streak = 0;
                self.verified_streak = 0;
                "non_routine_verified_hold"
            }
            ReasoningTurnSignal::AbstainedMissingEvidence => {
                self.rejection_streak = 0;
                self.verified_streak = 0;
                "abstention_preserve_effort"
            }
        };

        ReasoningEffortDecision {
            previous,
            next: self.current,
            think_token_budget: self.config.budget_for(self.current),
            reason,
        }
    }

    /// Resets effort and streak counters back to `config.initial_effort` (`O(1)`).
    pub fn reset(&mut self) {
        self.current = self.config.clamp_effort(self.config.initial_effort);
        self.verified_streak = 0;
        self.rejection_streak = 0;
    }
}

/// Scalar JSON parameter types accepted by strict `Qwen 4` tool schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qwen4ParamType {
    String,
    Integer,
    Number,
    Boolean,
}

impl Qwen4ParamType {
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

/// Single parameter specification inside a [`Qwen4ToolSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qwen4ParamSpec {
    pub name: String,
    pub param_type: Qwen4ParamType,
    pub required: bool,
}

/// Strict tool schema enforced by [`validate_qwen4_tool_call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qwen4ToolSchema {
    pub name: String,
    pub params: Vec<Qwen4ParamSpec>,
    pub additional_properties: bool,
}

/// Collection of allowed tool schemas for strict `Qwen 4` grammar validation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Qwen4ToolGrammar {
    pub tools: Vec<Qwen4ToolSchema>,
}

impl Qwen4ToolGrammar {
    /// Constructs a tool grammar from declared schemas (`O(1)`).
    #[must_use]
    pub const fn new(tools: Vec<Qwen4ToolSchema>) -> Self {
        Self { tools }
    }

    /// Looks up a declared tool schema by exact name (`O(|tools|)`).
    #[must_use]
    pub fn find_tool(&self, name: &str) -> Option<&Qwen4ToolSchema> {
        self.tools.iter().find(|t| t.name == name)
    }
}

/// Wire syntax used inside a `<tool_call>...</tool_call>` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qwen4ToolWireFormat {
    /// Native Qwen 4 XML: `<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>`.
    XmlFunction,
    /// Native Qwen 4 XML-wrapped JSON: `<tool_call>{"name":"NAME","arguments":{...}}</tool_call>`.
    XmlJson,
}

/// Parsed raw value captured from either XML or JSON wire format.
#[derive(Debug, Clone, PartialEq)]
pub enum Qwen4RawArgValue {
    XmlText(String),
    JsonValue(Json),
}

/// Parsed `Qwen 4` tool call prior to schema & grounding verification.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedQwen4ToolCall {
    pub tool_name: String,
    pub format: Qwen4ToolWireFormat,
    pub raw_args: BTreeMap<String, Qwen4RawArgValue>,
}

impl ParsedQwen4ToolCall {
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
                Qwen4RawArgValue::XmlText(text) => push_xml_scalar_as_json(&mut out, text),
                Qwen4RawArgValue::JsonValue(j) => push_json_value(&mut out, j),
            }
        }
        out.push('}');
        out
    }
}

/// Strict parser and grammar validation error for `Qwen 4` tool calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Qwen4ToolParseError {
    UnclosedToolCallTag,
    UnexpectedClosingTag,
    EmptyToolCallBody,
    MalformedXml(String),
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

/// Verifier-gated execution decision returned by [`validate_qwen4_tool_call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Qwen4ToolDecision {
    Execute {
        tool_name: String,
        sanitized_args_json: String,
        stripped_optional_slots: Vec<String>,
        format: Qwen4ToolWireFormat,
    },
    AbstainMissingEvidence {
        tool_name: String,
        missing_or_ungrounded_slots: Vec<String>,
        reason: String,
    },
}

const OPEN_TAG: &str = "<tool_call>";
const CLOSE_TAG: &str = "</tool_call>";

fn is_valid_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parses all `<tool_call>...</tool_call>` blocks in `raw` strictly (`O(B)` time & space).
///
/// Plain assistant output without `<tool_call>` tags returns `Ok(Vec::new())` so direct
/// epistemic abstention prose passes cleanly without error.
pub fn parse_qwen4_tool_calls(raw: &str) -> Result<Vec<ParsedQwen4ToolCall>, Qwen4ToolParseError> {
    let mut calls = Vec::new();
    let mut cursor = 0usize;

    while cursor < raw.len() {
        let rest = &raw[cursor..];
        let next_open = rest.find(OPEN_TAG);
        let next_close = rest.find(CLOSE_TAG);

        match (next_open, next_close) {
            (None, None) => break,
            (None, Some(_)) => return Err(Qwen4ToolParseError::UnexpectedClosingTag),
            (Some(open_rel), Some(close_rel)) if close_rel < open_rel => {
                return Err(Qwen4ToolParseError::UnexpectedClosingTag);
            }
            (Some(open_rel), _) => {
                let body_start = cursor + open_rel + OPEN_TAG.len();
                let after_open = &raw[body_start..];
                let Some(close_rel) = after_open.find(CLOSE_TAG) else {
                    return Err(Qwen4ToolParseError::UnclosedToolCallTag);
                };
                let body = &after_open[..close_rel];
                if body.contains(OPEN_TAG) {
                    return Err(Qwen4ToolParseError::MalformedXml(String::from(
                        "nested <tool_call> tag",
                    )));
                }
                let trimmed = body.trim();
                if trimmed.is_empty() {
                    return Err(Qwen4ToolParseError::EmptyToolCallBody);
                }
                if trimmed.starts_with('{') {
                    calls.push(parse_json_tool_call(trimmed)?);
                } else if trimmed.starts_with("<function=") {
                    calls.push(parse_xml_function_tool_call(trimmed)?);
                } else {
                    return Err(Qwen4ToolParseError::MalformedXml(String::from(
                        "expected JSON object or <function=NAME> inside <tool_call>",
                    )));
                }
                cursor = body_start + close_rel + CLOSE_TAG.len();
            }
        }
    }

    Ok(calls)
}

fn parse_json_tool_call(body: &str) -> Result<ParsedQwen4ToolCall, Qwen4ToolParseError> {
    let doc = Json::parse(body).map_err(Qwen4ToolParseError::MalformedJson)?;
    let Some(obj) = doc.as_object() else {
        return Err(Qwen4ToolParseError::MalformedJson(String::from(
            "tool_call JSON root must be an object",
        )));
    };
    let Some(name) = obj.get("name").and_then(Json::as_str) else {
        return Err(Qwen4ToolParseError::InvalidToolName(String::from(
            "missing string field `name`",
        )));
    };
    if !is_valid_identifier(name) {
        return Err(Qwen4ToolParseError::InvalidToolName(name.to_string()));
    }
    let Some(args_val) = obj.get("arguments") else {
        return Err(Qwen4ToolParseError::MissingArgumentsObject);
    };
    let Some(args_obj) = args_val.as_object() else {
        return Err(Qwen4ToolParseError::MissingArgumentsObject);
    };
    let mut raw_args = BTreeMap::new();
    for (k, v) in args_obj {
        if !is_valid_identifier(k) {
            return Err(Qwen4ToolParseError::MalformedJson(format!(
                "invalid parameter name `{k}`"
            )));
        }
        raw_args.insert(k.clone(), Qwen4RawArgValue::JsonValue(v.clone()));
    }
    Ok(ParsedQwen4ToolCall {
        tool_name: name.to_string(),
        format: Qwen4ToolWireFormat::XmlJson,
        raw_args,
    })
}

fn parse_xml_function_tool_call(body: &str) -> Result<ParsedQwen4ToolCall, Qwen4ToolParseError> {
    let rest = body
        .strip_prefix("<function=")
        .ok_or_else(|| Qwen4ToolParseError::MalformedXml(String::from("missing <function=")))?;
    let Some(name_end) = rest.find('>') else {
        return Err(Qwen4ToolParseError::MalformedXml(String::from(
            "unclosed <function=...> opening tag",
        )));
    };
    let tool_name = rest[..name_end].trim();
    if !is_valid_identifier(tool_name) {
        return Err(Qwen4ToolParseError::InvalidToolName(tool_name.to_string()));
    }
    let after_name = &rest[name_end + 1..];
    let Some(fn_close) = after_name.find("</function>") else {
        return Err(Qwen4ToolParseError::MalformedXml(String::from(
            "missing </function> closing tag",
        )));
    };
    let trailing = after_name[fn_close + "</function>".len()..].trim();
    if !trailing.is_empty() {
        return Err(Qwen4ToolParseError::MalformedXml(String::from(
            "unexpected trailing text after </function>",
        )));
    }

    let mut params_str = after_name[..fn_close].trim();
    let mut raw_args = BTreeMap::new();
    while !params_str.is_empty() {
        let after_p = params_str.strip_prefix("<parameter=").ok_or_else(|| {
            Qwen4ToolParseError::MalformedXml(String::from(
                "expected <parameter=NAME> inside <function>",
            ))
        })?;
        let Some(key_end) = after_p.find('>') else {
            return Err(Qwen4ToolParseError::MalformedXml(String::from(
                "unclosed <parameter=...> opening tag",
            )));
        };
        let key = after_p[..key_end].trim();
        if !is_valid_identifier(key) {
            return Err(Qwen4ToolParseError::MalformedXml(format!(
                "invalid parameter name `{key}`"
            )));
        }
        let val_start = &after_p[key_end + 1..];
        let Some(val_end) = val_start.find("</parameter>") else {
            return Err(Qwen4ToolParseError::MalformedXml(format!(
                "unclosed </parameter> for `{key}`"
            )));
        };
        let val_text = val_start[..val_end].trim();
        if raw_args.contains_key(key) {
            return Err(Qwen4ToolParseError::DuplicateParameter(key.to_string()));
        }
        raw_args.insert(
            key.to_string(),
            Qwen4RawArgValue::XmlText(val_text.to_string()),
        );
        params_str = val_start[val_end + "</parameter>".len()..].trim();
    }

    Ok(ParsedQwen4ToolCall {
        tool_name: tool_name.to_string(),
        format: Qwen4ToolWireFormat::XmlFunction,
        raw_args,
    })
}

fn coerce_and_check_type(
    tool: &str,
    param: &str,
    expected: Qwen4ParamType,
    raw: &Qwen4RawArgValue,
) -> Result<(String, String), Qwen4ToolParseError> {
    let type_err = || Qwen4ToolParseError::InvalidParameterType {
        tool: tool.to_string(),
        param: param.to_string(),
        expected: expected.as_str(),
    };
    match (expected, raw) {
        (Qwen4ParamType::String, Qwen4RawArgValue::XmlText(s)) => {
            let mut json = String::new();
            push_json_escaped(&mut json, s);
            Ok((s.clone(), json))
        }
        (Qwen4ParamType::String, Qwen4RawArgValue::JsonValue(Json::Str(s))) => {
            let mut json = String::new();
            push_json_escaped(&mut json, s);
            Ok((s.clone(), json))
        }
        (Qwen4ParamType::Integer, Qwen4RawArgValue::XmlText(s)) => {
            let n = s.trim().parse::<i64>().map_err(|_| type_err())?;
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (Qwen4ParamType::Integer, Qwen4RawArgValue::JsonValue(Json::Uint(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (Qwen4ParamType::Integer, Qwen4RawArgValue::JsonValue(Json::Int(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (Qwen4ParamType::Number, Qwen4RawArgValue::XmlText(s)) => {
            let trimmed = s.trim();
            let f = trimmed.parse::<f64>().map_err(|_| type_err())?;
            if !f.is_finite() {
                return Err(type_err());
            }
            Ok((trimmed.to_string(), trimmed.to_string()))
        }
        (Qwen4ParamType::Number, Qwen4RawArgValue::JsonValue(Json::Uint(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (Qwen4ParamType::Number, Qwen4RawArgValue::JsonValue(Json::Int(n))) => {
            let rendered = n.to_string();
            Ok((rendered.clone(), rendered))
        }
        (Qwen4ParamType::Number, Qwen4RawArgValue::JsonValue(Json::Float(f))) => {
            if !f.is_finite() {
                return Err(type_err());
            }
            let rendered = f.to_string();
            Ok((rendered.clone(), rendered))
        }
        (Qwen4ParamType::Boolean, Qwen4RawArgValue::XmlText(s)) => match s.trim() {
            "true" => Ok((String::from("true"), String::from("true"))),
            "false" => Ok((String::from("false"), String::from("false"))),
            _ => Err(type_err()),
        },
        (Qwen4ParamType::Boolean, Qwen4RawArgValue::JsonValue(Json::Bool(b))) => {
            let rendered = if *b { "true" } else { "false" };
            Ok((rendered.to_string(), rendered.to_string()))
        }
        _ => Err(type_err()),
    }
}

/// Validates a parsed `Qwen 4` tool call against strict schema grammar AND 3-valued slot grounding.
///
/// Missing or ungrounded required slots yield [`Qwen4ToolDecision::AbstainMissingEvidence`]
/// rather than fabricating defaults.
///
/// Complexity: `O(T + P * (log P + log |F|) + B)` time, `O(P + B)` auxiliary space.
pub fn validate_qwen4_tool_call(
    call: &ParsedQwen4ToolCall,
    grammar: &Qwen4ToolGrammar,
    grounded_facts: &BTreeSet<String>,
    strip_unwarranted_optional: bool,
) -> Result<Qwen4ToolDecision, Qwen4ToolParseError> {
    let Some(schema) = grammar.find_tool(&call.tool_name) else {
        return Err(Qwen4ToolParseError::UnknownTool(call.tool_name.clone()));
    };

    let mut spec_by_name: BTreeMap<&str, &Qwen4ParamSpec> = BTreeMap::new();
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
            return Err(Qwen4ToolParseError::UnknownParameter {
                tool: call.tool_name.clone(),
                param: param_name.clone(),
            });
        } else {
            let (ground_val, json_frag) = match raw_val {
                Qwen4RawArgValue::XmlText(s) => {
                    let mut jf = String::new();
                    push_xml_scalar_as_json(&mut jf, s);
                    (s.clone(), jf)
                }
                Qwen4RawArgValue::JsonValue(j) => {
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
        SlotWarrantClass::IndeterminatePremise => Ok(Qwen4ToolDecision::AbstainMissingEvidence {
            tool_name: call.tool_name.clone(),
            missing_or_ungrounded_slots: report.indeterminate_slots,
            reason: String::from("required tool slot missing or ungrounded in observed evidence"),
        }),
        SlotWarrantClass::UnwarrantedOptional if !strip_unwarranted_optional => {
            Ok(Qwen4ToolDecision::AbstainMissingEvidence {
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
            Ok(Qwen4ToolDecision::Execute {
                tool_name: call.tool_name.clone(),
                sanitized_args_json: sanitized,
                stripped_optional_slots: report.stripped_optional_slots,
                format: call.format,
            })
        }
    }
}

fn push_xml_scalar_as_json(out: &mut String, raw: &str) {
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
