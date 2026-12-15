//! Runtime 3-valued slot-warrant enforcement gate for tool-call arguments.
//!
//! Wraps [`hexcore_kernel::warrant::assess_slot_warrants`] over RFC 8259 JSON argument
//! payloads parsed and canonically re-emitted via `hexcore_kernel::json`.
//!
//! Time complexity: `O(B_json + P * (log P + log |F|))` where `B_json` is argument bytes,
//! `P` is parameter count, and `|F|` is grounded facts cardinality.
//! Space complexity: `O(B_json + P)`.

use std::collections::BTreeSet;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::warrant::{
    SlotWarrantClass, ToolArgBinding, ToolSlotSpec, assess_slot_warrants,
};

/// Action emitted by [`enforce_tool_slot_warrants`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolSlotEnforcement {
    /// Proceed with warranted (or optional-stripped) canonical JSON arguments.
    Proceed {
        sanitized_args_json: String,
        stripped_slots: Vec<String>,
    },
    /// One-step `[COUNTEREXAMPLE]` retry requesting removal or grounding of unwarranted optional slots.
    Counterexample {
        message: String,
        unwarranted_slots: Vec<String>,
    },
    /// Abstain and request clarification because a required premise slot is missing or ungrounded.
    AbstainClarify {
        message: String,
        indeterminate_slots: Vec<String>,
    },
}

/// Evaluates a tool call's raw JSON arguments against `specs` and `grounded_facts`.
///
/// Complexity: `O(B_json + P * (log P + log |F|))` time, `O(B_json + P)` auxiliary space.
pub fn enforce_tool_slot_warrants(
    specs: &[ToolSlotSpec<'_>],
    raw_args_json: &str,
    grounded_facts: &BTreeSet<String>,
    strip_unwarranted_optional: bool,
) -> Result<ToolSlotEnforcement, String> {
    let parsed = Json::parse(raw_args_json)?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| String::from("tool arguments root must be a JSON object"))?;

    let mut owned_vals: Vec<(String, String)> = Vec::with_capacity(obj.len());
    for (k, v) in obj {
        let rendered = match v {
            Json::Str(s) => s.clone(),
            Json::Uint(n) => n.to_string(),
            Json::Int(n) => n.to_string(),
            Json::Float(f) => f.to_string(),
            Json::Bool(b) => b.to_string(),
            Json::Null => String::new(),
            other => encode_json_value(other),
        };
        owned_vals.push((k.clone(), rendered));
    }

    let bindings: Vec<ToolArgBinding<'_>> = owned_vals
        .iter()
        .map(|(k, v)| ToolArgBinding {
            name: k.as_str(),
            value: v.as_str(),
        })
        .collect();

    let report = assess_slot_warrants(specs, &bindings, grounded_facts);
    match report.overall {
        SlotWarrantClass::IndeterminatePremise => Ok(ToolSlotEnforcement::AbstainClarify {
            message: format!(
                "Abstaining: required tool slot(s) lack grounded premise: {}",
                report.indeterminate_slots.join(", ")
            ),
            indeterminate_slots: report.indeterminate_slots,
        }),
        SlotWarrantClass::UnwarrantedOptional => {
            if strip_unwarranted_optional {
                let strip_set: BTreeSet<&str> = report
                    .stripped_optional_slots
                    .iter()
                    .map(String::as_str)
                    .collect();
                let mut out = String::with_capacity(raw_args_json.len());
                out.push('{');
                let mut first = true;
                for (k, v) in obj {
                    if strip_set.contains(k.as_str()) {
                        continue;
                    }
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    push_json_escaped(&mut out, k);
                    out.push(':');
                    push_json_value(&mut out, v);
                }
                out.push('}');
                Ok(ToolSlotEnforcement::Proceed {
                    sanitized_args_json: out,
                    stripped_slots: report.stripped_optional_slots,
                })
            } else {
                Ok(ToolSlotEnforcement::Counterexample {
                    message: format!(
                        "[COUNTEREXAMPLE] Unwarranted optional slot(s) not present in grounded facts: {}. Omit them or cite observed evidence.",
                        report.stripped_optional_slots.join(", ")
                    ),
                    unwarranted_slots: report.stripped_optional_slots,
                })
            }
        }
        SlotWarrantClass::Warranted => Ok(ToolSlotEnforcement::Proceed {
            sanitized_args_json: encode_json_value(&parsed),
            stripped_slots: Vec::new(),
        }),
    }
}

fn encode_json_value(val: &Json) -> String {
    let mut out = String::new();
    push_json_value(&mut out, val);
    out
}

fn push_json_value(out: &mut String, val: &Json) {
    match val {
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
