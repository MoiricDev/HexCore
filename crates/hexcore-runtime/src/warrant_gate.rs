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
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_kernel::warrant::{
    SlotGrounding, SlotRequirement, SlotWarrantClass, SpanGroundingEvidence, ToolArgBinding,
    ToolSlotSpec, VerifiedSpanGrounding, assess_slot_warrants,
};
use hexcore_ports::model::{
    CanonicalJsonSchema, DynPrefixSlotDecisionPort, ModelPortError, PrefixSlotReceipt,
    SamplingPolicy, StratifiedPrompt,
};

/// Hard upper bound on `[COUNTEREXAMPLE]` CEGIS repair iterations per tool call (`1` step).
pub const MAX_CEGIS_SLOT_REPAIR_STEPS: u8 = 1;

/// Outcome of [`enforce_and_repair_tool_slot_warrants`] over a physical-prefix-slot model port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CegisSlotRepairOutcome {
    /// Arguments passed initially (`repairs_used == 0`) or after the bounded `1`-step repair.
    Proceed {
        sanitized_args_json: String,
        stripped_slots: Vec<String>,
        repairs_used: u8,
        prefix_slot_receipt: PrefixSlotReceipt,
        repair_usage: TokenBreakdown,
    },
    /// Required premise slot is missing or ungrounded; abstain and request clarification.
    AbstainClarify {
        message: String,
        indeterminate_slots: Vec<String>,
        repairs_used: u8,
        prefix_slot_receipt: PrefixSlotReceipt,
        repair_usage: TokenBreakdown,
    },
}

/// Builds a strict RFC 8259 JSON Schema covering `specs` for bounded CEGIS repair (`O(P)`).
pub fn build_tool_slot_repair_schema(
    specs: &[ToolSlotSpec<'_>],
) -> Result<CanonicalJsonSchema, ModelPortError> {
    let mut json = String::with_capacity(128 + specs.len() * 48);
    json.push_str(r#"{"type":"object","additionalProperties":false,"required":["#);
    let mut first_req = true;
    for spec in specs {
        if spec.requirement == SlotRequirement::Required {
            if !first_req {
                json.push(',');
            }
            first_req = false;
            push_json_escaped(&mut json, spec.name);
        }
    }
    json.push_str(r#"],"properties":{"#);
    for (idx, spec) in specs.iter().enumerate() {
        if idx > 0 {
            json.push(',');
        }
        push_json_escaped(&mut json, spec.name);
        json.push_str(r#":{"type":"string"}"#);
    }
    json.push_str("}}");
    CanonicalJsonSchema::new("hexcore_tool_slot_repair", json, true)
}

/// Evaluates `raw_args_json` against `specs` and `grounding` (any [`SlotGrounding`] such as
/// [`BTreeSet<String>`] or [`VerifiedSpanGrounding`] backed by `aletheia::SpanInclusionProof`),
/// executing at most `1` `[COUNTEREXAMPLE]` CEGIS repair pass over `port` while preserving
/// Zones 1 and 2 byte-for-byte for physical GPU `PrefixSlotTable` KV-slot restoration
/// (`O(T_z3)` prefill).
///
/// Complexity: `O(B_json + P * (log P + log |F|) + T_z3)` time, `O(B_json + P + |Z3|)` space.
pub fn enforce_and_repair_tool_slot_warrants<G: SlotGrounding + ?Sized>(
    port: &mut dyn DynPrefixSlotDecisionPort,
    base_prompt: &StratifiedPrompt,
    specs: &[ToolSlotSpec<'_>],
    raw_args_json: &str,
    grounding: &G,
) -> Result<CegisSlotRepairOutcome, ModelPortError> {
    let initial = enforce_tool_slot_warrants_with_grounding(specs, raw_args_json, grounding, false)
        .map_err(ModelPortError::InvalidSchema)?;
    let prior_receipt = port.last_prefix_slot_receipt();
    match initial {
        ToolSlotEnforcement::Proceed {
            sanitized_args_json,
            stripped_slots,
        } => Ok(CegisSlotRepairOutcome::Proceed {
            sanitized_args_json,
            stripped_slots,
            repairs_used: 0,
            prefix_slot_receipt: prior_receipt,
            repair_usage: TokenBreakdown::default(),
        }),
        ToolSlotEnforcement::AbstainClarify {
            message,
            indeterminate_slots,
        } => Ok(CegisSlotRepairOutcome::AbstainClarify {
            message,
            indeterminate_slots,
            repairs_used: 0,
            prefix_slot_receipt: prior_receipt,
            repair_usage: TokenBreakdown::default(),
        }),
        ToolSlotEnforcement::Counterexample { message, .. } => {
            if let Some(slot_id) = prior_receipt.slot_id {
                port.set_restore_slot_hint(Some((slot_id, prior_receipt.kv_epoch)));
            }
            let mut repair_tail =
                Vec::with_capacity(base_prompt.zone3_volatile_tail.len() + message.len() + 96);
            repair_tail.extend_from_slice(&base_prompt.zone3_volatile_tail);
            repair_tail.extend_from_slice(b"\n\n");
            repair_tail.extend_from_slice(message.as_bytes());
            repair_tail.extend_from_slice(
                b"\nReturn ONLY a valid JSON object matching the grounded tool slots.",
            );

            let mut repair_prompt = base_prompt.clone();
            repair_prompt.zone3_volatile_tail = repair_tail;
            repair_prompt.attempt_id = base_prompt.attempt_id.saturating_add(1);

            let schema = build_tool_slot_repair_schema(specs)?;
            let decision =
                port.decide_dyn(&repair_prompt, &schema, SamplingPolicy::deterministic())?;
            let post_receipt = port.last_prefix_slot_receipt();

            let verified = enforce_tool_slot_warrants_with_grounding(
                specs,
                &decision.output.raw_json,
                grounding,
                true,
            )
            .map_err(ModelPortError::InvalidSchema)?;
            match verified {
                ToolSlotEnforcement::Proceed {
                    sanitized_args_json,
                    stripped_slots,
                } => Ok(CegisSlotRepairOutcome::Proceed {
                    sanitized_args_json,
                    stripped_slots,
                    repairs_used: MAX_CEGIS_SLOT_REPAIR_STEPS,
                    prefix_slot_receipt: post_receipt,
                    repair_usage: decision.usage,
                }),
                ToolSlotEnforcement::AbstainClarify {
                    message,
                    indeterminate_slots,
                } => Ok(CegisSlotRepairOutcome::AbstainClarify {
                    message,
                    indeterminate_slots,
                    repairs_used: MAX_CEGIS_SLOT_REPAIR_STEPS,
                    prefix_slot_receipt: post_receipt,
                    repair_usage: decision.usage,
                }),
                ToolSlotEnforcement::Counterexample {
                    message,
                    unwarranted_slots,
                } => Ok(CegisSlotRepairOutcome::AbstainClarify {
                    message,
                    indeterminate_slots: unwarranted_slots,
                    repairs_used: MAX_CEGIS_SLOT_REPAIR_STEPS,
                    prefix_slot_receipt: post_receipt,
                    repair_usage: decision.usage,
                }),
            }
        }
    }
}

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
    enforce_tool_slot_warrants_with_grounding(
        specs,
        raw_args_json,
        grounded_facts,
        strip_unwarranted_optional,
    )
}

/// Evaluates a tool call's raw JSON arguments enforcing byte-verified [`SpanInclusionProof`]
/// via `span_evidence` for every [`SlotRequirement::Required`] binding, while allowing
/// `grounded_facts` for optional/unknown slots.
pub fn enforce_tool_slot_warrants_with_spans(
    specs: &[ToolSlotSpec<'_>],
    raw_args_json: &str,
    grounded_facts: &BTreeSet<String>,
    span_evidence: &[SpanGroundingEvidence<'_>],
    strip_unwarranted_optional: bool,
) -> Result<ToolSlotEnforcement, String> {
    let grounding = VerifiedSpanGrounding::new(span_evidence, Some(grounded_facts));
    enforce_tool_slot_warrants_with_grounding(
        specs,
        raw_args_json,
        &grounding,
        strip_unwarranted_optional,
    )
}

fn enforce_tool_slot_warrants_with_grounding<G: SlotGrounding + ?Sized>(
    specs: &[ToolSlotSpec<'_>],
    raw_args_json: &str,
    grounding: &G,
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

    let report = assess_slot_warrants(specs, &bindings, grounding);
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
