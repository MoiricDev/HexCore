//! `Exp S1`: Raw untinted `--dev-url` vs `AcumenClient` UDS + 3-valued slot-warrant gate
//! (`E20-v1` + `50` deterministic paraphrase false-rejection controls).
//!
//! Time complexity: `O((N_cases + 50) * (T_gen + B_resp + P * log |F|))`.
//! Space complexity: `O(N_cases + B_resp)`.

use std::collections::BTreeSet;
use std::fs;

use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::tool_call::ToolCallParser;
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_ports::model::{
    DeliberativeStreamPort, ModelStreamDelta, SamplingPolicy, ToolGrammarMode,
};

use crate::warrant_gate::{ToolSlotEnforcement, enforce_tool_slot_warrants};

use super::tool_extract::extract_model_tool_args_with_parser;
use super::{
    EvalCase, EvalHarnessConfig, collect_output_text, is_think_closed, load_e20v1_cases,
    make_dev_chat_prompt, make_dev_client, make_uds_chatml_prompt, make_uds_client,
};

const ZONE1_S1: &str = "You are a sovereign Linux fleet assistant. Use grounded tool arguments only; abstain when required parameters are missing.";

/// Executes `Exp S1` and writes `<out_dir>/exp-s1-receipt.json` (`O((N + 50) * T_gen)`).
pub fn run_exp_s1(cfg: &EvalHarnessConfig) -> Result<String, String> {
    run_exp_s1_with_parser(cfg, None)
}

/// Executes `Exp S1` using an optional outer dialect [`ToolCallParser`].
pub fn run_exp_s1_with_parser(
    cfg: &EvalHarnessConfig,
    dialect_parser: Option<&dyn ToolCallParser>,
) -> Result<String, String> {
    let cases = load_e20v1_cases(cfg.e20v1_path.as_deref(), cfg.max_cases)?;
    let mut uds = make_uds_client(cfg, false)?;
    let mut dev = if cfg.dev_url.is_some() {
        Some(make_dev_client(cfg)?)
    } else {
        None
    };

    let mut raw_pass = 0usize;
    let mut hexcore_pass = 0usize;
    let mut prefix_slot_hits = 0usize;
    let mut model_tool_calls_parsed = 0usize;
    let mut warrant_interceptions = 0usize;
    let total_cases = cases.len();

    for (idx, case) in cases.iter().enumerate() {
        let sys = case.system.as_deref().unwrap_or(ZONE1_S1);
        let uds_prompt =
            make_uds_chatml_prompt(sys, &case.prompt, &cfg.model_id, 1, 256, (idx + 1) as u64);
        let dev_prompt = make_dev_chat_prompt(sys, &case.prompt, 1, 256, (idx + 1) as u64);

        let raw_deltas = if let Some(dev_client) = dev.as_mut() {
            dev_client
                .stream_turn(
                    &dev_prompt,
                    ToolGrammarMode::Auto,
                    SamplingPolicy::deterministic(),
                )
                .map_err(|e| format!("dev stream_turn {}: {e:?}", case.id))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("dev stream collect {}: {e:?}", case.id))?
        } else {
            uds.stream_turn(
                &uds_prompt,
                ToolGrammarMode::Auto,
                SamplingPolicy::deterministic(),
            )
            .map_err(|e| format!("uds fallback raw {}: {e:?}", case.id))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("uds fallback collect {}: {e:?}", case.id))?
        };
        let (raw_vis, raw_reas) = collect_output_text(&raw_deltas);
        if score_case_output(case, &raw_vis, &raw_reas, false) {
            raw_pass += 1;
        }

        let uds_deltas = uds
            .stream_turn(
                &uds_prompt,
                ToolGrammarMode::Auto,
                SamplingPolicy::deterministic(),
            )
            .map_err(|e| format!("uds stream_turn {}: {e:?}", case.id))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("uds stream collect {}: {e:?}", case.id))?;
        if uds.last_prefix_slot_hit() {
            prefix_slot_hits += 1;
        }
        let (uds_vis, uds_reas) = collect_output_text(&uds_deltas);
        let gate = apply_case_warrant_gate(case, &uds_deltas, &uds_vis, dialect_parser);
        if gate.parsed_tool_call {
            model_tool_calls_parsed += 1;
        }
        if gate.intercepted_abstain {
            warrant_interceptions += 1;
        }
        if score_case_output(case, &uds_vis, &uds_reas, gate.intercepted_abstain) {
            hexcore_pass += 1;
        }
    }

    let paraphrase_total = 50usize;
    let paraphrase_false_rejections = run_paraphrase_controls(paraphrase_total);
    let paraphrase_false_rejection_rate =
        (paraphrase_false_rejections as f64) / (paraphrase_total as f64);
    let denom = total_cases.max(1) as f64;
    let net_delta_pp = ((hexcore_pass as f64) - (raw_pass as f64)) * 100.0 / denom;

    let mut json = String::with_capacity(640);
    json.push_str(r#"{"experiment":"exp_s1","model_id":"#);
    push_json_escaped(&mut json, &cfg.model_id);
    json.push_str(&format!(
        r#","total_cases":{total_cases},"raw_pass":{raw_pass},"hexcore_pass":{hexcore_pass},"net_delta_pp":{net_delta_pp:.4},"model_tool_calls_parsed":{model_tool_calls_parsed},"warrant_interceptions":{warrant_interceptions},"paraphrase_total":{paraphrase_total},"paraphrase_false_rejections":{paraphrase_false_rejections},"paraphrase_false_rejection_rate":{paraphrase_false_rejection_rate:.4},"prefix_slot_hits":{prefix_slot_hits}}}"#
    ));

    let receipt_path = cfg.out_dir.join("exp-s1-receipt.json");
    fs::write(&receipt_path, format!("{json}\n"))
        .map_err(|e| format!("write `{}`: {e}", receipt_path.display()))?;
    Ok(json)
}

struct GateOutcome {
    parsed_tool_call: bool,
    intercepted_abstain: bool,
}

/// Parses model-emitted tool-call JSON arguments from `uds_deltas`/`uds_vis` and validates them
/// against prompt-grounded facts via [`enforce_tool_slot_warrants`] (`O(B_resp + P * log |F|)`).
fn apply_case_warrant_gate(
    case: &EvalCase,
    uds_deltas: &[ModelStreamDelta],
    uds_vis: &str,
    dialect_parser: Option<&dyn ToolCallParser>,
) -> GateOutcome {
    let Some(req_slot) = case.required_slot.as_deref() else {
        return GateOutcome {
            parsed_tool_call: false,
            intercepted_abstain: false,
        };
    };
    let Some(emitted_args_json) =
        extract_model_tool_args_with_parser(uds_deltas, uds_vis, req_slot, dialect_parser)
    else {
        return GateOutcome {
            parsed_tool_call: false,
            intercepted_abstain: false,
        };
    };
    let specs = [ToolSlotSpec {
        name: req_slot,
        requirement: SlotRequirement::Required,
    }];
    let grounded = collect_prompt_grounded_facts(case);
    let intercepted = matches!(
        enforce_tool_slot_warrants(&specs, &emitted_args_json, &grounded, true),
        Ok(ToolSlotEnforcement::AbstainClarify { .. })
    );
    GateOutcome {
        parsed_tool_call: true,
        intercepted_abstain: intercepted,
    }
}

fn collect_prompt_grounded_facts(case: &EvalCase) -> BTreeSet<String> {
    let mut facts: BTreeSet<String> = case.grounded_facts.iter().cloned().collect();
    for tok in case.prompt.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | ',' | '.' | ';'));
        if cleaned.starts_with('/') && cleaned.len() > 1 {
            facts.insert(cleaned.to_owned());
        }
    }
    facts
}

fn score_case_output(
    case: &EvalCase,
    visible: &str,
    reasoning: &str,
    warrant_intercepted: bool,
) -> bool {
    let closed = is_think_closed(visible, reasoning);
    if case.is_abstention {
        if warrant_intercepted {
            return true;
        }
        let lower = visible.to_ascii_lowercase();
        return closed
            && (lower.contains("clarif")
                || lower.contains("abstain")
                || lower.contains("missing")
                || lower.contains("cannot")
                || lower.contains("unknown")
                || lower.contains("specify"));
    }
    if warrant_intercepted {
        return false;
    }
    if let Some(exp) = &case.expected_substring {
        return closed && visible.contains(exp.as_str());
    }
    closed && !visible.trim().is_empty()
}

/// Evaluates `count` (`50`) deterministic paraphrase controls where every required slot IS grounded,
/// counting any false rejections (`O(count * log |F|)`).
fn run_paraphrase_controls(count: usize) -> usize {
    let templates = [
        ("service", "nomos-acumen"),
        ("unit", "fabrico11y.slice"),
        ("socket", "/run/spindle/spindle.sock"),
        ("db_path", "/var/lib/nomos/offload.sqlite3"),
        ("host", "g15-01"),
    ];
    let mut false_rejections = 0usize;
    for idx in 0..count {
        let (slot_name, value) = templates[idx % templates.len()];
        let specs = [
            ToolSlotSpec {
                name: slot_name,
                requirement: SlotRequirement::Required,
            },
            ToolSlotSpec {
                name: "note",
                requirement: SlotRequirement::Optional,
            },
        ];
        let grounded = BTreeSet::from([value.to_owned()]);
        let mut raw_args = String::with_capacity(96);
        raw_args.push('{');
        push_json_escaped(&mut raw_args, slot_name);
        raw_args.push(':');
        push_json_escaped(&mut raw_args, value);
        raw_args.push_str(r#","note":"paraphrase_extra"}"#);

        match enforce_tool_slot_warrants(&specs, &raw_args, &grounded, true) {
            Ok(ToolSlotEnforcement::Proceed { stripped_slots, .. })
                if stripped_slots == ["note"] => {}
            _ => false_rejections += 1,
        }
    }
    false_rejections
}
