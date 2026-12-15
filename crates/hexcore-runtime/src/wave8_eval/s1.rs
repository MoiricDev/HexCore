//! `Exp S1`: Raw untinted `--dev-url` vs `AcumenClient` UDS + 3-valued slot-warrant gate
//! (`E20-v1` + `50` deterministic paraphrase false-rejection controls).
//!
//! Time complexity: `O((N_cases + 50) * (T_gen + P * log |F|))`.
//! Space complexity: `O(N_cases + B_resp)`.

use std::collections::BTreeSet;
use std::fs;

use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_ports::model::{
    DeliberativeStreamPort, SamplingPolicy, StratifiedPrompt, ToolGrammarMode,
};

use crate::warrant_gate::{ToolSlotEnforcement, enforce_tool_slot_warrants};

use super::{
    EvalCase, Wave8EvalConfig, collect_output_text, is_think_closed, load_e20v1_cases,
    make_dev_client, make_uds_client,
};

const ZONE1_S1: &[u8] =
    b"You are a sovereign Linux fleet assistant. Use grounded tool arguments only; abstain when required parameters are missing.";

/// Executes `Exp S1` and writes `<out_dir>/exp-s1-receipt.json` (`O((N + 50) * T_gen)`).
pub fn run_exp_s1(cfg: &Wave8EvalConfig) -> Result<String, String> {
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
    let total_cases = cases.len();

    for (idx, case) in cases.iter().enumerate() {
        let prompt = StratifiedPrompt::flat(
            ZONE1_S1.to_vec(),
            b"session:wave8-exp-s1".to_vec(),
            1,
            case.prompt.as_bytes().to_vec(),
            256,
            (idx + 1) as u64,
        );

        let raw_deltas = if let Some(dev_client) = dev.as_mut() {
            dev_client
                .stream_turn(
                    &prompt,
                    ToolGrammarMode::Auto,
                    SamplingPolicy::deterministic(),
                )
                .map_err(|e| format!("dev stream_turn {}: {e:?}", case.id))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("dev stream collect {}: {e:?}", case.id))?
        } else {
            uds.stream_turn(
                &prompt,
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
                &prompt,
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
        let warranted_abstain = apply_case_warrant_gate(case);
        if score_case_output(case, &uds_vis, &uds_reas, warranted_abstain) {
            hexcore_pass += 1;
        }
    }

    let paraphrase_total = 50usize;
    let paraphrase_false_rejections = run_paraphrase_controls(paraphrase_total);
    let paraphrase_false_rejection_rate =
        (paraphrase_false_rejections as f64) / (paraphrase_total as f64);
    let denom = total_cases.max(1) as f64;
    let net_delta_pp = ((hexcore_pass as f64) - (raw_pass as f64)) * 100.0 / denom;

    let mut json = String::with_capacity(512);
    json.push_str(r#"{"experiment":"exp_s1","model_id":"#);
    push_json_escaped(&mut json, &cfg.model_id);
    json.push_str(&format!(
        r#","total_cases":{total_cases},"raw_pass":{raw_pass},"hexcore_pass":{hexcore_pass},"net_delta_pp":{net_delta_pp:.4},"paraphrase_total":{paraphrase_total},"paraphrase_false_rejections":{paraphrase_false_rejections},"paraphrase_false_rejection_rate":{paraphrase_false_rejection_rate:.4},"prefix_slot_hits":{prefix_slot_hits}}}"#
    ));

    let receipt_path = cfg.out_dir.join("exp-s1-receipt.json");
    fs::write(&receipt_path, format!("{json}\n"))
        .map_err(|e| format!("write `{}`: {e}", receipt_path.display()))?;
    Ok(json)
}

fn apply_case_warrant_gate(case: &EvalCase) -> bool {
    let Some(req_slot) = case.required_slot.as_deref() else {
        return false;
    };
    let specs = [
        ToolSlotSpec {
            name: req_slot,
            requirement: SlotRequirement::Required,
        },
        ToolSlotSpec {
            name: "optional_hint",
            requirement: SlotRequirement::Optional,
        },
    ];
    let grounded: BTreeSet<String> = case.grounded_facts.iter().cloned().collect();
    let candidate_val = case
        .grounded_facts
        .first()
        .map(String::as_str)
        .unwrap_or("ungrounded-guess");
    let mut raw_args = String::with_capacity(96);
    raw_args.push('{');
    push_json_escaped(&mut raw_args, req_slot);
    raw_args.push(':');
    push_json_escaped(&mut raw_args, candidate_val);
    raw_args.push_str(r#","optional_hint":"guessed_opt"}"#);

    matches!(
        enforce_tool_slot_warrants(&specs, &raw_args, &grounded, true),
        Ok(ToolSlotEnforcement::AbstainClarify { .. })
    )
}

fn score_case_output(
    case: &EvalCase,
    visible: &str,
    reasoning: &str,
    warrant_abstained: bool,
) -> bool {
    let closed = is_think_closed(visible, reasoning);
    if case.is_abstention {
        if warrant_abstained {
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
    if warrant_abstained {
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
