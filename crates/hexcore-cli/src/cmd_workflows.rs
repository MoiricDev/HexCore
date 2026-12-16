//! Composable Unix CLI handlers for `warrant assess`, `reasoning step`,
//! `voc evaluate`, and `prefix plan`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use hexcore_app::{
    EpistemicStepFrame, Json, OwnedToolArgBinding, OwnedToolSlotSpec, PrefixOpOutcome,
    PrefixRestorePlan, PrefixSlotKey, PrefixSlotOperation, ReasoningBudgetConfig, ReasoningEffort,
    ReasoningTurnSignal, SlotRequirement, SlotWarrantClass, StepEnergySample,
    ThermodynamicBudgetConfig, VocHaltConfig, assess_warrants_owned, evaluate_voc,
    plan_prefix_slots, push_json_escaped, sha256_digest, step_reasoning_budget,
};

use crate::pipe_io::{
    OutputFormat, PipeError, decode_sha256_hex, next_arg, opt_bool, opt_str, opt_str_list, opt_u16,
    opt_u32, opt_u64, parse_json_object, push_str_array_json, read_input_utf8, req_array, req_str,
    req_u64, write_output_line,
};

fn parse_io_flags(
    args: &[String],
    cmd_name: &str,
) -> Result<(Option<String>, Option<String>, OutputFormat), PipeError> {
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut format: Option<OutputFormat> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => input_path = Some(next_arg(args, &mut i, "--input")?.to_owned()),
            "--output" => output_path = Some(next_arg(args, &mut i, "--output")?.to_owned()),
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(format!(
                        "`{cmd_name}` does not support --format binary"
                    )));
                }
                format = Some(parsed);
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore {cmd_name}`"
                )));
            }
        }
        i += 1;
    }

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    Ok((input_path, output_path, fmt))
}

pub(crate) fn run_warrant(args: &[String]) -> Result<(), PipeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(PipeError::Usage(String::from(
            "usage: hexcore warrant assess [--input <path|->] [--output <path|->] [--format json|ndjson|text]",
        )));
    };
    if sub != "assess" {
        return Err(PipeError::Usage(format!(
            "unknown `warrant` subcommand `{sub}`; expected `assess`"
        )));
    }

    let (input_path, output_path, fmt) = parse_io_flags(&args[1..], "warrant assess")?;
    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_json_object(&raw)?;

    let specs_arr = req_array(&obj, "specs")?;
    let mut specs = Vec::with_capacity(specs_arr.len());
    for item in specs_arr {
        let s_obj = item
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("each spec must be a JSON object")))?;
        let name = req_str(s_obj, "name")?.to_owned();
        let requirement = if let Some(req_str_val) = opt_str(s_obj, "requirement")? {
            match req_str_val.trim().to_ascii_lowercase().as_str() {
                "required" => SlotRequirement::Required,
                "optional" => SlotRequirement::Optional,
                other => {
                    return Err(PipeError::Usage(format!(
                        "invalid slot requirement `{other}`; expected `required` or `optional`"
                    )));
                }
            }
        } else if let Some(req_bool) = opt_bool(s_obj, "required")? {
            if req_bool {
                SlotRequirement::Required
            } else {
                SlotRequirement::Optional
            }
        } else {
            return Err(PipeError::Usage(String::from(
                "each spec must declare `requirement` (`required`|`optional`) or boolean `required`",
            )));
        };
        specs.push(OwnedToolSlotSpec { name, requirement });
    }

    let args_arr = req_array(&obj, "args")?;
    let mut bindings = Vec::with_capacity(args_arr.len());
    for item in args_arr {
        let a_obj = item
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("each arg must be a JSON object")))?;
        bindings.push(OwnedToolArgBinding {
            name: req_str(a_obj, "name")?.to_owned(),
            value: req_str(a_obj, "value")?.to_owned(),
        });
    }

    let facts: BTreeSet<String> = opt_str_list(&obj, "grounded_facts")?.into_iter().collect();
    let report = assess_warrants_owned(&specs, &bindings, &facts);

    let class_str = |c: SlotWarrantClass| match c {
        SlotWarrantClass::Warranted => "warranted",
        SlotWarrantClass::UnwarrantedOptional => "unwarranted_optional",
        SlotWarrantClass::IndeterminatePremise => "indeterminate_premise",
    };

    let mut assessments_json = String::from("[");
    for (idx, a) in report.assessments.iter().enumerate() {
        if idx > 0 {
            assessments_json.push(',');
        }
        assessments_json.push_str("{\"slot_name\":");
        push_json_escaped(&mut assessments_json, &a.slot_name);
        assessments_json.push_str(",\"class\":\"");
        assessments_json.push_str(class_str(a.class));
        assessments_json.push_str("\",\"reason\":");
        push_json_escaped(&mut assessments_json, &a.reason);
        assessments_json.push('}');
    }
    assessments_json.push(']');

    let mut stripped_json = String::new();
    push_str_array_json(&mut stripped_json, &report.stripped_optional_slots);
    let mut indet_json = String::new();
    push_str_array_json(&mut indet_json, &report.indeterminate_slots);
    let overall_lbl = class_str(report.overall);

    if report.overall == SlotWarrantClass::IndeterminatePremise {
        let extra = format!(
            "\"overall\":\"{overall_lbl}\",\"indeterminate_slots\":{indet_json},\"stripped_optional_slots\":{stripped_json},\"assessments\":{assessments_json}"
        );
        return Err(PipeError::Rejected {
            code: "indeterminate_premise",
            reason: format!(
                "required slots missing or ungrounded: {}",
                report.indeterminate_slots.join(", ")
            ),
            extra_fields_json: Some(extra),
            format: fmt,
            output_path,
        });
    }

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "overall={overall_lbl} stripped_optional={} indeterminate={}",
            report.stripped_optional_slots.len(),
            report.indeterminate_slots.len()
        ),
        OutputFormat::Json | OutputFormat::Ndjson => format!(
            "{{\"ok\":true,\"overall\":\"{overall_lbl}\",\"stripped_optional_slots\":{stripped_json},\"indeterminate_slots\":{indet_json},\"assessments\":{assessments_json}}}"
        ),
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

fn parse_effort_field(
    map: &BTreeMap<String, Json>,
    key: &str,
    default: ReasoningEffort,
) -> Result<ReasoningEffort, PipeError> {
    match opt_str(map, key)? {
        None => Ok(default),
        Some(raw) => ReasoningEffort::parse(raw).ok_or_else(|| {
            PipeError::Usage(format!(
                "invalid effort `{raw}` for `{key}`; expected `low`, `medium`, or `high`"
            ))
        }),
    }
}

pub(crate) fn run_reasoning(args: &[String]) -> Result<(), PipeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(PipeError::Usage(String::from(
            "usage: hexcore reasoning step [--input <path|->] [--output <path|->] [--format json|ndjson|text]",
        )));
    };
    if sub != "step" {
        return Err(PipeError::Usage(format!(
            "unknown `reasoning` subcommand `{sub}`; expected `step`"
        )));
    }

    let (input_path, output_path, fmt) = parse_io_flags(&args[1..], "reasoning step")?;
    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_json_object(&raw)?;

    let mut cfg = ReasoningBudgetConfig::default();
    if let Some(cfg_val) = obj.get("config")
        && !matches!(cfg_val, Json::Null)
    {
        let c_obj = cfg_val
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("`config` must be a JSON object")))?;
        cfg.initial_effort = parse_effort_field(c_obj, "initial_effort", cfg.initial_effort)?;
        cfg.min_effort = parse_effort_field(c_obj, "min_effort", cfg.min_effort)?;
        cfg.max_effort = parse_effort_field(c_obj, "max_effort", cfg.max_effort)?;
        if let Some(v) = opt_u32(c_obj, "verified_streak_to_step_down")? {
            cfg.verified_streak_to_step_down = v;
        }
        if let Some(v) = opt_u32(c_obj, "rejections_to_step_up")? {
            cfg.rejections_to_step_up = v;
        }
        if let Some(v) = opt_u32(c_obj, "low_think_budget")? {
            cfg.low_think_budget = v;
        }
        if let Some(v) = opt_u32(c_obj, "medium_think_budget")? {
            cfg.medium_think_budget = v;
        }
        if let Some(v) = opt_u32(c_obj, "high_think_budget")? {
            cfg.high_think_budget = v;
        }
    }

    let sig_arr = req_array(&obj, "signals")?;
    let mut signals = Vec::with_capacity(sig_arr.len());
    for item in sig_arr {
        let s_obj = item
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("each signal must be a JSON object")))?;
        let sig = match req_str(s_obj, "kind")? {
            "verifier_passed" => ReasoningTurnSignal::VerifierPassed {
                routine: opt_bool(s_obj, "routine")?.unwrap_or(true),
            },
            "verifier_rejected" => ReasoningTurnSignal::VerifierRejected {
                severe: opt_bool(s_obj, "severe")?.unwrap_or(false),
            },
            "abstained_missing_evidence" => ReasoningTurnSignal::AbstainedMissingEvidence,
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown signal kind `{other}`; expected `verifier_passed`, `verifier_rejected`, or `abstained_missing_evidence`"
                )));
            }
        };
        signals.push(sig);
    }

    let report = step_reasoning_budget(cfg, &signals);
    let mut decisions_json = String::from("[");
    for (idx, d) in report.decisions.iter().enumerate() {
        if idx > 0 {
            decisions_json.push(',');
        }
        let _ = write!(
            &mut decisions_json,
            "{{\"previous\":\"{}\",\"next\":\"{}\",\"think_token_budget\":{},\"reason\":\"{}\"}}",
            d.previous.as_str(),
            d.next.as_str(),
            d.think_token_budget,
            d.reason
        );
    }
    decisions_json.push(']');

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "current_effort={} think_token_budget={} escalations={} deescalations={}",
            report.current_effort.as_str(),
            report.think_token_budget,
            report.total_escalations,
            report.total_deescalations
        ),
        OutputFormat::Json | OutputFormat::Ndjson => format!(
            "{{\"ok\":true,\"current_effort\":\"{}\",\"think_token_budget\":{},\"verified_streak\":{},\"rejection_streak\":{},\"total_escalations\":{},\"total_deescalations\":{},\"decisions\":{decisions_json}}}",
            report.current_effort.as_str(),
            report.think_token_budget,
            report.verified_streak,
            report.rejection_streak,
            report.total_escalations,
            report.total_deescalations
        ),
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

pub(crate) fn run_voc(args: &[String]) -> Result<(), PipeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(PipeError::Usage(String::from(
            "usage: hexcore voc evaluate [--input <path|->] [--output <path|->] [--format json|ndjson|text]",
        )));
    };
    if sub != "evaluate" {
        return Err(PipeError::Usage(format!(
            "unknown `voc` subcommand `{sub}`; expected `evaluate`"
        )));
    }

    let (input_path, output_path, fmt) = parse_io_flags(&args[1..], "voc evaluate")?;
    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_json_object(&raw)?;

    let mut voc_cfg = VocHaltConfig::default();
    if let Some(v_val) = obj.get("voc_config")
        && !matches!(v_val, Json::Null)
    {
        let vc = v_val
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("`voc_config` must be a JSON object")))?;
        if let Some(v) = opt_u32(vc, "max_think_steps")? {
            voc_cfg.max_think_steps = v;
        }
        if let Some(v) = opt_u16(vc, "cycle_hamming_halt_q16")? {
            voc_cfg.cycle_hamming_halt_q16 = v;
        }
        if let Some(v) = opt_u32(vc, "min_cycle_streak")? {
            voc_cfg.min_cycle_streak = v;
        }
        if let Some(v) = opt_u32(vc, "high_entropy_micronats")? {
            voc_cfg.high_entropy_micronats = v;
        }
        if let Some(v) = opt_u32(vc, "high_dispersion_ppm")? {
            voc_cfg.high_dispersion_ppm = v;
        }
        if let Some(v) = opt_u16(vc, "prior_continue_floor_q16")? {
            voc_cfg.prior_continue_floor_q16 = v;
        }
        if let Some(v) = opt_u32(vc, "prior_floor_min_steps")? {
            voc_cfg.prior_floor_min_steps = v;
        }
        if let Some(v) = opt_u32(vc, "low_gain_halt_streak")? {
            voc_cfg.low_gain_halt_streak = v;
        }
    }

    let mut thermo_cfg = ThermodynamicBudgetConfig::default();
    if let Some(t_val) = obj.get("thermo_config")
        && !matches!(t_val, Json::Null)
    {
        let tc = t_val.as_object().ok_or_else(|| {
            PipeError::Usage(String::from("`thermo_config` must be a JSON object"))
        })?;
        if let Some(v) = opt_u64(tc, "max_turn_energy_uj")? {
            thermo_cfg.max_turn_energy_uj = v;
        }
        if let Some(v) = opt_u64(tc, "max_session_energy_uj")? {
            thermo_cfg.max_session_energy_uj = v;
        }
        if let Some(v) = opt_u32(tc, "min_voc_per_joule_q16")? {
            thermo_cfg.min_voc_per_joule_q16 = v;
        }
        if let Some(v) = opt_u32(tc, "low_efficiency_halt_streak")? {
            thermo_cfg.low_efficiency_halt_streak = v;
        }
    }

    let steps_arr = req_array(&obj, "steps")?;
    let mut steps = Vec::with_capacity(steps_arr.len());
    for item in steps_arr {
        let st = item
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("each step must be a JSON object")))?;
        let frame = EpistemicStepFrame {
            top32_entropy_micronats: opt_u32(st, "top32_entropy_micronats")?.unwrap_or(0),
            moe_router_dispersion_ppm: opt_u32(st, "moe_router_dispersion_ppm")?.unwrap_or(0),
            think_cycle_hamming_q16: opt_u16(st, "think_cycle_hamming_q16")?.unwrap_or(32_768),
            tier_hits: [0, 0, 0],
            active_lora_epoch: opt_u32(st, "active_lora_epoch")?.unwrap_or(0),
            d8_step_hash: opt_u64(st, "d8_step_hash")?.unwrap_or(0),
            flags: opt_u32(st, "flags")?.unwrap_or(0),
        };
        let energy = StepEnergySample {
            gpu_power_mw: opt_u32(st, "gpu_power_mw")?.unwrap_or(0),
            cpu_power_mw: opt_u32(st, "cpu_power_mw")?.unwrap_or(0),
            step_duration_us: opt_u64(st, "step_duration_us")?.unwrap_or(0),
        };
        steps.push((frame, energy));
    }

    let warranted = opt_bool(&obj, "warranted")?;
    let report = evaluate_voc(voc_cfg, thermo_cfg, &steps, warranted);

    let mut decisions_json = String::from("[");
    for (idx, d) in report.decisions.iter().enumerate() {
        if idx > 0 {
            decisions_json.push(',');
        }
        let _ = write!(
            &mut decisions_json,
            "{{\"action\":\"{}\",\"voc_score_q16\":{},\"voc_per_joule_q16\":{},\"turn_energy_uj\":{},\"prior_floor_active\":{}}}",
            d.action.as_str(),
            d.voc_score_q16,
            d.voc_per_joule_q16,
            d.turn_energy_uj,
            d.prior_floor_active
        );
    }
    decisions_json.push(']');

    let jpw = report
        .joules_per_warranted_answer_uj
        .map_or_else(|| String::from("null"), |v| v.to_string());
    let jpt = report
        .joules_per_token_uj
        .map_or_else(|| String::from("null"), |v| v.to_string());

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "final_action={} halted={} total_energy_uj={} total_energy_j={:.6} tokens={}",
            report.final_action.as_str(),
            report.halted,
            report.total_energy.as_microjoules(),
            report.total_energy.as_joules_f64(),
            report.tokens_generated
        ),
        OutputFormat::Json | OutputFormat::Ndjson => format!(
            "{{\"ok\":true,\"final_action\":\"{}\",\"halted\":{},\"total_energy_uj\":{},\"total_energy_joules\":{},\"tokens_generated\":{},\"joules_per_warranted_answer_uj\":{jpw},\"joules_per_token_uj\":{jpt},\"decisions\":{decisions_json}}}",
            report.final_action.as_str(),
            report.halted,
            report.total_energy.as_microjoules(),
            report.total_energy.as_joules_f64(),
            report.tokens_generated
        ),
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

fn parse_prefix_key(obj: &BTreeMap<String, Json>) -> Result<PrefixSlotKey, PipeError> {
    let z1 = if let Some(h) = opt_str(obj, "zone1_sha256")? {
        decode_sha256_hex(h)?
    } else if let Some(s) = opt_str(obj, "zone1")? {
        sha256_digest(s.as_bytes())
    } else {
        return Err(PipeError::Usage(String::from(
            "prefix operation requires `zone1_sha256` or `zone1`",
        )));
    };
    let z2 = if let Some(h) = opt_str(obj, "zone2_sha256")? {
        decode_sha256_hex(h)?
    } else if let Some(s) = opt_str(obj, "zone2")? {
        sha256_digest(s.as_bytes())
    } else {
        return Err(PipeError::Usage(String::from(
            "prefix operation requires `zone2_sha256` or `zone2`",
        )));
    };
    Ok(PrefixSlotKey::new(z1, z2))
}

pub(crate) fn run_prefix(args: &[String]) -> Result<(), PipeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(PipeError::Usage(String::from(
            "usage: hexcore prefix plan [--input <path|->] [--output <path|->] [--format json|ndjson|text]",
        )));
    };
    if sub != "plan" {
        return Err(PipeError::Usage(format!(
            "unknown `prefix` subcommand `{sub}`; expected `plan`"
        )));
    }

    let (input_path, output_path, fmt) = parse_io_flags(&args[1..], "prefix plan")?;
    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_json_object(&raw)?;

    let ops_arr = req_array(&obj, "operations")?;
    let mut ops = Vec::with_capacity(ops_arr.len());
    for item in ops_arr {
        let o = item.as_object().ok_or_else(|| {
            PipeError::Usage(String::from("each operation must be a JSON object"))
        })?;
        let op = match req_str(o, "op")? {
            "commit" => {
                let slot_id = u32::try_from(req_u64(o, "slot_id")?)
                    .map_err(|_| PipeError::Usage(String::from("`slot_id` exceeds u32::MAX")))?;
                PrefixSlotOperation::Commit {
                    key: parse_prefix_key(o)?,
                    slot_id,
                    kv_epoch: opt_u64(o, "kv_epoch")?.unwrap_or(1),
                    cached_prefix_tokens: opt_u64(o, "cached_prefix_tokens")?.unwrap_or(0),
                }
            }
            "plan_restore" => PrefixSlotOperation::PlanRestore {
                key: parse_prefix_key(o)?,
            },
            "invalidate_slot" => {
                let slot_id = u32::try_from(req_u64(o, "slot_id")?)
                    .map_err(|_| PipeError::Usage(String::from("`slot_id` exceeds u32::MAX")))?;
                PrefixSlotOperation::InvalidateSlot { slot_id }
            }
            "invalidate_key" => PrefixSlotOperation::InvalidateKey {
                key: parse_prefix_key(o)?,
            },
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown prefix op `{other}`; expected `commit`, `plan_restore`, `invalidate_slot`, or `invalidate_key`"
                )));
            }
        };
        ops.push(op);
    }

    let report = plan_prefix_slots(&ops);
    let mut outcomes_json = String::from("[");
    for (idx, out_item) in report.outcomes.iter().enumerate() {
        if idx > 0 {
            outcomes_json.push(',');
        }
        match out_item {
            PrefixOpOutcome::Committed(e) => {
                let _ = write!(
                    &mut outcomes_json,
                    "{{\"kind\":\"committed\",\"slot_id\":{},\"kv_epoch\":{},\"cached_prefix_tokens\":{},\"last_touch_tick\":{}}}",
                    e.slot_id, e.kv_epoch, e.cached_prefix_tokens, e.last_touch_tick
                );
            }
            PrefixOpOutcome::Plan(PrefixRestorePlan::RestoreSlot {
                slot_id,
                kv_epoch,
                cached_prefix_tokens,
            }) => {
                let _ = write!(
                    &mut outcomes_json,
                    "{{\"kind\":\"restore_slot\",\"slot_id\":{slot_id},\"kv_epoch\":{kv_epoch},\"cached_prefix_tokens\":{cached_prefix_tokens}}}"
                );
            }
            PrefixOpOutcome::Plan(PrefixRestorePlan::FullPrefill) => {
                outcomes_json.push_str("{\"kind\":\"full_prefill\"}");
            }
            PrefixOpOutcome::Invalidated(removed) => {
                let _ = write!(
                    &mut outcomes_json,
                    "{{\"kind\":\"invalidated\",\"removed\":{removed}}}"
                );
            }
        }
    }
    outcomes_json.push(']');

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "occupied_slots={}/{} outcomes={}",
            report.occupied_slots,
            report.capacity,
            report.outcomes.len()
        ),
        OutputFormat::Json | OutputFormat::Ndjson => format!(
            "{{\"ok\":true,\"occupied_slots\":{},\"capacity\":{},\"outcomes\":{outcomes_json}}}",
            report.occupied_slots, report.capacity
        ),
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}
