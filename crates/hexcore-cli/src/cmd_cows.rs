//! Composable Unix-pipeable CLI subcommands for `COWS` Commit-On-Warrant Speculation
//! (`hexcore cows gate`), Nocturnal `SGNTCAPS` / `HWW` Trace Harvesting (`hexcore cows harvest`),
//! and Online Nocturnal Self-Sharpening (`hexcore cows online-loop`).
//!
//! Enforces strict sequential flag parsing (no unknown, dangling, duplicate, or conflicting
//! flags), fail-closed lexical JSON parsing (rejecting duplicate keys, `null` values,
//! `-0`/`-0.0`/`-1e-60` float underflow, wrong types, unknown keys, and trailing garbage with
//! exit `2`), `0 B` `stderr` on clean pipes, and deterministic exit `3` JSON with
//! `rollback_bytes_copied == 0` on formal domain, budget, conservation, or OOM rejections.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use hexcore_app::{
    ASSOC_SIG_TOTAL_LEN, CAPSULE_TOTAL_LEN, COWS_DEFAULT_SIMHASH_SEED, COWS_MAX_BRANCH_WIDTH,
    CowsArgBinding, CowsDraftNode, CowsError, CowsGateReport, CowsNodeEvaluation,
    CowsRejectedBranch, CowsSlotSpec, CowsSpeculationRequest, DialectRegistry,
    HWW_CAPSULE_REQUIRED_UOPS_PER_OP, HwwCapsuleTransition, HwwCapsuleTransitionReceipt, Json,
    NOCTURNAL_CAPSULE_BUDGET_BYTES, NOCTURNAL_MAX_HARVEST_BATCH, NOCTURNAL_TARGET_CAPSULE_FORMAT,
    NOCTURNAL_TARGET_DISTILL_MODE, NocturnalDisagreementRecord, NocturnalHarvestReport,
    NocturnalHarvestRequest, OnlineNocturnalLoopReport, OnlineNocturnalLoopRequest,
    SlotRequirement, ToolGrammar, ToolParamSpec, ToolParamType, ToolSchema,
    gate_speculative_tree_with_registry, harvest_rejection_trace, push_json_escaped,
    run_online_nocturnal_loop_with_registry, sha256_digest,
};

use crate::cmd_composable::resolve_parser;
use crate::pipe_io::{
    OutputFormat, PipeError, check_allowed_keys, decode_sha256_hex, hex_encode, next_arg, opt_bool,
    opt_str, opt_str_list, opt_u64, parse_canonical_u64, parse_json_object, push_str_array_json,
    read_input_utf8, req_array, req_str, req_u64, set_once, write_output_line,
};

/// Dispatches `hexcore cows <gate|harvest|online-loop> [options]`.
pub(crate) fn run_cows(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(PipeError::Usage(String::from(
            "usage: hexcore cows <gate|harvest|online-loop> [options]",
        )));
    };
    match sub {
        "gate" => run_cows_gate(&args[1..], dialects),
        "harvest" => run_cows_harvest(&args[1..], dialects),
        "online-loop" => run_cows_online_loop(&args[1..], dialects),
        other => Err(PipeError::Usage(format!(
            "unknown `cows` subcommand `{other}`; expected `gate`, `harvest`, or `online-loop`"
        ))),
    }
}

fn parse_strict_json_object(raw: &str) -> Result<BTreeMap<String, Json>, PipeError> {
    parse_json_object(raw)
}

fn strict_req_str<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, PipeError> {
    req_str(map, key)
}

fn strict_opt_str<'a>(
    map: &'a BTreeMap<String, Json>,
    key: &str,
) -> Result<Option<&'a str>, PipeError> {
    opt_str(map, key)
}

fn strict_req_u32(map: &BTreeMap<String, Json>, key: &str) -> Result<u32, PipeError> {
    let n = req_u64(map, key)?;
    u32::try_from(n).map_err(|_| PipeError::Usage(format!("field `{key}` exceeds u32::MAX")))
}

fn strict_opt_u32(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<u32>, PipeError> {
    opt_u64(map, key)?
        .map(|n| {
            u32::try_from(n)
                .map_err(|_| PipeError::Usage(format!("field `{key}` exceeds u32::MAX")))
        })
        .transpose()
}

fn strict_opt_u64(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<u64>, PipeError> {
    opt_u64(map, key)
}

fn strict_opt_bool(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<bool>, PipeError> {
    opt_bool(map, key)
}

fn strict_req_array<'a>(
    map: &'a BTreeMap<String, Json>,
    key: &str,
) -> Result<&'a [Json], PipeError> {
    req_array(map, key)
}

fn strict_opt_str_list(map: &BTreeMap<String, Json>, key: &str) -> Result<Vec<String>, PipeError> {
    opt_str_list(map, key)
}

fn parse_strict_tool_grammar(val: &Json) -> Result<ToolGrammar, PipeError> {
    let obj = val
        .as_object()
        .ok_or_else(|| PipeError::Usage(String::from("`grammar` must be a JSON object")))?;
    check_allowed_keys(obj, &["tools"], "grammar")?;
    let tools_arr = strict_req_array(obj, "tools")?;
    let mut tools = Vec::with_capacity(tools_arr.len());
    for item in tools_arr {
        let t_obj = item
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("tool schema must be a JSON object")))?;
        check_allowed_keys(
            t_obj,
            &["name", "params", "additional_properties"],
            "grammar.tools[]",
        )?;
        let name = strict_req_str(t_obj, "name")?.to_owned();
        let additional_properties =
            strict_opt_bool(t_obj, "additional_properties")?.unwrap_or(false);
        let mut params = Vec::new();
        if let Some(p_val) = t_obj.get("params") {
            let p_arr = p_val
                .as_array()
                .ok_or_else(|| PipeError::Usage(String::from("`params` must be an array")))?;
            params.reserve(p_arr.len());
            for p in p_arr {
                let p_obj = p.as_object().ok_or_else(|| {
                    PipeError::Usage(String::from("tool param must be a JSON object"))
                })?;
                check_allowed_keys(p_obj, &["name", "type", "required"], "grammar.params[]")?;
                let p_name = strict_req_str(p_obj, "name")?.to_owned();
                let p_type = match strict_req_str(p_obj, "type")? {
                    "string" => ToolParamType::String,
                    "integer" => ToolParamType::Integer,
                    "number" => ToolParamType::Number,
                    "boolean" => ToolParamType::Boolean,
                    other => {
                        return Err(PipeError::Usage(format!(
                            "invalid tool param type `{other}`; expected string|integer|number|boolean"
                        )));
                    }
                };
                let required = strict_opt_bool(p_obj, "required")?.unwrap_or(false);
                params.push(ToolParamSpec {
                    name: p_name,
                    param_type: p_type,
                    required,
                });
            }
        }
        tools.push(ToolSchema {
            name,
            params,
            additional_properties,
        });
    }
    Ok(ToolGrammar::new(tools))
}

fn parse_optional_context_sha(obj: &BTreeMap<String, Json>) -> Result<Option<[u8; 32]>, PipeError> {
    let sha_hex = strict_opt_str(obj, "context_sha256")?;
    let corpus = strict_opt_str(obj, "prompt_corpus")?;
    match (sha_hex, corpus) {
        (Some(_), Some(_)) => Err(PipeError::Usage(String::from(
            "`context_sha256` and `prompt_corpus` are mutually exclusive",
        ))),
        (Some(hex_str), None) => Ok(Some(decode_sha256_hex(hex_str)?)),
        (None, Some(plain)) => Ok(Some(sha256_digest(plain.as_bytes()))),
        (None, None) => Ok(None),
    }
}

fn map_cows_error(err: CowsError) -> PipeError {
    PipeError::Usage(format!("invalid COWS input: {err:?}"))
}

fn run_cows_gate(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let mut dialect_flag: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut format: Option<OutputFormat> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dialect" => {
                let val = next_arg(args, &mut i, "--dialect")?;
                set_once(&mut dialect_flag, val.to_owned(), "--dialect")?;
            }
            "--input" => {
                let val = next_arg(args, &mut i, "--input")?;
                set_once(&mut input_path, val.to_owned(), "--input")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?;
                set_once(&mut output_path, val.to_owned(), "--output")?;
            }
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(String::from(
                        "`cows gate` does not support --format binary",
                    )));
                }
                set_once(&mut format, parsed, "--format")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore cows gate`"
                )));
            }
        }
        i += 1;
    }

    // Validate `--dialect` up front before reading stdin so bad flags fail fast with exit 2.
    let pinned_cli_dialect = match dialect_flag.as_deref() {
        Some(d) => Some(resolve_parser(Some(d), dialects)?.0),
        None => None,
    };

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_strict_json_object(&raw)?;
    check_allowed_keys(
        &obj,
        &[
            "nodes",
            "grounded_facts",
            "dialect",
            "grammar",
            "strip_unwarranted_optional",
            "context_sha256",
            "prompt_corpus",
        ],
        "cows gate request",
    )?;

    let json_dialect = strict_opt_str(&obj, "dialect")?.map(str::trim);
    if let (Some(cli_d), Some(json_d)) = (dialect_flag.as_deref(), json_dialect)
        && cli_d.trim() != json_d
    {
        return Err(PipeError::Usage(format!(
            "conflicting dialect: CLI --dialect `{cli_d}` disagrees with JSON dialect `{json_d}`"
        )));
    }
    let effective_dialect = dialect_flag.as_deref().or(json_dialect);
    let (resolved_dialect, default_parser) = resolve_parser(effective_dialect, dialects)?;

    let tree_facts: BTreeSet<String> = strict_opt_str_list(&obj, "grounded_facts")?
        .into_iter()
        .collect();
    let tool_grammar = obj
        .get("grammar")
        .map(parse_strict_tool_grammar)
        .transpose()?;
    let strip_unwarranted_optional =
        strict_opt_bool(&obj, "strip_unwarranted_optional")?.unwrap_or(true);
    let context_sha256 = parse_optional_context_sha(&obj)?;

    let nodes_arr = strict_req_array(&obj, "nodes")?;
    let nodes = parse_cows_nodes(nodes_arr, resolved_dialect, pinned_cli_dialect, dialects)?;

    let req = CowsSpeculationRequest {
        nodes,
        grounded_facts: tree_facts,
        tool_grammar,
        strip_unwarranted_optional,
        context_sha256,
    };
    let report = gate_speculative_tree_with_registry(&req, default_parser, dialects)
        .map_err(map_cows_error)?;

    let body_fields = render_gate_fields_json(resolved_dialect, &report);

    if report.all_rejected {
        return Err(PipeError::Rejected {
            code: "cows_all_branches_ungrounded",
            reason: String::from(
                "all speculative branches failed warrant verification; rolled back with 0 bytes copied",
            ),
            extra_fields_json: Some(body_fields),
            format: fmt,
            output_path,
        });
    }

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "status=committed dialect={resolved_dialect} branch_width={} commit_node_ids={:?} rejected_zero_copy={} rollback_bytes_copied={}",
            report.branch_width,
            report.commit_node_ids,
            report.rejected_zero_copy.len(),
            report.rollback_bytes_copied
        ),
        OutputFormat::Json | OutputFormat::Ndjson => {
            format!("{{\"ok\":true,\"status\":\"committed\",{body_fields}}}")
        }
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

fn push_u32_array_json(out: &mut String, items: &[u32]) {
    out.push('[');
    for (idx, n) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{n}");
    }
    out.push(']');
}

fn push_rejected_branch_json(out: &mut String, b: &CowsRejectedBranch) {
    let _ = write!(out, "{{\"node_id\":{}", b.node_id);
    if let Some(pid) = b.parent_id {
        let _ = write!(out, ",\"parent_id\":{pid}");
    }
    out.push_str(",\"dialect\":");
    push_json_escaped(out, &b.dialect);
    if let Some(tool) = &b.tool_name {
        out.push_str(",\"tool_name\":");
        push_json_escaped(out, tool);
    }
    out.push_str(",\"candidate_text\":");
    push_json_escaped(out, &b.candidate_text);
    if let Some(raw) = &b.tool_call_raw {
        out.push_str(",\"tool_call_raw\":");
        push_json_escaped(out, raw);
    }
    out.push_str(",\"ungrounded_slots\":");
    push_str_array_json(out, &b.ungrounded_slots);
    out.push_str(",\"failure_reasons\":");
    push_str_array_json(out, &b.failure_reasons);
    out.push('}');
}

fn push_evaluation_json(out: &mut String, e: &CowsNodeEvaluation) {
    let _ = write!(out, "{{\"node_id\":{}", e.node_id);
    if let Some(pid) = e.parent_id {
        let _ = write!(out, ",\"parent_id\":{pid}");
    }
    let _ = write!(out, ",\"depth\":{}", e.depth);
    out.push_str(",\"dialect\":");
    push_json_escaped(out, &e.dialect);
    out.push_str(",\"status\":");
    push_json_escaped(out, e.status.as_str());
    if let Some(tool) = &e.tool_name {
        out.push_str(",\"tool_name\":");
        push_json_escaped(out, tool);
    }
    if let Some(args) = &e.sanitized_args_json {
        out.push_str(",\"sanitized_args_json\":");
        out.push_str(args);
    }
    out.push_str(",\"stripped_optional_slots\":");
    push_str_array_json(out, &e.stripped_optional_slots);
    out.push_str(",\"ungrounded_slots\":");
    push_str_array_json(out, &e.ungrounded_slots);
    out.push_str(",\"failure_reasons\":");
    push_str_array_json(out, &e.failure_reasons);
    out.push('}');
}

fn render_gate_fields_json(dialect: &str, report: &CowsGateReport) -> String {
    let mut out = String::from("\"dialect\":");
    push_json_escaped(&mut out, dialect);
    let _ = write!(&mut out, ",\"branch_width\":{}", report.branch_width);
    out.push_str(",\"commit_node_ids\":");
    push_u32_array_json(&mut out, &report.commit_node_ids);
    let _ = write!(
        &mut out,
        ",\"rollback_bytes_copied\":{}",
        report.rollback_bytes_copied
    );
    out.push_str(",\"pruned_node_ids\":");
    push_u32_array_json(&mut out, &report.pruned_node_ids);
    out.push_str(",\"rejected_zero_copy\":[");
    for (idx, b) in report.rejected_zero_copy.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_rejected_branch_json(&mut out, b);
    }
    out.push_str("],\"evaluations\":[");
    for (idx, e) in report.evaluations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_evaluation_json(&mut out, e);
    }
    out.push(']');
    if let Some(chosen) = &report.chosen_reference {
        out.push_str(",\"chosen_reference\":");
        push_json_escaped(&mut out, chosen);
    }
    if let Some(ctx) = &report.context_sha256 {
        out.push_str(",\"context_sha256\":");
        push_json_escaped(&mut out, &hex_encode(ctx));
    }
    out
}

fn run_cows_harvest(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut format: Option<OutputFormat> = None;
    let mut seed_flag: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                let val = next_arg(args, &mut i, "--input")?;
                set_once(&mut input_path, val.to_owned(), "--input")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?;
                set_once(&mut output_path, val.to_owned(), "--output")?;
            }
            "--seed" => {
                let raw = next_arg(args, &mut i, "--seed")?;
                let parsed = parse_canonical_u64(raw, "--seed")?;
                set_once(&mut seed_flag, parsed, "--seed")?;
            }
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(String::from(
                        "`cows harvest` does not support --format binary",
                    )));
                }
                set_once(&mut format, parsed, "--format")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore cows harvest`"
                )));
            }
        }
        i += 1;
    }

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_strict_json_object(&raw)?;
    check_allowed_keys(
        &obj,
        &[
            "rejected_zero_copy",
            "context_sha256",
            "prompt_corpus",
            "seed",
            "chosen_reference",
            "dialect",
            // Piped passthrough fields emitted by `hexcore cows gate`
            "ok",
            "status",
            "code",
            "reason",
            "branch_width",
            "commit_node_ids",
            "rollback_bytes_copied",
            "pruned_node_ids",
            "evaluations",
        ],
        "cows harvest request",
    )?;

    // Strictly type-check optional piped passthrough fields when present.
    let _ = strict_opt_bool(&obj, "ok")?;
    if let Some(status) = strict_opt_str(&obj, "status")?
        && !matches!(status, "committed" | "rejected")
    {
        return Err(PipeError::Usage(format!(
            "invalid `status` value `{status}`; expected `committed` or `rejected`"
        )));
    }
    let _ = strict_opt_str(&obj, "code")?;
    let _ = strict_opt_str(&obj, "reason")?;
    if let Some(bw) = strict_opt_u64(&obj, "branch_width")?
        && !(1..=8).contains(&bw)
    {
        return Err(PipeError::Usage(format!(
            "`branch_width` must be in 1..=8, got {bw}"
        )));
    }
    if let Some(rb) = strict_opt_u64(&obj, "rollback_bytes_copied")?
        && rb != 0
    {
        return Err(PipeError::Usage(format!(
            "`rollback_bytes_copied` must be 0 (zero-copy rollback invariant), got {rb}"
        )));
    }
    for arr_key in ["commit_node_ids", "pruned_node_ids"] {
        if let Some(v) = obj.get(arr_key) {
            let items = v
                .as_array()
                .ok_or_else(|| PipeError::Usage(format!("`{arr_key}` must be an array")))?;
            for item in items {
                let n = item.as_u64().ok_or_else(|| {
                    PipeError::Usage(format!("every element of `{arr_key}` must be u32"))
                })?;
                if u32::try_from(n).is_err() {
                    return Err(PipeError::Usage(format!(
                        "element of `{arr_key}` exceeds u32::MAX"
                    )));
                }
            }
        }
    }
    if let Some(evals) = obj.get("evaluations") {
        let items = evals
            .as_array()
            .ok_or_else(|| PipeError::Usage(String::from("`evaluations` must be an array")))?;
        for item in items {
            let e_obj = item.as_object().ok_or_else(|| {
                PipeError::Usage(String::from(
                    "every element of `evaluations` must be an object",
                ))
            })?;
            check_allowed_keys(
                e_obj,
                &[
                    "node_id",
                    "parent_id",
                    "depth",
                    "dialect",
                    "status",
                    "tool_name",
                    "sanitized_args_json",
                    "stripped_optional_slots",
                    "ungrounded_slots",
                    "failure_reasons",
                ],
                "cows harvest evaluation",
            )?;
            let _ = strict_req_u32(e_obj, "node_id")?;
            let _ = strict_opt_u32(e_obj, "parent_id")?;
            let depth = strict_req_u32(e_obj, "depth")?;
            if !(1..=8).contains(&depth) {
                return Err(PipeError::Usage(format!(
                    "evaluation `depth` must be in 1..=8, got {depth}"
                )));
            }
            let eval_dialect = strict_req_str(e_obj, "dialect")?;
            let _ = resolve_parser(Some(eval_dialect), dialects)?;
            let eval_status = strict_req_str(e_obj, "status")?;
            if !matches!(
                eval_status,
                "committed" | "pruned_zero_copy" | "rejected_zero_copy"
            ) {
                return Err(PipeError::Usage(format!(
                    "invalid evaluation `status` `{eval_status}`"
                )));
            }
            let _ = strict_opt_str(e_obj, "tool_name")?;
            if let Some(args_val) = e_obj.get("sanitized_args_json")
                && args_val.as_object().is_none()
            {
                return Err(PipeError::Usage(String::from(
                    "evaluation `sanitized_args_json` must be a JSON object",
                )));
            }
            let _ = strict_opt_str_list(e_obj, "stripped_optional_slots")?;
            let _ = strict_opt_str_list(e_obj, "ungrounded_slots")?;
            let _ = strict_opt_str_list(e_obj, "failure_reasons")?;
        }
    }

    let json_seed = strict_opt_u64(&obj, "seed")?;
    if let (Some(cli_s), Some(json_s)) = (seed_flag, json_seed)
        && cli_s != json_s
    {
        return Err(PipeError::Usage(format!(
            "conflicting seed: CLI --seed {cli_s} disagrees with JSON seed {json_s}"
        )));
    }
    let seed = seed_flag.or(json_seed).unwrap_or(COWS_DEFAULT_SIMHASH_SEED);

    let default_dialect = match strict_opt_str(&obj, "dialect")? {
        Some(d) => resolve_parser(Some(d), dialects)?.0,
        None => "json",
    };
    let chosen_reference = strict_opt_str(&obj, "chosen_reference")?.map(str::to_owned);
    let context_sha256 =
        parse_optional_context_sha(&obj)?.unwrap_or_else(|| sha256_digest(b"HEXCORE:COWS:HARVEST"));

    let rej_arr = strict_req_array(&obj, "rejected_zero_copy")?;
    if rej_arr.len() > NOCTURNAL_MAX_HARVEST_BATCH {
        return Err(PipeError::Rejected {
            code: "allocation_budget_exceeded",
            reason: format!(
                "rejected_zero_copy count {} exceeds max harvest batch {}",
                rej_arr.len(),
                NOCTURNAL_MAX_HARVEST_BATCH
            ),
            extra_fields_json: None,
            format: fmt,
            output_path,
        });
    }
    let projected_wire = rej_arr
        .len()
        .checked_mul(ASSOC_SIG_TOTAL_LEN)
        .filter(|&bytes| bytes < NOCTURNAL_CAPSULE_BUDGET_BYTES);
    if projected_wire.is_none() {
        return Err(PipeError::Rejected {
            code: "allocation_budget_exceeded",
            reason: String::from("projected harvest wire size exceeds capsule budget"),
            extra_fields_json: None,
            format: fmt,
            output_path,
        });
    }
    let mut rejected_branches = Vec::with_capacity(rej_arr.len());
    for item in rej_arr {
        let b_obj = item.as_object().ok_or_else(|| {
            PipeError::Usage(String::from(
                "each item in `rejected_zero_copy` must be a JSON object",
            ))
        })?;
        check_allowed_keys(
            b_obj,
            &[
                "node_id",
                "parent_id",
                "dialect",
                "tool_name",
                "candidate_text",
                "tool_call_raw",
                "ungrounded_slots",
                "failure_reasons",
            ],
            "cows harvest rejected branch",
        )?;
        let node_id = strict_req_u32(b_obj, "node_id")?;
        let parent_id = strict_opt_u32(b_obj, "parent_id")?;
        let dialect = match strict_opt_str(b_obj, "dialect")? {
            Some(d) => resolve_parser(Some(d), dialects)?.0.to_owned(),
            None => default_dialect.to_owned(),
        };
        let tool_name = strict_opt_str(b_obj, "tool_name")?.map(str::to_owned);
        let candidate_text = strict_opt_str(b_obj, "candidate_text")?
            .unwrap_or("")
            .to_owned();
        let tool_call_raw = strict_opt_str(b_obj, "tool_call_raw")?.map(str::to_owned);
        let ungrounded_slots = strict_opt_str_list(b_obj, "ungrounded_slots")?;
        let failure_reasons = strict_opt_str_list(b_obj, "failure_reasons")?;
        if failure_reasons.is_empty() && ungrounded_slots.is_empty() {
            return Err(PipeError::Usage(format!(
                "rejected branch {node_id} must include non-empty `failure_reasons` or `ungrounded_slots`"
            )));
        }
        rejected_branches.push(CowsRejectedBranch {
            node_id,
            parent_id,
            dialect,
            tool_name,
            candidate_text,
            tool_call_raw,
            ungrounded_slots,
            failure_reasons,
        });
    }

    let req = NocturnalHarvestRequest {
        context_sha256,
        seed,
        chosen_reference,
        rejected_branches,
    };
    let report = harvest_rejection_trace(&req).map_err(map_cows_error)?;
    let rendered = render_harvest_output(fmt, &report);
    write_output_line(output_path.as_deref(), &rendered)
}

fn push_harvest_record_json(out: &mut String, rec: &NocturnalDisagreementRecord) {
    let _ = write!(out, "{{\"node_id\":{}", rec.node_id);
    if let Some(pid) = rec.parent_id {
        let _ = write!(out, ",\"parent_id\":{pid}");
    }
    out.push_str(",\"dialect\":");
    push_json_escaped(out, &rec.dialect);
    if let Some(tool) = &rec.tool_name {
        out.push_str(",\"tool_name\":");
        push_json_escaped(out, tool);
    }
    out.push_str(",\"rejected_payload\":");
    push_json_escaped(out, &rec.rejected_payload);
    out.push_str(",\"rejected_payload_sha256\":");
    push_json_escaped(out, &hex_encode(&rec.rejected_payload_sha256));
    if let Some(chosen) = &rec.chosen_reference {
        out.push_str(",\"chosen_reference\":");
        push_json_escaped(out, chosen);
    }
    if let Some(chosen_sha) = &rec.chosen_reference_sha256 {
        out.push_str(",\"chosen_reference_sha256\":");
        push_json_escaped(out, &hex_encode(chosen_sha));
    }
    out.push_str(",\"ungrounded_slots\":");
    push_str_array_json(out, &rec.ungrounded_slots);
    out.push_str(",\"failure_reasons\":");
    push_str_array_json(out, &rec.failure_reasons);

    let sig = &rec.signature;
    let _ = write!(
        out,
        ",\"signature\":{{\"version\":{},\"flags\":{},\"domain\":\"{}\",\"feature_count\":{},\"seed\":{},\"context_sha256\":\"{}\",\"bits_u64\":[{},{},{},{}],\"sgntsig_hex\":\"{}\"}}",
        sig.version,
        sig.flags,
        sig.domain.as_str(),
        sig.feature_count,
        sig.seed,
        hex_encode(&sig.context_sha256),
        sig.bits[0],
        sig.bits[1],
        sig.bits[2],
        sig.bits[3],
        hex_encode(&rec.sgntsig_wire_bytes),
    );
    out.push_str(",\"target_capsule_format\":");
    push_json_escaped(out, rec.target_capsule_format);
    out.push_str(",\"target_distill_mode\":");
    push_json_escaped(out, rec.target_distill_mode);
    out.push('}');
}

fn render_harvest_output(fmt: OutputFormat, report: &NocturnalHarvestReport) -> String {
    match fmt {
        OutputFormat::Text => format!(
            "status=harvested domain=SkillEngram harvested_count={} total_wire_bytes={} within_capsule_budget={} rollback_bytes_copied={}",
            report.harvested_count,
            report.total_wire_bytes,
            report.within_capsule_budget,
            report.rollback_bytes_copied
        ),
        OutputFormat::Ndjson => {
            let mut out = String::new();
            for rec in &report.records {
                push_harvest_record_json(&mut out, rec);
                out.push('\n');
            }
            out
        }
        OutputFormat::Json => {
            let mut out = String::from(
                "{\"ok\":true,\"status\":\"harvested\",\"domain\":\"SkillEngram\",\"target_capsule_format\":",
            );
            push_json_escaped(&mut out, NOCTURNAL_TARGET_CAPSULE_FORMAT);
            out.push_str(",\"target_distill_mode\":");
            push_json_escaped(&mut out, NOCTURNAL_TARGET_DISTILL_MODE);
            out.push_str(",\"context_sha256\":");
            push_json_escaped(&mut out, &hex_encode(&report.context_sha256));
            let _ = write!(
                &mut out,
                ",\"seed\":{},\"rollback_bytes_copied\":{},\"harvested_count\":{},\"total_wire_bytes\":{},\"capsule_budget_bytes\":{},\"within_capsule_budget\":{},\"records\":[",
                report.seed,
                report.rollback_bytes_copied,
                report.harvested_count,
                report.total_wire_bytes,
                NOCTURNAL_CAPSULE_BUDGET_BYTES,
                report.within_capsule_budget
            );
            for (idx, rec) in report.records.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_harvest_record_json(&mut out, rec);
            }
            out.push_str("]}");
            out
        }
        OutputFormat::Binary => unreachable!(),
    }
}

fn parse_cows_nodes(
    nodes_arr: &[Json],
    resolved_dialect: &str,
    pinned_cli_dialect: Option<&str>,
    dialects: &DialectRegistry,
) -> Result<Vec<CowsDraftNode>, PipeError> {
    if nodes_arr.len() > COWS_MAX_BRANCH_WIDTH {
        return Err(PipeError::Usage(format!(
            "COWS branch width {} exceeds maximum {}",
            nodes_arr.len(),
            COWS_MAX_BRANCH_WIDTH
        )));
    }
    let mut nodes = Vec::with_capacity(nodes_arr.len());
    for item in nodes_arr {
        let n_obj = item.as_object().ok_or_else(|| {
            PipeError::Usage(String::from("each item in `nodes` must be a JSON object"))
        })?;
        check_allowed_keys(
            n_obj,
            &[
                "node_id",
                "parent_id",
                "candidate_text",
                "tool_call_raw",
                "claimed_facts",
                "grounded_facts",
                "dialect",
                "slot_specs",
                "slot_args",
            ],
            "cows gate node",
        )?;
        let node_id = strict_req_u32(n_obj, "node_id")?;
        let parent_id = strict_opt_u32(n_obj, "parent_id")?;
        let candidate_text = strict_req_str(n_obj, "candidate_text")?.to_owned();
        let tool_call_raw = strict_opt_str(n_obj, "tool_call_raw")?.map(str::to_owned);
        let claimed_facts = strict_opt_str_list(n_obj, "claimed_facts")?;
        let grounded_facts: BTreeSet<String> = strict_opt_str_list(n_obj, "grounded_facts")?
            .into_iter()
            .collect();
        let node_dialect = match strict_opt_str(n_obj, "dialect")? {
            Some(d) => {
                let (canon, _) = resolve_parser(Some(d), dialects)?;
                if let Some(pinned) = pinned_cli_dialect
                    && canon != pinned
                {
                    return Err(PipeError::Usage(format!(
                        "conflicting node dialect: node {node_id} specifies `{d}` while CLI --dialect pins `{pinned}`"
                    )));
                }
                canon.to_owned()
            }
            None => resolved_dialect.to_owned(),
        };

        let mut slot_specs = Vec::new();
        if let Some(specs_val) = n_obj.get("slot_specs") {
            let arr = specs_val
                .as_array()
                .ok_or_else(|| PipeError::Usage(String::from("`slot_specs` must be an array")))?;
            for spec in arr {
                let s_obj = spec.as_object().ok_or_else(|| {
                    PipeError::Usage(String::from("slot spec must be a JSON object"))
                })?;
                check_allowed_keys(s_obj, &["name", "requirement"], "node.slot_specs[]")?;
                let s_name = strict_req_str(s_obj, "name")?.to_owned();
                let requirement = match strict_req_str(s_obj, "requirement")? {
                    "required" => SlotRequirement::Required,
                    "optional" => SlotRequirement::Optional,
                    other => {
                        return Err(PipeError::Usage(format!(
                            "invalid slot requirement `{other}`; expected `required` or `optional`"
                        )));
                    }
                };
                slot_specs.push(CowsSlotSpec {
                    name: s_name,
                    requirement,
                });
            }
        }

        let mut slot_args = Vec::new();
        if let Some(args_val) = n_obj.get("slot_args") {
            let arr = args_val
                .as_array()
                .ok_or_else(|| PipeError::Usage(String::from("`slot_args` must be an array")))?;
            for arg in arr {
                let a_obj = arg.as_object().ok_or_else(|| {
                    PipeError::Usage(String::from("slot arg must be a JSON object"))
                })?;
                check_allowed_keys(a_obj, &["name", "value"], "node.slot_args[]")?;
                slot_args.push(CowsArgBinding {
                    name: strict_req_str(a_obj, "name")?.to_owned(),
                    value: strict_req_str(a_obj, "value")?.to_owned(),
                });
            }
        }

        nodes.push(CowsDraftNode {
            node_id,
            parent_id,
            candidate_text,
            tool_call_raw,
            claimed_facts,
            grounded_facts,
            dialect: node_dialect,
            slot_specs,
            slot_args,
        });
    }
    Ok(nodes)
}

fn parse_turn_speculation_request(
    t_obj: &BTreeMap<String, Json>,
    default_dialect: &str,
    pinned_cli_dialect: Option<&str>,
    dialects: &DialectRegistry,
    context_sha256: [u8; 32],
    label: &str,
) -> Result<CowsSpeculationRequest, PipeError> {
    check_allowed_keys(
        t_obj,
        &[
            "nodes",
            "grounded_facts",
            "dialect",
            "grammar",
            "strip_unwarranted_optional",
        ],
        label,
    )?;
    let turn_dialect = match strict_opt_str(t_obj, "dialect")? {
        Some(d) => {
            let (canon, _) = resolve_parser(Some(d), dialects)?;
            if let Some(pinned) = pinned_cli_dialect
                && canon != pinned
            {
                return Err(PipeError::Usage(format!(
                    "conflicting dialect in {label}: `{d}` disagrees with CLI --dialect `{pinned}`"
                )));
            }
            canon
        }
        None => default_dialect,
    };
    let tree_facts: BTreeSet<String> = strict_opt_str_list(t_obj, "grounded_facts")?
        .into_iter()
        .collect();
    let tool_grammar = t_obj
        .get("grammar")
        .map(parse_strict_tool_grammar)
        .transpose()?;
    let strip_unwarranted_optional =
        strict_opt_bool(t_obj, "strip_unwarranted_optional")?.unwrap_or(true);
    let nodes_arr = strict_req_array(t_obj, "nodes")?;
    let nodes = parse_cows_nodes(nodes_arr, turn_dialect, pinned_cli_dialect, dialects)?;
    Ok(CowsSpeculationRequest {
        nodes,
        grounded_facts: tree_facts,
        tool_grammar,
        strip_unwarranted_optional,
        context_sha256: Some(context_sha256),
    })
}

fn decode_capsule_wire_hex(
    raw: &str,
    fmt: OutputFormat,
    output_path: Option<String>,
) -> Result<Vec<u8>, PipeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(PipeError::Usage(String::from(
            "`capsule_wire_hex` must be non-empty even-length ASCII hex",
        )));
    }
    let byte_len = trimmed.len() / 2;
    if byte_len != CAPSULE_TOTAL_LEN {
        return Err(PipeError::Rejected {
            code: "hww_capsule_wire_invalid",
            reason: format!(
                "SGNTCAPS wire length {byte_len} bytes does not match required {CAPSULE_TOTAL_LEN} bytes"
            ),
            extra_fields_json: None,
            format: fmt,
            output_path,
        });
    }
    let mut out = Vec::with_capacity(byte_len);
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for chunk in chunks {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| PipeError::Usage(String::from("non-UTF8 hex in `capsule_wire_hex`")))?;
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|_| PipeError::Usage(format!("invalid hex byte `{pair}`")))?;
        out.push(byte);
    }
    Ok(out)
}

fn map_online_loop_error(
    err: CowsError,
    fmt: OutputFormat,
    output_path: Option<String>,
) -> PipeError {
    let domain_code = match &err {
        CowsError::BushyDepthExceeded { .. } => Some("cows_bushy_depth_exceeded"),
        CowsError::NonMonotonicCapsuleEpoch { .. } => Some("hww_capsule_epoch_not_monotonic"),
        CowsError::InvalidHwwUopsPerOp { .. } => Some("hww_capsule_invalid_uops_per_op"),
        CowsError::CapsuleCodeBudgetExceeded { .. } => Some("hww_capsule_code_budget_exceeded"),
        CowsError::CapsuleUopBudgetExceeded { .. } => Some("hww_capsule_uop_budget_exceeded"),
        CowsError::InvalidCapsuleSha256 => Some("hww_capsule_sha256_invalid"),
        CowsError::StaleCapsuleDigest => Some("hww_capsule_stale_digest"),
        CowsError::InvalidSkillCapsuleWire => Some("hww_capsule_wire_invalid"),
        CowsError::CapsuleSha256Mismatch => Some("hww_capsule_sha256_mismatch"),
        CowsError::GroundedFactsNotConserved { .. } => Some("grounded_facts_not_conserved"),
        CowsError::AllocationBudgetExceeded { .. } | CowsError::HarvestBatchTooLarge { .. } => {
            Some("allocation_budget_exceeded")
        }
        CowsError::InvalidBranchWidth { .. }
        | CowsError::DuplicateNodeId(_)
        | CowsError::MissingParent { .. }
        | CowsError::NoRootNode
        | CowsError::MultipleRootNodes(_)
        | CowsError::CycleDetected(_)
        | CowsError::UnknownDialect(_)
        | CowsError::SignatureError => None,
    };
    if let Some(code) = domain_code {
        PipeError::Rejected {
            code,
            reason: format!("{err:?}"),
            extra_fields_json: None,
            format: fmt,
            output_path,
        }
    } else {
        map_cows_error(err)
    }
}

fn run_cows_online_loop(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let mut dialect_flag: Option<String> = None;
    let mut seed_flag: Option<u64> = None;
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut format: Option<OutputFormat> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dialect" => {
                let val = next_arg(args, &mut i, "--dialect")?;
                set_once(&mut dialect_flag, val.to_owned(), "--dialect")?;
            }
            "--seed" => {
                let raw = next_arg(args, &mut i, "--seed")?;
                let parsed = parse_canonical_u64(raw, "--seed")?;
                set_once(&mut seed_flag, parsed, "--seed")?;
            }
            "--input" => {
                let val = next_arg(args, &mut i, "--input")?;
                set_once(&mut input_path, val.to_owned(), "--input")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?;
                set_once(&mut output_path, val.to_owned(), "--output")?;
            }
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(String::from(
                        "`cows online-loop` does not support --format binary",
                    )));
                }
                set_once(&mut format, parsed, "--format")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore cows online-loop`"
                )));
            }
        }
        i += 1;
    }

    let pinned_cli_dialect = match dialect_flag.as_deref() {
        Some(d) => Some(resolve_parser(Some(d), dialects)?.0),
        None => None,
    };

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_strict_json_object(&raw)?;
    check_allowed_keys(
        &obj,
        &[
            "turn1",
            "capsule_transition",
            "turn2",
            "dialect",
            "seed",
            "context_sha256",
            "prompt_corpus",
        ],
        "cows online-loop request",
    )?;

    let json_dialect = strict_opt_str(&obj, "dialect")?.map(str::trim);
    if let (Some(cli_d), Some(json_d)) = (dialect_flag.as_deref(), json_dialect)
        && cli_d.trim() != json_d
    {
        return Err(PipeError::Usage(format!(
            "conflicting dialect: CLI --dialect `{cli_d}` disagrees with JSON dialect `{json_d}`"
        )));
    }
    let effective_dialect = dialect_flag.as_deref().or(json_dialect);
    let (resolved_dialect, default_parser) = resolve_parser(effective_dialect, dialects)?;

    let json_seed = strict_opt_u64(&obj, "seed")?;
    if let (Some(cli_s), Some(json_s)) = (seed_flag, json_seed)
        && cli_s != json_s
    {
        return Err(PipeError::Usage(format!(
            "conflicting seed: CLI --seed {cli_s} disagrees with JSON seed {json_s}"
        )));
    }
    let seed = seed_flag.or(json_seed).unwrap_or(COWS_DEFAULT_SIMHASH_SEED);
    let context_sha256 = parse_optional_context_sha(&obj)?
        .unwrap_or_else(|| sha256_digest(b"HEXCORE:COWS:ONLINE_LOOP"));

    let t1_obj = obj
        .get("turn1")
        .and_then(Json::as_object)
        .ok_or_else(|| PipeError::Usage(String::from("missing required object field `turn1`")))?;
    let turn1 = parse_turn_speculation_request(
        t1_obj,
        resolved_dialect,
        pinned_cli_dialect,
        dialects,
        context_sha256,
        "cows online-loop turn1",
    )?;

    let c_obj = obj
        .get("capsule_transition")
        .and_then(Json::as_object)
        .ok_or_else(|| {
            PipeError::Usage(String::from(
                "missing required object field `capsule_transition`",
            ))
        })?;
    check_allowed_keys(
        c_obj,
        &[
            "prev_epoch",
            "new_epoch",
            "capsule_sha256",
            "prev_capsule_sha256",
            "code_bytes",
            "uop_count",
            "uops_per_op",
            "capsule_wire_hex",
        ],
        "cows online-loop capsule_transition",
    )?;
    let prev_epoch = req_u64(c_obj, "prev_epoch")?;
    let new_epoch = req_u64(c_obj, "new_epoch")?;
    let capsule_sha256 = decode_sha256_hex(strict_req_str(c_obj, "capsule_sha256")?)?;
    let prev_capsule_sha256 = strict_opt_str(c_obj, "prev_capsule_sha256")?
        .map(decode_sha256_hex)
        .transpose()?;
    let code_bytes = req_u64(c_obj, "code_bytes")?;
    let uop_count = req_u64(c_obj, "uop_count")?;
    let uops_per_op = match strict_opt_u64(c_obj, "uops_per_op")? {
        None => HWW_CAPSULE_REQUIRED_UOPS_PER_OP,
        Some(v) => u8::try_from(v)
            .map_err(|_| PipeError::Usage(String::from("field `uops_per_op` exceeds u8::MAX")))?,
    };
    let capsule_wire_bytes = match strict_opt_str(c_obj, "capsule_wire_hex")? {
        None => None,
        Some(raw_hex) => Some(decode_capsule_wire_hex(raw_hex, fmt, output_path.clone())?),
    };

    let t2_obj = obj
        .get("turn2")
        .and_then(Json::as_object)
        .ok_or_else(|| PipeError::Usage(String::from("missing required object field `turn2`")))?;
    let turn2 = parse_turn_speculation_request(
        t2_obj,
        resolved_dialect,
        pinned_cli_dialect,
        dialects,
        context_sha256,
        "cows online-loop turn2",
    )?;

    let req = OnlineNocturnalLoopRequest {
        context_sha256,
        seed,
        turn1,
        capsule_transition: HwwCapsuleTransition {
            prev_epoch,
            new_epoch,
            capsule_sha256,
            prev_capsule_sha256,
            code_bytes,
            uop_count,
            uops_per_op,
            capsule_wire_bytes,
        },
        turn2,
    };

    let report = run_online_nocturnal_loop_with_registry(&req, default_parser, dialects)
        .map_err(|e| map_online_loop_error(e, fmt, output_path.clone()))?;

    let body_fields = render_online_loop_fields_json(resolved_dialect, &report);

    if !report.turn2_first_try_passed {
        return Err(PipeError::Rejected {
            code: "turn2_first_try_warrant_failed",
            reason: String::from(
                "Turn-2 speculative draft tree did not pass first-try warrant verification with zero ungrounded branches",
            ),
            extra_fields_json: Some(body_fields),
            format: fmt,
            output_path,
        });
    }

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "status=sharpened dialect={resolved_dialect} turn1_depth={} turn2_depth={} harvested={} epoch={}->{} grounded_facts_conserved={} turn2_first_try_passed={} rollback_bytes_copied={}",
            report.turn1_max_depth,
            report.turn2_max_depth,
            report.harvest.harvested_count,
            report.capsule_transition.prev_epoch,
            report.capsule_transition.new_epoch,
            report.grounded_facts_conserved,
            report.turn2_first_try_passed,
            report.rollback_bytes_copied
        ),
        OutputFormat::Json | OutputFormat::Ndjson => {
            format!("{{\"ok\":true,\"status\":\"sharpened\",{body_fields}}}")
        }
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

fn push_capsule_transition_json(out: &mut String, rec: &HwwCapsuleTransitionReceipt) {
    let _ = write!(
        out,
        "{{\"prev_epoch\":{},\"new_epoch\":{},\"capsule_sha256\":\"{}\",\"code_bytes\":{},\"uop_count\":{},\"uops_per_op\":{},\"wire_verified\":{},\"within_hww_budget\":{}}}",
        rec.prev_epoch,
        rec.new_epoch,
        hex_encode(&rec.capsule_sha256),
        rec.code_bytes,
        rec.uop_count,
        rec.uops_per_op,
        rec.wire_verified,
        rec.within_hww_budget
    );
}

fn render_online_loop_fields_json(dialect: &str, report: &OnlineNocturnalLoopReport) -> String {
    let mut out = String::from("\"dialect\":");
    push_json_escaped(&mut out, dialect);
    out.push_str(",\"context_sha256\":");
    push_json_escaped(&mut out, &hex_encode(&report.context_sha256));
    let _ = write!(
        &mut out,
        ",\"seed\":{},\"rollback_bytes_copied\":{},\"turn1_max_depth\":{},\"turn2_max_depth\":{},\"grounded_facts_conserved\":{},\"conserved_fact_count\":{},\"grounded_facts_sha256\":\"{}\",\"turn2_first_try_passed\":{}",
        report.seed,
        report.rollback_bytes_copied,
        report.turn1_max_depth,
        report.turn2_max_depth,
        report.grounded_facts_conserved,
        report.conserved_fact_count,
        hex_encode(&report.grounded_facts_sha256),
        report.turn2_first_try_passed
    );
    out.push_str(",\"turn1\":{");
    out.push_str(&render_gate_fields_json(dialect, &report.turn1));
    out.push_str("},\"harvest\":");
    out.push_str(&render_harvest_output(OutputFormat::Json, &report.harvest));
    out.push_str(",\"capsule_transition\":");
    push_capsule_transition_json(&mut out, &report.capsule_transition);
    out.push_str(",\"turn2\":{");
    out.push_str(&render_gate_fields_json(dialect, &report.turn2));
    out.push('}');
    out
}
