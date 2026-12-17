//! Exhaustive, Unix-pipeable composable CLI commands for `hexcore`:
//! `capabilities`, `dialect {list,resolve,parse-tools}`, `council grade`,
//! and dispatch to workflow subcommands (`warrant`, `reasoning`, `voc`, `prefix`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::process::ExitCode;

use hexcore_app::{
    CAPABILITY_DESCRIPTORS, CapabilityDescriptor, CouncilVerdict, DeterministicVerifierRules,
    DialectRegistry, Json, JsonObjectToolCallParser, ReasoningWireMode, TeacherTrace,
    ToolCallDecision, ToolCallParser, ToolGrammar, ToolParamSpec, ToolParamType, ToolSchema,
    grade_council_disagreement, parse_tool_envelope, push_json_escaped, sha256_digest,
};

use crate::cmd_cows;
use crate::cmd_workflows;
use crate::pipe_io::{
    OutputFormat, PipeError, check_allowed_keys, decode_sha256_hex, emit_rejection, hex_encode,
    next_arg, opt_bool, opt_str, opt_str_list, opt_u16, parse_json_object, push_str_array_json,
    read_input_utf8, req_array, req_str, req_u64, set_bool_once, set_once, write_output_bytes,
    write_output_line,
};

/// Executes a composable CLI subcommand and maps results strictly to exit codes `0|1|2|3`.
pub(crate) fn run(subcommand: &str, args: &[String], dialects: &DialectRegistry) -> ExitCode {
    let result = match subcommand {
        "capabilities" => run_capabilities(args),
        "dialect" => run_dialect(args, dialects),
        "council" => run_council(args, dialects),
        "warrant" => cmd_workflows::run_warrant(args),
        "reasoning" => cmd_workflows::run_reasoning(args),
        "voc" => cmd_workflows::run_voc(args),
        "prefix" => cmd_workflows::run_prefix(args),
        "cows" => cmd_cows::run_cows(args, dialects),
        other => Err(PipeError::Usage(format!(
            "unknown composable subcommand `{other}`"
        ))),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(PipeError::Rejected {
            code,
            reason,
            extra_fields_json,
            format,
            output_path,
        }) => {
            if let Err(PipeError::Io(io_err) | PipeError::Usage(io_err)) = emit_rejection(
                output_path.as_deref(),
                format,
                code,
                &reason,
                extra_fields_json.as_deref(),
            ) {
                eprintln!("hexcore io error: {io_err}");
                return ExitCode::from(1);
            }
            ExitCode::from(3)
        }
        Err(PipeError::Usage(msg)) => {
            if requested_machine_json_format(args) {
                let code = if msg.contains("exceeds maximum size") {
                    "input_too_large"
                } else {
                    "invalid_input"
                };
                if emit_rejection(None, OutputFormat::Json, code, &msg, None).is_err() {
                    return ExitCode::from(1);
                }
                return ExitCode::from(2);
            }
            eprintln!("hexcore usage error: {msg}");
            ExitCode::from(2)
        }
        Err(PipeError::Io(msg)) => {
            if requested_machine_json_format(args) {
                let code = if msg.contains("FIFO/socket") {
                    "unsupported_file_type"
                } else {
                    "io_error"
                };
                let _ = emit_rejection(None, OutputFormat::Json, code, &msg, None);
                return ExitCode::from(1);
            }
            eprintln!("hexcore io error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn requested_machine_json_format(args: &[String]) -> bool {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--format"
            && let Some(val) = iter.next()
        {
            return matches!(val.as_str(), "json" | "ndjson");
        }
        if let Some(val) = arg.strip_prefix("--format=") {
            return matches!(val, "json" | "ndjson");
        }
    }
    false
}

fn descriptor_to_json(d: &CapabilityDescriptor) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in [
        ("id", d.id),
        ("owner", d.owner),
        ("layer", d.layer),
        ("status", d.status),
        ("api_surface", d.api_surface),
        ("cli_command", d.cli_command),
        ("input_schema", d.input_schema),
        ("output_schema", d.output_schema),
        ("complexity", d.complexity),
    ]
    .into_iter()
    .enumerate()
    {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, k);
        out.push(':');
        push_json_escaped(&mut out, v);
    }
    out.push('}');
    out
}

fn run_capabilities(args: &[String]) -> Result<(), PipeError> {
    let mut format: Option<OutputFormat> = None;
    let mut output_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(String::from(
                        "`capabilities` does not support --format binary",
                    )));
                }
                set_once(&mut format, parsed, "--format")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?.to_owned();
                set_once(&mut output_path, val, "--output")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore capabilities`"
                )));
            }
        }
        i += 1;
    }

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    let rendered = match fmt {
        OutputFormat::Json => {
            let mut out = String::from("{\"ok\":true,\"binary\":\"hexcore\",\"capabilities\":[");
            for (idx, desc) in CAPABILITY_DESCRIPTORS.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&descriptor_to_json(desc));
            }
            out.push_str("]}");
            out
        }
        OutputFormat::Ndjson => {
            let mut out = String::new();
            for desc in CAPABILITY_DESCRIPTORS {
                out.push_str(&descriptor_to_json(desc));
                out.push('\n');
            }
            out
        }
        OutputFormat::Text => {
            let mut out = String::from("ID\tLAYER\tAPI_SURFACE\tCLI_COMMAND\n");
            for desc in CAPABILITY_DESCRIPTORS {
                let _ = writeln!(
                    &mut out,
                    "{}\t{}\t{}\t{}",
                    desc.id, desc.layer, desc.api_surface, desc.cli_command
                );
            }
            out
        }
        OutputFormat::Binary => {
            return Err(PipeError::Usage(String::from(
                "`capabilities` does not support --format binary",
            )));
        }
    };
    write_output_line(output_path.as_deref(), &rendered)
}

fn run_dialect(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(PipeError::Usage(String::from(
            "usage: hexcore dialect <list|resolve|parse-tools> [options]",
        )));
    };
    match sub {
        "list" => run_dialect_list(&args[1..], dialects),
        "resolve" => run_dialect_resolve(&args[1..], dialects),
        "parse-tools" => run_dialect_parse_tools(&args[1..], dialects),
        other => Err(PipeError::Usage(format!(
            "unknown `dialect` subcommand `{other}`; expected `list`, `resolve`, or `parse-tools`"
        ))),
    }
}

fn run_dialect_list(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let mut format: Option<OutputFormat> = None;
    let mut output_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(String::from(
                        "`dialect list` does not support --format binary",
                    )));
                }
                set_once(&mut format, parsed, "--format")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?.to_owned();
                set_once(&mut output_path, val, "--output")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore dialect list`"
                )));
            }
        }
        i += 1;
    }

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    let mut entries: Vec<(&'static str, &'static str, u64)> = dialects
        .adapters()
        .iter()
        .map(|a| {
            (
                a.family_id(),
                a.tool_call_parser().syntax_name(),
                a.usable_input_tokens(a.family_id()),
            )
        })
        .collect();
    entries.push((
        "generic",
        JsonObjectToolCallParser.syntax_name(),
        hexcore_app::default_usable_input_tokens("generic"),
    ));

    let rendered = match fmt {
        OutputFormat::Json => {
            let mut out = String::from("{\"ok\":true,\"dialects\":[");
            for (idx, (family, syntax, tokens)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"family_id\":");
                push_json_escaped(&mut out, family);
                out.push_str(",\"syntax_name\":");
                push_json_escaped(&mut out, syntax);
                let _ = write!(&mut out, ",\"default_usable_input_tokens\":{tokens}}}");
            }
            out.push_str("]}");
            out
        }
        OutputFormat::Ndjson => {
            let mut out = String::new();
            for (family, syntax, tokens) in &entries {
                out.push_str("{\"family_id\":");
                push_json_escaped(&mut out, family);
                out.push_str(",\"syntax_name\":");
                push_json_escaped(&mut out, syntax);
                let _ = writeln!(&mut out, ",\"default_usable_input_tokens\":{tokens}}}");
            }
            out
        }
        OutputFormat::Text => {
            let mut out = String::from("FAMILY\tSYNTAX\tUSABLE_INPUT_TOKENS\n");
            for (family, syntax, tokens) in &entries {
                let _ = writeln!(&mut out, "{family}\t{syntax}\t{tokens}");
            }
            out
        }
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

fn run_dialect_resolve(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let mut provider: Option<String> = None;
    let mut model: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut format: Option<OutputFormat> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--provider" => {
                let val = next_arg(args, &mut i, "--provider")?.to_owned();
                set_once(&mut provider, val, "--provider")?;
            }
            "--model" => {
                let val = next_arg(args, &mut i, "--model")?.to_owned();
                set_once(&mut model, val, "--model")?;
            }
            "--input" => {
                let val = next_arg(args, &mut i, "--input")?.to_owned();
                set_once(&mut input_path, val, "--input")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?.to_owned();
                set_once(&mut output_path, val, "--output")?;
            }
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(String::from(
                        "`dialect resolve` does not support --format binary",
                    )));
                }
                set_once(&mut format, parsed, "--format")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore dialect resolve`"
                )));
            }
        }
        i += 1;
    }

    let reading_json = input_path.is_some() || model.is_none();
    if reading_json && (model.is_some() || provider.is_some()) {
        return Err(PipeError::Usage(String::from(
            "`dialect resolve` forbids combining JSON input with --model or --provider",
        )));
    }
    if reading_json {
        let raw = read_input_utf8(input_path.as_deref())?;
        let obj = parse_json_object(&raw)?;
        check_allowed_keys(&obj, &["model", "provider"], "dialect resolve request")?;
        model = Some(req_str(&obj, "model")?.to_owned());
        provider = opt_str(&obj, "provider")?.map(str::to_owned);
    }

    let model_id = model.ok_or_else(|| {
        PipeError::Usage(String::from(
            "`dialect resolve` requires --model <id> or JSON input containing `model`",
        ))
    })?;
    let provider_id = provider.unwrap_or_else(|| String::from("local-acumen"));
    let dialect = dialects.resolve_dialect(&provider_id, &model_id);
    let usable_tokens = dialects.usable_input_tokens(&model_id);
    let registered_adapter = dialects.find_for_model(&model_id).is_some();
    let wire_mode = match dialect.reasoning_wire_mode {
        ReasoningWireMode::None => "none",
        ReasoningWireMode::SeparateField(f) => f,
        ReasoningWireMode::InlineThinkTags => "inline_think_tags",
        ReasoningWireMode::OpaqueSignature => "opaque_signature",
    };

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    let rendered = match fmt {
        OutputFormat::Text => format!(
            "family_id={} usable_input_tokens={} registered_adapter={} reasoning_wire_mode={} honors_tool_choice_none={}",
            dialect.family_id,
            usable_tokens,
            registered_adapter,
            wire_mode,
            dialect.honors_tool_choice_none
        ),
        OutputFormat::Json | OutputFormat::Ndjson => {
            let mut out = String::from("{\"ok\":true,\"provider\":");
            push_json_escaped(&mut out, &provider_id);
            out.push_str(",\"model\":");
            push_json_escaped(&mut out, &model_id);
            out.push_str(",\"family_id\":");
            push_json_escaped(&mut out, dialect.family_id);
            let _ = write!(&mut out, ",\"usable_input_tokens\":{usable_tokens}");
            let _ = write!(&mut out, ",\"registered_adapter\":{registered_adapter}");
            out.push_str(",\"reasoning_wire_mode\":");
            push_json_escaped(&mut out, wire_mode);
            let _ = write!(
                &mut out,
                ",\"honors_tool_choice_none\":{}}}",
                dialect.honors_tool_choice_none
            );
            out
        }
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

pub(crate) fn resolve_parser<'a>(
    dialect_name: Option<&str>,
    dialects: &'a DialectRegistry,
) -> Result<(&'static str, &'a dyn ToolCallParser), PipeError> {
    match dialect_name.map(str::trim) {
        None | Some("json") | Some("generic") => Ok(("json", &JsonObjectToolCallParser)),
        Some(name) => {
            let Some(adapter) = dialects.find_by_family(name) else {
                let known = dialects.family_ids().join(", ");
                return Err(PipeError::Usage(format!(
                    "unknown --dialect `{name}`; expected `json` or one of: {known}"
                )));
            };
            Ok((adapter.family_id(), adapter.tool_call_parser()))
        }
    }
}

fn parse_tool_grammar_json(val: &Json) -> Result<ToolGrammar, PipeError> {
    let obj = val
        .as_object()
        .ok_or_else(|| PipeError::Usage(String::from("tool grammar must be a JSON object")))?;
    check_allowed_keys(obj, &["tools"], "tool grammar")?;
    let tools_arr = req_array(obj, "tools")?;
    let mut tools = Vec::with_capacity(tools_arr.len());
    for item in tools_arr {
        let t_obj = item
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("tool schema must be an object")))?;
        check_allowed_keys(
            t_obj,
            &["name", "params", "additional_properties"],
            "grammar.tools[]",
        )?;
        let name = req_str(t_obj, "name")?.to_owned();
        let additional_properties = opt_bool(t_obj, "additional_properties")?.unwrap_or(false);
        let mut params = Vec::new();
        if let Some(p_val) = t_obj.get("params") {
            let p_arr = p_val
                .as_array()
                .ok_or_else(|| PipeError::Usage(String::from("`params` must be an array")))?;
            params.reserve(p_arr.len());
            for p in p_arr {
                let p_obj = p.as_object().ok_or_else(|| {
                    PipeError::Usage(String::from("tool param must be an object"))
                })?;
                check_allowed_keys(p_obj, &["name", "type", "required"], "grammar.params[]")?;
                let p_name = req_str(p_obj, "name")?.to_owned();
                let p_type = match req_str(p_obj, "type")? {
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
                let required = opt_bool(p_obj, "required")?.unwrap_or(false);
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

fn run_dialect_parse_tools(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let mut dialect_name: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut format: Option<OutputFormat> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dialect" => {
                let val = next_arg(args, &mut i, "--dialect")?.to_owned();
                set_once(&mut dialect_name, val, "--dialect")?;
            }
            "--input" => {
                let val = next_arg(args, &mut i, "--input")?.to_owned();
                set_once(&mut input_path, val, "--input")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?.to_owned();
                set_once(&mut output_path, val, "--output")?;
            }
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                if parsed == OutputFormat::Binary {
                    return Err(PipeError::Usage(String::from(
                        "`dialect parse-tools` does not support --format binary",
                    )));
                }
                set_once(&mut format, parsed, "--format")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore dialect parse-tools`"
                )));
            }
        }
        i += 1;
    }

    let fmt = format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()));
    let input_text = read_input_utf8(input_path.as_deref())?;

    let mut raw_source = input_text.clone();
    let mut grammar: Option<ToolGrammar> = None;
    let mut grounded_facts: Option<BTreeSet<String>> = None;
    let mut strip_opt = true;

    // Any input starting with `{` is parsed strictly as RFC 8259 JSON so malformed,
    // truncated, or trailing-garbage envelopes always exit 2 instead of failing open
    // past `grammar` and `grounded_facts` checks.
    if input_text.trim_start().starts_with('{') {
        let obj = parse_json_object(&input_text)?;
        let is_json_dialect = matches!(
            dialect_name.as_deref().map(str::trim),
            None | Some("json" | "generic")
        );
        let requires_envelope_raw = obj.contains_key("raw")
            || obj.contains_key("grammar")
            || obj.contains_key("grounded_facts")
            || obj.contains_key("dialect")
            || obj.contains_key("strip_unwarranted_optional")
            || !is_json_dialect;
        if requires_envelope_raw {
            check_allowed_keys(
                &obj,
                &[
                    "raw",
                    "dialect",
                    "grammar",
                    "grounded_facts",
                    "strip_unwarranted_optional",
                ],
                "dialect parse-tools request",
            )?;
            raw_source = req_str(&obj, "raw")?.to_owned();
            let json_dialect = opt_str(&obj, "dialect")?.map(str::trim);
            if let (Some(cli_d), Some(json_d)) = (dialect_name.as_deref(), json_dialect)
                && cli_d.trim() != json_d
            {
                return Err(PipeError::Usage(format!(
                    "conflicting dialect: CLI --dialect `{cli_d}` disagrees with JSON dialect `{json_d}`"
                )));
            }
            if dialect_name.is_none() {
                dialect_name = json_dialect.map(str::to_owned);
            }
            if let Some(g_val) = obj.get("grammar") {
                grammar = Some(parse_tool_grammar_json(g_val)?);
            }
            if obj.contains_key("grounded_facts") {
                grounded_facts = Some(opt_str_list(&obj, "grounded_facts")?.into_iter().collect());
            }
            strip_opt = opt_bool(&obj, "strip_unwarranted_optional")?.unwrap_or(true);
        } else {
            check_allowed_keys(
                &obj,
                &["name", "arguments"],
                "dialect parse-tools standalone tool call",
            )?;
        }
    }

    let (resolved_dialect, parser) = resolve_parser(dialect_name.as_deref(), dialects)?;
    let report = parse_tool_envelope(
        &raw_source,
        parser,
        grammar.as_ref(),
        grounded_facts.as_ref(),
        strip_opt,
    )
    .map_err(|err| PipeError::Rejected {
        code: "tool_call_parse_rejected",
        reason: format!("{err:?}"),
        extra_fields_json: None,
        format: fmt,
        output_path: output_path.clone(),
    })?;

    let any_abstain = report
        .decisions
        .iter()
        .any(|d| matches!(d, ToolCallDecision::AbstainMissingEvidence { .. }));

    let mut calls_json = String::from("[");
    for (idx, call) in report.envelopes.iter().enumerate() {
        if idx > 0 {
            calls_json.push(',');
        }
        calls_json.push_str("{\"tool_name\":");
        push_json_escaped(&mut calls_json, &call.tool_name);
        calls_json.push_str(",\"arguments_json\":");
        calls_json.push_str(&call.canonical_args_json());
        calls_json.push('}');
    }
    calls_json.push(']');

    let mut decisions_json = String::from("[");
    for (idx, dec) in report.decisions.iter().enumerate() {
        if idx > 0 {
            decisions_json.push(',');
        }
        match dec {
            ToolCallDecision::Execute {
                tool_name,
                sanitized_args_json,
                stripped_optional_slots,
                ..
            } => {
                decisions_json.push_str("{\"decision\":\"execute\",\"tool_name\":");
                push_json_escaped(&mut decisions_json, tool_name);
                decisions_json.push_str(",\"sanitized_args_json\":");
                decisions_json.push_str(sanitized_args_json);
                decisions_json.push_str(",\"stripped_optional_slots\":");
                push_str_array_json(&mut decisions_json, stripped_optional_slots);
                decisions_json.push('}');
            }
            ToolCallDecision::AbstainMissingEvidence {
                tool_name,
                missing_or_ungrounded_slots,
                reason,
            } => {
                decisions_json.push_str("{\"decision\":\"abstain\",\"tool_name\":");
                push_json_escaped(&mut decisions_json, tool_name);
                decisions_json.push_str(",\"missing_or_ungrounded_slots\":");
                push_str_array_json(&mut decisions_json, missing_or_ungrounded_slots);
                decisions_json.push_str(",\"reason\":");
                push_json_escaped(&mut decisions_json, reason);
                decisions_json.push('}');
            }
        }
    }
    decisions_json.push(']');

    if any_abstain {
        let extra = format!(
            "\"dialect\":\"{resolved_dialect}\",\"syntax\":\"{}\",\"calls\":{calls_json},\"decisions\":{decisions_json}",
            report.syntax_name
        );
        return Err(PipeError::Rejected {
            code: "tool_call_ungrounded",
            reason: String::from("one or more required tool slots were ungrounded or missing"),
            extra_fields_json: Some(extra),
            format: fmt,
            output_path,
        });
    }

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "dialect={resolved_dialect} syntax={} calls={}",
            report.syntax_name,
            report.envelopes.len()
        ),
        OutputFormat::Json | OutputFormat::Ndjson => {
            let mut out = String::from("{\"ok\":true,\"dialect\":");
            push_json_escaped(&mut out, resolved_dialect);
            out.push_str(",\"syntax\":");
            push_json_escaped(&mut out, report.syntax_name);
            out.push_str(",\"calls\":");
            out.push_str(&calls_json);
            out.push_str(",\"decisions\":");
            out.push_str(&decisions_json);
            out.push('}');
            out
        }
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}

fn run_council(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(PipeError::Usage(String::from(
            "usage: hexcore council grade --input <path|-> [--output <path|->] [--dialect qwen4|lfm|json] [--binary-sgnt|--format json|ndjson|text|binary]",
        )));
    };
    match sub {
        "grade" => run_council_grade(&args[1..], dialects),
        other => Err(PipeError::Usage(format!(
            "unknown `council` subcommand `{other}`; expected `grade`"
        ))),
    }
}

fn resolve_sha_field(
    obj: &BTreeMap<String, Json>,
    sha_key: &str,
    plain_key: &str,
) -> Result<[u8; 32], PipeError> {
    match (opt_str(obj, sha_key)?, opt_str(obj, plain_key)?) {
        (Some(_), Some(_)) => Err(PipeError::Usage(format!(
            "`{sha_key}` and `{plain_key}` are mutually exclusive"
        ))),
        (Some(hex_str), None) => decode_sha256_hex(hex_str),
        (None, Some(plain)) => Ok(sha256_digest(plain.as_bytes())),
        (None, None) => Err(PipeError::Usage(format!(
            "missing required `{sha_key}` or `{plain_key}` string field"
        ))),
    }
}

fn verdict_label(v: CouncilVerdict) -> &'static str {
    match v {
        CouncilVerdict::Approved => "approved",
        CouncilVerdict::Rejected => "rejected",
        CouncilVerdict::Abstain => "abstain",
    }
}

fn run_council_grade(args: &[String], dialects: &DialectRegistry) -> Result<(), PipeError> {
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut dialect_name: Option<String> = None;
    let mut format: Option<OutputFormat> = None;
    let mut binary_sgnt = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                let val = next_arg(args, &mut i, "--input")?.to_owned();
                set_once(&mut input_path, val, "--input")?;
            }
            "--output" => {
                let val = next_arg(args, &mut i, "--output")?.to_owned();
                set_once(&mut output_path, val, "--output")?;
            }
            "--dialect" => {
                let val = next_arg(args, &mut i, "--dialect")?.to_owned();
                set_once(&mut dialect_name, val, "--dialect")?;
            }
            "--binary-sgnt" => set_bool_once(&mut binary_sgnt, "--binary-sgnt")?,
            "--format" => {
                let parsed = OutputFormat::parse(next_arg(args, &mut i, "--format")?)?;
                set_once(&mut format, parsed, "--format")?;
            }
            other => {
                return Err(PipeError::Usage(format!(
                    "unknown argument `{other}` for `hexcore council grade`"
                )));
            }
        }
        i += 1;
    }

    if binary_sgnt && matches!(format, Some(f) if f != OutputFormat::Binary) {
        return Err(PipeError::Usage(String::from(
            "--binary-sgnt cannot be combined with a non-binary --format",
        )));
    }
    let fmt = if binary_sgnt {
        OutputFormat::Binary
    } else {
        format.unwrap_or_else(|| OutputFormat::auto_for(output_path.as_deref()))
    };

    let raw = read_input_utf8(input_path.as_deref())?;
    let obj = parse_json_object(&raw)?;
    check_allowed_keys(
        &obj,
        &[
            "prompt_corpus_sha256",
            "prompt_corpus",
            "candidate_artifact_sha256",
            "candidate_artifact",
            "timestamp_ns",
            "rules",
            "traces",
        ],
        "council grade request",
    )?;

    let prompt_sha = resolve_sha_field(&obj, "prompt_corpus_sha256", "prompt_corpus")?;
    let candidate_sha = resolve_sha_field(&obj, "candidate_artifact_sha256", "candidate_artifact")?;
    let timestamp_ns = req_u64(&obj, "timestamp_ns")?;

    let rules_obj = obj
        .get("rules")
        .and_then(Json::as_object)
        .ok_or_else(|| PipeError::Usage(String::from("missing required `rules` object")))?;
    check_allowed_keys(
        rules_obj,
        &[
            "required_tool_grammar",
            "grounded_facts",
            "required_substrings",
            "forbidden_substrings",
            "expect_abstention",
            "min_approval_score_bps",
            "min_quorum",
            "approval_threshold_bps",
        ],
        "council grade rules",
    )?;
    let required_tool_grammar = match rules_obj.get("required_tool_grammar") {
        None => None,
        Some(v) => Some(parse_tool_grammar_json(v)?),
    };
    let rules = DeterministicVerifierRules {
        required_tool_grammar,
        grounded_facts: opt_str_list(rules_obj, "grounded_facts")?
            .into_iter()
            .collect(),
        required_substrings: opt_str_list(rules_obj, "required_substrings")?,
        forbidden_substrings: opt_str_list(rules_obj, "forbidden_substrings")?,
        expect_abstention: opt_bool(rules_obj, "expect_abstention")?.unwrap_or(false),
        min_approval_score_bps: opt_u16(rules_obj, "min_approval_score_bps")?.unwrap_or(7_000),
        min_quorum: opt_u16(rules_obj, "min_quorum")?.unwrap_or(1),
        approval_threshold_bps: opt_u16(rules_obj, "approval_threshold_bps")?.unwrap_or(6_666),
    };

    let traces_arr = req_array(&obj, "traces")?;
    let mut traces = Vec::with_capacity(traces_arr.len());
    for item in traces_arr {
        let t_obj = item
            .as_object()
            .ok_or_else(|| PipeError::Usage(String::from("each trace must be a JSON object")))?;
        check_allowed_keys(
            t_obj,
            &[
                "teacher_id",
                "model_revision",
                "reasoning_trace",
                "output_text",
                "tool_calls_raw",
                "claimed_facts",
                "abstained",
            ],
            "council grade trace",
        )?;
        traces.push(TeacherTrace {
            teacher_id: req_str(t_obj, "teacher_id")?.to_owned(),
            model_revision: req_str(t_obj, "model_revision")?.to_owned(),
            reasoning_trace: opt_str(t_obj, "reasoning_trace")?.unwrap_or("").to_owned(),
            output_text: req_str(t_obj, "output_text")?.to_owned(),
            tool_calls_raw: opt_str(t_obj, "tool_calls_raw")?.map(str::to_owned),
            claimed_facts: opt_str_list(t_obj, "claimed_facts")?,
            abstained: opt_bool(t_obj, "abstained")?.unwrap_or(false),
        });
    }

    let (_, parser) = resolve_parser(dialect_name.as_deref(), dialects)?;
    let report = grade_council_disagreement(
        prompt_sha,
        candidate_sha,
        timestamp_ns,
        &rules,
        &traces,
        parser,
    )
    .map_err(|err| PipeError::Rejected {
        code: "council_grading_error",
        reason: format!("{err:?}"),
        extra_fields_json: None,
        format: fmt,
        output_path: output_path.clone(),
    })?;

    if fmt == OutputFormat::Binary {
        return write_output_bytes(output_path.as_deref(), &report.sgntcoun_wire_bytes);
    }

    let receipt_hex = hex_encode(&report.receipt.receipt_sha256);
    let final_lbl = verdict_label(report.receipt.final_verdict);

    let mut outcomes_json = String::from("[");
    for (idx, o) in report.outcomes.iter().enumerate() {
        if idx > 0 {
            outcomes_json.push(',');
        }
        outcomes_json.push_str("{\"teacher_id\":");
        push_json_escaped(&mut outcomes_json, &o.teacher_id);
        let _ = write!(
            &mut outcomes_json,
            ",\"score_bps\":{},\"verdict\":\"{}\",\"failure_reasons\":",
            o.score_bps,
            verdict_label(o.verdict)
        );
        push_str_array_json(&mut outcomes_json, &o.failure_reasons);
        outcomes_json.push('}');
    }
    outcomes_json.push(']');

    let mut contrasts_json = String::from("[");
    for (idx, c) in report.contrasts.iter().enumerate() {
        if idx > 0 {
            contrasts_json.push(',');
        }
        contrasts_json.push_str("{\"chosen_teacher_id\":");
        push_json_escaped(&mut contrasts_json, &c.chosen_teacher_id);
        contrasts_json.push_str(",\"rejected_teacher_id\":");
        push_json_escaped(&mut contrasts_json, &c.rejected_teacher_id);
        let _ = write!(
            &mut contrasts_json,
            ",\"score_gap_bps\":{}",
            c.score_gap_bps
        );
        contrasts_json.push_str(",\"rejection_reasons\":");
        push_str_array_json(&mut contrasts_json, &c.rejection_reasons);
        contrasts_json.push('}');
    }
    contrasts_json.push(']');

    if report.receipt.final_verdict != CouncilVerdict::Approved {
        let extra = format!(
            "\"final_verdict\":\"{final_lbl}\",\"receipt_sha256\":\"{receipt_hex}\",\"sgntcoun_bytes\":{},\"votes\":{},\"outcomes\":{outcomes_json},\"contrasts\":{contrasts_json}",
            report.sgntcoun_wire_bytes.len(),
            report.receipt.votes.len(),
        );
        return Err(PipeError::Rejected {
            code: "council_rejected",
            reason: format!("council quorum verdict was `{final_lbl}`"),
            extra_fields_json: Some(extra),
            format: fmt,
            output_path,
        });
    }

    let rendered = match fmt {
        OutputFormat::Text => format!(
            "verdict={final_lbl} votes={} contrasts={} sgntcoun_bytes={} sha256={receipt_hex}",
            report.receipt.votes.len(),
            report.contrasts.len(),
            report.sgntcoun_wire_bytes.len(),
        ),
        OutputFormat::Json | OutputFormat::Ndjson => format!(
            "{{\"ok\":true,\"final_verdict\":\"{final_lbl}\",\"receipt_sha256\":\"{receipt_hex}\",\"sgntcoun_bytes\":{},\"votes\":{},\"outcomes\":{outcomes_json},\"contrasts\":{contrasts_json}}}",
            report.sgntcoun_wire_bytes.len(),
            report.receipt.votes.len(),
        ),
        OutputFormat::Binary => unreachable!(),
    };
    write_output_line(output_path.as_deref(), &rendered)
}
