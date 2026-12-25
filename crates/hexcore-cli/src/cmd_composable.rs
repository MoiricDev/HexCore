//! Machine-readable capability introspection (`hexcore capabilities [--format json|ndjson|text]`).

use std::fs;
use std::io::{self, Write as _};
use std::process::ExitCode;

use hexcore_app::{CAPABILITY_DESCRIPTORS, CapabilityDescriptor, push_json_escaped};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CapFormat {
    Json,
    Ndjson,
    Text,
}

impl CapFormat {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "json" => Ok(Self::Json),
            "ndjson" => Ok(Self::Ndjson),
            "text" => Ok(Self::Text),
            other => Err(format!(
                "unsupported `--format` `{other}` for `hexcore capabilities` (expected `json`, `ndjson`, or `text`)"
            )),
        }
    }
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

/// Executes `hexcore capabilities` and maps outcomes strictly to exit codes `0|1|2`.
pub(crate) fn run(subcommand: &str, args: &[String]) -> ExitCode {
    if subcommand == "composite" {
        return crate::cmd_composite::run(args);
    }
    if subcommand != "capabilities" {
        eprintln!("hexcore usage error: unknown command `{subcommand}` (use `hexcore --help`)");
        return ExitCode::from(2);
    }
    match run_capabilities(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("hexcore capabilities error: {msg}");
            ExitCode::from(code)
        }
    }
}

fn run_capabilities(args: &[String]) -> Result<(), (u8, String)> {
    let mut format: Option<CapFormat> = None;
    let mut output_path: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((
                        2,
                        String::from("--format requires `json`, `ndjson`, or `text`"),
                    ));
                };
                if val == "--" || val.starts_with('-') {
                    return Err((2, format!("--format requires a value before `{val}`")));
                }
                if format.is_some() {
                    return Err((2, String::from("duplicate flag `--format`")));
                }
                format = Some(CapFormat::parse(val).map_err(|e| (2, e))?);
            }
            "--output" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((2, String::from("--output requires a file path or `-`")));
                };
                if val == "--" || (val.starts_with("--") && val.len() > 2) {
                    return Err((2, format!("--output requires a path before `{val}`")));
                }
                if output_path.is_some() {
                    return Err((2, String::from("duplicate flag `--output`")));
                }
                output_path = Some(val.clone());
            }
            other => {
                return Err((
                    2,
                    format!("unknown argument `{other}` for `hexcore capabilities`"),
                ));
            }
        }
        i += 1;
    }

    let fmt = format.unwrap_or(CapFormat::Text);
    let rendered = match fmt {
        CapFormat::Json => {
            let mut out = String::from("{\"ok\":true,\"binary\":\"hexcore\",\"capabilities\":[");
            for (idx, desc) in CAPABILITY_DESCRIPTORS.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&descriptor_to_json(desc));
            }
            out.push_str("]}\n");
            out
        }
        CapFormat::Ndjson => {
            let mut out = String::new();
            for desc in CAPABILITY_DESCRIPTORS {
                out.push_str(&descriptor_to_json(desc));
                out.push('\n');
            }
            out
        }
        CapFormat::Text => {
            let mut out = String::from("ID\tLAYER\tAPI_SURFACE\tCLI_COMMAND\n");
            for desc in CAPABILITY_DESCRIPTORS {
                out.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    desc.id, desc.layer, desc.api_surface, desc.cli_command
                ));
            }
            out
        }
    };

    match output_path.as_deref() {
        None | Some("-") => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(rendered.as_bytes())
                .and_then(|()| stdout.flush())
                .map_err(|e| (1, format!("stdout write failed: {e}")))
        }
        Some(path) => {
            if let Ok(meta) = fs::symlink_metadata(path)
                && !meta.file_type().is_file()
            {
                return Err((
                    1,
                    format!("refusing to write `--output` to non-regular file `{path}`"),
                ));
            }
            fs::write(path, rendered.as_bytes())
                .map_err(|e| (1, format!("failed to write `{path}`: {e}")))
        }
    }
}
