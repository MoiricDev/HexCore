#![forbid(unsafe_code)]

//! Authoritative slash-command parser mapping TUI/Web composer input to
//! [`hexcore_ports::surface::ControlCommand`].

use hexcore_ports::provider::ReasoningEffort;
use hexcore_ports::surface::ControlCommand;

use crate::daily_driver::EditPosture;

/// Parses authoritative runtime control slash commands (`/session`, `/compact`, `/model`,
/// `/posture`, `/phase`, `/pin`, `/reasoning`, `/undo`) into [`ControlCommand`].
pub(crate) fn parse_control_slash_command(
    raw: &str,
    next_session_idx: usize,
) -> Result<Option<ControlCommand>, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    match cmd {
        "/session" => {
            let sub_cmd = parts.next().unwrap_or("list");
            let name_opt = parts.next();
            match sub_cmd {
                "new" => Ok(Some(ControlCommand::SessionNew {
                    name: name_opt
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("session-{next_session_idx}")),
                })),
                "switch" | "resume" => {
                    let Some(name) = name_opt else {
                        return Err(String::from("Usage: /session switch <name>"));
                    };
                    Ok(Some(ControlCommand::SessionSwitch {
                        name: name.to_owned(),
                    }))
                }
                "fork" => Ok(Some(ControlCommand::SessionFork {
                    name: name_opt
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("fork-{next_session_idx}")),
                    from_event: None,
                })),
                _ => Ok(None),
            }
        }
        "/compact" => {
            let target_pct = parts
                .next()
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(45)
                .clamp(10, 90);
            Ok(Some(ControlCommand::CompactZone2 { target_pct }))
        }
        "/model" => {
            let Some(model_id) = parts.next() else {
                return Err(String::from("Usage: /model <model_id>"));
            };
            Ok(Some(ControlCommand::SwitchModel {
                model_id: model_id.to_owned(),
            }))
        }
        "/posture" => {
            let Some(arg) = parts.next() else {
                return Ok(None);
            };
            let Some(posture) = EditPosture::parse(arg) else {
                return Err(format!(
                    "Unknown posture `{arg}` (expected: read-only, ask-edits, auto-workspace, no-bars)"
                ));
            };
            let confirmed_nobars = parts.next().is_some_and(|flag| {
                matches!(
                    flag.to_ascii_lowercase().as_str(),
                    "--confirm" | "confirm" | "yes"
                )
            });
            Ok(Some(ControlCommand::SetPosture {
                posture: posture.as_str().to_owned(),
                confirmed_nobars,
            }))
        }
        "/phase" => {
            let Some(arg) = parts.next() else {
                return Ok(None);
            };
            let norm = match arg.trim().to_ascii_lowercase().as_str() {
                "open" => "open",
                "spec-lock" | "speclock" | "spec" => "spec-lock",
                "synthesize" | "impl" | "implementation" => "synthesize",
                _ => {
                    return Err(format!(
                        "Unknown phase `{arg}` (expected: open, spec-lock, synthesize)"
                    ));
                }
            };
            Ok(Some(ControlCommand::SetPhase {
                phase: String::from(norm),
            }))
        }
        "/pin" => {
            let first = parts.next().unwrap_or("");
            if first.is_empty() {
                return Err(String::from("Usage: /pin <fact|file> <value>"));
            }
            let (kind, rest) = if matches!(first, "fact" | "file") {
                let val: Vec<&str> = parts.collect();
                if val.is_empty() {
                    return Err(format!("Usage: /pin {first} <value>"));
                }
                (first.to_owned(), val.join(" "))
            } else {
                let mut all = vec![first];
                all.extend(parts);
                (String::from("fact"), all.join(" "))
            };
            Ok(Some(ControlCommand::PinFact { kind, value: rest }))
        }
        "/reasoning" | "/effort" => {
            let Some(arg) = parts.next() else {
                return Ok(None);
            };
            let parsed = ReasoningEffort::parse(arg)?;
            Ok(Some(ControlCommand::SetReasoning {
                effort: parsed.as_config_string(),
            }))
        }
        "/undo" => Ok(Some(ControlCommand::UndoTurn)),
        _ => Ok(None),
    }
}
