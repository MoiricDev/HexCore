//! `Exp S3`: Disagreement-calibrated `VocThinkMonitor` (`EpistemicStepFrame` +
//! `voc_force_close_think`) vs fixed `128`-token cap over `AcumenClient` UDS while streaming
//! sovereign `acumen.*`/`hexcore.*` telemetry frames live via `DirectSpindleSink`.
//!
//! Time complexity: `O(N_cases * T_gen)` with `O(1)` per-step VoC monitor + `O(1)` caller Spindle enqueue.
//! Space complexity: `O(N_cases + B_resp + C_spindle)`.

use std::fs;

use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::voc::{EpistemicStepFrame, VocAction, VocHaltConfig, VocThinkMonitor};
use hexcore_ports::model::StratifiedPrompt;
use hexcore_ports::telemetry::TelemetryPort;
use telemetry_fabrico11y::DirectSpindleSink;

use super::{
    Wave8EvalConfig, collect_output_text, is_think_closed, load_e20v1_cases, make_uds_client,
};

const ZONE1_S3: &[u8] =
    b"You are a concise sovereign Linux assistant. Think briefly inside <think>...</think> and then emit the final answer.";

/// Executes `Exp S3`, streams sovereign `Data::JsonLog` telemetry to `--spindle-socket` when set,
/// and writes `<out_dir>/exp-s3-receipt.json`.
pub fn run_exp_s3(cfg: &Wave8EvalConfig) -> Result<String, String> {
    let cases = load_e20v1_cases(cfg.e20v1_path.as_deref(), cfg.max_cases)?;
    let mut voc_client = make_uds_client(cfg, true)?;
    let mut cap_client = make_uds_client(cfg, false)?;
    let spindle = match &cfg.spindle_socket {
        Some(path) => Some(DirectSpindleSink::connect(path, "hexcore-wave8-s3")?),
        None => None,
    };

    let mut voc_think_closed = 0usize;
    let mut cap_think_closed = 0usize;
    let mut voc_halts = 0usize;
    let mut cycle_halts = 0usize;
    let mut converged_halts = 0usize;
    let mut voc_steps_total = 0usize;
    let mut cap_steps_total = 0usize;
    let mut spindle_emitted = 0u64;

    for (idx, case) in cases.iter().enumerate() {
        let corr_id = format!("wave8-s3-{}", case.id);
        let run_id = format!("exp-s3-case-{idx:03}");

        // Arm A: Fixed 128-token cap without VoC halting.
        let cap_prompt = StratifiedPrompt::flat(
            ZONE1_S3.to_vec(),
            b"session:wave8-exp-s3-cap128".to_vec(),
            31,
            case.prompt.as_bytes().to_vec(),
            128,
            (idx * 2 + 1) as u64,
        );
        let (cap_deltas, _) = cap_client
            .stream_turn_with_voc(&cap_prompt, |_| true)
            .map_err(|e| format!("s3 cap128 {}: {e:?}", case.id))?;
        let cap_frames = cap_client.last_step_frames();
        cap_steps_total += cap_frames.len();
        let (cap_vis, cap_reas) = collect_output_text(&cap_deltas);
        if is_think_closed(&cap_vis, &cap_reas) {
            cap_think_closed += 1;
        }

        // Arm B: Live VocThinkMonitor + voc_force_close_think over Acumen UDS.
        let voc_prompt = StratifiedPrompt::flat(
            ZONE1_S3.to_vec(),
            b"session:wave8-exp-s3-voc".to_vec(),
            32,
            case.prompt.as_bytes().to_vec(),
            512,
            (idx * 2 + 2) as u64,
        );
        let mut monitor = VocThinkMonitor::new(VocHaltConfig::default());
        let mut last_action = VocAction::ContinueThink;
        let (voc_deltas, halted_early) = voc_client
            .stream_turn_with_voc(&voc_prompt, |frame| {
                let decision = monitor.step(frame);
                last_action = decision.action;
                decision.action == VocAction::ContinueThink
            })
            .map_err(|e| format!("s3 voc {}: {e:?}", case.id))?;
        let voc_frames = voc_client.last_step_frames();
        voc_steps_total += voc_frames.len();
        if halted_early {
            voc_halts += 1;
            match last_action {
                VocAction::HaltRepetitiveCycle => cycle_halts += 1,
                VocAction::HaltConverged => converged_halts += 1,
                _ => {}
            }
        }
        let (voc_vis, voc_reas) = collect_output_text(&voc_deltas);
        if is_think_closed(&voc_vis, &voc_reas) || halted_early {
            voc_think_closed += 1;
        }

        if let Some(sink) = &spindle {
            let warrant_status = if case.is_abstention {
                "indeterminate_premise"
            } else {
                "warranted"
            };
            let voc_label = voc_action_label(last_action);
            if let Some(last_frame) = voc_frames.last() {
                let r = emit_sovereign_frame(
                    sink,
                    &corr_id,
                    &run_id,
                    last_frame,
                    warrant_status,
                    voc_label,
                );
                if r.accepted {
                    spindle_emitted += 1;
                }
            } else {
                let r = sink.record_sovereign_json_log(
                    &[
                        ("level", "info"),
                        ("message", "hexcore.wave8.exp_s3"),
                        ("correlation_id", &corr_id),
                        ("run_id", &run_id),
                        ("hexcore.warrant_status", warrant_status),
                        ("hexcore.voc_action", voc_label),
                    ],
                    &[
                        ("acumen.t0_hits", 0),
                        ("acumen.t1_hits", 0),
                        ("acumen.t2_hits", 0),
                    ],
                );
                if r.accepted {
                    spindle_emitted += 1;
                }
            }
        }
    }

    let spindle_flushed = match &spindle {
        Some(sink) => sink.flush().map_err(|e| format!("spindle flush: {e}"))?,
        None => 0,
    };

    let total_cases = cases.len();
    let mut json = String::with_capacity(512);
    json.push_str(r#"{"experiment":"exp_s3","model_id":"#);
    push_json_escaped(&mut json, &cfg.model_id);
    json.push_str(&format!(
        r#","total_cases":{total_cases},"cap128_think_closed":{cap_think_closed},"voc_think_closed":{voc_think_closed},"voc_halts":{voc_halts},"cycle_halts":{cycle_halts},"converged_halts":{converged_halts},"cap128_total_frames":{cap_steps_total},"voc_total_frames":{voc_steps_total},"spindle_emitted":{spindle_emitted},"spindle_flushed":{spindle_flushed}}}"#
    ));

    let receipt_path = cfg.out_dir.join("exp-s3-receipt.json");
    fs::write(&receipt_path, format!("{json}\n"))
        .map_err(|e| format!("write `{}`: {e}", receipt_path.display()))?;
    Ok(json)
}

fn emit_sovereign_frame(
    sink: &DirectSpindleSink,
    corr_id: &str,
    run_id: &str,
    frame: &EpistemicStepFrame,
    warrant_status: &str,
    voc_action: &str,
) -> hexcore_ports::telemetry::CustodyReceipt {
    let d8_hex = format!("{:016x}", frame.d8_step_hash);
    sink.record_sovereign_json_log(
        &[
            ("level", "info"),
            ("message", "hexcore.wave8.exp_s3"),
            ("correlation_id", corr_id),
            ("run_id", run_id),
            ("acumen.d8_hash", &d8_hex),
            ("hexcore.warrant_status", warrant_status),
            ("hexcore.voc_action", voc_action),
        ],
        &[
            ("acumen.t0_hits", u64::from(frame.tier_hits[0])),
            ("acumen.t1_hits", u64::from(frame.tier_hits[1])),
            ("acumen.t2_hits", u64::from(frame.tier_hits[2])),
            (
                "acumen.top32_entropy_unats",
                u64::from(frame.top32_entropy_micronats),
            ),
            (
                "acumen.router_dispersion_ppm",
                u64::from(frame.moe_router_dispersion_ppm),
            ),
            (
                "acumen.vsa_cycle_q16",
                u64::from(frame.think_cycle_hamming_q16),
            ),
        ],
    )
}

const fn voc_action_label(action: VocAction) -> &'static str {
    match action {
        VocAction::ContinueThink => "continue_think",
        VocAction::HaltConverged => "halt_converged",
        VocAction::HaltRepetitiveCycle => "halt_repetitive_cycle",
        VocAction::HaltBudgetExhausted => "halt_budget_exhausted",
    }
}
