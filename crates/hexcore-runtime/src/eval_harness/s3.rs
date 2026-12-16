//! `Exp S3`: Disagreement-calibrated `VocThinkMonitor` (`EpistemicStepFrame` +
//! `voc_force_close_think`) vs fixed `128`-token cap over `AcumenClient` UDS while streaming
//! sovereign `acumen.*`/`hexcore.*` telemetry frames live via `DirectSpindleSink`.
//!
//! Time complexity: `O(N_cases * T_gen)` with `O(1)` per-step VoC monitor + `O(1)` caller Spindle enqueue.
//! Space complexity: `O(N_cases + B_resp + C_spindle)`.

use std::fs;
use std::time::Instant;

use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::voc::{
    EpistemicStepFrame, EpistemicThermodynamicBudgeter, StepEnergySample,
    ThermodynamicBudgetConfig, VocAction, VocHaltConfig, VocThinkMonitor,
};
use hexcore_ports::telemetry::TelemetryPort;
use telemetry_fabrico11y::DirectSpindleSink;

use super::{
    EvalHarnessConfig, collect_output_text, is_think_closed, load_e20v1_cases,
    make_uds_chatml_prompt, make_uds_client,
};

const ZONE1_S3: &str = "You are a concise sovereign Linux assistant. Think briefly inside <think>...</think> and then emit the final answer.";

/// Executes `Exp S3`, streams sovereign `Data::JsonLog` telemetry to `--spindle-socket` when set,
/// and writes `<out_dir>/exp-s3-receipt.json`.
pub fn run_exp_s3(cfg: &EvalHarnessConfig) -> Result<String, String> {
    let cases = load_e20v1_cases(cfg.e20v1_path.as_deref(), cfg.max_cases)?;
    let mut voc_client = make_uds_client(cfg, true)?;
    let mut cap_client = make_uds_client(cfg, false)?;
    let spindle = match &cfg.spindle_socket {
        Some(path) => Some(DirectSpindleSink::connect(path, "hexcore-wave8-s3")?),
        None => None,
    };

    let mut voc_think_closed = 0usize;
    let mut cap_think_closed = 0usize;
    let mut voc_nonempty_visible = 0usize;
    let mut cap_nonempty_visible = 0usize;
    let mut voc_monitor_triggers = 0usize;
    let mut cycle_halts = 0usize;
    let mut converged_halts = 0usize;
    let mut voc_steps_total = 0usize;
    let mut cap_steps_total = 0usize;
    let mut spindle_emitted = 0u64;
    let mut thermo_budgeter =
        EpistemicThermodynamicBudgeter::new(ThermodynamicBudgetConfig::default());

    for (idx, case) in cases.iter().enumerate() {
        let corr_id = format!("wave8-s3-{}", case.id);
        let run_id = format!("exp-s3-case-{idx:03}");

        let sys = case.system.as_deref().unwrap_or(ZONE1_S3);

        // Arm A: Fixed 128-token cap without VoC force-close (ChatML-framed for serve-uds).
        let cap_prompt = make_uds_chatml_prompt(
            sys,
            &case.prompt,
            &cfg.model_id,
            31,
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
        if !cap_vis.trim().is_empty() {
            cap_nonempty_visible += 1;
        }

        // Arm B: Live VocThinkMonitor telemetry + Acumen `voc_force_close_think: true` so Acumen
        // injects `</think>\n\n` and finishes the visible answer without prematurely closing UDS.
        let voc_prompt = make_uds_chatml_prompt(
            sys,
            &case.prompt,
            &cfg.model_id,
            32,
            512,
            (idx * 2 + 2) as u64,
        );
        let mut monitor = VocThinkMonitor::new(VocHaltConfig::default());
        let mut trigger_action = VocAction::ContinueThink;
        let mut voc_triggered = false;
        let turn_start = Instant::now();
        let mut step_decisions = Vec::new();
        let (voc_deltas, _) = voc_client
            .stream_turn_with_voc(&voc_prompt, |frame| {
                let decision = monitor.step(frame);
                step_decisions.push(decision);
                if !voc_triggered && decision.action != VocAction::ContinueThink {
                    voc_triggered = true;
                    trigger_action = decision.action;
                }
                true
            })
            .map_err(|e| format!("s3 voc {}: {e:?}", case.id))?;
        let turn_elapsed_us = (turn_start.elapsed().as_micros() as u64).max(1);
        let turn_elapsed_ms = (turn_elapsed_us / 1_000).max(1);
        let voc_frames = voc_client.last_step_frames();
        let turn_tokens_total = voc_frames.len() as u64;
        let per_step_us = turn_elapsed_us / turn_tokens_total.max(1);
        // Nominal sovereign laptop TDP reference (35W GPU + 15W CPU) when live SMU sensor is absent.
        let step_energy_uj = StepEnergySample {
            gpu_power_mw: 35_000,
            cpu_power_mw: 15_000,
            step_duration_us: per_step_us.max(1),
        }
        .energy_uj();
        for dec in &step_decisions {
            let _ = thermo_budgeter.observe_step(*dec, step_energy_uj);
        }
        voc_steps_total += voc_frames.len();
        if voc_triggered {
            voc_monitor_triggers += 1;
            match trigger_action {
                VocAction::HaltRepetitiveCycle => cycle_halts += 1,
                VocAction::HaltConverged => converged_halts += 1,
                _ => {}
            }
        }
        let (voc_vis, voc_reas) = collect_output_text(&voc_deltas);
        let turn_think_closed = is_think_closed(&voc_vis, &voc_reas);
        let turn_visible_ok = !voc_vis.trim().is_empty();
        if turn_think_closed {
            voc_think_closed += 1;
        }
        if turn_visible_ok {
            voc_nonempty_visible += 1;
        }
        thermo_budgeter.record_answer_verdict(turn_think_closed && turn_visible_ok);
        let j_per_tok_uj = thermo_budgeter.joules_per_token_uj().unwrap_or(0);
        let j_per_warrant_uj = thermo_budgeter
            .joules_per_warranted_answer_uj()
            .unwrap_or(0);
        let j_per_tok = (j_per_tok_uj as f64) / 1_000_000.0;
        let j_per_warrant = (j_per_warrant_uj as f64) / 1_000_000.0;

        if let Some(sink) = &spindle {
            let warrant_status = if case.is_abstention {
                "indeterminate_premise"
            } else {
                "warranted"
            };
            let voc_label = voc_action_label(trigger_action);
            if let Some(last_frame) = voc_frames.last() {
                let r = emit_sovereign_frame(
                    sink,
                    &corr_id,
                    &run_id,
                    last_frame,
                    warrant_status,
                    voc_label,
                    turn_tokens_total,
                    turn_elapsed_ms,
                    j_per_tok_uj,
                    j_per_warrant_uj,
                );
                if r.accepted {
                    spindle_emitted += 1;
                }
            } else {
                let r = sink.record_sovereign_json_log_with_f64(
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
                        ("tokens.total", turn_tokens_total),
                        ("execution.duration_ms", turn_elapsed_ms),
                        ("energy.joules_per_token_uj", j_per_tok_uj),
                        ("energy.joules_per_warrant_uj", j_per_warrant_uj),
                    ],
                    &[
                        ("energy.joules_per_token", j_per_tok),
                        ("energy.joules_per_warrant", j_per_warrant),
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
    let total_energy_uj = thermo_budgeter.total_energy_uj();
    let joules_per_token_uj = thermo_budgeter.joules_per_token_uj().unwrap_or(0);
    let joules_per_warrant_uj = thermo_budgeter
        .joules_per_warranted_answer_uj()
        .unwrap_or(0);
    let joules_per_token = (joules_per_token_uj as f64) / 1_000_000.0;
    let joules_per_warrant = (joules_per_warrant_uj as f64) / 1_000_000.0;
    let mut json = String::with_capacity(896);
    json.push_str(r#"{"experiment":"exp_s3","model_id":"#);
    push_json_escaped(&mut json, &cfg.model_id);
    json.push_str(&format!(
        r#","total_cases":{total_cases},"cap128_think_closed":{cap_think_closed},"cap128_nonempty_visible":{cap_nonempty_visible},"voc_think_closed":{voc_think_closed},"voc_nonempty_visible":{voc_nonempty_visible},"voc_monitor_triggers":{voc_monitor_triggers},"cycle_halts":{cycle_halts},"converged_halts":{converged_halts},"cap128_total_frames":{cap_steps_total},"voc_total_frames":{voc_steps_total},"energy_total_uj":{total_energy_uj},"energy_joules_per_token":{joules_per_token:.6},"energy_joules_per_warrant":{joules_per_warrant:.6},"energy_joules_per_token_uj":{joules_per_token_uj},"energy_joules_per_warrant_uj":{joules_per_warrant_uj},"spindle_emitted":{spindle_emitted},"spindle_flushed":{spindle_flushed}}}"#
    ));

    let receipt_path = cfg.out_dir.join("exp-s3-receipt.json");
    fs::write(&receipt_path, format!("{json}\n"))
        .map_err(|e| format!("write `{}`: {e}", receipt_path.display()))?;
    Ok(json)
}

#[allow(clippy::too_many_arguments)]
fn emit_sovereign_frame(
    sink: &DirectSpindleSink,
    corr_id: &str,
    run_id: &str,
    frame: &EpistemicStepFrame,
    warrant_status: &str,
    voc_action: &str,
    tokens_total: u64,
    duration_ms: u64,
    joules_per_token_uj: u64,
    joules_per_warrant_uj: u64,
) -> hexcore_ports::telemetry::CustodyReceipt {
    let d8_hex = format!("{:016x}", frame.d8_step_hash);
    let joules_per_token = (joules_per_token_uj as f64) / 1_000_000.0;
    let joules_per_warrant = (joules_per_warrant_uj as f64) / 1_000_000.0;
    sink.record_sovereign_json_log_with_f64(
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
            ("tokens.total", tokens_total),
            ("execution.duration_ms", duration_ms),
            ("energy.joules_per_token_uj", joules_per_token_uj),
            ("energy.joules_per_warrant_uj", joules_per_warrant_uj),
        ],
        &[
            ("energy.joules_per_token", joules_per_token),
            ("energy.joules_per_warrant", joules_per_warrant),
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
