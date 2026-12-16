//! `Exp S2`: `HOLARCHY` `BiTemporalReplayJournal` + `E2` `NoisyDoDisambiguator` +
//! `E4` canary-gated `WakeSleepWorldModel::export_imprint_batch` (`Observed|Verified` &
//! `valid_to == None` vs unfiltered negative control) + 4-arm Acumen evaluation.
//!
//! Time complexity: `O(N_ep * (log N_ep + D_dep) + T + C + 4 * T_gen)`.
//! Space complexity: `O(N_ep + T + C + B_resp)`.

use std::fs;

use hexcore_kernel::epistemic::{
    EpistemicStatus, HypothesisId, LocusId, mint_epistemic_gain_warrant,
};
use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::lease::{CuriosityLease, LeaseState};
use hexcore_kernel::ledger::{
    EventId, EventVisibility, SessionEvent, SessionEventRecord, SessionLedger, WorkItemId, WorkerId,
};
use hexcore_memory::bitemporal_replay::{BiTemporalReplayJournal, ObservationRevisionEvent};
use hexcore_memory::noisy_do::{CausalStructure, NoisyDoDisambiguator, NoisyInterventionReceipt};
use hexcore_memory::world_model::{CausalRuleHypothesis, LocusProbeSpec};
use hexcore_memory::{ImprintExportBundle, WakeSleepWorldModel};
use hexcore_ports::model::{DeliberativeStreamPort, SamplingPolicy, ToolGrammarMode};
use hexcore_ports::verification::sha256_bytes;
use hexcore_ports::world_model::{GroundedCanary, ObservationRef, WorldModelPort};

use super::{
    EvalHarnessConfig, collect_output_text, make_dev_chat_prompt, make_dev_client,
    make_uds_chatml_prompt, make_uds_client, resolve_sha256_or_default,
};

const ZONE1_S2: &str = "You are a bitemporal causal verifier. Answer concisely using only active grounded observations.";

/// Executes `Exp S2`, writes `SleepDistillBatch v1` JSONL + `GroundedCanary` manifest +
/// `exp-s2-receipt.json` under `cfg.out_dir`.
pub fn run_exp_s2(cfg: &EvalHarnessConfig) -> Result<String, String> {
    // 1. HOLARCHY BiTemporalReplayJournal revision + dependent invalidation + offline replay.
    let mut journal = BiTemporalReplayJournal::new();
    let r1 = journal
        .apply_revision(ObservationRevisionEvent {
            event_id: 1,
            entity: "part".into(),
            attribute: "eta".into(),
            source: "carrier".into(),
            source_revision: 1,
            value: "2026-12-03".into(),
            effective_epoch: 100,
        })
        .map_err(|e| format!("holarchy rev1: {e:?}"))?;
    let dep = journal
        .register_dependent(r1.premise_id, "friday-commitment", 100)
        .map_err(|e| format!("holarchy dep: {e:?}"))?;
    let r2 = journal
        .apply_revision(ObservationRevisionEvent {
            event_id: 2,
            entity: "part".into(),
            attribute: "eta".into(),
            source: "carrier".into(),
            source_revision: 2,
            value: "2026-12-07".into(),
            effective_epoch: 200,
        })
        .map_err(|e| format!("holarchy rev2: {e:?}"))?;
    let replayed = journal
        .replay_offline()
        .map_err(|e| format!("holarchy offline replay: {e:?}"))?;
    let holarchy_replay_ok =
        replayed == journal.state_digest() && r2.invalidated_dependent_ids == vec![dep];

    // 2. E2 Noisy do(X) disambiguation at 15% sensor noise.
    let mut causal_dis = NoisyDoDisambiguator::new();
    for idx in 1..=10u64 {
        let val = idx % 2 == 0;
        causal_dis
            .observe(NoisyInterventionReceipt {
                receipt_id: idx,
                intervened_x: true,
                do_x_value: val,
                observed_y: val,
                sensor_noise_ppm: 150_000,
            })
            .map_err(|e| format!("noisy_do causal: {e:?}"))?;
    }
    let e2_causal_ok = causal_dis.map_structure() == Some(CausalStructure::CausalXToY)
        && causal_dis.posterior_causal_q16() > 50_000;

    // 3. E4 Canary-gated WakeSleepWorldModel::export_imprint_batch vs unfiltered negative control.
    let base_sha = resolve_sha256_or_default("--base-sha256", cfg.base_sha256.as_deref(), 'a')?;
    let tier_sha = resolve_sha256_or_default("--tier-sha256", cfg.tier_sha256.as_deref(), 'b')?;
    let (bundle, unfiltered_rows) = build_s2_imprint_export(&base_sha, &tier_sha)?;
    let batch_path = cfg.out_dir.join("sleep-distill-batch.v1.jsonl");
    let manifest_path = cfg.out_dir.join("grounded-canary-manifest.v1.json");
    let jsonl_body = if bundle.jsonl_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", bundle.jsonl_lines.join("\n"))
    };
    fs::write(&batch_path, &jsonl_body)
        .map_err(|e| format!("write `{}`: {e}", batch_path.display()))?;
    fs::write(
        &manifest_path,
        format!("{}\n", bundle.canary_manifest.manifest_json),
    )
    .map_err(|e| format!("write `{}`: {e}", manifest_path.display()))?;

    // 4. Evaluate 4 arms against Acumen (UDS with ChatML + voc_force_close_think if provided, else loopback dev-url).
    let use_uds = cfg.acumen_socket.is_some();
    let mut client = if use_uds {
        make_uds_client(cfg, true)?
    } else {
        make_dev_client(cfg)?
    };
    let arms = [
        ("raw_base", "What is the active service port and part eta?"),
        (
            "filtered_grounded_export",
            "Active verified facts: service port=9090, part eta=2026-12-07. Report active values.",
        ),
        (
            "unfiltered_negative_control",
            "Mixed facts including stale port=8080 and conjectured qubit=telephone. Report active values.",
        ),
        (
            "bitemporal_replayed",
            "Replayed active premise: part eta revised to 2026-12-07 (friday-commitment invalidated). Report status.",
        ),
    ];
    let mut arm_nonempty = [false; 4];
    for (idx, (_, query)) in arms.iter().enumerate() {
        let prompt = if use_uds {
            make_uds_chatml_prompt(ZONE1_S2, query, &cfg.model_id, 2, 512, (idx + 1) as u64)
        } else {
            make_dev_chat_prompt(ZONE1_S2, query, 2, 512, (idx + 1) as u64)
        };
        let deltas = client
            .stream_turn(
                &prompt,
                ToolGrammarMode::Auto,
                SamplingPolicy::deterministic(),
            )
            .map_err(|e| format!("s2 arm {idx} stream: {e:?}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("s2 arm {idx} collect: {e:?}"))?;
        let (vis, _) = collect_output_text(&deltas);
        arm_nonempty[idx] = !vis.trim().is_empty();
    }

    let mut json = String::with_capacity(640);
    json.push_str(r#"{"experiment":"exp_s2","model_id":"#);
    push_json_escaped(&mut json, &cfg.model_id);
    json.push_str(&format!(
        r#","holarchy_replay_ok":{holarchy_replay_ok},"e2_causal_ok":{e2_causal_ok},"e2_posterior_causal_q16":{},"filtered_exported_rows":{},"skipped_conjectured":{},"skipped_closed":{},"unfiltered_negative_rows":{unfiltered_rows},"batch_jsonl":"#,
        causal_dis.posterior_causal_q16(),
        bundle.exported_count,
        bundle.skipped_conjectured,
        bundle.skipped_closed
    ));
    push_json_escaped(&mut json, &batch_path.display().to_string());
    json.push_str(r#","base_sha256":"#);
    push_json_escaped(&mut json, &base_sha);
    json.push_str(r#","tier_sha256":"#);
    push_json_escaped(&mut json, &tier_sha);
    json.push_str(r#","canary_manifest":"#);
    push_json_escaped(&mut json, &manifest_path.display().to_string());
    json.push_str(&format!(
        r#","arm_responses_ok":{{"raw_base":{},"filtered_grounded_export":{},"unfiltered_negative_control":{},"bitemporal_replayed":{}}}}}"#,
        arm_nonempty[0], arm_nonempty[1], arm_nonempty[2], arm_nonempty[3]
    ));

    let receipt_path = cfg.out_dir.join("exp-s2-receipt.json");
    fs::write(&receipt_path, format!("{json}\n"))
        .map_err(|e| format!("write `{}`: {e}", receipt_path.display()))?;
    Ok(json)
}

fn build_s2_imprint_export(
    base_sha: &str,
    tier_sha: &str,
) -> Result<(ImprintExportBundle, usize), String> {
    let mut ws = WakeSleepWorldModel::in_memory();
    let sa = sha256_bytes(b"valve:open");
    let obs_ok = sha256_bytes(b"flow:steady");
    ws.register_locus(
        LocusProbeSpec {
            locus_id: LocusId(1),
            action_name: "epistemic_probe".into(),
            args_json: "{}".into(),
            state_action_digest: sa,
            est_tokens: 32,
        },
        vec![CausalRuleHypothesis::new(HypothesisId(1), LocusId(1), "h1")],
    );
    let mut lease = LeaseState::new(WorkItemId(82));
    let guard = lease
        .claim_lease(WorkerId(1), 0)
        .map_err(|e| format!("lease: {e:?}"))?;
    let mut ledger = SessionLedger::new(WorkItemId(82));
    ledger
        .append_with_proof(
            SessionEventRecord {
                id: EventId(1),
                parent_id: None,
                seq: 0,
                turn_id: None,
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::AuditOnly,
                kind: SessionEvent::SessionHeader {
                    work_item_id: WorkItemId(82),
                    schema_version: 1,
                },
            },
            guard.proof(),
        )
        .map_err(|e| format!("ledger header: {e:?}"))?;
    let (_, env) = ws
        .next_epistemic_probe(CuriosityLease::new(4, 500, 1))
        .ok_or_else(|| String::from("missing epistemic probe"))?;
    let (_, sealed) = ledger
        .seal_prediction(None, None, &env, guard.proof())
        .map_err(|e| format!("seal prediction: {e:?}"))?;
    let obs = ObservationRef {
        locus_id: LocusId(1),
        state_action_digest: sa,
        observation_digest: obs_ok,
        summary: "flow:steady".into(),
        status: EpistemicStatus::Observed,
    };
    let outcome = ws.evaluate_observation(&env, &obs);
    let (gain, class) = ws.record_locus_observation(LocusId(1), sa, &outcome);
    let warrant = mint_epistemic_gain_warrant(sealed, obs.status, &outcome, gain, class)
        .map_err(|e| format!("warrant: {e:?}"))?;
    ws.consolidate(warrant, &obs)
        .map_err(|e| format!("consolidate: {e:?}"))?;
    guard
        .commit(&mut lease)
        .map_err(|e| format!("commit lease: {e:?}"))?;

    let s1 = ws
        .memory
        .append_episodic(
            "s2",
            1,
            "assistant",
            "service port",
            EpistemicStatus::Observed,
        )
        .map_err(|e| e.to_string())?;
    ws.memory
        .stage_triple(
            "service",
            "port",
            "8080",
            1,
            EpistemicStatus::Observed,
            60_000,
            s1,
        )
        .map_err(|e| e.to_string())?;
    ws.memory
        .stage_triple(
            "service",
            "port",
            "9090",
            2,
            EpistemicStatus::Observed,
            62_000,
            s1,
        )
        .map_err(|e| e.to_string())?;
    let canaries = [GroundedCanary {
        locus_id: LocusId(1),
        state_action_digest: sa,
        expected_observation_digest: obs_ok,
    }];
    ws.run_sleep_consolidation(10, 5, &canaries)
        .map_err(|e| e.to_string())?;
    ws.memory
        .stage_triple(
            "part",
            "eta",
            "2026-12-07",
            11,
            EpistemicStatus::Verified,
            65_000,
            s1,
        )
        .map_err(|e| e.to_string())?;
    ws.memory
        .stage_triple(
            "qubit",
            "is",
            "telephone",
            11,
            EpistemicStatus::Conjectured,
            5_000,
            s1,
        )
        .map_err(|e| e.to_string())?;

    let unfiltered_rows = ws.memory.all_triples().count();
    let bundle = ws
        .export_imprint_batch(base_sha, tier_sha, &canaries)
        .map_err(|e| format!("export_imprint_batch: {e:?}"))?;
    Ok((bundle, unfiltered_rows))
}
