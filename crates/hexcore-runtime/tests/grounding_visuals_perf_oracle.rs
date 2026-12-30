//! Room-1 verifier oracles for live `emit_visual` previews, resumed turn cards,
//! pre-reasoning handoff/local grounding, canon filtering, and `perf · turn` JSON telemetry.

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use hexcore_app::CustodyMode;
use hexcore_kernel::aletheia::{ClaimTriple, SourceTier, SpanInclusionProof, WarrantedFact};
use hexcore_kernel::epistemic::EpistemicStatus;
use hexcore_kernel::json::Json;
use hexcore_kernel::telemetry::{HexCoreStageTimingsUs, TokenBreakdown};
use hexcore_ports::provider::{FIREWORKS_BASE_URL, ProviderPreset, ReasoningEffort, ServiceTier};
use hexcore_protocol::{EventPayload, EvidenceAdmission};
use hexcore_runtime::perf_telemetry::{
    PreGroundStats, build_turn_perf_json, emit_v1_resumed_turn_telemetry, preview_tool_output,
};
use hexcore_runtime::pre_ground::{
    build_multi_source_index, filter_handoff_for_prompt, filter_relevant_facts,
    run_local_pre_ground,
};
use hexcore_runtime::profile_gate::Gate0Decision;
use hexcore_runtime::protocol_uds::V1ChannelState;
use hexcore_runtime::{
    LaneEconomics, SessionConfig, SessionOutcome, SubstrateRouteReceipt, ToolExecTrace, TurnTrace,
    exec_emit_visual,
};

fn sample_cfg(tier: ServiceTier) -> SessionConfig {
    let mut cfg = SessionConfig::new(
        "oracle-perf",
        "You are HexCore.",
        "Explain diffusion vs AR.",
        FIREWORKS_BASE_URL,
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        4,
        1_024,
        BTreeMap::new(),
        false,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(tier, false);
    cfg.reasoning_effort = ReasoningEffort::Medium;
    cfg
}

fn sample_outcome_with_visual() -> SessionOutcome {
    let valid_args = r#"{"title":"AI Paradigm Matrix","caption":"Architecture vs learning signal","spec":{"kind":"matrix","rows":["AR","JEPA","Diffusion"],"cols":["Signal","Strength"],"cells":[{"row":0,"col":0,"text":"Next-token"},{"row":0,"col":1,"text":"Scale"},{"row":1,"col":0,"text":"Latent pred"},{"row":1,"col":1,"text":"World model"},{"row":2,"col":0,"text":"Denoise"},{"row":2,"col":1,"text":"Editing"}]}}"#;
    let (visual_json, ok, denied) = exec_emit_visual(valid_args);
    assert!(ok && !denied, "emit_visual failed: {visual_json}");
    assert!(
        visual_json.len() > 160,
        "fixture must exceed 160-char preview cap: {}",
        visual_json.len()
    );
    let long_web = format!("{{\"ok\":true,\"data\":\"{}\"}}", "x".repeat(500));
    SessionOutcome {
        status: "ok",
        custody: "remote-api",
        fidelity: "exact",
        convergence_policy: "strict",
        turns: 2,
        tool_calls: 2,
        tokens: TokenBreakdown::from_provider_usage(18_240, 14_100, 6_034, 4_783),
        verified_citations: 0,
        ungrounded_citations: 0,
        invalid_citations: 0,
        verified_symbols: 0,
        ungrounded_symbols: 0,
        model_inefficiencies: Vec::new(),
        harness_inefficiencies: Vec::new(),
        trajectory: vec![TurnTrace {
            turn_index: 1,
            tokens: TokenBreakdown::from_provider_usage(18_240, 14_100, 6_034, 4_783),
            ttft_ns: 100_000_000,
            stream_ns: 500_000_000,
            sse_frames: 12,
            capacity_retries: 0,
            cache_hit_bytes: 0,
            model_fingerprint: String::from("deepseek-v4p1-flash-1214"),
            reasoning_content: "r".repeat(1200),
            visible_output: "v".repeat(400),
            tool_calls: Vec::new(),
            tool_executions: vec![
                ToolExecTrace {
                    tool_name: String::from("web_verify_fact"),
                    arguments_json: String::from("{\"query\":\"diffusion vs AR\"}"),
                    result_json: long_web,
                    ok: true,
                    policy_denied: false,
                    duration_ns: 45_000_000,
                },
                ToolExecTrace {
                    tool_name: String::from("emit_visual"),
                    arguments_json: String::from(valid_args),
                    result_json: visual_json,
                    ok: true,
                    policy_denied: false,
                    duration_ns: 3_000_000,
                },
            ],
            model_inefficiencies: Vec::new(),
            harness_inefficiencies: Vec::new(),
        }],
        cost_nusd: 4_210_000,
        wall_ms: 19_020,
        final_visible: "v".repeat(400),
        verified_read_paths: std::collections::BTreeSet::new(),
        error: None,
    }
}

#[test]
fn emit_visual_tool_card_preserves_full_json_while_other_tools_truncate() {
    let outcome = sample_outcome_with_visual();
    let visual_res = &outcome.trajectory[0].tool_executions[1].result_json;
    let (v_prev, v_omit) = preview_tool_output("emit_visual", true, visual_res, visual_res);
    assert_eq!(v_omit, 0);
    assert_eq!(&v_prev, visual_res);

    let web_res = &outcome.trajectory[0].tool_executions[0].result_json;
    let (w_prev, w_omit) = preview_tool_output("web_verify_fact", true, web_res, web_res);
    assert_eq!(w_prev.chars().count(), 160);
    assert!(w_omit > 0);

    let wi = 42u128;
    let v1 = V1ChannelState::new(wi);
    emit_v1_resumed_turn_telemetry(
        &v1,
        wi,
        1,
        &sample_cfg(ServiceTier::Flex),
        &outcome,
        (200_000, Duration::from_millis(19_020)),
    );
    let events: Vec<EventPayload> = v1
        .inner
        .lock()
        .expect("v1 lock")
        .sessions
        .get(&wi)
        .expect("session exists")
        .events
        .iter()
        .map(|se| se.payload.clone())
        .collect();
    let mut saw_visual_full = false;
    let mut saw_web_trunc = false;
    for ev in events {
        if let EventPayload::ToolCallCard {
            tool_name,
            output_preview,
            truncated,
            ..
        } = ev
        {
            if tool_name == "emit_visual" {
                assert!(truncated.is_none(), "emit_visual must not be truncated");
                let parsed = Json::parse(&output_preview).expect("preview must parse as JSON");
                assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(true));
                saw_visual_full = true;
            } else if tool_name == "web_verify_fact" {
                assert!(truncated.is_some(), "non-visual tools must still truncate");
                assert_eq!(output_preview.chars().count(), 160);
                saw_web_trunc = true;
            }
        }
    }
    assert!(saw_visual_full && saw_web_trunc);
}

#[test]
fn resumed_post_turn_cards_emit_both_visual_and_perf_evidence() {
    let outcome = sample_outcome_with_visual();
    let cfg = sample_cfg(ServiceTier::Flex);
    let wi = 99u128;
    let v1 = V1ChannelState::new(wi);
    emit_v1_resumed_turn_telemetry(
        &v1,
        wi,
        2,
        &cfg,
        &outcome,
        (200_000, Duration::from_secs(5)),
    );
    let events: Vec<EventPayload> = v1
        .inner
        .lock()
        .expect("v1 lock")
        .sessions
        .get(&wi)
        .expect("session exists")
        .events
        .iter()
        .map(|se| se.payload.clone())
        .collect();
    let mut has_visual = false;
    let mut has_perf = false;
    for ev in events {
        if let EventPayload::EvidencePublished {
            title,
            summary,
            admission,
            ..
        } = ev
        {
            if title == "visual · matrix" {
                assert_eq!(admission, EvidenceAdmission::Checked);
                assert!(summary.contains("AI Paradigm Matrix"), "{summary}");
                has_visual = true;
            } else if title == "perf · turn" {
                assert_eq!(admission, EvidenceAdmission::Checked);
                let j = Json::parse(&summary).expect("perf · turn summary must be valid JSON");
                assert_eq!(j.field("turn_id").and_then(Json::as_u64_lenient), Some(2));
                assert_eq!(
                    j.field("provider").and_then(Json::as_str),
                    Some("fireworks")
                );
                has_perf = true;
            }
        }
    }
    assert!(has_visual, "resumed turn must emit visual · matrix");
    assert!(has_perf, "resumed turn must emit perf · turn");
}

#[test]
fn handoff_filter_drops_unrelated_session_and_prunes_stale_dead_ends() {
    let stale_handoff = "## Current Target\nDebug Google News RSS feed extraction.\n\n## Completed\n- Probed blog.google RSS endpoint.\n\n## Dead Ends Tried\n- Google News RSS returned 97393 bytes with zero span-verified claims.\n";
    let unrelated = "What does the field look like for AI? AR, JEPA, diffusion LMs, SSMs.";
    assert!(
        filter_handoff_for_prompt(stale_handoff, unrelated).is_none(),
        "unrelated Turn 1 prompt must not inherit stale RSS handoff"
    );

    let continuing = "Continue debugging the Google News RSS extraction error.";
    let kept = filter_handoff_for_prompt(stale_handoff, continuing)
        .expect("overlapping session must keep handoff");
    assert!(kept.contains("Google News RSS"));

    let mixed = "## Current Target\nFix HexCore pre-grounding relevance floor.\n\n## Dead Ends Tried\n- Google News RSS returned zero claims.\n- Old pre-grounding regex dropped valid Rust symbols.\n";
    let filtered = filter_handoff_for_prompt(mixed, "Refine HexCore pre-grounding relevance floor")
        .expect("matching target keeps handoff");
    assert!(filtered.contains("Fix HexCore pre-grounding"));
    assert!(filtered.contains("Old pre-grounding regex"));
    assert!(
        !filtered.contains("Google News RSS"),
        "unrelated dead end must be pruned: {filtered}"
    );
}

#[test]
fn local_pre_ground_skips_short_chat_and_caps_high_confidence_hits() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock ok")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("hexcore-preground-oracle-{nanos}"));
    let canon_dir = root.join(".hexcore");
    fs::create_dir_all(&canon_dir).expect("mkdir .hexcore");
    let big_obj =
        "diffusion language models decode tokens in parallel using bidirectional attention "
            .repeat(12);
    let line_hit = format!(
        "{{\"subject\":\"diffusion_lm\",\"predicate\":\"excerpt\",\"object\":\"{big_obj}\",\"source_url\":\"https://example.org/dlm\",\"tier\":\"PrimaryPaper\",\"doc_sha256\":\"abcdef0123456789\"}}\n"
    );
    let line_noise = "{\"subject\":\"robotics_yt\",\"predicate\":\"excerpt\",\"object\":\"youtube robotics demo arm grasping\",\"source_url\":\"https://youtube.com/x\",\"tier\":\"SecondaryWeb\",\"doc_sha256\":\"1111222233334444\"}\n";
    fs::write(
        canon_dir.join("realms_canon.jsonl"),
        format!("{line_hit}{line_hit}{line_noise}"),
    )
    .expect("write canon");
    let mut repos = BTreeMap::new();
    repos.insert(String::from("demo"), root.clone());

    assert!(run_local_pre_ground(&repos, "hi there").is_none());
    let (block, hits, _saved) = run_local_pre_ground(
        &repos,
        "Compare diffusion language models with bidirectional attention",
    )
    .expect("matching canon must produce pre-ground block");
    assert!(hits >= 1);
    assert!(block.contains("[PRE_GROUNDED_LOCAL_CANON]"));
    assert!(
        !block.contains("robotics_yt"),
        "single-token/off-topic noise excluded"
    );
    assert!(
        block.len() <= 1_500,
        "block exceeded 1500B: {}",
        block.len()
    );

    let _cleanup = fs::remove_dir_all(&root);
}

#[test]
fn perf_json_encodes_token_physics_custody_stage_timings_and_tool_breakdown() {
    let outcome = sample_outcome_with_visual();
    let cfg = sample_cfg(ServiceTier::Flex);
    let receipt = SubstrateRouteReceipt {
        custody_mode: CustodyMode::EgressPermitted,
        selected_endpoint_id: String::from("ep-primary"),
        selected_model: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        decision_endpoint_id: Some(String::from("ep-decision")),
        gate0_decision: Gate0Decision::FastPathDirect,
        kv_hit_pct: 77,
        cached_tokens: 14_100,
        verification_disagreement: false,
        stage_timings_us: HexCoreStageTimingsUs {
            pre_ground_us: 110,
            anchor_detect_us: 15,
            hybrid_recall_us: 240,
            rerank_lru_us: 90,
            warrant_verify_us: 25,
            deterministic_shortcircuits: 1,
            neural_tokens_saved: 132,
        },
        endpoint_economics: Vec::new(),
    };
    let pg = PreGroundStats {
        local_hits: 2,
        web_queries: 1,
        saved_bytes: 3_400,
        stale_prevented: 3,
        contested_claims: 1,
        unanchored_rejected: 2,
    };
    let json_str = build_turn_perf_json(
        1,
        &cfg,
        Some(&receipt),
        &outcome,
        (200_000, Duration::from_millis(19_020)),
        None,
        &pg,
    );
    let j = Json::parse(&json_str).expect("perf JSON must parse");
    let pg_json = j.field("pre_ground").expect("pre_ground block");
    assert_eq!(
        pg_json
            .field("stale_prevented")
            .and_then(Json::as_u64_lenient),
        Some(3)
    );
    assert_eq!(
        pg_json
            .field("contested_claims")
            .and_then(Json::as_u64_lenient),
        Some(1)
    );
    assert_eq!(
        pg_json
            .field("unanchored_rejected")
            .and_then(Json::as_u64_lenient),
        Some(2)
    );
    assert_eq!(
        j.field("custody_mode").and_then(Json::as_str),
        Some("egress-permitted")
    );
    let st = j.field("stage_timings_us").expect("stage_timings_us block");
    assert_eq!(
        st.field("total_overhead_us").and_then(Json::as_u64_lenient),
        Some(480)
    );
    assert_eq!(
        st.field("within_fast_path_budget").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        st.field("neural_tokens_saved")
            .and_then(Json::as_u64_lenient),
        Some(132)
    );
    assert_eq!(
        j.field("provider").and_then(Json::as_str),
        Some("fireworks")
    );
    assert_eq!(
        j.field("requested_tier").and_then(Json::as_str),
        Some("flex")
    );
    assert_eq!(
        j.field("effective_tier").and_then(Json::as_str),
        Some("flex")
    );
    assert_eq!(
        j.field("custody").and_then(Json::as_str),
        Some("remote-serverless")
    );
    assert_eq!(
        j.field("cost_uusd").and_then(Json::as_u64_lenient),
        Some(4_210)
    );
    let tokens = j.field("tokens").expect("tokens object");
    assert_eq!(
        tokens.field("input").and_then(Json::as_u64_lenient),
        Some(18_240)
    );
    assert_eq!(
        tokens.field("cached_read").and_then(Json::as_u64_lenient),
        Some(14_100)
    );
    assert_eq!(
        tokens.field("kv_hit_pct").and_then(Json::as_u64_lenient),
        Some(77)
    );
    assert_eq!(
        tokens.field("reasoning").and_then(Json::as_u64_lenient),
        Some(4_783)
    );
    assert_eq!(
        tokens
            .field("visible_output")
            .and_then(Json::as_u64_lenient),
        Some(1_251)
    );
    let tools = j.field("tools").expect("tools object");
    assert_eq!(tools.field("calls").and_then(Json::as_u64_lenient), Some(2));
    assert_eq!(
        tools.field("errors").and_then(Json::as_u64_lenient),
        Some(0)
    );
    let by_tool = tools
        .field("by_tool")
        .and_then(Json::as_array)
        .expect("by_tool array");
    assert_eq!(by_tool.len(), 2);
    let pre = j.field("pre_ground").expect("pre_ground object");
    assert_eq!(
        pre.field("local_hits").and_then(Json::as_u64_lenient),
        Some(2)
    );
    assert_eq!(
        pre.field("web_queries").and_then(Json::as_u64_lenient),
        Some(1)
    );
    assert_eq!(
        pre.field("saved_bytes").and_then(Json::as_u64_lenient),
        Some(3_400)
    );
}

fn sample_fact(subject: &str, object: &str, url: &str, sha_byte: u8) -> WarrantedFact {
    WarrantedFact {
        triple: ClaimTriple {
            subject: String::from(subject),
            predicate: String::from("excerpt"),
            object: String::from(object),
        },
        tier: SourceTier::SecondaryWeb,
        status: EpistemicStatus::Verified,
        valid_from: 1_700_000_000,
        valid_to: None,
        observed_at: 1_700_000_000,
        source_id: String::from(url),
        verbatim_quote: String::from(object),
        span_proof: SpanInclusionProof {
            doc_sha256: [sha_byte; 32],
            byte_offset: 0,
            byte_len: object.len() as u32,
        },
        corroborating_count: 1,
        invalidated_witnesses: Vec::new(),
    }
}

#[test]
fn relevance_filter_drops_off_topic_wiki_and_multi_source_index_compacts() {
    let tokens: Vec<String> = ["diffusion", "language", "model", "autoregressive"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut facts = vec![
        sample_fact(
            "T5 encoder-decoder",
            "T5 is a text-to-text transfer transformer introduced by Google.",
            "https://en.wikipedia.org/wiki/T5_(language_model)",
            1,
        ),
        sample_fact(
            "Diffusion language model",
            "Diffusion language models refine masked tokens iteratively vs autoregressive decoding.",
            "https://arxiv.org/abs/2501.00001",
            2,
        ),
    ];
    filter_relevant_facts(&mut facts, &tokens);
    assert_eq!(facts.len(), 1);
    assert!(facts[0].triple.subject.contains("Diffusion"));

    let mut multi = Vec::new();
    for i in 0..8 {
        let (url, sha) = if i % 2 == 0 {
            ("https://arxiv.org/abs/2501.00001-very-long-paper-url", 0xAA)
        } else {
            (
                "https://en.wikipedia.org/wiki/Very_Long_Diffusion_Page",
                0xBB,
            )
        };
        multi.push(sample_fact("Diffusion", "Parallel decode", url, sha));
    }
    let (table_json, idxs) = build_multi_source_index(&multi).expect("must index multi-source");
    assert_eq!(idxs.len(), 8);
    assert!(table_json.contains("\"sources\":["));
    let repeated_bytes: usize = multi.iter().map(|f| f.source_id.len() + 36).sum();
    let compact_bytes = table_json.len() + multi.len() * 8;
    assert!(
        compact_bytes * 100 <= repeated_bytes * 70,
        "expected >=30% reduction: compact={compact_bytes} repeated={repeated_bytes}"
    );
}

#[test]
fn perf_json_reports_endpoint_downgrade_from_resolved_tiers_without_hardcoding() {
    let outcome = sample_outcome_with_visual();
    let cfg = sample_cfg(ServiceTier::Flex);
    let receipt = SubstrateRouteReceipt {
        custody_mode: CustodyMode::EgressPermitted,
        selected_endpoint_id: String::from("ep-primary"),
        selected_model: String::from("custom-org/custom-model"),
        decision_endpoint_id: Some(String::from("ep-verify")),
        gate0_decision: Gate0Decision::FastPathDirect,
        kv_hit_pct: 50,
        cached_tokens: 1_000,
        verification_disagreement: false,
        stage_timings_us: HexCoreStageTimingsUs::default(),
        endpoint_economics: vec![
            LaneEconomics::from_usage(
                "ep-primary",
                "custom-org/custom-model",
                outcome.tokens,
                outcome.cost_nusd,
                2_000,
            ),
            LaneEconomics::from_usage(
                "ep-verify",
                "custom-org/custom-verifier",
                TokenBreakdown::from_provider_usage(100, 50, 20, 0),
                10_000,
                120,
            ),
        ],
    };
    let mut tiers = BTreeMap::new();
    tiers.insert(String::from("ep-primary"), ServiceTier::Standard);
    tiers.insert(String::from("ep-verify"), ServiceTier::Standard);
    let json_str = build_turn_perf_json(
        3,
        &cfg,
        Some(&receipt),
        &outcome,
        (200_000, Duration::from_secs(2)),
        Some(&tiers),
        &PreGroundStats::default(),
    );
    let j = Json::parse(&json_str).expect("perf JSON must parse");
    assert_eq!(
        j.field("requested_tier").and_then(Json::as_str),
        Some("flex")
    );
    assert_eq!(
        j.field("effective_tier").and_then(Json::as_str),
        Some("standard")
    );
    let lanes = j.field("lanes").and_then(Json::as_array).expect("lanes");
    assert_eq!(
        lanes[0].field("effective_tier").and_then(Json::as_str),
        Some("standard")
    );
    assert_eq!(
        lanes[1].field("effective_tier").and_then(Json::as_str),
        Some("standard")
    );
}
