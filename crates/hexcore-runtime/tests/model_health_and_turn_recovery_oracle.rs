#![forbid(unsafe_code)]

//! Verifier oracles for HexCore turn-fault recovery, startup WAL unwedging,
//! provider-scoped live health-polled model catalog, and session/model switch sync.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hexcore_kernel::lease::{ParkReason, ParkedToolSpec, ParkedTurnCheckpoint};
use hexcore_kernel::ledger::{
    EventId, EventVisibility, RequestId, SessionEvent, SessionEventRecord, StepId, ToolCallId,
    TurnId, TurnStatus, WorkItemId,
};
use hexcore_kernel::step::StepPhase;
use hexcore_memory::ledger_wal::WalLedgerStore;
use hexcore_ports::ledger_store::LedgerStorePort;
use hexcore_ports::model::StopReason as ModelStopReason;
use hexcore_ports::provider::{
    ACUMEN_DEFAULT_MODEL, FIREWORKS_BASE_URL, FIREWORKS_DEFAULT_MODEL, ProviderPreset, ServiceTier,
};
use hexcore_ports::surface::{ControlCommand as PortControlCommand, SurfaceEvent};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_protocol::{
    ApprovalScope, ControlCommand as V1ControlCommand, EventPayload, ResponseResult,
    SequencedEvent, Submission as V1Submission, SubmissionKind, TurnDoneStatus,
    TurnLifecycleStatus, TurnStopReason,
};
use hexcore_runtime::config::{ProfileConfig, UserConfig};
use hexcore_runtime::{
    FIREWORKS_GLM_FLASH_MODEL, InteractiveSurfaceDriver, ModelRouter, SessionConfig,
    SessionSupervisor, SurfaceChannel, configured_model_ids,
};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript, FaultSchedule};

static ORACLE_SEQ: AtomicU64 = AtomicU64::new(1);

fn isolated_temp_dir(tag: &str) -> PathBuf {
    let base = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            Path::new("/data/tmp")
                .is_dir()
                .then(|| PathBuf::from("/data/tmp"))
        })
        .unwrap_or_else(std::env::temp_dir);
    let seq = ORACLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("hx-mh-{tag}-{}-{seq}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean old test dir");
    }
    fs::create_dir_all(&dir).expect("create test dir");
    dir
}

fn make_cfg(
    base: &Path,
    label: &str,
    provider: &str,
    model: &str,
    llm_fake: bool,
) -> (PathBuf, SessionConfig) {
    let repo_dir = base.join("repo");
    let wal_dir = base.join("wal");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&wal_dir).expect("mkdir wal");
    let mut repos = BTreeMap::new();
    repos.insert(
        String::from("demo"),
        fs::canonicalize(&repo_dir).expect("canon repo"),
    );
    let mut cfg = SessionConfig::new(
        label,
        "Follow instructions precisely.",
        "",
        provider,
        model,
        8,
        1024,
        repos,
        false,
        llm_fake,
    );
    cfg.wal_dir = Some(wal_dir);
    cfg.work_item_id = 1;
    cfg.interactive_confirm = true;
    (repo_dir, cfg)
}

fn wait_for_worker_ready(channel: &SurfaceChannel, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if channel.v1_is_ready() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for worker startup");
}

fn poll_until(
    channel: &SurfaceChannel,
    ep: &str,
    cursor: &mut u64,
    timeout: Duration,
    mut pred: impl FnMut(&[SequencedEvent]) -> bool,
) -> Vec<SequencedEvent> {
    let mut all = Vec::new();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(ResponseResult::PollDeltasEvents { events, .. }) =
            channel.v1_poll_deltas(None, 1, *cursor, ep, 128, Some(40))
        {
            for ev in events {
                *cursor = ev.seq;
                all.push(ev);
            }
            if pred(&all) {
                return all;
            }
        }
    }
    panic!("timed out polling v1 events; collected={all:?}");
}

fn fault_script(status: u16, message: &str) -> FakeTurnScript {
    FakeTurnScript {
        reasoning: None,
        visible: None,
        tool_calls: Vec::new(),
        pressure_tokens_override: None,
        stop_reason: ModelStopReason::EndTurn,
        fault: Some(FaultSchedule::ProviderHttpFault {
            status,
            message: String::from(message),
        }),
    }
}

#[test]
fn failed_turn_and_park_resume_provider_fault_never_wedges_session_active() {
    let base = isolated_temp_dir("fault-unwedge");
    let (_, cfg) = make_cfg(&base, "fault-unwedge", "fake", "llm-fake", true);
    let channel = SurfaceChannel::new(WorkItemId(1), 32, 256);
    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(32);
            // Turn 1: HTTP 404 provider fault before sealing.
            fake.push_script(fault_script(404, "Model not found: acumen-sovereign"));
            // Turn 2: parks on write_file, then fails with 502 on park resume.
            fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Writing file.",
                None,
                vec![FakeToolCall {
                    call_id: String::from("c1"),
                    tool_name: String::from("write_file"),
                    args_json: String::from(
                        r#"{"repo":"demo","rel_path":"probe.txt","content":"ok"}"#,
                    ),
                }],
            ));
            fake.push_script(fault_script(502, "gateway fault after resume"));
            // Turn 3: healthy recovery turn proves the session accepts new work.
            fake.push_script(FakeTurnScript::text("Recovered cleanly after faults."));
            let mut router = ModelRouter::from_backend(&mut fake);
            InteractiveSurfaceDriver::run_loop(&worker_chan, &mut router, &cfg, &spent, &telemetry);
        });

        wait_for_worker_ready(&channel, Duration::from_secs(5));
        let ResponseResult::Hello {
            stream_epoch: ep, ..
        } = channel.v1_hello(&[])
        else {
            panic!("expected hello");
        };

        // 1. Trigger Turn 1 ProviderFault 404.
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 1,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("trigger 404"),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn 1");

        let mut cursor = 0u64;
        let evs1 = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter().any(|e| {
                matches!(
                    e.payload,
                    EventPayload::TurnDone {
                        stop_reason: TurnStopReason::Error,
                        status: TurnDoneStatus::Interrupted,
                        ..
                    }
                )
            })
        });
        assert!(!evs1.is_empty());

        // 2. Apply a control command (`set_reasoning`) — previously this called
        //    `upsert_session_entry`, copied stale `core.turn_status == Active`, and wedged the session!
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 2,
                    work_item_id: 1,
                    kind: SubmissionKind::Control {
                        command: V1ControlCommand::SetReasoning {
                            effort: String::from("high"),
                        },
                    },
                },
            )
            .expect("control set_reasoning after 404");

        let ResponseResult::Snapshot {
            turn_status,
            in_flight,
            ..
        } = channel.v1_snapshot(1).expect("snapshot after control")
        else {
            panic!("expected snapshot");
        };
        assert_eq!(
            turn_status,
            TurnLifecycleStatus::Interrupted,
            "control_applied after ProviderFault must keep turn_status=Interrupted (never flip back to Active)"
        );
        assert!(
            in_flight.is_none(),
            "control_applied after ProviderFault must not synthesize fake in_flight: {in_flight:?}"
        );

        // 3. Submit Turn 2 (parks on write_file -> approve -> fails with 502).
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 3,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("write probe"),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn 2 must NOT return 409 TurnBusy");

        let parked_evs = poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter()
                .any(|e| matches!(e.payload, EventPayload::TurnParked { .. }))
        });
        let (park_tid, park_seq, park_dig) = parked_evs
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                EventPayload::TurnParked {
                    turn_id, approval, ..
                } => Some((*turn_id, e.seq, approval.digest.clone())),
                _ => None,
            })
            .expect("parked event");

        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 4,
                    work_item_id: 1,
                    kind: SubmissionKind::ResolvePark {
                        turn_id: park_tid,
                        expected_seq: park_seq,
                        approved: true,
                        approved_digest: Some(park_dig),
                        scope: Some(ApprovalScope::Once),
                        note: None,
                    },
                },
            )
            .expect("resolve park");

        poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter().any(|e| {
                matches!(
                    e.payload,
                    EventPayload::TurnDone {
                        stop_reason: TurnStopReason::Error,
                        status: TurnDoneStatus::Interrupted,
                        ..
                    }
                )
            })
        });

        // Apply control after park-resume fault — must also remain Interrupted, never Active.
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 5,
                    work_item_id: 1,
                    kind: SubmissionKind::Control {
                        command: V1ControlCommand::SessionSwitch {
                            name: String::from("default"),
                        },
                    },
                },
            )
            .expect("session_switch after park-resume fault");

        let ResponseResult::Snapshot {
            turn_status: post_park_status,
            in_flight: post_park_inf,
            ..
        } = channel.v1_snapshot(1).expect("snapshot after park control")
        else {
            panic!("expected snapshot");
        };
        assert_eq!(post_park_status, TurnLifecycleStatus::Interrupted);
        assert!(post_park_inf.is_none());

        // 4. Submit Turn 3 — proves session is completely unwedged and seals normally.
        channel
            .v1_submit(
                None,
                V1Submission {
                    request_id: 6,
                    work_item_id: 1,
                    kind: SubmissionKind::NewTurn {
                        text: String::from("hello again"),
                        workflow: None,
                    },
                },
            )
            .expect("submit turn 3 after park-resume fault");

        poll_until(&channel, &ep, &mut cursor, Duration::from_secs(5), |evs| {
            evs.iter().any(|e| {
                matches!(
                    e.payload,
                    EventPayload::TurnDone {
                        success: true,
                        status: TurnDoneStatus::Sealed,
                        ..
                    }
                )
            })
        });

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn startup_wal_recovery_unwedges_orphaned_unsealed_turn_while_preserving_park() {
    let base = isolated_temp_dir("wal-recover");
    let (_, cfg) = make_cfg(&base, "wal-recover", "fake", "llm-fake", true);
    let wal_dir = cfg.wal_dir.as_ref().expect("wal_dir");

    // 1. Seed `orphaned.wal` with an unsealed turn (SubmissionAccepted + UserMessage, no TurnSealed, no park).
    let orphan_wi = WorkItemId(SessionSupervisor::deterministic_session_work_item_id(
        "orphaned", 1,
    ));
    {
        let mut wal = WalLedgerStore::open(wal_dir.join("orphaned.wal")).expect("open orphan wal");
        let records = vec![
            SessionEventRecord {
                id: EventId(1),
                seq: 0,
                parent_id: None,
                turn_id: None,
                step_id: None,
                composite_id: None,
                visibility: EventVisibility::AuditOnly,
                kind: SessionEvent::SessionHeader {
                    work_item_id: orphan_wi,
                    schema_version: 1,
                },
            },
            SessionEventRecord {
                id: EventId(2),
                seq: 1,
                parent_id: Some(EventId(1)),
                turn_id: Some(TurnId(1)),
                step_id: Some(StepId(1)),
                composite_id: None,
                visibility: EventVisibility::AuditOnly,
                kind: SessionEvent::SubmissionAccepted {
                    request_id: RequestId(1),
                    turn_id: TurnId(1),
                },
            },
            SessionEventRecord {
                id: EventId(3),
                seq: 2,
                parent_id: Some(EventId(2)),
                turn_id: Some(TurnId(1)),
                step_id: Some(StepId(1)),
                composite_id: None,
                visibility: EventVisibility::Surface,
                kind: SessionEvent::UserMessage {
                    content: String::from("crashed 404 turn"),
                },
            },
        ];
        wal.append_events(orphan_wi, &records)
            .expect("append orphan events");
    }

    // 2. Seed `parked.wal` with a legitimate ParkedTurnCheckpoint (must NOT be aborted!).
    let parked_wi = WorkItemId(SessionSupervisor::deterministic_session_work_item_id(
        "parked", 1,
    ));
    {
        let mut wal = WalLedgerStore::open(wal_dir.join("parked.wal")).expect("open parked wal");
        let cp = ParkedTurnCheckpoint {
            work_item_id: parked_wi,
            turn_id: TurnId(1),
            step_id: StepId(1),
            step_seq: 1,
            resume_phase: StepPhase::Phase7ParkOrDispatchSandboxed,
            checkpoint_epoch: 1,
            reason: ParkReason::HumanConfirm {
                tool_call_id: ToolCallId(1),
                prompt_digest: [0xAB; 32],
            },
            pending_tool: Some(ParkedToolSpec {
                tool_call_id: ToolCallId(1),
                tool_name: String::from("write_file"),
                args_json: String::from(r#"{"rel_path":"x.txt","content":"hi"}"#),
            }),
            queued_sibling_tools: Vec::new(),
            rule_id: String::from("confirm-write"),
            confirm_prompt: String::from("Approve write?"),
            expires_at_ms: None,
        };
        wal.save_parked_checkpoint(parked_wi, Some(&cp))
            .expect("save parked cp");
    }

    let mut fake = FakeLlmAdapter::new(16);
    fake.push_script(FakeTurnScript::text("Orphaned session is healthy."));
    let mut router = ModelRouter::from_backend(&mut fake);
    let mut sup = SessionSupervisor::open(cfg, &router).expect("open supervisor");

    // Switch to orphaned session and verify it recovered cleanly to Interrupted (not Active).
    let sw = sup.apply_control(
        PortControlCommand::SessionSwitch {
            name: String::from("orphaned"),
        },
        &mut router,
    );
    assert!(matches!(sw, SurfaceEvent::ControlApplied { ok: true, .. }));
    assert_eq!(
        sup.active().core_state().turn_status,
        TurnStatus::Interrupted,
        "orphaned unsealed WAL turn must recover to TurnStatus::Interrupted"
    );
    assert!(sup.active().core_state().active_turn.is_none());

    // Verify a brand-new turn succeeds on the recovered orphaned session.
    let spent = AtomicU64::new(0);
    let tel = NoopTelemetryPort;
    let mut sbx = hexcore_sandbox::LinuxOsSandbox::default();
    let out = sup.active_mut().run_user_turn(
        "hello recovered session",
        &mut router,
        &spent,
        &tel,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(out.error, None, "recovered session must run new turns");
    assert_eq!(out.final_visible, "Orphaned session is healthy.");

    // Verify parked session preserved TurnStatus::Parked untouched.
    let sw_park = sup.apply_control(
        PortControlCommand::SessionSwitch {
            name: String::from("parked"),
        },
        &mut router,
    );
    assert!(matches!(
        sw_park,
        SurfaceEvent::ControlApplied { ok: true, .. }
    ));
    assert_eq!(
        sup.active().core_state().turn_status,
        TurnStatus::Parked,
        "legitimate ParkedTurnCheckpoint must remain TurnStatus::Parked across restart"
    );
    assert!(sup.active().parked_checkpoint().is_some());

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn list_models_filters_strictly_by_provider_and_live_health_probe() {
    // 1. Unit check: configured_model_ids filters strictly by active provider.
    let mut user_cfg = UserConfig {
        provider: Some(ProviderPreset::Fireworks),
        model: Some(String::from(FIREWORKS_DEFAULT_MODEL)),
        ..UserConfig::default()
    };
    user_cfg.profiles.insert(
        String::from("g15"),
        ProfileConfig {
            provider: Some(ProviderPreset::Acumen),
            model: Some(String::from("acumen-edge-local")),
            ..ProfileConfig::default()
        },
    );
    user_cfg.profiles.insert(
        String::from("glm53-flash"),
        ProfileConfig {
            provider: Some(ProviderPreset::Fireworks),
            model: Some(String::from(FIREWORKS_GLM_FLASH_MODEL)),
            service_tier: Some(ServiceTier::Flex),
            ..ProfileConfig::default()
        },
    );
    user_cfg.profiles.insert(
        String::from("dead-fw"),
        ProfileConfig {
            provider: Some(ProviderPreset::Fireworks),
            model: Some(String::from("accounts/fireworks/models/retired-dead-model")),
            ..ProfileConfig::default()
        },
    );

    let fw_cfg_models = configured_model_ids(&user_cfg, Some(ProviderPreset::Fireworks));
    assert!(fw_cfg_models.contains(&String::from(FIREWORKS_DEFAULT_MODEL)));
    assert!(fw_cfg_models.contains(&String::from(FIREWORKS_GLM_FLASH_MODEL)));
    assert!(
        !fw_cfg_models.contains(&String::from(ACUMEN_DEFAULT_MODEL)),
        "fireworks config models must never include acumen-sovereign: {fw_cfg_models:?}"
    );
    assert!(
        !fw_cfg_models.contains(&String::from("acumen-edge-local")),
        "fireworks config models must never leak acumen profile models: {fw_cfg_models:?}"
    );

    let ac_cfg_models = configured_model_ids(&user_cfg, Some(ProviderPreset::Acumen));
    assert!(ac_cfg_models.contains(&String::from("acumen-edge-local")));
    assert!(ac_cfg_models.contains(&String::from(ACUMEN_DEFAULT_MODEL)));
    assert!(!ac_cfg_models.contains(&String::from(FIREWORKS_GLM_FLASH_MODEL)));

    // 2. Live health-probe filtering, TTL caching, and transient-error fail-safe on Fireworks Flex.
    let base = isolated_temp_dir("health-poll");
    let (_, mut cfg) = make_cfg(
        &base,
        "health-poll",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(ServiceTier::Flex, false);
    cfg.configured_models = fw_cfg_models;

    let channel = SurfaceChannel::new(WorkItemId(1), 16, 128);
    let poll_calls = Arc::new(AtomicU64::new(0));
    let fail_probe = Arc::new(AtomicBool::new(false));
    let calls_cl = Arc::clone(&poll_calls);
    let fail_cl = Arc::clone(&fail_probe);
    channel.set_model_health_probe_with_ttl(
        Arc::new(move || {
            calls_cl.fetch_add(1, Ordering::SeqCst);
            if fail_cl.load(Ordering::SeqCst) {
                return Err(String::from("simulated HTTP 503 timeout"));
            }
            Ok(vec![
                String::from(FIREWORKS_DEFAULT_MODEL),
                String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"),
                String::from(FIREWORKS_GLM_FLASH_MODEL),
                String::from("accounts/fireworks/routers/glm-5p3-flash-flex"),
                // Nemotron has NO -flex router on Fireworks, so under ServiceTier::Flex it must be excluded.
                String::from("accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b"),
            ])
        }),
        Duration::from_millis(80),
    );
    let _ = channel.refresh_model_health();
    assert_eq!(poll_calls.load(Ordering::SeqCst), 1);

    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);

    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(8);
            let mut router = ModelRouter::from_backend(&mut fake);
            InteractiveSurfaceDriver::run_loop(&worker_chan, &mut router, &cfg, &spent, &telemetry);
        });

        wait_for_worker_ready(&channel, Duration::from_secs(5));

        let ResponseResult::ListModels {
            models,
            active_model_id,
        } = channel.v1_list_models()
        else {
            panic!("expected ListModels");
        };
        assert_eq!(active_model_id, "runner");
        // Must have used the seeded cache within TTL (no extra HTTP hit).
        assert_eq!(poll_calls.load(Ordering::SeqCst), 1);

        let ids: Vec<&str> = models.iter().map(|m| m.model_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["runner", "tandem"],
            "Fireworks Flex with runner+synthesis lanes must expose strictly [runner, tandem] (hiding arbiter without flagship): {ids:?}"
        );
        let tandem_info = models
            .iter()
            .find(|m| m.model_id == "tandem")
            .expect("tandem ModelInfo");
        assert_eq!(tandem_info.context_window, 983_040);

        for forbidden in [
            ACUMEN_DEFAULT_MODEL,
            "acumen-edge-local",
            FIREWORKS_DEFAULT_MODEL,
            FIREWORKS_GLM_FLASH_MODEL,
            "accounts/fireworks/models/retired-dead-model",
            "accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b",
            "arbiter",
        ] {
            assert!(
                !ids.contains(&forbidden),
                "raw vendor SKU or unavailable profile `{forbidden}` must not appear in Fireworks Flex list_models: {ids:?}"
            );
        }

        // Wait for short TTL to expire, flip probe to error, and verify fail-safe returns ONLY active_model_id.
        std::thread::sleep(Duration::from_millis(100));
        fail_probe.store(true, Ordering::SeqCst);
        let ResponseResult::ListModels {
            models: degraded_models,
            active_model_id: degraded_active,
        } = channel.v1_list_models()
        else {
            panic!("expected ListModels on degraded probe");
        };
        assert!(poll_calls.load(Ordering::SeqCst) >= 2);
        let degraded_ids: Vec<&str> = degraded_models
            .iter()
            .map(|m| m.model_id.as_str())
            .collect();
        assert_eq!(
            degraded_ids,
            vec![degraded_active.as_str()],
            "when live health probe fails, list_models must fail-safe to [active_model_id] only"
        );

        drop(_shutdown);
        handle.join().expect("driver join");
    });

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn switch_model_rejects_unavailable_model_without_poisoning_router() {
    let base = isolated_temp_dir("reject-switch");
    let (_, mut cfg) = make_cfg(
        &base,
        "reject-switch",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);

    let mut fake =
        FakeLlmAdapter::new(8).with_fingerprint(format!("fake@{FIREWORKS_DEFAULT_MODEL}"));
    let mut router = ModelRouter::from_backend(&mut fake);
    let mut sup = SessionSupervisor::open(cfg, &router).expect("open supervisor");
    sup.set_model_health_probe(Arc::new(|| {
        Ok(vec![
            String::from(FIREWORKS_DEFAULT_MODEL),
            String::from(FIREWORKS_GLM_FLASH_MODEL),
        ])
    }));

    // Attempt to switch to unavailable raw SKU `acumen-sovereign`.
    let rejected = sup.apply_control(
        PortControlCommand::SwitchModel {
            model_id: String::from(ACUMEN_DEFAULT_MODEL),
        },
        &mut router,
    );
    match rejected {
        SurfaceEvent::ControlApplied { ok, summary, .. } => {
            assert!(!ok, "unavailable model/profile switch must return ok=false");
            assert!(
                summary.contains("acumen-sovereign") && summary.contains("unavailable"),
                "unexpected rejection summary: {summary}"
            );
        }
        other => panic!("expected ControlApplied, got {other:?}"),
    }
    assert_eq!(
        router.deliberative().model_fingerprint(),
        format!("fake@{FIREWORKS_DEFAULT_MODEL}"),
        "rejected SwitchModel must NEVER mutate router"
    );
    assert_eq!(sup.active().config().model_label, "runner");

    // Attempt to switch to unavailable `arbiter` (no flagship arbiter model in probe).
    let rejected_arb = sup.apply_control(
        PortControlCommand::SwitchModel {
            model_id: String::from("arbiter"),
        },
        &mut router,
    );
    assert!(matches!(
        rejected_arb,
        SurfaceEvent::ControlApplied { ok: false, .. }
    ));
    assert_eq!(sup.active().config().model_label, "runner");

    // Valid switch to healthy system profile `tandem` succeeds and keeps router healthy.
    let accepted = sup.apply_control(
        PortControlCommand::SwitchModel {
            model_id: String::from("tandem"),
        },
        &mut router,
    );
    assert!(matches!(
        accepted,
        SurfaceEvent::ControlApplied { ok: true, .. }
    ));
    assert_eq!(
        router.deliberative().model_fingerprint(),
        format!("fake@{FIREWORKS_DEFAULT_MODEL}")
    );
    assert_eq!(sup.active().config().model_label, "tandem");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn session_switch_syncs_router_and_falls_back_from_unavailable_model() {
    let base = isolated_temp_dir("session-sync");
    let (_, mut cfg) = make_cfg(
        &base,
        "session-sync",
        FIREWORKS_BASE_URL,
        FIREWORKS_DEFAULT_MODEL,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);

    let mut fake =
        FakeLlmAdapter::new(8).with_fingerprint(format!("fake@{FIREWORKS_DEFAULT_MODEL}"));
    let mut router = ModelRouter::from_backend(&mut fake);
    let mut sup = SessionSupervisor::open(cfg, &router).expect("open supervisor");
    sup.set_model_health_probe(Arc::new(|| {
        Ok(vec![
            String::from(FIREWORKS_DEFAULT_MODEL),
            String::from(FIREWORKS_GLM_FLASH_MODEL),
        ])
    }));

    // 1. Create `glm-work` and switch its profile to `tandem`.
    let created = sup.apply_control(
        PortControlCommand::SessionNew {
            name: String::from("glm-work"),
        },
        &mut router,
    );
    assert!(matches!(
        created,
        SurfaceEvent::ControlApplied { ok: true, .. }
    ));
    let sw_tandem = sup.apply_control(
        PortControlCommand::SwitchModel {
            model_id: String::from("tandem"),
        },
        &mut router,
    );
    assert!(matches!(
        sw_tandem,
        SurfaceEvent::ControlApplied { ok: true, .. }
    ));
    assert_eq!(sup.active().config().model_label, "tandem");

    // 2. Switch back to `default` — session MUST sync back to `runner`!
    let sw_default = sup.apply_control(
        PortControlCommand::SessionSwitch {
            name: String::from("default"),
        },
        &mut router,
    );
    assert!(matches!(
        sw_default,
        SurfaceEvent::ControlApplied { ok: true, .. }
    ));
    assert_eq!(sup.active().config().model_label, "runner");
    assert_eq!(
        router.deliberative().model_fingerprint(),
        format!("fake@{FIREWORKS_DEFAULT_MODEL}"),
        "SessionSwitch must sync router back to the target session's healthy backing model"
    );

    // 3. Create `stale-acumen`, poison its stored model to legacy raw `acumen-sovereign`, switch away and back.
    let _ = sup.apply_control(
        PortControlCommand::SessionNew {
            name: String::from("stale-acumen"),
        },
        &mut router,
    );
    sup.active_mut().apply_switched_model(ACUMEN_DEFAULT_MODEL);
    let _ = sup.apply_control(
        PortControlCommand::SessionSwitch {
            name: String::from("default"),
        },
        &mut router,
    );

    let sw_stale = sup.apply_control(
        PortControlCommand::SessionSwitch {
            name: String::from("stale-acumen"),
        },
        &mut router,
    );
    assert!(matches!(
        sw_stale,
        SurfaceEvent::ControlApplied { ok: true, .. }
    ));
    assert_eq!(
        sup.active().config().model_label,
        "runner",
        "SessionSwitch must migrate legacy unavailable stored model to default profile `runner`"
    );
    assert_ne!(
        router.deliberative().model_fingerprint(),
        format!("fake@{ACUMEN_DEFAULT_MODEL}"),
        "SessionSwitch must keep router healthy when stored session model is unavailable"
    );

    fs::remove_dir_all(&base).expect("cleanup");
}
