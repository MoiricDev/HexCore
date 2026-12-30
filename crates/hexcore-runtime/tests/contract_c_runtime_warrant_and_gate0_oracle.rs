#![forbid(unsafe_code)]

//! Room-1 verifier oracles for Moirai Growth Wave A Contract C (`hexcore-runtime` + `hexcore-verification`):
//! - (a) `ExecutionReceipt` & `verify_differential_falsifiability` reject signal deaths
//!   (`exit_code >= 128` or `< 0`) and bind cryptographically to `stdout_sha256` + command digest.
//! - (b) `enforce_tool_slot_warrants_with_spans` enforces byte-verified `SpanInclusionProof`
//!   on `SlotRequirement::Required` slots.
//! - (c) `CONFORMAL_EPROCESS_ETA_BPS == 20` (`eta = 0.002`) is wired into `profile_gate.rs`
//!   Gate-0 escalation checks and live `SubstrateBackendPool` structured-decision gating.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hexcore_app::CustodyMode;
use hexcore_arena::CountingAlloc;
use hexcore_kernel::aletheia::SpanInclusionProof;
use hexcore_kernel::council::sha256_digest;
use hexcore_kernel::epistemic::{
    EpistemicError, OracleReceiptDigest, compute_oracle_warrant_digest,
};
use hexcore_kernel::retrieval_funnel::{
    CONFORMAL_EPROCESS_ETA_BPS, CONFORMAL_EPROCESS_VILLE_ALARM_Q16,
};
use hexcore_kernel::warrant::{SlotRequirement, SpanGroundingEvidence, ToolSlotSpec};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_ports::verification::{CheckStatus, GateStage, TerminalReceipt, sha256_bytes};
use hexcore_runtime::profile_gate::{
    GATE0_CONFORMAL_ETA_BPS, Gate0ConformalGuard, Gate0Decision, Gate0Input,
};
use hexcore_runtime::{
    DeterministicRelationVerdict, DirectedFactEdge, ExecutionReceipt, PersistentSession,
    RegisterOp, RegisterTransition, SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SessionConfig, SubstrateBackendPool,
    SubstrateEndpointMetrics, ToolSlotEnforcement, enforce_tool_slot_warrants_with_spans,
    project_deterministic_state_delta, query_has_concrete_code_anchors,
    verify_directed_relation_against_facts,
};
use hexcore_sandbox::LinuxOsSandbox;
use hexcore_verification::verify_differential_falsifiability;
use llm_fake::{FakeLlmAdapter, FakeTurnScript};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc::new();

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn hex_encode_32(bytes: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn isolated_temp_dir(tag: &str) -> PathBuf {
    let base = if Path::new("/data/tmp").is_dir() {
        PathBuf::from("/data/tmp")
    } else {
        std::env::temp_dir()
    };
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("hx-contract-c-{tag}-{}-{seq}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean old test dir");
    }
    fs::create_dir_all(&dir).expect("create test dir");
    dir
}

#[test]
fn execution_receipt_rejects_signal_deaths_and_binds_attested_digest() {
    let stdout_bytes = b"test result: ok. 42 passed; 0 failed\n";
    let stdout_dig = sha256_digest(stdout_bytes);
    let stdout_hex = hex_encode_32(stdout_dig);

    let base = ExecutionReceipt {
        cmd: String::from("cargo test -p hexcore-kernel"),
        exit_code: 0,
        stdout_sha256: stdout_hex.clone(),
        duration_ms: 42,
        trace_id: 7,
        confined: true,
        writable: false,
        cwd_rel: String::from("crates/hexcore-kernel"),
    };

    // Signal deaths on receipt exit_code or negative_exit_code are rejected.
    for sig_code in [128, 137, 139, 143, -1, -9, -11] {
        let mut killed = base.clone();
        killed.exit_code = sig_code;
        assert_eq!(
            killed.mint_oracle_warrant(1),
            Err(EpistemicError::SignalTerminated(sig_code))
        );
        assert_eq!(
            base.mint_oracle_warrant(sig_code),
            Err(EpistemicError::SignalTerminated(sig_code))
        );
    }

    // Unconfined, empty command, or malformed/zero stdout_sha256 fail closed.
    let mut unconfined = base.clone();
    unconfined.confined = false;
    assert_eq!(
        unconfined.mint_oracle_warrant(1),
        Err(EpistemicError::UnconfinedOracle)
    );

    let mut empty_cmd = base.clone();
    empty_cmd.cmd = String::from("   ");
    assert_eq!(
        empty_cmd.mint_oracle_warrant(1),
        Err(EpistemicError::UnboundReceiptDigest)
    );

    let mut bad_hex = base.clone();
    bad_hex.stdout_sha256 = String::from("not-valid-sha256");
    assert_eq!(
        bad_hex.mint_oracle_warrant(1),
        Err(EpistemicError::UnboundReceiptDigest)
    );

    let mut zero_hex = base.clone();
    zero_hex.stdout_sha256 = "0".repeat(64);
    assert_eq!(
        zero_hex.mint_oracle_warrant(1),
        Err(EpistemicError::UnboundReceiptDigest)
    );

    // Valid confined receipt mints a cryptographically bound OracleWarrantProof.
    let expected_receipt_digest = base.oracle_receipt_digest().expect("valid receipt digest");
    assert_eq!(expected_receipt_digest.stdout_sha256, stdout_dig);
    assert_eq!(
        expected_receipt_digest.command_spec_digest,
        base.command_spec_digest()
    );
    let warrant = base
        .mint_oracle_warrant(101)
        .expect("valid confined receipt mints warrant");
    assert_eq!(warrant.stdout_sha256(), stdout_dig);
    assert_eq!(warrant.command_spec_digest(), base.command_spec_digest());
    assert_eq!(
        warrant.attested_digest(),
        compute_oracle_warrant_digest(expected_receipt_digest)
    );

    // Changing cwd_rel changes command_spec_digest and attested_digest.
    let mut other_cwd = base.clone();
    other_cwd.cwd_rel = String::from("crates/hexcore-runtime");
    let other_warrant = other_cwd
        .mint_oracle_warrant(101)
        .expect("valid receipt with different cwd");
    assert_ne!(warrant.attested_digest(), other_warrant.attested_digest());
}

#[test]
fn differential_falsifiability_rejects_signal_deaths_and_binds_terminal_receipt_digest() {
    let pos_stdout = sha256_bytes(b"test result: ok. 9 passed; 0 failed");
    let neg_stdout = sha256_bytes(b"test result: FAILED. 0 passed; 1 failed");

    let pos = TerminalReceipt {
        command: String::from("cargo test -p hexcore-kernel"),
        exit_code: 0,
        stdout_digest: pos_stdout,
        stderr_digest: sha256_bytes(b""),
        sandbox_confined: true,
        status: CheckStatus::Passed,
    };

    for sig_code in [128, 137, 139, -9] {
        let neg_sig = TerminalReceipt {
            command: String::from("cargo test -p hexcore-kernel"),
            exit_code: sig_code,
            stdout_digest: neg_stdout,
            stderr_digest: sha256_bytes(b"Killed"),
            sandbox_confined: true,
            status: CheckStatus::Failed,
        };
        let rej = verify_differential_falsifiability(&pos, &neg_sig)
            .expect_err("signal-killed negative probe must be rejected");
        assert_eq!(rej.stage, GateStage::Challenger);
        assert!(rej.reason.contains("SignalTerminated"));
    }

    let zero_pos = TerminalReceipt {
        stdout_digest: [0u8; 32],
        ..pos.clone()
    };
    let valid_neg = TerminalReceipt {
        command: String::from("cargo test -p hexcore-kernel"),
        exit_code: 101,
        stdout_digest: neg_stdout,
        stderr_digest: sha256_bytes(b""),
        sandbox_confined: true,
        status: CheckStatus::Failed,
    };
    let zero_rej = verify_differential_falsifiability(&zero_pos, &valid_neg)
        .expect_err("zero stdout_digest must be rejected");
    assert_eq!(zero_rej.stage, GateStage::Challenger);
    assert!(zero_rej.reason.contains("UnboundReceiptDigest"));

    let warrant = verify_differential_falsifiability(&pos, &valid_neg)
        .expect("confined pass + non-signal failure mints bound warrant");
    let expected = OracleReceiptDigest::from_command_spec(pos_stdout, &pos.command);
    assert_eq!(warrant.stdout_sha256(), pos_stdout);
    assert_eq!(warrant.command_spec_digest(), expected.command_spec_digest);
    assert_eq!(
        warrant.attested_digest(),
        compute_oracle_warrant_digest(expected)
    );
}

#[test]
fn runtime_warrant_gate_enforces_span_inclusion_proof_on_required_slots() {
    let doc = b"observed_path=src/profile_gate.rs\nobserved_sym=Gate0ConformalGuard\n";
    let doc_sha = sha256_digest(doc);
    let quote = "src/profile_gate.rs";
    let offset = doc
        .windows(quote.len())
        .position(|w| w == quote.as_bytes())
        .expect("quote in doc") as u32;

    let specs = [
        ToolSlotSpec {
            name: "path",
            requirement: SlotRequirement::Required,
        },
        ToolSlotSpec {
            name: "note",
            requirement: SlotRequirement::Optional,
        },
    ];
    let raw_args = r#"{"path":"src/profile_gate.rs","note":"hallucinated_note"}"#;
    let string_facts = BTreeSet::from([String::from(quote)]);

    // Without a SpanInclusionProof, even though `quote` is in `string_facts`, must AbstainClarify.
    let no_span = enforce_tool_slot_warrants_with_spans(&specs, raw_args, &string_facts, &[], true)
        .expect("valid JSON");
    match no_span {
        ToolSlotEnforcement::AbstainClarify {
            indeterminate_slots,
            ..
        } => {
            assert_eq!(indeterminate_slots, vec![String::from("path")]);
        }
        other => panic!("expected AbstainClarify without span proof, got {other:?}"),
    }

    // With authentic SpanInclusionProof, Required slot passes and ungrounded Optional is stripped.
    let spans = [SpanGroundingEvidence {
        doc_bytes: doc,
        proof: SpanInclusionProof {
            doc_sha256: doc_sha,
            byte_offset: offset,
            byte_len: quote.len() as u32,
        },
    }];
    let verified =
        enforce_tool_slot_warrants_with_spans(&specs, raw_args, &string_facts, &spans, true)
            .expect("valid JSON");
    match verified {
        ToolSlotEnforcement::Proceed {
            sanitized_args_json,
            stripped_slots,
        } => {
            assert_eq!(sanitized_args_json, r#"{"path":"src/profile_gate.rs"}"#);
            assert_eq!(stripped_slots, vec![String::from("note")]);
        }
        other => panic!("expected Proceed with valid span proof, got {other:?}"),
    }
}

#[test]
fn zero_alloc_anchor_scanner_and_deterministic_pregrounding_allocate_zero_heap_bytes() {
    let facts = [DirectedFactEdge {
        subject: "hexcore-runtime",
        predicate: "depends_on",
        object: "hexcore-kernel",
    }];
    let transitions = [
        RegisterTransition {
            register_id: 7,
            op: RegisterOp::Set(40),
        },
        RegisterTransition {
            register_id: 7,
            op: RegisterOp::Add(2),
        },
    ];
    let guard = Gate0ConformalGuard::new();
    let req_slots = [ToolSlotSpec {
        name: "rel_path",
        requirement: SlotRequirement::Required,
    }];

    let ((), delta) = ALLOC.measure(|| {
        assert!(query_has_concrete_code_anchors(
            "fix `crates/hexcore-kernel/src/lib.rs`"
        ));
        assert!(query_has_concrete_code_anchors(
            "panic at substrate_turn.rs:142:9"
        ));
        assert!(query_has_concrete_code_anchors(
            "check flake.nix and Cargo.toml"
        ));
        assert!(query_has_concrete_code_anchors(
            "call hexcore_kernel::substrate::compute_net_voc_q16"
        ));
        assert!(query_has_concrete_code_anchors(
            "rustc emitted E0382 on outcome"
        ));
        assert!(!query_has_concrete_code_anchors(
            "explain how prefix caching works in Edition 2024"
        ));
        assert!(!query_has_concrete_code_anchors(
            "ratio 3:4 at https://example.org and E012 or E01234"
        ));

        assert_eq!(
            guard.evaluate_query("explain prefix caching"),
            Gate0Decision::FastPathDirect
        );
        assert_eq!(
            guard.evaluate_algorithmic(Gate0Input {
                user_text: "plain prompt",
                slot_specs: &req_slots,
                declared_side_effect: false,
                delta_risk_q16: 0,
                lambda_q16: 0,
                cost_q16: 0,
            }),
            Gate0Decision::EscalateAlgorithmic {
                has_code_anchor: false,
                required_slots: 1,
                net_voc_q16: 0,
            }
        );
        assert_eq!(
            verify_directed_relation_against_facts(
                DirectedFactEdge {
                    subject: "hexcore-kernel",
                    predicate: "depends_on",
                    object: "hexcore-runtime",
                },
                &facts,
            ),
            DeterministicRelationVerdict::InvertedPremise
        );
        let folded = project_deterministic_state_delta(&transitions).expect("fold");
        assert_eq!(folded.get(7), Some(42));
    });
    assert_eq!(
        (delta.allocs, delta.bytes),
        (0, 0),
        "Gate-0 anchor scanner and kernel deterministic pre-grounding must perform 0 heap allocations"
    );
}

#[test]
fn gate0_conformal_guard_locks_eta_20_and_forces_escalation_on_ville_alarm() {
    assert_eq!(GATE0_CONFORMAL_ETA_BPS, 20);
    assert_eq!(GATE0_CONFORMAL_ETA_BPS, CONFORMAL_EPROCESS_ETA_BPS);

    let mut guard = Gate0ConformalGuard::new();
    assert_eq!(guard.eta_bps(), 20);
    assert!(!guard.is_escalated());

    assert_eq!(
        guard.evaluate_query("tell me more about that idea"),
        Gate0Decision::FastPathDirect
    );
    assert_eq!(
        guard.evaluate_query("check src/profile_gate.rs"),
        Gate0Decision::EscalateAlgorithmic {
            has_code_anchor: true,
            required_slots: 0,
            net_voc_q16: 0,
        }
    );

    for i in 0..20u32 {
        let out = guard.observe(5_000, i % 2 == 1);
        assert!(!out.ville_alarm);
    }
    assert!(!guard.is_escalated());
    assert_eq!(
        guard.evaluate_query("tell me more about that idea"),
        Gate0Decision::FastPathDirect
    );

    for _ in 0..16 {
        let _ = guard.observe(9_000, false);
    }
    assert!(guard.is_escalated());
    let last = guard.last_outcome();
    assert!(last.ville_alarm);
    assert!(last.wealth_q16 >= CONFORMAL_EPROCESS_VILLE_ALARM_Q16);

    assert_eq!(
        guard.evaluate_query("tell me more about that idea"),
        Gate0Decision::EscalateConformalAlarm {
            wealth_q16: last.wealth_q16,
            brier_err_bps: last.brier_err_bps,
        }
    );
    assert_eq!(
        guard.evaluate_query("hello"),
        Gate0Decision::EscalateConformalAlarm {
            wealth_q16: last.wealth_q16,
            brier_err_bps: last.brier_err_bps,
        }
    );
    assert_eq!(guard.evaluate_query("/help"), Gate0Decision::FastPathDirect);
}

#[test]
fn substrate_backend_pool_disables_gate0_fast_path_when_conformal_alarm_active() {
    let dir = isolated_temp_dir("gate0-conformal-pool");
    let repo_dir = dir.join("repo");
    let wal_dir = dir.join("wal");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&wal_dir).expect("mkdir wal");

    let mut repos = BTreeMap::new();
    repos.insert(
        String::from("demo"),
        fs::canonicalize(&repo_dir).expect("canon repo"),
    );
    let mut cfg = SessionConfig::new(
        "gate0-conformal-live",
        "Answer concisely.",
        "",
        "fake",
        "fake-delib",
        4,
        1024,
        repos,
        false,
        true,
    );
    cfg.wal_dir = Some(wal_dir);
    cfg.work_item_id = 1;
    cfg.interactive_confirm = false;

    let mut delib = FakeLlmAdapter::new(32);
    delib.push_script(FakeTurnScript::text("Hi there!"));
    delib.push_script(FakeTurnScript::text(
        "Warm follow-up on deliberative endpoint.",
    ));
    delib.push_script(FakeTurnScript::text(
        "Post-alarm deliberative after structured decision.",
    ));

    let mut decider = FakeLlmAdapter::new(32);
    decider.push_script(FakeTurnScript::text(
        r#"{"intent":"chat","target_files":[],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
    ));

    let mut pool = SubstrateBackendPool::new(CustodyMode::EgressPermitted)
        .with_endpoint(
            "ep-delib",
            "fake-delib",
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(delib),
        )
        .with_endpoint(
            "ep-decision",
            "fake-decision",
            SubstrateEndpointMetrics {
                capability_bits: SUBSTRATE_CAP_STRUCTURED_DECISION | SUBSTRATE_CAP_COMPRESSOR,
                wealth_q16: 65_536,
                loop_shift_q16: 0,
                latency_us: 0,
                cost_nusd: 0,
                is_local: false,
            },
            Box::new(decider),
        );

    let mut session = {
        let rr = pool.primary_router().expect("primary router");
        PersistentSession::open(cfg, &rr, None).expect("open session")
    };

    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;
    let mut sandbox = LinuxOsSandbox::default();

    pool.record_retrieval_timings(180, 75);
    let (out1, rcpt1) =
        pool.run_user_turn_direct(&mut session, "hello", &spent, &telemetry, &mut sandbox);
    assert_eq!(out1.status, "ok");
    assert_eq!(rcpt1.selected_endpoint_id, "ep-delib");
    assert_eq!(rcpt1.decision_endpoint_id, None);
    assert_eq!(rcpt1.stage_timings_us.hybrid_recall_us, 180);
    assert_eq!(rcpt1.stage_timings_us.rerank_lru_us, 75);
    assert_eq!(rcpt1.stage_timings_us.deterministic_shortcircuits, 1);
    assert!(rcpt1.stage_timings_us.neural_tokens_saved >= 100);

    let (out2, rcpt2) = pool.run_user_turn_direct(
        &mut session,
        "expand slightly on that thought over a noticeably longer conversational query so token savings scale",
        &spent,
        &telemetry,
        &mut sandbox,
    );
    assert_eq!(out2.status, "ok");
    assert_eq!(rcpt2.decision_endpoint_id, None);
    assert!(
        rcpt2.stage_timings_us.neural_tokens_saved > rcpt1.stage_timings_us.neural_tokens_saved
    );
    assert!(!pool.gate0_conformal_escalated());

    for _ in 0..16 {
        let _ = pool.observe_gate0_conformal(9_000, false);
    }
    assert!(pool.gate0_conformal_escalated());

    let (out3, rcpt3) = pool.run_user_turn_direct(
        &mut session,
        "expand slightly on that thought again",
        &spent,
        &telemetry,
        &mut sandbox,
    );
    assert_eq!(out3.status, "ok");
    assert_eq!(
        rcpt3.decision_endpoint_id.as_deref(),
        Some("ep-decision"),
        "alarmed Gate-0 must invoke structured decision endpoint"
    );

    let _ = fs::remove_dir_all(&dir);
}
