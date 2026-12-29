#![forbid(unsafe_code)]

//! Room-1 verifier oracles for Moirai Growth Wave A Contract C (`hexcore-runtime` + `hexcore-verification`):
//! - (a) `ExecutionReceipt` & `verify_differential_falsifiability` reject signal deaths
//!   (`exit_code >= 128` or `< 0`) and bind cryptographically to `stdout_sha256` + command digest.
//! - (b) `enforce_tool_slot_warrants_with_spans` enforces byte-verified `SpanInclusionProof`
//!   on `SlotRequirement::Required` slots.
//! - (c) `CONFORMAL_EPROCESS_ETA_BPS == 20` (`eta = 0.002`) is wired into `profile_gate.rs`
//!   Gate-0 escalation checks and live `ProfilePoolRouter` decider bypass gating.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
use hexcore_runtime::profile_gate::{GATE0_CONFORMAL_ETA_BPS, Gate0ConformalGuard, Gate0Decision};
use hexcore_runtime::{
    ExecutionReceipt, PersistentSession, ProfilePoolRouter, SessionConfig, SystemProfileId,
    ToolSlotEnforcement, enforce_tool_slot_warrants_with_spans,
};
use hexcore_sandbox::LinuxOsSandbox;
use hexcore_verification::verify_differential_falsifiability;
use llm_fake::{FakeLlmAdapter, FakeTurnScript};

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
    let base = Path::new("/data/tmp")
        .is_dir()
        .then(|| PathBuf::from("/data/tmp"))
        .unwrap_or_else(std::env::temp_dir);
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
        assert_eq!(rej.reason.contains("SignalTerminated"), true);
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
    assert_eq!(zero_rej.reason.contains("UnboundReceiptDigest"), true);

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
fn gate0_conformal_guard_locks_eta_20_and_forces_escalation_on_ville_alarm() {
    assert_eq!(GATE0_CONFORMAL_ETA_BPS, 20);
    assert_eq!(GATE0_CONFORMAL_ETA_BPS, CONFORMAL_EPROCESS_ETA_BPS);

    let repos = BTreeMap::new();
    let mut guard = Gate0ConformalGuard::new();
    assert_eq!(guard.eta_bps(), 20);
    assert_eq!(guard.is_escalated(), false);

    // Calibrated warm synthesis follow-up without code anchors bypasses decider_lane.
    assert_eq!(
        guard.evaluate(
            "tell me more about that idea",
            512,
            Some("synthesis"),
            &repos
        ),
        Gate0Decision::BypassDecider
    );
    // Code-anchored prompt always escalates even before any conformal alarm.
    assert_eq!(
        guard.evaluate("check src/profile_gate.rs", 512, Some("synthesis"), &repos),
        Gate0Decision::EscalateAnchored
    );

    // Calibrated observations keep Gate-0 unescalated.
    for i in 0..20u32 {
        let out = guard.observe(5_000, i % 2 == 1);
        assert_eq!(out.ville_alarm, false);
    }
    assert_eq!(guard.is_escalated(), false);
    assert_eq!(
        guard.evaluate(
            "tell me more about that idea",
            512,
            Some("synthesis"),
            &repos
        ),
        Gate0Decision::BypassDecider
    );

    // Overconfident miscalibrated observations trip Ville's alarm (W_t >= 20.0).
    for _ in 0..16 {
        let _ = guard.observe(9_000, false);
    }
    assert_eq!(guard.is_escalated(), true);
    let last = guard.last_outcome();
    assert_eq!(last.ville_alarm, true);
    assert_eq!(last.wealth_q16 >= CONFORMAL_EPROCESS_VILLE_ALARM_Q16, true);

    // Once alarmed, warm toolless synthesis follow-ups and greetings MUST escalate.
    assert_eq!(
        guard.evaluate(
            "tell me more about that idea",
            512,
            Some("synthesis"),
            &repos
        ),
        Gate0Decision::EscalateConformalAlarm {
            wealth_q16: last.wealth_q16,
            brier_err_bps: last.brier_err_bps,
        }
    );
    assert_eq!(
        guard.evaluate("hello", 512, Some("synthesis"), &repos),
        Gate0Decision::EscalateConformalAlarm {
            wealth_q16: last.wealth_q16,
            brier_err_bps: last.brier_err_bps,
        }
    );
    // Control slash commands remain bypassed.
    assert_eq!(
        guard.evaluate("/profile", 512, Some("synthesis"), &repos),
        Gate0Decision::BypassDecider
    );
}

#[test]
fn profile_pool_router_disables_gate0_bypass_when_conformal_alarm_active() {
    let dir = isolated_temp_dir("gate0-conformal-router");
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
        "fake-runner",
        4,
        1024,
        repos,
        false,
        true,
    );
    cfg.wal_dir = Some(wal_dir);
    cfg.work_item_id = 1;
    cfg.interactive_confirm = false;

    let mut runner = FakeLlmAdapter::new(32);
    runner.push_script(FakeTurnScript::text("runner fallback reply"));

    let mut synth = FakeLlmAdapter::new(32);
    synth.push_script(FakeTurnScript::text("Hi there!"));
    synth.push_script(FakeTurnScript::text("Warm follow-up on synthesis."));
    synth.push_script(FakeTurnScript::text("Post-alarm synthesis after decider."));

    let mut decider = FakeLlmAdapter::new(32);
    decider.push_script(FakeTurnScript::text(
        r#"{"intent":"chat","target_files":[],"target_symbols":[],"questions":[],"needs_clarification":false}"#,
    ));

    let compressor = FakeLlmAdapter::new(32);

    let mut router = ProfilePoolRouter::single(Box::new(runner), "fake-runner")
        .with_synthesis_lanes(
            Box::new(synth),
            Box::new(decider),
            Box::new(compressor),
            "fake-synth",
        );
    router
        .set_active_profile(SystemProfileId::Tandem)
        .expect("activate tandem");

    let mut session =
        PersistentSession::open(cfg, &router.runner_router(), None).expect("open session");

    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;
    let mut sandbox = LinuxOsSandbox::default();

    // Turn 1: greeting bypasses decider_lane and warms synthesis lane.
    let (out1, rcpt1) =
        router.run_user_turn_direct(&mut session, "hello", &spent, &telemetry, &mut sandbox);
    assert_eq!(out1.status, "ok");
    assert_eq!(rcpt1.primary_lane, "synthesis");
    assert_eq!(rcpt1.sidecar_summary, None);

    // Turn 2: calibrated warm toolless follow-up bypasses decider_lane.
    let (out2, rcpt2) = router.run_user_turn_direct(
        &mut session,
        "expand slightly on that thought",
        &spent,
        &telemetry,
        &mut sandbox,
    );
    assert_eq!(out2.status, "ok");
    assert_eq!(rcpt2.primary_lane, "synthesis");
    assert_eq!(rcpt2.sidecar_summary, None);
    assert_eq!(router.gate0_conformal_escalated(), false);

    // Drive conformal e-process into Ville alarm.
    for _ in 0..16 {
        let _ = router.observe_gate0_conformal(9_000, false);
    }
    assert_eq!(router.gate0_conformal_escalated(), true);

    // Turn 3: identical warm toolless follow-up MUST NOT bypass decider_lane once alarmed.
    let (out3, rcpt3) = router.run_user_turn_direct(
        &mut session,
        "expand slightly on that thought again",
        &spent,
        &telemetry,
        &mut sandbox,
    );
    assert_eq!(out3.status, "ok");
    let sidecar_tag = rcpt3
        .sidecar_summary
        .expect("alarmed Gate-0 must invoke decider_lane sidecar");
    assert_eq!(sidecar_tag.starts_with("plan="), true);

    let _ = fs::remove_dir_all(&dir);
}
