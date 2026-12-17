#![forbid(unsafe_code)]

//! Wave 17 Frozen-Proof black-box verifier oracles for `hexcore-runtime`:
//! - `cargo_verify` (`clippy` + `package`) places `-p <pkg>` BEFORE `-- -D warnings`.
//! - `cargo_verify` (`fmt` + `package`) omits `--all` when `-p <pkg>` is supplied.
//! - Multi-round tool trajectories emit unique `SurfaceEvent::ToolCallCard` `call_id`s
//!   across rounds so later rounds never overwrite earlier tool cards.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedOutput, ConfinedShellSpec, ConfinementAttestation, OsSandboxPort,
    RuntimeGatedProof, SandboxConfinedProof, SandboxError, SandboxPlatform,
};
use hexcore_ports::surface::{
    DeltaBatch, RequestId, Submission, SubmissionKind, SubmissionPort, SurfaceEvent, WorkItemId,
};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::{
    InteractiveSurfaceDriver, ModelRouter, PersistentSession, SessionConfig, SurfaceChannel,
};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-w17-rt-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn tc(id: &str, name: &str, args: &str) -> FakeToolCall {
    FakeToolCall {
        call_id: id.to_owned(),
        tool_name: name.to_owned(),
        args_json: args.to_owned(),
    }
}

struct RecordingShellSandbox {
    specs: Vec<ConfinedShellSpec>,
}

impl RecordingShellSandbox {
    fn new() -> Self {
        Self { specs: Vec::new() }
    }
}

impl OsSandboxPort for RecordingShellSandbox {
    fn verify_confinement(&self) -> Result<ConfinementAttestation, SandboxError> {
        Ok(ConfinementAttestation {
            platform: SandboxPlatform::LinuxBwrapLandlockSeccomp,
            filesystem_restricted: true,
            network_isolated: true,
            syscall_filtered: true,
            ptrace_disabled: true,
            core_dumps_disabled: true,
            env_secrets_scrubbed: true,
        })
    }

    fn spawn_confined(
        &mut self,
        cmd: ConfinedCommand,
        _lease: &ActiveLeaseProof,
        _gate: RuntimeGatedProof,
        _confined: &SandboxConfinedProof,
    ) -> Result<ConfinedOutput, SandboxError> {
        Ok(ConfinedOutput {
            exit_code: 0,
            stdout_preview: format!("ok: {}", cmd.program),
            stderr_preview: String::new(),
            spilled_handle_id: None,
        })
    }

    fn spawn_confined_shell(
        &mut self,
        spec: ConfinedShellSpec,
        _lease: &ActiveLeaseProof,
        _gate: RuntimeGatedProof,
        _confined: &SandboxConfinedProof,
    ) -> Result<ConfinedOutput, SandboxError> {
        let cmd_str = format!("{} {}", spec.command.program, spec.command.args.join(" "));
        self.specs.push(spec);
        Ok(ConfinedOutput {
            exit_code: 0,
            stdout_preview: format!("ok: {cmd_str}"),
            stderr_preview: String::new(),
            spilled_handle_id: None,
        })
    }
}

#[test]
fn cargo_verify_places_package_flag_before_clippy_separator_and_avoids_fmt_all_conflict() {
    let dir = temp_dir("cargo-verify-args");
    let mut repos = BTreeMap::new();
    repos.insert(String::from("fabric"), dir.clone());

    let cfg = SessionConfig::new(
        "w17-verify-args",
        "Verify.",
        "Run clippy and fmt on fabric-cli",
        "fake",
        "llm-fake",
        8,
        1024,
        repos,
        true,
        true,
    );

    let mut fake = FakeLlmAdapter::new(32);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Running clippy and fmt.",
        None,
        vec![
            tc(
                "c1",
                "cargo_verify",
                r#"{"repo":"fabric","mode":"clippy","package":"fabric-cli"}"#,
            ),
            tc(
                "c2",
                "cargo_verify",
                r#"{"repo":"fabric","mode":"fmt","package":"fabric-cli"}"#,
            ),
        ],
    ));
    fake.push_script(FakeTurnScript::text("Verified clippy and fmt."));

    let mut router = ModelRouter::new(&mut fake);
    let mut sandbox = RecordingShellSandbox::new();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);
    let mut session = PersistentSession::open(cfg, &router, None).expect("open session");
    let outcome = session.run_user_turn(
        "Run clippy and fmt on fabric-cli",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sandbox,
    );
    assert_eq!(outcome.status, "ok", "turn error: {:?}", outcome.error);

    assert_eq!(sandbox.specs.len(), 2, "expected 2 cargo_verify invocations");

    let clippy_args = &sandbox.specs[0].command.args;
    let dash_dash_idx = clippy_args
        .iter()
        .position(|a| a == "--")
        .expect("clippy args must contain `--`");
    let pkg_idx = clippy_args
        .iter()
        .position(|a| a == "-p")
        .expect("clippy args must contain `-p`");
    assert!(
        pkg_idx < dash_dash_idx,
        "`-p <pkg>` must appear BEFORE `--`, got: {clippy_args:?}"
    );
    assert_eq!(
        clippy_args.get(pkg_idx + 1).map(String::as_str),
        Some("fabric-cli"),
        "expected package name immediately after `-p`, got: {clippy_args:?}"
    );

    let fmt_args = &sandbox.specs[1].command.args;
    assert!(
        !fmt_args.iter().any(|a| a == "--all"),
        "`cargo fmt` must omit `--all` when `-p <pkg>` is set, got: {fmt_args:?}"
    );
    assert!(
        fmt_args.windows(2).any(|w| w == ["-p", "fabric-cli"]),
        "`cargo fmt` must include `-p fabric-cli`, got: {fmt_args:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_round_tool_calls_emit_distinct_tool_card_ids_without_overwriting() {
    let dir = temp_dir("multi-round-call-ids");
    fs::write(dir.join("hello.rs"), "pub fn alpha() {}\npub fn beta() {}\n").expect("write file");
    let mut repos = BTreeMap::new();
    repos.insert(String::from("demo"), dir.clone());

    let cfg = SessionConfig::new(
        "w17-tool-ids",
        "Verify.",
        "",
        "fake",
        "llm-fake",
        8,
        1024,
        repos,
        false,
        true,
    );

    let work_item_id = WorkItemId(17);
    let mut channel = SurfaceChannel::new(work_item_id, 16, 128);
    channel
        .submit(Submission {
            request_id: RequestId(1),
            work_item_id,
            kind: SubmissionKind::NewTurn {
                text: String::from("inspect demo"),
                workflow: None,
            },
        })
        .expect("submit turn");

    let worker_chan = channel.clone();
    let telemetry = NoopTelemetryPort;
    let spent = AtomicU64::new(0);
    std::thread::scope(|s| {
        let _shutdown = channel.shutdown_guard();
        let handle = s.spawn(move || {
            let mut fake = FakeLlmAdapter::new(32);
            fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Round 1",
                None,
                vec![tc(
                    "r1_c0",
                    "list_dir",
                    r#"{"repo":"demo","rel_path":"."}"#,
                )],
            ));
            fake.push_script(FakeTurnScript::reasoning_with_tools(
                "Round 2",
                None,
                vec![tc(
                    "r2_c0",
                    "read_file",
                    r#"{"repo":"demo","rel_path":"hello.rs"}"#,
                )],
            ));
            fake.push_script(FakeTurnScript::text("Read hello.rs cleanly."));
            let mut router = ModelRouter::new(&mut fake);
            InteractiveSurfaceDriver::run_loop(&worker_chan, &mut router, &cfg, &spent, &telemetry);
        });

        let mut since = 0u64;
        let mut tool_cards: Vec<(String, String)> = Vec::new();
        let mut completed = false;
        for _ in 0..80 {
            if let Ok(DeltaBatch::Events { events, head_seq }) =
                channel.wait_deltas(work_item_id, since, 64, Duration::from_millis(25))
            {
                since = head_seq;
                for ev in events {
                    match ev.payload {
                        SurfaceEvent::ToolCallCard {
                            call_id, tool_name, ..
                        } => tool_cards.push((call_id, tool_name)),
                        SurfaceEvent::TurnFinished { .. } => {
                            completed = true;
                        }
                        _ => {}
                    }
                }
            }
            if completed {
                break;
            }
        }
        channel.request_shutdown();
        let _ = handle.join();

        assert!(completed, "turn should complete");
        assert_eq!(tool_cards.len(), 2, "expected 2 tool cards across 2 rounds");
        let unique_ids: BTreeSet<&str> = tool_cards.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(
            unique_ids.len(),
            2,
            "tool card call_ids must be unique across rounds, got: {tool_cards:?}"
        );
        assert_eq!(tool_cards[0].1, "list_dir");
        assert_eq!(tool_cards[1].1, "read_file");
    });

    let _ = fs::remove_dir_all(&dir);
}
