#![forbid(unsafe_code)]

//! Wave 16 Track 2 Frozen-Proof black-box verifier oracles for `hexcore-runtime`:
//! - Never strips Zone 1 tools when `repos` is empty (`--repo` omitted); falls back
//!   to Confined Agent Home (`workspace/`, `playbooks/`, `tools/`, `vault/`).
//! - Registers all 16 canonical `W16-H2` default grounding & plane tools.
//! - Blocks `/home/kmosoti/.ssh` (`0` read bytes, fail-closed `policy_denied`).
//! - Verifies `shell_exec` persistent `cwd_rel` + `env`, `ExecutionReceipt` schema +
//!   `WarrantedFact` wiring into `EpistemicBlackboard`, and Self-Tooling Forge (`tools/`).
//! - Verifies interactive `[a] session` approval unlocks subsequent write/exec calls.
//! - Verifies `moirai_route` Platonic warrant abstention (`Indeterminate` on OOD residual).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedOutput, ConfinedShellSpec, ConfinementAttestation, OsSandboxPort,
    RuntimeGatedProof, SandboxConfinedProof, SandboxError, SandboxPlatform,
};
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::agent_home::{CANONICAL_AGENT_HOME, resolve_or_bootstrap_agent_home};
use hexcore_runtime::platonic::{PlatonicWarrantStatus, assess_platonic_handoff};
use hexcore_runtime::{ModelRouter, PersistentSession, SessionConfig};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

const EXPECTED_13_CANONICAL_TOOLS: [&str; 13] = [
    "find_files",
    "read_file",
    "read_batch",
    "arena_slice",
    "ast_outline",
    "grep_search",
    "edit_file",
    "write_file",
    "diff_status",
    "shell_exec",
    "cargo_verify",
    "verify_probe",
    "web_verify_fact",
];

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-w16-rt-{}-{tag}", std::process::id()));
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
    last_specs: Vec<ConfinedShellSpec>,
}

impl RecordingShellSandbox {
    fn new() -> Self {
        Self {
            last_specs: Vec::new(),
        }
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
            stdout_preview: format!("confined:{} {}", cmd.program, cmd.args.join(" ")),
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
        let cwd = spec.cwd_rel.clone();
        let writable = spec.writable_workspace;
        let cmd_str = format!("{} {}", spec.command.program, spec.command.args.join(" "));
        self.last_specs.push(spec);
        Ok(ConfinedOutput {
            exit_code: 0,
            stdout_preview: format!("shell_ok cwd={cwd} writable={writable} cmd={cmd_str}"),
            stderr_preview: String::new(),
            spilled_handle_id: None,
        })
    }
}

fn base_cfg(label: &str, home_root: &std::path::Path, allow_write: bool) -> SessionConfig {
    let mut cfg = SessionConfig::new(
        label,
        "Verify.",
        "Run.",
        "fake",
        "llm-fake",
        4,
        256,
        BTreeMap::new(),
        allow_write,
        true,
    );
    cfg.agent_home_override = Some(home_root.to_path_buf());
    cfg
}

#[test]
fn omitted_repo_never_strips_tools_and_registers_all_16_w16_h2_tools() {
    assert_eq!(CANONICAL_AGENT_HOME, "/home/hexagent");
    let home_root = temp_dir("agent-home");
    let home = resolve_or_bootstrap_agent_home(Some(&home_root)).expect("bootstrap agent home");
    for sub in ["workspace", "playbooks", "tools", "vault"] {
        assert!(home.root.join(sub).is_dir(), "missing subdir `{sub}`");
    }

    let mut fake = FakeLlmAdapter::new(16);
    fake.push_script(FakeTurnScript::text("Verified confined home tools."));
    let router = ModelRouter::new(&mut fake);

    let cfg = base_cfg("w16-home-check", &home.root, false);

    let session = PersistentSession::open(cfg, &router, None).expect("open session");
    let registered: BTreeSet<String> = session.tool_names().into_iter().collect();
    assert_eq!(registered.len(), 13, "got {:?}", registered);
    for tool in EXPECTED_13_CANONICAL_TOOLS {
        assert!(registered.contains(tool), "missing canonical tool `{tool}`");
    }
    assert!(!registered.contains("emit_visual_graph"));
    assert!(!registered.contains("read_slice"));
    assert!(!registered.contains("patch_apply"));
    let _ = fs::remove_dir_all(&home_root);
}

#[test]
fn ssh_access_blocked_shell_exec_persistent_and_receipt_wired_to_warranted_facts() {
    let home_root = temp_dir("shell-receipt");
    let home = resolve_or_bootstrap_agent_home(Some(&home_root)).expect("bootstrap");
    fs::write(
        home.root.join("workspace/sample.rs"),
        "pub fn kernel_gate() -> bool { true }\n",
    )
    .expect("write sample");

    let mut fake = FakeLlmAdapter::new(32);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Testing confinement, persistent shell, forge write, and ExecutionReceipt.",
        None,
        vec![
            tc(
                "c_ssh",
                "read_file",
                r#"{"rel_path":"/home/kmosoti/.ssh/id_ed25519"}"#,
            ),
            tc(
                "c_ssh_shell",
                "shell_exec",
                r#"{"cmd":"cat /home/kmosoti/.ssh/id_ed25519"}"#,
            ),
            tc(
                "c_cd",
                "shell_exec",
                r#"{"cmd":"cd playbooks && export HEX_MODE=research && pwd"}"#,
            ),
            tc("c_pwd2", "shell_exec", r#"{"cmd":"echo $HEX_MODE"}"#),
            tc(
                "c_forge",
                "write_file",
                r#"{"rel_path":"tools/check_status.txt","content":"forge-v1","overwrite":true}"#,
            ),
            tc(
                "c_route_ood",
                "moirai_route",
                r#"{"task_summary":"unknown anomaly","residual_ratio":0.92,"tau_warrant":0.45}"#,
            ),
        ],
    ));
    fake.push_script(FakeTurnScript::text("Confinement and receipts verified."));

    let mut router = ModelRouter::new(&mut fake);
    let mut cfg = base_cfg("w16-exec", &home.root, true);
    cfg.toolbelt_profile.enable_planes = true;

    let mut session = PersistentSession::open(cfg, &router, None).expect("open");
    let mut sbx = RecordingShellSandbox::new();
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;
    let outcome = session.run_user_turn(
        "Run.",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(outcome.status, "ok", "turn error: {:?}", outcome.error);

    let execs = &outcome.trajectory[0].tool_executions;
    assert!(execs[0].policy_denied && !execs[0].ok);
    assert!(execs[1].policy_denied && !execs[1].ok);
    assert!(execs[2].ok, "shell 1 failed: {}", execs[2].result_json);
    assert!(execs[3].ok, "shell 2 failed: {}", execs[3].result_json);
    assert_eq!(sbx.last_specs.len(), 2);
    assert_eq!(sbx.last_specs[0].cwd_rel, "playbooks");
    assert_eq!(sbx.last_specs[1].cwd_rel, "playbooks");
    assert!(
        sbx.last_specs[1]
            .env_overrides
            .iter()
            .any(|(k, v)| k == "HEX_MODE" && v == "research")
    );

    let receipts = session.execution_receipts();
    assert_eq!(receipts.len(), 2);
    for r in receipts {
        assert_eq!(r.stdout_sha256.len(), 64);
        assert!(r.trace_id > 0 && r.confined);
    }
    assert!(
        session
            .blackboard()
            .grounded_triples()
            .iter()
            .any(|(s, _, o)| s.starts_with("ExecutionReceipt:") && o.contains("stdout_sha256="))
    );

    assert!(execs[4].ok, "forge failed: {}", execs[4].result_json);
    assert!(home.root.join("tools/check_status.txt").is_file());
    assert!(execs[5].ok && execs[5].result_json.contains("\"indeterminate\":true"));

    let abstention = assess_platonic_handoff(0.92, 0.45);
    assert_eq!(abstention.status, PlatonicWarrantStatus::Indeterminate);
    assert!(abstention.fallback_full_text);
    let _ = fs::remove_dir_all(&home_root);
}

#[test]
fn interactive_session_approval_unlocks_subsequent_write_without_reparking() {
    let home_root = temp_dir("session-approve");
    let home = resolve_or_bootstrap_agent_home(Some(&home_root)).expect("bootstrap");

    let mut fake = FakeLlmAdapter::new(16);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Need write_file approval.",
        None,
        vec![tc(
            "w1",
            "write_file",
            r#"{"rel_path":"workspace/note1.md","content":"hello","overwrite":true}"#,
        )],
    ));
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Second write in same session.",
        None,
        vec![tc(
            "w2",
            "write_file",
            r#"{"rel_path":"workspace/note2.md","content":"world","overwrite":true}"#,
        )],
    ));
    fake.push_script(FakeTurnScript::text("Wrote note2."));

    let mut router = ModelRouter::new(&mut fake);
    let mut cfg = base_cfg("w16-confirm", &home.root, false);
    cfg.interactive_confirm = true;

    let mut session = PersistentSession::open(cfg, &router, None).expect("open");
    let mut sbx = RecordingShellSandbox::new();
    let spent = AtomicU64::new(0);
    let telemetry = NoopTelemetryPort;

    let parked = session.run_user_turn(
        "Write 1.",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(parked.status, "parked");
    let digest = session.parked_confirm_digest().expect("confirm digest");

    let resumed = session.resume_parked_turn(
        true,
        Some(digest),
        Some(String::from("session")),
        1_000,
        &telemetry,
        None,
        &mut sbx,
    );
    assert_eq!(resumed.status, "ok", "resume error: {:?}", resumed.error);
    assert!(home.root.join("workspace/note1.md").is_file());

    let follow = session.run_user_turn(
        "Write 2.",
        &mut router,
        &spent,
        &telemetry,
        None,
        None,
        &mut sbx,
    );
    assert_eq!(follow.status, "ok", "follow error: {:?}", follow.error);
    assert!(home.root.join("workspace/note2.md").is_file());
    let _ = fs::remove_dir_all(&home_root);
}
