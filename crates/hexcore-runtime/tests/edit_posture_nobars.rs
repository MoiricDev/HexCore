//! End-to-end integration tests for [`EditPosture`] (`ReadOnly`, `AskEdits`,
//! `AutoWorkspace`, `NoBars`), unconfined host `shell_exec` receipts, and
//! absolute host path reads/writes/edits when `NoBars` is explicitly armed.

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::AtomicU64;

use hexcore_ports::containment::EditPosture;
use hexcore_ports::telemetry::NoopTelemetryPort;
use hexcore_runtime::workspace_tools::{process_edit_posture, set_process_edit_posture};
use hexcore_runtime::{ModelRouter, SessionConfig, SessionDriver};
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};

struct PostureResetGuard;
impl Drop for PostureResetGuard {
    fn drop(&mut self) {
        set_process_edit_posture(EditPosture::AskEdits);
    }
}

#[test]
fn nobars_executes_unconfined_host_shell_and_absolute_fs_tools() {
    let _reset = PostureResetGuard;
    let base = std::env::temp_dir().join(format!("hexcore-nobars-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo_dir = base.join("mounted_repo");
    let host_dir = base.join("outside_host");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&host_dir).expect("mkdir host");
    let host_file = host_dir.join("note.txt");
    let host_file_str = host_file.to_string_lossy().into_owned();

    let mut repos = BTreeMap::new();
    repos.insert(
        String::from("app"),
        fs::canonicalize(&repo_dir).expect("canon repo"),
    );

    set_process_edit_posture(EditPosture::NoBars);
    assert_eq!(process_edit_posture(), EditPosture::NoBars);
    assert_eq!(
        EditPosture::NoBars.warning_banner(),
        Some("⚠ NO_BARS · FULL HOST ACCESS")
    );

    let mut fake = FakeLlmAdapter::new(8);
    fake.push_script(FakeTurnScript::reasoning_with_tools(
        "Running host shell_exec and absolute host write/read/edit in NO_BARS mode.",
        None,
        vec![
            FakeToolCall {
                call_id: String::from("c_shell"),
                tool_name: String::from("shell_exec"),
                args_json: String::from(
                    r#"{"cmd":"printf 'nobars_ok sk-secret1234567890abcdef'"}"#,
                ),
            },
            FakeToolCall {
                call_id: String::from("c_write"),
                tool_name: String::from("write_file"),
                args_json: format!(
                    r#"{{"rel_path":"{host_file_str}","content":"line1\nold_val\n"}}"#
                ),
            },
            FakeToolCall {
                call_id: String::from("c_edit"),
                tool_name: String::from("edit_file"),
                args_json: format!(
                    r#"{{"rel_path":"{host_file_str}","hunks":[{{"search":"old_val","replace":"new_val"}}]}}"#
                ),
            },
            FakeToolCall {
                call_id: String::from("c_read"),
                tool_name: String::from("read_file"),
                args_json: format!(r#"{{"rel_path":"{host_file_str}"}}"#),
            },
        ],
    ));
    fake.push_script(FakeTurnScript::text(
        "All NO_BARS host operations verified.",
    ));

    let cfg = SessionConfig::new(
        "nobars-test",
        "You are a test agent.",
        "verify nobars host access",
        "fake",
        "llm-fake",
        4,
        256,
        repos,
        false,
        true,
    );
    let spent = AtomicU64::new(0);
    let mut router = ModelRouter::new(&mut fake);
    let outcome = SessionDriver::run(&mut router, &cfg, &spent, &NoopTelemetryPort, None, None);

    assert!(
        outcome.error.is_none(),
        "unexpected session error: {:?}",
        outcome.error
    );
    assert_eq!(
        outcome.final_visible,
        "All NO_BARS host operations verified."
    );

    // Verify shell_exec ran unconfined on host with confined:false receipt and secret redaction.
    let shell_trace = outcome.trajectory[0]
        .tool_executions
        .iter()
        .find(|t| t.tool_name == "shell_exec")
        .expect("shell_exec trace");
    assert!(
        shell_trace.ok,
        "shell_exec failed: {}",
        shell_trace.result_json
    );
    assert!(
        shell_trace.result_json.contains("\"confined\":false"),
        "expected confined:false in receipt: {}",
        shell_trace.result_json
    );
    assert!(
        shell_trace.result_json.contains("\"exit_code\":0"),
        "expected exit_code:0 in receipt: {}",
        shell_trace.result_json
    );
    assert!(
        shell_trace.result_json.contains("nobars_ok"),
        "expected stdout payload: {}",
        shell_trace.result_json
    );
    assert!(
        shell_trace.result_json.contains("[REDACTED]")
            && !shell_trace
                .result_json
                .contains("sk-secret1234567890abcdef"),
        "expected secret redaction in NO_BARS shell output: {}",
        shell_trace.result_json
    );

    // Verify absolute host write_file, edit_file, and read_file succeeded outside mounted repo.
    let read_trace = outcome.trajectory[0]
        .tool_executions
        .iter()
        .find(|t| t.tool_name == "read_file")
        .expect("read_file trace");
    assert!(
        read_trace.ok,
        "read_file failed: {}",
        read_trace.result_json
    );
    assert!(read_trace.result_json.contains("new_val"));
    assert_eq!(
        fs::read_to_string(&host_file).expect("read host file"),
        "line1\nnew_val\n"
    );

    let _ = fs::remove_dir_all(&base);
}
