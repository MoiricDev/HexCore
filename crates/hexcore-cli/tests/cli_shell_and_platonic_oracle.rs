#![forbid(unsafe_code)]

//! Wave 16 Track 2 Frozen-Proof black-box verifier oracles for `crates/hexcore-cli`:
//! - `hexcore home init|status|bootstrap-spec` creates confined home layout without `.sh`/`.py`.
//! - Running `hexcore --llm-fake --no-fabric --no-hierarchy "<prompt>"` without `--repo`
//!   automatically binds confined `hexagent` home and exits `0`.
//! - Mode-aware grounded system prompts (`--mode chat|research|engineer`) and `--improve`
//!   replace the 10-word placeholder and incorporate Platonic Reasoning (`arXiv:2611.41696`).
//! - `hexcore ui walkthrough --offline` produces >= 4 populated Wave 16 TUI PNGs.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use hexcore_runtime::platonic::{OperatingPosture, mode_system_prompt};

fn hexcore_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hexcore"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-w16-cli-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn home_init_and_omitted_repo_run_bind_confined_agent_home() {
    let home_dir = temp_dir("home-init");
    let out = Command::new(hexcore_bin())
        .args([
            "home",
            "init",
            "--dir",
            home_dir.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run hexcore home init");
    assert_eq!(
        out.status.code(),
        Some(0),
        "hexcore home init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for sub in ["workspace", "playbooks", "tools", "vault"] {
        assert!(
            home_dir.join(sub).is_dir(),
            "missing confined home subdir `{sub}`"
        );
    }

    let spec_out = Command::new(hexcore_bin())
        .args(["home", "bootstrap-spec"])
        .output()
        .expect("run hexcore home bootstrap-spec");
    assert_eq!(spec_out.status.code(), Some(0));
    let spec_txt = String::from_utf8_lossy(&spec_out.stdout);
    assert!(spec_txt.contains("/home/hexagent"));

    // Run without `--repo`: must succeed against confined agent home.
    let run_out = Command::new(hexcore_bin())
        .env("HEXCORE_AGENT_HOME", &home_dir)
        .args([
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "Inspect confined workspace",
        ])
        .output()
        .expect("run omitted repo");
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "omitted --repo run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let _ = fs::remove_dir_all(&home_dir);
}

#[test]
fn mode_prompts_are_grounded_and_platonic_and_walkthrough_emits_4_plus_frames() {
    let chat = mode_system_prompt(OperatingPosture::Chat, None);
    let research = mode_system_prompt(OperatingPosture::Research, None);
    let engineer = mode_system_prompt(OperatingPosture::Engineer, None);

    for p in [&chat, &research, &engineer] {
        assert!(
            p.len() > 200,
            "system prompt must not be a stub placeholder"
        );
        assert!(!p.eq_ignore_ascii_case(
            "You are HexCore, a concise, accurate Sans-I/O engineering assistant."
        ));
    }
    assert!(research.contains("2611.41696") || research.contains("Platonic"));
    assert!(research.contains("Indeterminate"));
    assert!(engineer.contains("ExecutionReceipt"));

    // `--mode research` CLI run
    let home_dir = temp_dir("mode-research");
    let res = Command::new(hexcore_bin())
        .env("HEXCORE_AGENT_HOME", &home_dir)
        .args([
            "run",
            "--mode",
            "research",
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "Assess Platonic handoff warrant",
        ])
        .output()
        .expect("run --mode research");
    assert_eq!(res.status.code(), Some(0));

    // `ui walkthrough --offline` emits >= 4 Wave 16 populated TUI PNGs
    let walk_dir = temp_dir("walkthrough-w16");
    let walk = Command::new(hexcore_bin())
        .args([
            "ui",
            "walkthrough",
            "--offline",
            "--out-dir",
            walk_dir.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run ui walkthrough");
    assert_eq!(
        walk.status.code(),
        Some(0),
        "walkthrough failed: {}",
        String::from_utf8_lossy(&walk.stderr)
    );
    for png in [
        "pass1_80x24.png",
        "pass1_120x36.png",
        "pass1_160x45.png",
        "pass1_160x45_realms.png",
        "pass1_160x45_tool_diff.png",
        "pass1_160x45_approval.png",
    ] {
        assert!(
            walk_dir.join(png).is_file(),
            "missing walkthrough PNG {png}"
        );
    }

    let _ = fs::remove_dir_all(&home_dir);
    let _ = fs::remove_dir_all(&walk_dir);
}
