#![forbid(unsafe_code)]

//! Black-box CLI verification for `hexcore capabilities` schema honesty, clean `--help` output,
//! ergonomic short flags, `--no-bars -C /` & `$HOME` confinement gates, duplicate `-C` rejection,
//! and fail-closed retired subcommands.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use hexcore_app::Json;

fn hexcore_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hexcore")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(hexcore_bin())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn hexcore")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hx-cli-ux-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn capabilities_introspection_emits_14_honest_descriptors_without_stale_pipe_schemas() {
    let out = run_cli(&["capabilities", "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let doc = Json::parse(&String::from_utf8_lossy(&out.stdout)).expect("valid json");
    assert_eq!(doc.field("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(doc.field("binary").and_then(Json::as_str), Some("hexcore"));
    let caps = doc
        .field("capabilities")
        .and_then(Json::as_array)
        .expect("capabilities array");
    assert_eq!(caps.len(), 14);
    for cap in caps {
        let cli_cmd = cap
            .field("cli_command")
            .and_then(Json::as_str)
            .unwrap_or("");
        let in_schema = cap
            .field("input_schema")
            .and_then(Json::as_str)
            .unwrap_or("");
        let out_schema = cap
            .field("output_schema")
            .and_then(Json::as_str)
            .unwrap_or("");
        if cli_cmd.starts_with("library-only") {
            for stale in ["--input", "--binary-sgnt", "exit 3", "stdin"] {
                assert!(
                    !in_schema.contains(stale) && !out_schema.contains(stale),
                    "library-only capability `{cli_cmd}` leaked stale pipe schema `{stale}`"
                );
            }
        }
    }

    let ndjson = run_cli(&["capabilities", "--format", "ndjson"]);
    assert_eq!(ndjson.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ndjson.stdout).lines().count(), 14);

    let text = run_cli(&["capabilities", "--format", "text"]);
    assert_eq!(text.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&text.stdout).starts_with("ID\tLAYER\tAPI_SURFACE\tCLI_COMMAND")
    );

    for bad in [
        &["capabilities", "--bogus-flag"][..],
        &["capabilities", "--format", "json", "--format", "text"][..],
        &["capabilities", "--output", "--"][..],
    ] {
        assert_eq!(
            run_cli(bad).status.code(),
            Some(2),
            "expected exit 2 on {bad:?}"
        );
    }
}

#[test]
fn help_short_flags_nobars_root_duplicate_cd_and_retired_subcommands_behave_cleanly() {
    let help = run_cli(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("Quick Start:"));
    assert!(help_txt.contains("-r, --reasoning"));
    assert!(help_txt.contains("-t, --tier"));
    assert!(help_txt.contains("--ask"));
    assert!(help_txt.contains("--full-tools | --minimal-tools"));
    for evicted in [
        "wave8-eval",
        "cows gate",
        "cows harvest",
        "warrant assess",
        "voc evaluate",
    ] {
        assert!(
            !help_txt.contains(evicted),
            "`hexcore --help` must not advertise evicted swarm gutter `{evicted}`"
        );
    }

    // 1. Retired single-word subcommands and `daemon "<prompt>"` fail closed with exit 2.
    for rejected in [
        &["cows"][..],
        &["eval"][..],
        &["wave8-eval"][..],
        &["dialect"][..],
        &["council"][..],
        &["warrant"][..],
        &["reasoning"][..],
        &["voc"][..],
        &["prefix"][..],
        &["ui"][..],
        &["--llm-fake", "cows"][..],
        &["daemon", "unexpected prompt"][..],
    ] {
        let out = run_cli(rejected);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 on {rejected:?}, got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let dir = temp_dir("short-flags-and-nobars");
    let repo_a = dir.join("a").join("dup");
    let repo_b = dir.join("b").join("dup");
    fs::create_dir_all(&repo_a).expect("mkdir a/dup");
    fs::create_dir_all(&repo_b).expect("mkdir b/dup");
    fs::write(repo_a.join("README.md"), "# Demo A\n").expect("write readme");

    // 2. Duplicate basename across `-C` fails closed (`exit 2`) instead of overwriting in BTreeMap.
    let dup_out = run_cli(&[
        "--llm-fake",
        "-C",
        repo_a.to_str().unwrap(),
        "-C",
        repo_b.to_str().unwrap(),
        "check dup",
    ]);
    assert_eq!(dup_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&dup_out.stderr).contains("duplicate workspace alias `dup`"),
        "stderr={}",
        String::from_utf8_lossy(&dup_out.stderr)
    );

    // 3. `-C /` without `--no-bars` fails closed (`exit 1`), while `--no-bars -C /` succeeds (`exit 0`).
    let root_denied = Command::new(hexcore_bin())
        .env("HEXCORE_AGENT_HOME", &dir)
        .args([
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "--max-turns",
            "1",
            "-C",
            "/",
            "probe root without no-bars",
        ])
        .output()
        .expect("probe -C / without --no-bars");
    assert_ne!(root_denied.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&root_denied.stderr).contains("unconfined workspace root `/`"),
        "stderr={}",
        String::from_utf8_lossy(&root_denied.stderr)
    );

    let root_allowed = Command::new(hexcore_bin())
        .env("HEXCORE_AGENT_HOME", &dir)
        .args([
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "--max-turns",
            "1",
            "--no-bars",
            "-C",
            "/",
            "probe root under no-bars",
        ])
        .output()
        .expect("probe --no-bars -C /");
    assert_eq!(
        root_allowed.status.code(),
        Some(0),
        "`--no-bars -C /` must succeed; stderr={}",
        String::from_utf8_lossy(&root_allowed.stderr)
    );

    // 4. `-C $HOME` fails without `--no-bars` and succeeds with `--no-bars` (exercising multi-turn tool call).
    let fake_home = dir.join("fake_home");
    fs::create_dir_all(&fake_home).expect("mkdir fake_home");
    fs::write(fake_home.join("notes.md"), "home note\n").expect("write home note");
    let home_denied = Command::new(hexcore_bin())
        .env("HOME", &fake_home)
        .env("HEXCORE_AGENT_HOME", &dir)
        .args([
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "-C",
            fake_home.to_str().unwrap(),
            "probe home without no-bars",
        ])
        .output()
        .expect("probe -C $HOME without --no-bars");
    assert_ne!(home_denied.status.code(), Some(0));

    let home_allowed = Command::new(hexcore_bin())
        .env("HOME", &fake_home)
        .env("HEXCORE_AGENT_HOME", &dir)
        .args([
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "--no-bars",
            "-C",
            fake_home.to_str().unwrap(),
            "probe home under no-bars",
        ])
        .output()
        .expect("probe --no-bars -C $HOME");
    assert_eq!(
        home_allowed.status.code(),
        Some(0),
        "`--no-bars -C $HOME` must succeed; stderr={}",
        String::from_utf8_lossy(&home_allowed.stderr)
    );

    // 5. Short flags `-t`, `-r`, `-C` execute end-to-end with mode/context-aware defaults.
    let run_out = Command::new(hexcore_bin())
        .env("HEXCORE_AGENT_HOME", &dir)
        .args([
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "-t",
            "flex",
            "-r",
            "max",
            "-C",
            repo_a.to_str().expect("utf8"),
            "Summarize workspace with full default toolbelt",
        ])
        .output()
        .expect("run shorthand with short flags");
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "short-flag run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}
