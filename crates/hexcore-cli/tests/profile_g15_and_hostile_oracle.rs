#![forbid(unsafe_code)]

//! Wave 15 Frozen-Proof black-box verifier oracles for `crates/hexcore-cli`:
//! - `W15-H4`: one-shot `hexcore --profile g15` shorthand exits cleanly (`exit 0`).
//! - `W15-H5b`: `hexcore ui walkthrough --offline` emits PNGs across breakpoints
//!   and a schema-valid `hexcore_ui` receipt.
//! - Hostile CLI gates: `ulimit -v 524288` `600 MB` sparse file -> `exit 2`,
//!   `450 MB` stdin -> `exit 2`/`3` (`0 B` stdout), pre-open FIFO -> `exit 1`,
//!   lossless `u64`, strict JSON `-0`/`-1e-60`/`1e39`/`null`, `--input=--smuggled`.

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn hexcore_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hexcore"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-w15-oracle-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn one_shot_shorthand_profile_g15_exits_zero() {
    let cfg_root = temp_dir("profile-g15");
    let cfg_dir = cfg_root.join("hexcore");
    fs::create_dir_all(&cfg_dir).expect("cfg dir");
    fs::write(
        cfg_dir.join("config.toml"),
        concat!(
            "provider = \"local\"\n",
            "model = \"local-default\"\n\n",
            "[profiles.g15]\n",
            "provider = \"acumen\"\n",
            "model = \"qwen4-35b-a3b\"\n",
            "base_url = \"http://127.0.0.1:8090\"\n",
        ),
    )
    .expect("write config.toml");

    // Shorthand flag before prompt: `hexcore --profile g15 --llm-fake --no-fabric "hello"`
    let out = Command::new(hexcore_bin())
        .env("XDG_CONFIG_HOME", &cfg_root)
        .args([
            "--profile",
            "g15",
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "Say hello from g15 profile",
        ])
        .output()
        .expect("run hexcore shorthand --profile g15");

    assert_eq!(
        out.status.code(),
        Some(0),
        "one-shot `hexcore --profile g15` must exit 0; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Explicit `hexcore run --profile g15 ...` must also exit 0.
    let out2 = Command::new(hexcore_bin())
        .env("XDG_CONFIG_HOME", &cfg_root)
        .args([
            "run",
            "--profile",
            "g15",
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "Explicit run with g15 profile",
        ])
        .output()
        .expect("run hexcore run --profile g15");
    assert_eq!(
        out2.status.code(),
        Some(0),
        "explicit `hexcore run --profile g15` must exit 0; stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let _ = fs::remove_dir_all(&cfg_root);
}

#[test]
fn ui_walkthrough_offline_emits_pngs_and_receipt() {
    let out_dir = temp_dir("walkthrough");
    let out = Command::new(hexcore_bin())
        .args([
            "ui",
            "walkthrough",
            "--offline",
            "--out-dir",
            out_dir.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run hexcore ui walkthrough --offline");

    assert_eq!(
        out.status.code(),
        Some(0),
        "ui walkthrough --offline failed; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out_dir.join("pass1_80x24.png").exists());
    assert!(out_dir.join("pass1_120x36.png").exists());
    assert!(out_dir.join("pass1_160x45.png").exists());
    assert!(out_dir.join("pass1_160x45_realms.png").exists());
    assert!(out_dir.join("pass1_web_desktop_1280x880.png").exists());
    assert!(out_dir.join("pass1_web_mobile_390x844.png").exists());
    let receipt_text =
        fs::read_to_string(out_dir.join("w15_hexcore_ui_walkthrough.json")).expect("read receipt");
    assert!(
        receipt_text.contains("\"multimodal_1214_live_verified\": false"),
        "offline walkthrough must never fake live_verified=true"
    );

    // Non-tautological --audit-json parsing: synthetic 1 high + 2 medium defects must appear verbatim.
    let audit_path = out_dir.join("synthetic_audit.json");
    fs::write(
        &audit_path,
        r#"{"rgb_grounded":true,"high_defects":[{"area":"a","issue":"b","fix":"c"}],"medium_defects":[{"area":"d","issue":"e","fix":"f"},{"area":"g","issue":"h","fix":"i"}],"low_defects":[]}"#,
    )
    .expect("write synthetic audit");
    let out_audited = Command::new(hexcore_bin())
        .args([
            "ui",
            "walkthrough",
            "--pass",
            "pass2",
            "--out-dir",
            out_dir.to_str().expect("utf8 path"),
            "--audit-json",
            audit_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run hexcore ui walkthrough --audit-json");
    assert_eq!(out_audited.status.code(), Some(0));
    let audited_receipt =
        fs::read_to_string(out_dir.join("w15_hexcore_ui_walkthrough.json")).expect("read receipt");
    assert!(audited_receipt.contains("\"multimodal_1214_live_verified\": true"));
    assert!(audited_receipt.contains("\"pass2_high_defects\": 1"));
    assert!(audited_receipt.contains("\"pass2_medium_defects\": 2"));
    assert!(audited_receipt.contains("\"web_png_frames_audited\": 2"));
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn hostile_cli_gates_ulimit_sparse_fifo_json_and_smuggled_flag() {
    let dir = temp_dir("hostile");

    // 1. 600 MB sparse file + 450 MB stdin in --format json -> exit 2, 0 B stderr, JSON stdout
    let sparse = dir.join("sparse-600mb.json");
    {
        let f = File::create(&sparse).expect("create sparse");
        f.set_len(600 * 1024 * 1024).expect("set_len 600MB");
    }
    let out_sparse = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "ulimit -v 524288 && '{}' voc evaluate --input '{}' --format json",
            hexcore_bin().display(),
            sparse.display()
        ))
        .output()
        .expect("run sparse ulimit gate");
    assert_eq!(
        out_sparse.status.code(),
        Some(2),
        "600 MB sparse file must exit 2, got {:?}",
        out_sparse.status.code()
    );
    assert!(
        out_sparse.stderr.is_empty(),
        "600 MB sparse --format json must emit 0 B stderr, got {}",
        String::from_utf8_lossy(&out_sparse.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_sparse.stdout).contains("input_too_large"),
        "600 MB sparse --format json must emit structured input_too_large on stdout"
    );

    let out_stdin = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "head -c 471859200 /dev/zero | ( ulimit -v 524288 && '{}' voc evaluate --format json )",
            hexcore_bin().display()
        ))
        .output()
        .expect("run 450 MB stdin ulimit gate");
    assert_eq!(out_stdin.status.code(), Some(2));
    assert!(
        out_stdin.stderr.is_empty(),
        "450 MB stdin --format json must emit 0 B stderr, got {}",
        String::from_utf8_lossy(&out_stdin.stderr)
    );
    assert!(String::from_utf8_lossy(&out_stdin.stdout).contains("input_too_large"));

    // 2. Pre-open FIFO -> exit 1 or 2 without blocking
    let fifo = dir.join("hostile.fifo");
    let mkfifo = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(mkfifo.success());
    let out_fifo = Command::new(hexcore_bin())
        .args([
            "voc",
            "evaluate",
            "--input",
            fifo.to_str().expect("fifo path"),
        ])
        .output()
        .expect("run fifo gate");
    assert!(
        matches!(out_fifo.status.code(), Some(1 | 2)),
        "FIFO must be rejected pre-open with exit 1/2, got {:?}",
        out_fifo.status.code()
    );

    // 3. Strict JSON rejects -0, -1e-60, 1e39, null
    for bad in [
        r#"{"step_index":-0,"entropy_bps":100,"max_steps":4}"#,
        r#"{"step_index":-1e-60,"entropy_bps":100,"max_steps":4}"#,
        r#"{"step_index":1e39,"entropy_bps":100,"max_steps":4}"#,
        r#"{"step_index":null,"entropy_bps":100,"max_steps":4}"#,
    ] {
        let mut child = Command::new(hexcore_bin())
            .args(["voc", "evaluate"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn voc evaluate");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(bad.as_bytes())
            .expect("write bad json");
        let out = child.wait_with_output().expect("wait");
        assert_ne!(
            out.status.code(),
            Some(0),
            "strict JSON must reject `{bad}`"
        );
    }

    // 4. --input=--smuggled rejection
    let out_smuggled = Command::new(hexcore_bin())
        .args(["voc", "evaluate", "--input=--smuggled"])
        .output()
        .expect("run smuggled flag gate");
    assert_ne!(
        out_smuggled.status.code(),
        Some(0),
        "--input=--smuggled must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);
}
