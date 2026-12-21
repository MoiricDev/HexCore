#![forbid(unsafe_code)]

//! Room-1 black-box CLI oracle suite for Wave 14 sovereign remote mesh streaming,
//! non-destructive named profiles (`hexcore config profile list|show|use|set`),
//! `hexcore run --profile <name>`,
//! and Carbon High hardening probes (`ulimit`-safe bounded reads, `1e39`/`1e309`,
//! `null`, `-0`/`-0.0`/`-1e-60`, leading-zero/`+`, `--input` smuggling, secrets).

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use hexcore_app::parse_json_document_strict;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn hexcore_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hexcore"))
}

fn temp_test_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "hexcore-w14-cli-oracle-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn run_hexcore(
    args: &[&str],
    cfg_path: &Path,
    cred_path: &Path,
    extra_env: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
) -> Output {
    let mut cmd = Command::new(hexcore_bin());
    cmd.args(args)
        .env("HEXCORE_CONFIG_PATH", cfg_path)
        .env("HEXCORE_CREDENTIALS_PATH", cred_path)
        .env_remove("ACUMEN_API_KEY")
        .env_remove("FIREWORKS_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(input) = stdin_bytes {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn hexcore");
        let mut stdin = child.stdin.take().expect("stdin");
        let owned = input.to_vec();
        let writer = thread::spawn(move || {
            let _ = stdin.write_all(&owned);
            let _ = stdin.flush();
        });
        let output = child.wait_with_output().expect("wait hexcore");
        let _ = writer.join();
        output
    } else {
        cmd.stdin(Stdio::null());
        cmd.output().expect("run hexcore")
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut header_block = String::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read req line");
        if n == 0 {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
        header_block.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    if content_len > 0 {
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).expect("read req body");
        header_block.push_str(&String::from_utf8_lossy(&body));
    }
    header_block
}

#[test]
fn named_profiles_cli_preserves_fireworks_default_and_routes_acumen_sovereign_run_and_verify() {
    let dir = temp_test_dir("profiles-e2e");
    let cfg_path = dir.join("config.toml");
    let cred_path = dir.join("credentials.env");

    // Start a mock Acumen mesh HTTP server serving POST /v1/chat/completions (streaming SSE).
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock acumen");
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}/v1");

    let (seen_auth_tx, seen_auth_rx) = mpsc::channel::<String>();
    let server = thread::spawn(move || {
        // 1. POST /v1/chat/completions
        let (mut s_chat, _) = listener.accept().expect("accept chat");
        let req_chat = read_http_request(&mut s_chat);
        seen_auth_tx.send(req_chat).unwrap();
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"sovereign-\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"mesh-ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":2}}\n\n",
            "data: [DONE]\n\n"
        );
        let resp_chat = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Acumen-Draft-Tau: 2.50\r\nX-Acumen-Capsule-Epoch: 11\r\nX-Acumen-Gpu-Nvml-Uj: 310000\r\nX-Acumen-Cpu-Rapl-Uj: 120000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sse.len(),
            sse
        );
        s_chat.write_all(resp_chat.as_bytes()).unwrap();
        s_chat.flush().unwrap();
    });

    // Step 1: Set top-level Fireworks defaults
    let out_set = run_hexcore(
        &[
            "config",
            "set",
            "--provider",
            "fireworks",
            "--model",
            "accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b",
            "--service-tier",
            "spot",
        ],
        &cfg_path,
        &cred_path,
        &[],
        None,
    );
    assert!(
        out_set.status.success(),
        "config set failed: {}",
        String::from_utf8_lossy(&out_set.stderr)
    );

    // Step 2: Add non-destructive named profile `g15`
    let out_prof_set = run_hexcore(
        &[
            "config",
            "profile",
            "set",
            "g15",
            "--provider",
            "acumen",
            "--model",
            "acumen-edge-4b",
            "--base-url",
            &endpoint,
            "--max-tokens",
            "512",
            "--show-reasoning",
            "false",
        ],
        &cfg_path,
        &cred_path,
        &[],
        None,
    );
    assert!(
        out_prof_set.status.success(),
        "config profile set failed: {}",
        String::from_utf8_lossy(&out_prof_set.stderr)
    );

    // Step 3: Verify `config profile list --format json` & `config profile show g15 --format json` (0 B stderr!)
    let out_list = run_hexcore(
        &["config", "profile", "list", "--format", "json"],
        &cfg_path,
        &cred_path,
        &[],
        None,
    );
    assert!(out_list.status.success());
    assert!(
        out_list.stderr.is_empty(),
        "profile list must emit 0 B stderr on pipes, got: {}",
        String::from_utf8_lossy(&out_list.stderr)
    );
    let list_json =
        parse_json_document_strict(std::str::from_utf8(&out_list.stdout).unwrap().trim())
            .expect("valid profile list json");
    assert_eq!(list_json.field("ok").and_then(|v| v.as_bool()), Some(true));

    let out_show = run_hexcore(
        &["config", "profile", "show", "g15", "--format", "json"],
        &cfg_path,
        &cred_path,
        &[],
        None,
    );
    assert!(out_show.status.success());
    assert!(out_show.stderr.is_empty());
    let show_json =
        parse_json_document_strict(std::str::from_utf8(&out_show.stdout).unwrap().trim())
            .expect("valid profile show json");
    assert_eq!(
        show_json.field("provider").and_then(|v| v.as_str()),
        Some("acumen")
    );
    assert_eq!(
        show_json.field("model").and_then(|v| v.as_str()),
        Some("acumen-edge-4b")
    );

    // Step 4: `config profile use g15` MUST preserve top-level `provider = "fireworks"` untouched!
    let out_use = run_hexcore(
        &["config", "profile", "use", "g15"],
        &cfg_path,
        &cred_path,
        &[],
        None,
    );
    assert!(
        out_use.status.success(),
        "profile use failed: {}",
        String::from_utf8_lossy(&out_use.stderr)
    );
    let raw_cfg = fs::read_to_string(&cfg_path).expect("read config.toml");
    assert!(raw_cfg.contains("provider = \"fireworks\""));
    assert!(raw_cfg.contains("active_profile = \"g15\""));
    assert!(raw_cfg.contains("[profiles.g15]"));

    // Step 5: Write 0600 credentials.env (never stored in config.toml!)
    fs::write(&cred_path, "acumen=cred_store_acumen_token\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Step 6: `hexcore run --profile g15` routes directly through sovereign AcumenClient
    // WITHOUT requiring `--features cloud-openai`!
    let out_run = run_hexcore(
        &[
            "run",
            "--profile",
            "g15",
            "--no-fabric",
            "--no-hierarchy",
            "hello mesh",
        ],
        &cfg_path,
        &cred_path,
        &[],
        None,
    );
    assert!(
        out_run.status.success(),
        "sovereign acumen run failed: {}",
        String::from_utf8_lossy(&out_run.stderr)
    );
    let run_stdout = String::from_utf8(out_run.stdout).unwrap();
    assert!(
        run_stdout.contains("sovereign-mesh-ok"),
        "expected streamed output, got: {run_stdout}"
    );
    let seen_req = seen_auth_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(seen_req.contains("Authorization: Bearer cred_store_acumen_token\r\n"));

    server.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn carbon_high_hardening_enforces_bounded_reads_float_overflow_secret_refusal_and_strict_flags() {
    let dir = temp_test_dir("carbon-hardening");
    let cfg_path = dir.join("config.toml");
    let cred_path = dir.join("credentials.env");

    // 1. Secret key in config.toml rejected fail-closed by `run` and `config show`
    fs::write(
        &cfg_path,
        "provider = \"acumen\"\napi_key = \"forbidden_secret\"\n",
    )
    .unwrap();
    for cmd_args in [vec!["config", "show"], vec!["run", "--llm-fake", "hi"]] {
        let out = run_hexcore(&cmd_args, &cfg_path, &cred_path, &[], None);
        assert!(
            !out.status.success(),
            "must fail closed when config.toml contains api_key: {cmd_args:?}"
        );
    }
    let _ = fs::remove_file(&cfg_path);

    // 2. CLI argv secret flags (`--api-key`, `--bearer-token`), duplicate flags, dangling `--`,
    //    `--input` on non-input commands, and leading-zero/`+` numerics all exit 2.
    for bad_args in [
        vec!["run", "--api-key", "secret", "hi"],
        vec!["run", "--bearer-token", "secret", "hi"],
        vec!["run", "--profile", "a", "--profile", "b", "hi"],
        vec!["run", "--profile", "--", "hi"],
        vec!["run", "--max-tokens", "05", "hi"],
        vec!["run", "--max-tokens", "+5", "hi"],
        vec!["run", "--budget-usd", "1e39", "hi"],
        vec!["run", "--budget-usd", "1e309", "hi"],
        vec!["config", "profile", "list", "--input", "-"],
        vec![
            "config", "profile", "list", "--format", "json", "--format", "text",
        ],
        vec!["config", "profile", "list", "--"],
        vec!["config", "profile", "show", "g15", "--input", "-"],
        vec!["config", "profile", "use", "g15", "--input", "-"],
        vec!["config", "profile", "use", "--"],
        vec!["config", "profile", "set", "g15", "--api-key", "nope"],
        vec!["config", "profile", "set", "g15", "--max-tokens", "08"],
        vec!["config", "profile", "set", "g15", "--max-tokens", "+8"],
        vec!["attach", "--verify", "--input", "-"],
        vec!["attach", "--verify", "--verify"],
        vec!["attach", "--verify", "--socket", "test.sock"],
        vec!["attach", "--profile", "g15", "--format", "json"],
        vec!["attach", "--profile", "--"],
        vec!["capabilities", "--input", "-"],
        vec!["run", "-i", "cannot-combine-interactive-with-explicit-run"],
        vec!["daemon", "unexpected-positional-prompt"],
    ] {
        let out = run_hexcore(&bad_args, &cfg_path, &cred_path, &[], None);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. `JsonObjectToolCallParser` and `parse_json_document_strict` reject duplicate keys, null, -0.0, and float overflow
    {
        use hexcore_app::{JsonObjectToolCallParser, ToolCallParser as _};
        let parser = JsonObjectToolCallParser;
        for bad_tool_json in [
            r#"{"name":"t","arguments":{"n":1e39}}"#,
            r#"{"name":"t","arguments":{"n":1e309}}"#,
            r#"{"name":"t","arguments":{"n":-0.0}}"#,
            r#"{"name":"t","arguments":{"n":-1e-60}}"#,
            r#"{"name":"t","arguments":{"n":null}}"#,
            r#"{"name":"t","arguments":{"a":1,"a":2}}"#,
        ] {
            assert!(
                parser.parse_tool_calls(bad_tool_json).is_err(),
                "expected strict rejection for `{bad_tool_json}`"
            );
        }
    }

    // 5. Bounded input read: 600 MB sparse file MUST fail closed immediately with exit 2 (zero OOM!)
    let sparse_path = dir.join("sparse-600mb.json");
    {
        let f = fs::File::create(&sparse_path).unwrap();
        f.set_len(600 * 1024 * 1024).unwrap();
    }
    let out_sparse = run_hexcore(
        &[
            "cows",
            "gate",
            "--input",
            sparse_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        &cfg_path,
        &cred_path,
        &[],
        None,
    );
    assert_eq!(
        out_sparse.status.code(),
        Some(2),
        "600 MB sparse input must fail closed with exit 2, stderr={}",
        String::from_utf8_lossy(&out_sparse.stderr)
    );

    // 6. Bounded stdin read: > 4 MiB piped input MUST fail closed with exit 2
    let oversized_stdin = vec![b' '; 5 * 1024 * 1024];
    let out_pipe = run_hexcore(
        &["cows", "gate", "--input", "-", "--format", "json"],
        &cfg_path,
        &cred_path,
        &[],
        Some(&oversized_stdin),
    );
    assert_eq!(
        out_pipe.status.code(),
        Some(2),
        "5 MiB stdin must fail closed with exit 2, stderr={}",
        String::from_utf8_lossy(&out_pipe.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}
