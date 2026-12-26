#![forbid(unsafe_code)]

//! Verifier oracles for CLI help/toolbelt alignment and UDS `list_models` catalog hygiene.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hexcore_protocol::{ResponseBody, ResponseResult, decode_response};

static CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn hexcore_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hexcore"))
}

fn temp_root(tag: &str) -> PathBuf {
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
    let n = CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = base.join(format!("hxc-{tag}-{:x}-{n}", std::process::id()));
    if root.exists() {
        fs::remove_dir_all(&root).expect("clean old cli test dir");
    }
    fs::create_dir_all(&root).expect("create cli test dir");
    root
}

#[test]
fn v1_list_models_includes_configured_profile_and_acumen_models() {
    let root = temp_root("models");
    let runtime_dir = root.join("r");
    let state_dir = root.join("s");
    let home_dir = root.join("h");
    let repo_dir = root.join("w");
    for d in [&runtime_dir, &state_dir, &home_dir, &repo_dir] {
        fs::create_dir_all(d).expect("mkdir");
    }
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let cfg_path = root.join("config.toml");
    let creds_path = root.join("creds.env");
    let script_path = root.join("script.json");
    let sock_path = runtime_dir.join("hexcore/daemon.sock");
    fs::write(&script_path, r#"{"turns":[{"visible":"Ready."}]}"#).expect("write script");
    let cfg_toml = concat!(
        "provider = \"fireworks\"\n",
        "model = \"accounts/fireworks/models/deepseek-v4p1-flash-1214\"\n\n",
        "[profiles.acumen-edge]\n",
        "provider = \"acumen\"\n",
        "model = \"qwen3-4b-instruct-2507-q4k\"\n\n",
        "[profiles.custom-work]\n",
        "provider = \"fireworks\"\n",
        "model = \"accounts/fireworks/models/custom-team-model\"\n",
    );
    fs::write(&cfg_path, cfg_toml).expect("write config.toml");

    let mut child = Command::new(hexcore_bin())
        .args([
            "daemon",
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "--edit-mode",
            "ask-edits",
            "--repo",
        ])
        .arg(format!("ws={}", repo_dir.display()))
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("HEXCORE_STATE_DIR", &state_dir)
        .env("HEXCORE_CONFIG_PATH", &cfg_path)
        .env("HEXCORE_CREDENTIALS_PATH", &creds_path)
        .env("HEXCORE_AGENT_HOME", &home_dir)
        .env("HEXCORE_FAKE_SCRIPT_PATH", &script_path)
        .env_remove("HEXCORE_SANDBOX_ROOT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    let deadline = Instant::now() + Duration::from_secs(12);
    let stream = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut err = String::new();
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut err);
            }
            panic!("daemon exited early with {status}: {err}");
        }
        if let Ok(s) = UnixStream::connect(&sock_path) {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for daemon UDS"
        );
        std::thread::sleep(Duration::from_millis(20));
    };

    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("set write timeout");
    let mut writer = stream.try_clone().expect("clone stream");
    let mut reader = BufReader::new(stream);

    writer
        .write_all(
            b"{\"v\":1,\"id\":1,\"op\":\"hello\",\"major\":1,\"minor\":0,\"client_kind\":\"verifier\",\"caps\":[]}\n",
        )
        .expect("write hello");
    writer.flush().expect("flush hello");
    let mut hello_line = String::new();
    reader.read_line(&mut hello_line).expect("read hello");
    let hello_env = decode_response(hello_line.trim()).expect("decode hello");
    assert!(matches!(
        hello_env.body,
        ResponseBody::Ok(ResponseResult::Hello { .. })
    ));

    writer
        .write_all(b"{\"v\":1,\"id\":2,\"op\":\"list_models\"}\n")
        .expect("write list_models");
    writer.flush().expect("flush list_models");
    let mut models_line = String::new();
    reader
        .read_line(&mut models_line)
        .expect("read list_models");
    let models_env = decode_response(models_line.trim()).expect("decode list_models");

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);

    let ResponseBody::Ok(ResponseResult::ListModels {
        models,
        active_model_id,
    }) = models_env.body
    else {
        panic!("expected ok list_models, got {:?}", models_env.body);
    };
    assert_eq!(active_model_id, "runner");
    let model_ids: Vec<&str> = models.iter().map(|m| m.model_id.as_str()).collect();
    assert!(
        model_ids.contains(&"runner"),
        "list_models must expose default system profile `runner`; got {model_ids:?}"
    );
    for forbidden_raw in [
        "qwen3-4b-instruct-2507-q4k",
        "accounts/fireworks/models/custom-team-model",
        "acumen-sovereign",
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
    ] {
        assert!(
            !model_ids.contains(&forbidden_raw),
            "list_models must never leak raw vendor SKU `{forbidden_raw}`; got {model_ids:?}"
        );
    }
}

#[test]
fn cli_help_reports_13_core_tools_and_flags_unwired_surfaces() {
    let out = Command::new(hexcore_bin())
        .arg("--help")
        .output()
        .expect("run hexcore --help");
    assert!(out.status.success(), "hexcore --help failed");
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert!(
        stdout.contains("13-tool"),
        "CLI help must advertise 13-tool core:\n{stdout}"
    );
    assert!(
        !stdout.contains("14-tool") && !stdout.contains("16-tool"),
        "CLI help must not advertise stale 14-tool/16-tool core count:\n{stdout}"
    );
    assert!(
        !stdout.contains("| hexcore <ci | mcp | rpc>"),
        "CLI help must remove or explicitly flag unwired `ci | mcp | rpc` surfaces:\n{stdout}"
    );
}

#[cfg(feature = "cloud-openai")]
#[test]
fn daemon_profile_tandem_boots_active_session_and_pool_in_tandem() {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    for (tag, cfg_toml) in [
        (
            "with-table",
            concat!(
                "active_profile = \"runner\"\n",
                "provider = \"fireworks\"\n",
                "service_tier = \"flex\"\n\n",
                "[profiles.runner]\n",
                "provider = \"fireworks\"\n",
                "model = \"accounts/fireworks/models/deepseek-v4p1-flash-1214\"\n",
                "service_tier = \"flex\"\n\n",
                "[profiles.tandem]\n",
                "provider = \"fireworks\"\n",
                "model = \"accounts/fireworks/models/deepseek-v4p1-flash-1214\"\n",
                "service_tier = \"flex\"\n",
            ),
        ),
        (
            "minimal-no-table",
            "provider = \"fireworks\"\nservice_tier = \"flex\"\n",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback /v1/models");
        listener
            .set_nonblocking(true)
            .expect("set nonblocking listener");
        let port = listener.local_addr().expect("local_addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let body = concat!(
            "{\"data\":[",
            "{\"id\":\"accounts/fireworks/models/deepseek-v4p1-flash-1214\"},",
            "{\"id\":\"accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex\"},",
            "{\"id\":\"accounts/fireworks/models/glm-5p3-flash\"},",
            "{\"id\":\"accounts/fireworks/routers/glm-5p3-flash-flex\"},",
            "{\"id\":\"accounts/fireworks/models/glm-5p4\"},",
            "{\"id\":\"accounts/fireworks/models/minimax-m4-1209\"}",
            "]}"
        );
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let _ = sock.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let root = temp_root(&format!("tandem-{tag}"));
        let runtime_dir = root.join("r");
        let state_dir = root.join("s");
        let home_dir = root.join("h");
        let repo_dir = root.join("w");
        for d in [&runtime_dir, &state_dir, &home_dir, &repo_dir] {
            fs::create_dir_all(d).expect("mkdir");
        }
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        let cfg_path = root.join("config.toml");
        let creds_path = root.join("creds.env");
        let sock_path = runtime_dir.join("hexcore/daemon.sock");
        fs::write(&cfg_path, cfg_toml).expect("write config.toml");

        let mut child = Command::new(hexcore_bin())
            .args([
                "daemon",
                "--profile",
                "tandem",
                "--provider",
                "fireworks",
                "--service-tier",
                "flex",
                "--base-url",
            ])
            .arg(format!("http://127.0.0.1:{port}/v1"))
            .args([
                "--no-fabric",
                "--no-hierarchy",
                "--edit-mode",
                "ask-edits",
                "--repo",
            ])
            .arg(format!("ws={}", repo_dir.display()))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("HEXCORE_STATE_DIR", &state_dir)
            .env("HEXCORE_CONFIG_PATH", &cfg_path)
            .env("HEXCORE_CREDENTIALS_PATH", &creds_path)
            .env("HEXCORE_AGENT_HOME", &home_dir)
            .env("FIREWORKS_API_KEY", "test-key")
            .env_remove("HEXCORE_SANDBOX_ROOT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn daemon");

        let deadline = Instant::now() + Duration::from_secs(12);
        let stream = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                stop.store(true, Ordering::Relaxed);
                let _ = srv.join();
                let mut err = String::new();
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                panic!("daemon ({tag}) exited early with {status}: {err}");
            }
            if let Ok(s) = UnixStream::connect(&sock_path) {
                break s;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for daemon UDS ({tag})"
            );
            std::thread::sleep(Duration::from_millis(20));
        };

        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("set write timeout");
        let mut writer = stream.try_clone().expect("clone stream");
        let mut reader = BufReader::new(stream);

        writer
            .write_all(
                b"{\"v\":1,\"id\":1,\"op\":\"hello\",\"major\":1,\"minor\":0,\"client_kind\":\"verifier\",\"caps\":[]}\n",
            )
            .expect("write hello");
        writer.flush().expect("flush hello");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read hello");
        let hello_env = decode_response(line.trim()).expect("decode hello");
        assert!(matches!(
            hello_env.body,
            ResponseBody::Ok(ResponseResult::Hello { .. })
        ));

        writer
            .write_all(b"{\"v\":1,\"id\":2,\"op\":\"list_models\"}\n")
            .expect("write list_models");
        writer.flush().expect("flush list_models");
        line.clear();
        reader.read_line(&mut line).expect("read list_models");
        let models_env = decode_response(line.trim()).expect("decode list_models");

        writer
            .write_all(b"{\"v\":1,\"id\":3,\"op\":\"list_sessions\"}\n")
            .expect("write list_sessions");
        writer.flush().expect("flush list_sessions");
        line.clear();
        reader.read_line(&mut line).expect("read list_sessions");
        let sessions_env = decode_response(line.trim()).expect("decode list_sessions");

        let _ = child.kill();
        let _ = child.wait();
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&root);

        let ResponseBody::Ok(ResponseResult::ListModels {
            active_model_id, ..
        }) = models_env.body
        else {
            panic!("expected ok list_models ({tag}), got {:?}", models_env.body);
        };
        assert_eq!(
            active_model_id, "tandem",
            "case `{tag}`: daemon --profile tandem must publish active_model_id = `tandem`"
        );

        let ResponseBody::Ok(ResponseResult::ListSessions { sessions }) = sessions_env.body else {
            panic!(
                "expected ok list_sessions ({tag}), got {:?}",
                sessions_env.body
            );
        };
        let def = sessions
            .iter()
            .find(|s| s.name == "default")
            .expect("default session present");
        assert_eq!(
            def.model_id, "tandem",
            "case `{tag}`: default session must boot in `tandem`, got `{}`",
            def.model_id
        );
    }
}
