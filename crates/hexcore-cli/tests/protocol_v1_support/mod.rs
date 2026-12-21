//! Real-daemon scenario harness for `crates/hexcore-protocol/vectors/scenarios/*.json`.

pub mod json;
#[cfg(target_os = "linux")]
pub mod pty;

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use json::{Val, extract_path, interpolate, match_pattern, parse_json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn hexcore_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hexcore"))
}

pub struct ScenarioConfig {
    pub initial_script_json: String,
    pub restart_script_json: Option<String>,
    pub park_ttl_ms: Option<u64>,
    pub disable_auto_expiry: bool,
    pub use_clock_file: bool,
}

impl Default for ScenarioConfig {
    fn default() -> Self {
        Self {
            initial_script_json: String::from(r#"{"turns":[{"visible":"Ready."}]}"#),
            restart_script_json: None,
            park_ttl_ms: None,
            disable_auto_expiry: false,
            use_clock_file: false,
        }
    }
}

pub struct DaemonEnv {
    pub root: PathBuf,
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub config_path: PathBuf,
    pub creds_path: PathBuf,
    pub home_dir: PathBuf,
    pub repo_dir: PathBuf,
    pub script_path: PathBuf,
    pub clock_path: PathBuf,
    pub sock_path: PathBuf,
    pub cfg: ScenarioConfig,
    child: Option<Child>,
}

impl DaemonEnv {
    pub fn new(cfg: ScenarioConfig) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = if Path::new("/data/tmp").is_dir() {
            PathBuf::from("/data/tmp")
        } else {
            std::env::temp_dir()
        };
        let root = base.join(format!("hx{:x}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let runtime_dir = root.join("r");
        let state_dir = root.join("s");
        let config_dir = root.join("c");
        let creds_dir = root.join("k");
        let home_dir = root.join("h");
        let repo_dir = root.join("w");
        for d in [
            &runtime_dir,
            &state_dir,
            &config_dir,
            &creds_dir,
            &home_dir,
            &repo_dir.join("src"),
        ] {
            fs::create_dir_all(d).expect("create isolated daemon test dir");
        }
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 runtime dir");

        let sock_path = runtime_dir.join("hexcore/daemon.sock");
        assert!(
            sock_path.as_os_str().len() < 108,
            "test socket path `{}` exceeds 108 bytes",
            sock_path.display()
        );

        let script_path = root.join("script.json");
        fs::write(&script_path, &cfg.initial_script_json).expect("write initial fake script");
        let clock_path = root.join("clock.txt");
        fs::write(&clock_path, "0").expect("write initial clock offset");

        Self {
            root,
            runtime_dir,
            state_dir,
            config_path: config_dir.join("config.toml"),
            creds_path: creds_dir.join("creds.json"),
            home_dir,
            repo_dir,
            script_path,
            clock_path,
            sock_path,
            cfg,
            child: None,
        }
    }

    pub fn build_daemon_command(&self) -> Command {
        let mut cmd = Command::new(hexcore_bin());
        cmd.args([
            "daemon",
            "--bind",
            "127.0.0.1:0",
            "--llm-fake",
            "--no-fabric",
            "--no-hierarchy",
            "--edit-mode",
            "ask-edits",
            "--repo",
        ])
        .arg(format!("ws={}", self.repo_dir.display()))
        .env("XDG_RUNTIME_DIR", &self.runtime_dir)
        .env("HEXCORE_STATE_DIR", &self.state_dir)
        .env("HEXCORE_CONFIG_PATH", &self.config_path)
        .env("HEXCORE_CREDENTIALS_PATH", &self.creds_path)
        .env("HEXCORE_AGENT_HOME", &self.home_dir)
        .env("HEXCORE_FAKE_SCRIPT_PATH", &self.script_path)
        .env_remove("HEXCORE_SANDBOX_ROOT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        if let Some(ttl) = self.cfg.park_ttl_ms {
            cmd.env("HEXCORE_FAKE_PARK_TTL_MS", ttl.to_string());
        }
        if self.cfg.disable_auto_expiry {
            cmd.env("HEXCORE_FAKE_DISABLE_AUTO_EXPIRY", "1");
        }
        if self.cfg.use_clock_file {
            cmd.env("HEXCORE_FAKE_CLOCK_OFFSET_FILE", &self.clock_path);
        }
        cmd
    }

    pub fn start(&mut self) {
        assert!(self.child.is_none(), "daemon already started");
        let mut child = self.build_daemon_command().spawn().expect("spawn daemon");
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().expect("try_wait daemon") {
                let mut err = String::new();
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                panic!("daemon exited early with {status}: {err}");
            }
            if UnixStream::connect(&self.sock_path).is_ok() {
                self.child = Some(child);
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let out = child.wait_with_output().expect("collect daemon output");
        panic!(
            "timed out waiting for daemon socket `{}`\nstdout: {}\nstderr: {}",
            self.sock_path.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn restart(&mut self) {
        self.stop();
        if let Some(ref next_script) = self.cfg.restart_script_json {
            fs::write(&self.script_path, next_script).expect("write restart fake script");
        }
        self.start();
    }

    pub fn advance_clock(&self, delta_ms: u64) {
        let cur = fs::read_to_string(&self.clock_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        fs::write(&self.clock_path, (cur.saturating_add(delta_ms)).to_string())
            .expect("update clock offset file");
    }
}

impl Drop for DaemonEnv {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub struct Conn {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Conn {
    pub fn connect(sock_path: &Path) -> Self {
        let stream = UnixStream::connect(sock_path).expect("connect to daemon socket");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        let reader_stream = stream.try_clone().expect("clone unix stream");
        Self {
            writer: stream,
            reader: BufReader::new(reader_stream),
        }
    }

    pub fn send_raw(&mut self, line: &str) {
        self.writer
            .write_all(line.as_bytes())
            .and_then(|()| self.writer.write_all(b"\n"))
            .and_then(|()| self.writer.flush())
            .expect("write line to daemon");
    }

    pub fn send_repeat(&mut self, prefix: &str, ch: &str, count: usize, suffix: &str) {
        let mut buf = Vec::with_capacity(prefix.len() + count * ch.len() + suffix.len() + 1);
        buf.extend_from_slice(prefix.as_bytes());
        for _ in 0..count {
            buf.extend_from_slice(ch.as_bytes());
        }
        buf.extend_from_slice(suffix.as_bytes());
        buf.push(b'\n');
        // Daemon closes socket immediately after 1 MiB + 1 byte; tail EPIPE/ECONNRESET is expected.
        if let Err(e) = self.writer.write_all(&buf) {
            assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ),
                "unexpected write error on over_long_line: {e}"
            );
        }
        let _ = self.writer.flush();
    }

    pub fn read_line_trimmed(&mut self) -> Option<String> {
        let mut buf = String::new();
        let n = self.reader.read_line(&mut buf).expect("read daemon line");
        if n == 0 {
            return None;
        }
        Some(buf.trim_end_matches(['\r', '\n']).to_owned())
    }
}

#[derive(Clone)]
struct PendingPoll {
    id: u64,
    work_item_id: String,
    stream_epoch: String,
    max_batch: u64,
    wait_ms: u64,
}

fn parse_poll_request(line: &str) -> Option<PendingPoll> {
    let val = parse_json(line).ok()?;
    if val.field("op").and_then(Val::as_str) != Some("poll_deltas") {
        return None;
    }
    Some(PendingPoll {
        id: val.field("id")?.as_u64()?,
        work_item_id: val.field("work_item_id")?.as_str()?.to_owned(),
        stream_epoch: val.field("stream_epoch")?.as_str()?.to_owned(),
        max_batch: val.field("max_batch")?.as_u64()?,
        wait_ms: val.field("wait_ms").and_then(Val::as_u64).unwrap_or(1_000),
    })
}

fn uses_event_wait_operator(events_pat: &Val) -> bool {
    events_pat
        .as_obj()
        .is_some_and(|m| m.contains_key("$contains_event") || m.contains_key("$contains_ordered"))
}

pub fn run_scenario(raw_json: &str, cfg: ScenarioConfig) {
    let doc = parse_json(raw_json).expect("parse scenario JSON");
    let name = doc
        .field("name")
        .and_then(Val::as_str)
        .unwrap_or("<unnamed>");
    let steps = doc
        .field("steps")
        .and_then(Val::as_arr)
        .expect("scenario steps");

    let mut env = DaemonEnv::new(cfg);
    env.start();

    let mut conns: BTreeMap<String, Conn> = BTreeMap::new();
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut pending_poll: Option<(String, PendingPoll)> = None;

    for (idx, step) in steps.iter().enumerate() {
        let op = step
            .field("op")
            .and_then(Val::as_str)
            .unwrap_or_else(|| panic!("{name} step {idx} missing op"));
        match op {
            "connect" => {
                let cid = step.field("conn").and_then(Val::as_str).expect("conn");
                conns.insert(cid.to_owned(), Conn::connect(&env.sock_path));
            }
            "close" => {
                let cid = step.field("conn").and_then(Val::as_str).expect("conn");
                conns.remove(cid);
                if pending_poll.as_ref().is_some_and(|(c, _)| c == cid) {
                    pending_poll = None;
                }
            }
            "send" => {
                let cid = step.field("conn").and_then(Val::as_str).expect("conn");
                let conn = conns
                    .get_mut(cid)
                    .unwrap_or_else(|| panic!("{name} step {idx}: unknown conn `{cid}`"));
                if let Some(rep) = step.field("line_repeat") {
                    let prefix = interpolate(
                        rep.field("prefix").and_then(Val::as_str).unwrap_or(""),
                        &vars,
                    );
                    let ch = rep.field("char").and_then(Val::as_str).unwrap_or("a");
                    let count = rep.field("count").and_then(Val::as_u64).unwrap_or(0) as usize;
                    let suffix = interpolate(
                        rep.field("suffix").and_then(Val::as_str).unwrap_or(""),
                        &vars,
                    );
                    conn.send_repeat(&prefix, ch, count, &suffix);
                    pending_poll = None;
                } else {
                    let line = interpolate(
                        step.field("line").and_then(Val::as_str).expect("send.line"),
                        &vars,
                    );
                    pending_poll = parse_poll_request(&line).map(|p| (cid.to_owned(), p));
                    conn.send_raw(&line);
                }
            }
            "expect" => {
                let cid = step.field("conn").and_then(Val::as_str).expect("conn");
                let conn = conns
                    .get_mut(cid)
                    .unwrap_or_else(|| panic!("{name} step {idx}: unknown conn `{cid}`"));
                let active_poll = pending_poll
                    .take()
                    .and_then(|(c, p)| if c == cid { Some(p) } else { None });

                if step.field("eof").and_then(|v| match v {
                    Val::Bool(b) => Some(*b),
                    _ => None,
                }) == Some(true)
                {
                    assert_eq!(
                        conn.read_line_trimmed(),
                        None,
                        "{name} step {idx}: expected EOF"
                    );
                    continue;
                }

                let line = conn.read_line_trimmed().unwrap_or_else(|| {
                    panic!("{name} step {idx}: unexpected EOF waiting for reply")
                });

                if let Some(expected_line) = step.field("line").and_then(Val::as_str) {
                    let expected = interpolate(expected_line, &vars);
                    assert_eq!(line, expected, "{name} step {idx}: raw line mismatch");
                    continue;
                }

                let pat = step.field("match").expect("expect.match");
                let mut resp = parse_json(&line)
                    .unwrap_or_else(|e| panic!("{name} step {idx}: invalid JSON `{line}`: {e}"));

                if match_pattern(&resp, pat, &vars).is_err()
                    && let Some(poll) = active_poll
                    && resp.field("ok") == Some(&Val::Bool(true))
                    && resp.field("kind").and_then(Val::as_str) == Some("events")
                    && pat.field("events").is_some_and(uses_event_wait_operator)
                {
                    let mut all_events = resp
                        .field("events")
                        .and_then(Val::as_arr)
                        .unwrap_or(&[])
                        .to_vec();
                    let mut head_seq = resp.field("head_seq").and_then(Val::as_u64).unwrap_or(0);
                    let deadline =
                        Instant::now() + Duration::from_millis(poll.wait_ms.max(5_000) + 2_000);
                    loop {
                        let mut merged = resp.as_obj().cloned().unwrap_or_default();
                        merged.insert(String::from("head_seq"), Val::Uint(head_seq));
                        merged.insert(String::from("events"), Val::Arr(all_events.clone()));
                        let merged_val = Val::Obj(merged);
                        if match_pattern(&merged_val, pat, &vars).is_ok() {
                            resp = merged_val;
                            break;
                        }
                        if Instant::now() >= deadline {
                            let err = match_pattern(&merged_val, pat, &vars).unwrap_err();
                            panic!(
                                "{name} step {idx}: poll_deltas drain timed out: {err}\nmerged={merged_val:?}"
                            );
                        }
                        let next_req = format!(
                            "{{\"v\":1,\"id\":{},\"op\":\"poll_deltas\",\"work_item_id\":\"{}\",\"since_seq\":{head_seq},\"stream_epoch\":\"{}\",\"max_batch\":{},\"wait_ms\":250}}",
                            poll.id, poll.work_item_id, poll.stream_epoch, poll.max_batch
                        );
                        conn.send_raw(&next_req);
                        let next_line = conn
                            .read_line_trimmed()
                            .unwrap_or_else(|| panic!("{name} step {idx}: EOF while draining"));
                        let next_val = parse_json(&next_line).expect("parse drained poll");
                        if next_val.field("ok") != Some(&Val::Bool(true))
                            || next_val.field("kind").and_then(Val::as_str) != Some("events")
                        {
                            panic!("{name} step {idx}: unexpected poll drain reply: {next_line}");
                        }
                        if let Some(hs) = next_val.field("head_seq").and_then(Val::as_u64) {
                            head_seq = hs;
                        }
                        if let Some(evs) = next_val.field("events").and_then(Val::as_arr) {
                            all_events.extend_from_slice(evs);
                        }
                        resp = next_val;
                    }
                }

                if let Err(err) = match_pattern(&resp, pat, &vars) {
                    panic!("{name} step {idx}: match failed: {err}\nactual={line}");
                }

                if let Some(cap_map) = step.field("capture").and_then(Val::as_obj) {
                    for (var_name, path_val) in cap_map {
                        let path = path_val.as_str().expect("capture path string");
                        let extracted = extract_path(&resp, path).unwrap_or_else(|| {
                            panic!("{name} step {idx}: capture `{var_name}` path `{path}` missing in {line}")
                        });
                        vars.insert(var_name.clone(), extracted.to_scalar_string());
                    }
                }
            }
            "restart_daemon" => {
                conns.clear();
                pending_poll = None;
                env.restart();
            }
            "advance_clock" => {
                let ms = step
                    .field("ms")
                    .and_then(Val::as_u64)
                    .expect("advance_clock.ms");
                env.advance_clock(ms);
            }
            "expect_second_daemon_refused" => {
                let expected = step
                    .field("error_contains")
                    .and_then(Val::as_str)
                    .expect("error_contains");
                let out = env
                    .build_daemon_command()
                    .output()
                    .expect("spawn second daemon");
                assert!(
                    !out.status.success(),
                    "{name} step {idx}: second daemon unexpectedly exited 0"
                );
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(
                    combined.contains(expected),
                    "{name} step {idx}: expected `{expected}`, got:\n{combined}"
                );
            }
            "concurrent" => {
                pending_poll = None;
                let sub_steps = step
                    .field("steps")
                    .and_then(Val::as_arr)
                    .expect("concurrent.steps");
                let expect_set = step
                    .field("expect_set")
                    .and_then(Val::as_arr)
                    .expect("concurrent.expect_set");
                assert_eq!(sub_steps.len(), 2);
                assert_eq!(expect_set.len(), 2);

                let c_a = sub_steps[0]
                    .field("conn")
                    .and_then(Val::as_str)
                    .expect("conn 0")
                    .to_owned();
                let l_a = interpolate(
                    sub_steps[0]
                        .field("line")
                        .and_then(Val::as_str)
                        .expect("line 0"),
                    &vars,
                );
                let c_b = sub_steps[1]
                    .field("conn")
                    .and_then(Val::as_str)
                    .expect("conn 1")
                    .to_owned();
                let l_b = interpolate(
                    sub_steps[1]
                        .field("line")
                        .and_then(Val::as_str)
                        .expect("line 1"),
                    &vars,
                );

                let mut conn_a = conns.remove(&c_a).expect("conn a");
                let mut conn_b = conns.remove(&c_b).expect("conn b");
                let barrier = Arc::new(Barrier::new(2));
                let b_a = Arc::clone(&barrier);
                let b_b = Arc::clone(&barrier);

                let (r_a, r_b) = thread::scope(|s| {
                    let h_a = s.spawn(move || {
                        b_a.wait();
                        conn_a.send_raw(&l_a);
                        let resp = conn_a.read_line_trimmed().expect("concurrent reply a");
                        (conn_a, resp)
                    });
                    let h_b = s.spawn(move || {
                        b_b.wait();
                        conn_b.send_raw(&l_b);
                        let resp = conn_b.read_line_trimmed().expect("concurrent reply b");
                        (conn_b, resp)
                    });
                    (h_a.join().unwrap(), h_b.join().unwrap())
                });
                conns.insert(c_a, r_a.0);
                conns.insert(c_b, r_b.0);

                let v_a = parse_json(&r_a.1).expect("parse concurrent reply a");
                let v_b = parse_json(&r_b.1).expect("parse concurrent reply b");
                let direct_ok = match_pattern(&v_a, &expect_set[0], &vars).is_ok()
                    && match_pattern(&v_b, &expect_set[1], &vars).is_ok();
                let swapped_ok = match_pattern(&v_a, &expect_set[1], &vars).is_ok()
                    && match_pattern(&v_b, &expect_set[0], &vars).is_ok();
                assert!(
                    direct_ok || swapped_ok,
                    "{name} step {idx}: expect_set failed:\n  a={}\n  b={}",
                    r_a.1,
                    r_b.1
                );
            }
            other => panic!("{name} step {idx}: unknown scenario op `{other}`"),
        }
    }
}
