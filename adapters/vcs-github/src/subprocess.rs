//! Bounded, process-group-isolated `gh` CLI subprocess execution with negative-PGID teardown (`0` masks).

use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use hexcore_ports::github_forge::GitHubForgeError;

use crate::redact_github_tokens;

const GH_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const GH_MAX_CAPTURE_BYTES: usize = 1_048_576;

fn drain_bounded<R: Read>(mut r: R, cap: usize) -> Vec<u8> {
    let mut captured = Vec::with_capacity(cap.min(8_192));
    let mut chunk = [0u8; 8_192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let rem = cap.saturating_sub(captured.len());
                if rem > 0 {
                    captured.extend_from_slice(&chunk[..n.min(rem)]);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    captured
}

#[cfg(unix)]
fn signal_unix_process_group(pgid_leader: u32) -> Result<(), String> {
    if pgid_leader <= 1 || pgid_leader == std::process::id() {
        return Ok(());
    }
    let pid_arg = pgid_leader.to_string();
    match Command::new("sh")
        .args(["-c", r#"kill -9 -"$1" 2>/dev/null || true"#, "sh", &pid_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "failed to invoke `sh` for PGID {pgid_leader} teardown: {e}"
        )),
    }
}

#[cfg(not(unix))]
fn signal_unix_process_group(_pgid_leader: u32) -> Result<(), String> {
    Ok(())
}

fn reap_isolated_child(child: &mut Child) -> Result<(), String> {
    let pgid_res = signal_unix_process_group(child.id());
    if let Err(e) = child.kill()
        && e.kind() != ErrorKind::InvalidInput
    {
        return Err(format!("failed to kill subprocess {}: {e}", child.id()));
    }
    if let Err(e) = child.wait() {
        return Err(format!(
            "failed to wait on killed subprocess {}: {e}",
            child.id()
        ));
    }
    pgid_res
}

pub(crate) fn exec_gh_bounded(gh_bin: &Path, args: &[&str]) -> Result<String, GitHubForgeError> {
    exec_gh_bounded_with_timeout(gh_bin, args, GH_DEFAULT_TIMEOUT)
}

pub(crate) fn exec_gh_bounded_with_timeout(
    gh_bin: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<String, GitHubForgeError> {
    let mut cmd = Command::new(gh_bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| {
        GitHubForgeError::CommandFailed(redact_github_tokens(&format!(
            "failed to spawn `{}`: {e}",
            gh_bin.display()
        )))
    })?;

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let (out_tx, out_rx) = sync_channel(1);
    let (err_tx, err_rx) = sync_channel(1);
    std::thread::spawn(move || {
        let buf = out_pipe.map_or_else(Vec::new, |r| drain_bounded(r, GH_MAX_CAPTURE_BYTES));
        out_tx.send(buf).is_ok()
    });
    std::thread::spawn(move || {
        let buf = err_pipe.map_or_else(Vec::new, |r| drain_bounded(r, GH_MAX_CAPTURE_BYTES));
        err_tx.send(buf).is_ok()
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let reap_note = match reap_isolated_child(&mut child) {
                    Ok(()) => String::new(),
                    Err(reap_err) => format!(" ({reap_err})"),
                };
                return Err(GitHubForgeError::CommandFailed(format!(
                    "gh subprocess timed out after {}ms (fail-closed){reap_note}",
                    timeout.as_millis()
                )));
            }
            Err(e) => {
                let reap_note = match reap_isolated_child(&mut child) {
                    Ok(()) => String::new(),
                    Err(reap_err) => format!(" ({reap_err})"),
                };
                return Err(GitHubForgeError::CommandFailed(format!(
                    "gh wait failed: {e}{reap_note}"
                )));
            }
        }
    };

    let raw_out = out_rx
        .recv_timeout(Duration::from_millis(500))
        .map_err(|e| GitHubForgeError::CommandFailed(format!("gh stdout drain failed: {e}")))?;
    let raw_err = err_rx
        .recv_timeout(Duration::from_millis(500))
        .map_err(|e| GitHubForgeError::CommandFailed(format!("gh stderr drain failed: {e}")))?;
    let stdout = redact_github_tokens(&String::from_utf8_lossy(&raw_out));
    let stderr = redact_github_tokens(&String::from_utf8_lossy(&raw_err));
    if !status.success() {
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(GitHubForgeError::CommandFailed(format!(
            "gh exited with {status}: {detail}",
        )));
    }
    Ok(stdout)
}
