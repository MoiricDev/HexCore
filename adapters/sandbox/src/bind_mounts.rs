#![forbid(unsafe_code)]

//! Fail-closed validator for writable cache bind mounts passed to `bwrap --bind`.
//!
//! Only canonicalized isolated directories mounted strictly beneath `/var/cache/`
//! are permitted; sensitive host paths (`/etc`, `/proc`, `/sys`, `/dev`, `/tmp`,
//! `/dev/shm`, `~/.ssh`, `~/.gnupg`, `~/.config/hexcore`, `.git`) are denied.

use std::fs;
use std::path::{Component, Path, PathBuf};

use hexcore_ports::containment::SandboxError;

const FORBIDDEN_HOST_ROOTS: &[&str] = &[
    "/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/tmp", "/dev/shm", "/run/shm",
];

const FORBIDDEN_HOST_SEGMENTS: &[&str] = &[".ssh", ".gnupg", ".git"];

/// Validates a single `(host_src, guest_dst)` writable cache bind mount.
///
/// Time complexity: `O(D)` path depth walk during canonicalization.
/// Space complexity: `O(D)` canonical path buffer.
pub fn validate_extra_rw_bind(host_src: &str, guest_dst: &str) -> Result<PathBuf, SandboxError> {
    if host_src.is_empty() || host_src.contains('\0') {
        return Err(SandboxError::PolicyViolation(String::from(
            "extra_rw_bind host source must be non-empty without NUL bytes",
        )));
    }
    if guest_dst.contains('\0') {
        return Err(SandboxError::PolicyViolation(String::from(
            "extra_rw_bind guest destination contains NUL byte",
        )));
    }
    let Some(rel_tail) = guest_dst.strip_prefix("/var/cache/") else {
        return Err(SandboxError::PolicyViolation(format!(
            "extra_rw_bind guest destination `{guest_dst}` must reside under `/var/cache/`"
        )));
    };
    if rel_tail.trim_matches('/').is_empty() {
        return Err(SandboxError::PolicyViolation(format!(
            "extra_rw_bind guest destination `{guest_dst}` must specify a subdirectory"
        )));
    }
    if Path::new(guest_dst).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::CurDir | Component::Prefix(_)
        )
    }) {
        return Err(SandboxError::PolicyViolation(format!(
            "extra_rw_bind guest destination `{guest_dst}` contains forbidden traversal component"
        )));
    }

    let canon = fs::canonicalize(host_src).map_err(|err| {
        SandboxError::PolicyViolation(format!(
            "extra_rw_bind host source `{host_src}` could not be canonicalized: {err}"
        ))
    })?;
    if !canon.is_dir() {
        return Err(SandboxError::PolicyViolation(format!(
            "extra_rw_bind host source `{}` is not a directory",
            canon.display()
        )));
    }
    for forbidden in FORBIDDEN_HOST_ROOTS {
        if canon.starts_with(forbidden) {
            return Err(SandboxError::PolicyViolation(format!(
                "extra_rw_bind host source `{}` under forbidden root `{forbidden}`",
                canon.display()
            )));
        }
    }
    for seg in FORBIDDEN_HOST_SEGMENTS {
        if canon
            .components()
            .any(|c| c.as_os_str() == std::ffi::OsStr::new(seg))
        {
            return Err(SandboxError::PolicyViolation(format!(
                "extra_rw_bind host source `{}` references forbidden path segment `{seg}`",
                canon.display()
            )));
        }
    }
    let canon_str = canon.to_string_lossy();
    if canon_str.contains("/.config/hexcore") {
        return Err(SandboxError::PolicyViolation(format!(
            "extra_rw_bind host source `{canon_str}` overlaps operator hexcore config"
        )));
    }
    Ok(canon)
}

/// Validates and appends all `(host_src, guest_dst)` writable cache bind mounts onto `cmd`.
pub fn append_extra_rw_binds(
    cmd: &mut std::process::Command,
    binds: &[(String, String)],
) -> Result<(), SandboxError> {
    for (src, dst) in binds {
        let canon = validate_extra_rw_bind(src, dst)?;
        let canon_str = canon.to_string_lossy();
        cmd.args(["--bind", canon_str.as_ref(), dst]);
    }
    Ok(())
}
