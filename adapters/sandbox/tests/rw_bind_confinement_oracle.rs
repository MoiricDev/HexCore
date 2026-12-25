#![forbid(unsafe_code)]

//! Room-1 Frozen-Proof verifier oracle for `ConfinedShellSpec.extra_rw_binds` validation.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use hexcore_sandbox::validate_extra_rw_bind;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-rw-bind-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn rejects_non_var_cache_guest_targets_and_traversal() {
    let base = temp_dir("guest-targets");
    let cache = base.join("cache");
    fs::create_dir_all(&cache).expect("create cache dir");
    let src = cache.to_string_lossy();

    for bad_dst in [
        "",
        "/workspace",
        "/etc/cargo",
        "/tmp/cargo-target",
        "/home/kmosoti",
        "/var/cache",
        "/var/cache/",
        "/var/cache/../etc",
        "var/cache/cargo-target",
    ] {
        let res = validate_extra_rw_bind(&src, bad_dst);
        assert!(
            res.is_err(),
            "guest dst `{bad_dst}` must be rejected fail-closed, got {res:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn rejects_sensitive_host_paths_and_symlinks() {
    let base = temp_dir("sensitive-host");
    let git_dir = base.join("repo/.git");
    let ssh_dir = base.join("home/.ssh");
    let hex_cfg = base.join("home/.config/hexcore");
    let escape_link = base.join("escape-etc");
    fs::create_dir_all(&git_dir).expect("create .git");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    fs::create_dir_all(&hex_cfg).expect("create .config/hexcore");
    symlink("/etc", &escape_link).expect("create symlink to /etc");

    for bad_src in [
        "/etc",
        "/proc",
        "/sys",
        "/dev",
        "/tmp",
        "/dev/shm",
        git_dir.to_str().expect("git utf8"),
        ssh_dir.to_str().expect("ssh utf8"),
        hex_cfg.to_str().expect("hex cfg utf8"),
        escape_link.to_str().expect("symlink utf8"),
    ] {
        let res = validate_extra_rw_bind(bad_src, "/var/cache/cargo-target");
        assert!(
            res.is_err(),
            "host src `{bad_src}` must be rejected fail-closed, got {res:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn accepts_isolated_writable_dir_under_var_cache() {
    // Use /data/tmp if present so host path itself isn't under /tmp (which validator rejects).
    let root = if PathBuf::from("/data/tmp").is_dir() {
        PathBuf::from(format!(
            "/data/tmp/hexcore-rw-bind-ok-{}",
            std::process::id()
        ))
    } else {
        let home = std::env::var_os("HOME").expect("HOME set");
        PathBuf::from(home).join(format!(".cache/hexcore-rw-bind-ok-{}", std::process::id()))
    };
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create isolated cache dir");

    let canon =
        validate_extra_rw_bind(root.to_str().expect("utf8 path"), "/var/cache/cargo-target")
            .expect("valid isolated dir under /var/cache/cargo-target must succeed");
    assert_eq!(canon, fs::canonicalize(&root).expect("canonicalize"));

    let _ = fs::remove_dir_all(&root);
}
