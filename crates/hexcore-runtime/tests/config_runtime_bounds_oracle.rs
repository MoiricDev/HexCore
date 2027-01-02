#![forbid(unsafe_code)]

//! Room-1 verifier oracle for zero-hardcoding `config.toml` runtime bounds & provider isolation.

use std::env;
use std::fs;
use std::path::PathBuf;

use hexcore_ports::egress_policy::RequestCompressionPolicy;
use hexcore_ports::provider::ProviderPreset;
use hexcore_runtime::{load_config, save_config};

fn scratch_cfg(label: &str) -> PathBuf {
    let base = env::temp_dir();
    let dir = base.join(format!("hexcore-h1-cfg-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir.join("config.toml")
}

#[test]
fn config_round_trips_and_isolates_runtime_bounds_across_providers() {
    let path = scratch_cfg("roundtrip");
    let raw = r#"
provider = "fireworks"
model = "accounts/fireworks/models/primary"
timeout_secs = 90
base_backoff_ms = 250
max_backoff_ms = 8000
drex_model = "accounts/fireworks/models/drex-custom"
embedding_model = "accounts/fireworks/models/embed-custom"
embedding_dimensions = 1024
request_compression = "gzip"

[profiles.local-edge]
provider = "acumen"
model = "edge-local"
base_url = "http://127.0.0.1:8080/v1"
"#;
    fs::write(&path, raw).expect("write");
    let cfg = load_config(&path).expect("load");
    assert_eq!(cfg.timeout_secs, Some(90));
    assert_eq!(cfg.base_backoff_ms, Some(250));
    assert_eq!(cfg.max_backoff_ms, Some(8_000));
    assert_eq!(
        cfg.drex_model.as_deref(),
        Some("accounts/fireworks/models/drex-custom")
    );
    assert_eq!(
        cfg.embedding_model.as_deref(),
        Some("accounts/fireworks/models/embed-custom")
    );
    assert_eq!(cfg.embedding_dimensions, Some(1_024));
    assert_eq!(
        cfg.request_compression,
        Some(RequestCompressionPolicy::Gzip)
    );

    let edge = cfg.resolve_effective(Some("local-edge")).expect("resolve");
    assert_eq!(edge.provider, Some(ProviderPreset::Acumen));
    assert_eq!(edge.drex_model, None);
    assert_eq!(edge.embedding_model, None);
    assert_eq!(edge.embedding_dimensions, None);
    assert_eq!(edge.request_compression, None);

    let saved_path = scratch_cfg("saved");
    save_config(&saved_path, &cfg).expect("save");
    let reloaded = load_config(&saved_path).expect("reload");
    assert_eq!(reloaded, cfg);

    let _ = fs::remove_dir_all(path.parent().expect("parent"));
    let _ = fs::remove_dir_all(saved_path.parent().expect("parent"));
}

#[test]
fn config_fails_closed_on_invalid_runtime_bounds_and_compression() {
    for (label, body) in [
        ("zero-timeout", "timeout_secs = 0\n"),
        (
            "inverted-backoff",
            "base_backoff_ms = 5000\nmax_backoff_ms = 1000\n",
        ),
        ("zero-embed-dims", "embedding_dimensions = 0\n"),
        ("huge-embed-dims", "embedding_dimensions = 65536\n"),
        ("bad-compression", "request_compression = \"brotli\"\n"),
        ("whitespace-model", "model = \"   \"\n"),
        ("whitespace-url", "base_url = \"   \"\n"),
        ("control-char-model", "model = \"foo\\nbar\"\n"),
        ("unescaped-quote-model", "model = \"foo\" \"bar\"\n"),
    ] {
        let path = scratch_cfg(label);
        fs::write(&path, body).expect("write");
        let res = load_config(&path);
        assert!(res.is_err(), "case `{label}` must fail closed, got {res:?}");
        let _ = fs::remove_dir_all(path.parent().expect("parent"));
    }

    // Cross-profile backoff inversion and single-field inversion against RetryPolicy defaults.
    let merge_path = scratch_cfg("merge-invert");
    fs::write(
        &merge_path,
        "base_backoff_ms = 2000\nmax_backoff_ms = 8000\n[profiles.fast]\nmax_backoff_ms = 500\n",
    )
    .expect("write");
    let loaded = load_config(&merge_path).expect("individual sections valid");
    assert!(
        loaded.resolve_effective(Some("fast")).is_err(),
        "merged profile backoff inversion must fail closed"
    );
    let _ = fs::remove_dir_all(merge_path.parent().expect("parent"));

    let single_path = scratch_cfg("single-invert");
    fs::write(&single_path, "max_backoff_ms = 100\n[profiles.p]\n").expect("write");
    let loaded_single = load_config(&single_path).expect("load");
    assert!(
        loaded_single.resolve_effective(Some("p")).is_err(),
        "max_backoff_ms below default base_backoff_ms must fail closed"
    );
    let _ = fs::remove_dir_all(single_path.parent().expect("parent"));

    let mut invalid_cfg = loaded_single;
    invalid_cfg.base_backoff_ms = Some(5_000);
    invalid_cfg.max_backoff_ms = Some(1_000);
    let bad_save = scratch_cfg("bad-save");
    assert!(
        save_config(&bad_save, &invalid_cfg).is_err(),
        "save_config must reject inverted runtime bounds"
    );
    let _ = fs::remove_dir_all(bad_save.parent().expect("parent"));
}
