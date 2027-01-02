#![forbid(unsafe_code)]

//! Room-1 black-box oracle suite for non-destructive named profiles (`[profiles.<name>]`)
//! in `hexcore_runtime::config`, fail-closed secret rejection in `config.toml`,
//! cross-provider non-inheritance, and bounded config file reads.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use hexcore_ports::provider::{ProviderPreset, ServiceTier, SpotFallback};
use hexcore_runtime::config::{
    ProfileConfig, UserConfig, load_config, save_config, validate_profile_name,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_config_path(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "hexcore-profile-oracle-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir.join("config.toml")
}

#[test]
fn non_destructive_named_profiles_preserve_top_level_defaults_and_resolve_cleanly() {
    let path = temp_config_path("roundtrip");

    let mut profiles = BTreeMap::new();
    profiles.insert(
        String::from("g15-edge"),
        ProfileConfig {
            provider: Some(ProviderPreset::Acumen),
            model: Some(String::from("acumen-edge-4b")),
            base_model: None,
            base_url: Some(String::from("http://100.64.0.10:8080/v1")),
            service_tier: None,
            spot_fallback: None,
            max_tokens: Some(2048),
            max_retries: None,
            show_reasoning: Some(false),
            reasoning_effort: None,
            timeout_secs: None,
            base_backoff_ms: None,
            max_backoff_ms: None,
            drex_model: None,
            embedding_model: None,
            embedding_dimensions: None,
            request_compression: None,
        },
    );
    profiles.insert(
        String::from("g15-minimal"),
        ProfileConfig {
            provider: Some(ProviderPreset::Acumen),
            model: None,
            base_model: None,
            base_url: Some(String::from("http://10.77.0.2:8080/v1")),
            service_tier: None,
            spot_fallback: None,
            max_tokens: None,
            max_retries: None,
            show_reasoning: None,
            reasoning_effort: None,
            timeout_secs: None,
            base_backoff_ms: None,
            max_backoff_ms: None,
            drex_model: None,
            embedding_model: None,
            embedding_dimensions: None,
            request_compression: None,
        },
    );

    let cfg = UserConfig {
        active_profile: None,
        provider: Some(ProviderPreset::Fireworks),
        model: Some(String::from(
            "accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b",
        )),
        base_model: Some(String::from(
            "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        )),
        base_url: Some(String::from("https://api.fireworks.ai/inference/v1")),
        service_tier: Some(ServiceTier::Spot),
        spot_fallback: Some(SpotFallback::None),
        max_tokens: Some(4096),
        max_retries: Some(3),
        show_reasoning: Some(true),
        reasoning_effort: Some(hexcore_ports::provider::ReasoningEffort::Max),
        timeout_secs: None,
        base_backoff_ms: None,
        max_backoff_ms: None,
        drex_model: None,
        embedding_model: None,
        embedding_dimensions: None,
        request_compression: None,
        profiles,
    };

    save_config(&path, &cfg).expect("save config with profiles");
    let loaded = load_config(&path).expect("load config with profiles");
    assert_eq!(loaded, cfg);

    // Cross-provider switch clears top-level Fireworks base_model.
    let eff_g15 = loaded
        .resolve_effective(Some("g15-minimal"))
        .expect("resolve g15-minimal");
    assert_eq!(eff_g15.base_model, None);

    // Without --profile and with active_profile == None: top-level Fireworks default preserved.
    let eff_default = loaded.resolve_effective(None).expect("resolve default");
    assert_eq!(eff_default.active_profile, None);
    assert_eq!(eff_default.provider, Some(ProviderPreset::Fireworks));
    assert_eq!(
        eff_default.base_model.as_deref(),
        Some("accounts/fireworks/models/deepseek-v4p1-flash-1214")
    );
    assert_eq!(
        eff_default.model.as_deref(),
        Some("accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b")
    );
    assert_eq!(eff_default.max_tokens, Some(4096));
    assert_eq!(eff_default.show_reasoning, Some(true));

    // Selecting g15-edge overrides provider, model, base_url, max_tokens, show_reasoning
    let eff_g15 = loaded
        .resolve_effective(Some("g15-edge"))
        .expect("resolve g15-edge");
    assert_eq!(eff_g15.active_profile.as_deref(), Some("g15-edge"));
    assert_eq!(eff_g15.provider, Some(ProviderPreset::Acumen));
    assert_eq!(eff_g15.model.as_deref(), Some("acumen-edge-4b"));
    assert_eq!(
        eff_g15.base_url.as_deref(),
        Some("http://100.64.0.10:8080/v1")
    );
    assert_eq!(eff_g15.max_tokens, Some(2048));
    assert_eq!(eff_g15.show_reasoning, Some(false));

    // Cross-provider isolation: g15-minimal switches provider to Acumen without specifying model,
    // so Fireworks top-level model MUST NOT bleed into the Acumen profile!
    let eff_min = loaded
        .resolve_effective(Some("g15-minimal"))
        .expect("resolve g15-minimal");
    assert_eq!(eff_min.provider, Some(ProviderPreset::Acumen));
    assert_eq!(eff_min.model, None);
    assert_eq!(
        eff_min.base_url.as_deref(),
        Some("http://10.77.0.2:8080/v1")
    );
    // Non-provider settings (max_tokens, show_reasoning) inherit cleanly
    assert_eq!(eff_min.max_tokens, Some(4096));
    assert_eq!(eff_min.show_reasoning, Some(true));

    // Unknown profile fails closed
    assert!(loaded.resolve_effective(Some("nonexistent")).is_err());

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn config_parser_rejects_secrets_duplicates_unknown_keys_bad_numerics_and_oversized_files() {
    // 1. Secret keys forbidden both top-level and inside [profiles.*]
    for bad_toml in [
        "provider = \"acumen\"\napi_key = \"secret123\"\n",
        "provider = \"acumen\"\nbearer_token = \"secret123\"\n",
        "provider = \"fireworks\"\n[profiles.g15]\nprovider = \"acumen\"\napi_key = \"leak\"\n",
        "provider = \"fireworks\"\n[profiles.g15]\nprovider = \"acumen\"\nbearer_token = \"leak\"\n",
        "provider = \"fireworks\"\n[profiles.g15]\nprovider = \"acumen\"\nacumen_api_key = \"leak\"\n",
    ] {
        let p = temp_config_path("secret");
        fs::write(&p, bad_toml).unwrap();
        let err = load_config(&p).unwrap_err();
        assert!(
            err.to_ascii_lowercase().contains("secret")
                || err.to_ascii_lowercase().contains("credential"),
            "expected secret rejection error, got: {err}"
        );
        let _ = fs::remove_dir_all(p.parent().unwrap());
    }

    // 2. Duplicate keys, duplicate sections, unknown keys, unknown sections, bad numerics
    for bad_toml in [
        "provider = \"fireworks\"\nprovider = \"acumen\"\n",
        "[profiles.g15]\nprovider = \"acumen\"\nprovider = \"local\"\n",
        "[profiles.g15]\nprovider = \"acumen\"\n[profiles.g15]\nmodel = \"m\"\n",
        "provider = \"fireworks\"\nunknown_field = \"x\"\n",
        "[profiles.g15]\nprovider = \"acumen\"\nunknown_field = \"x\"\n",
        "[unknown_section]\nprovider = \"acumen\"\n",
        "max_tokens = 05\n",
        "max_tokens = +100\n",
        "max_tokens = 0\n",
        "max_retries = 01\n",
        "active_profile = \"missing_prof\"\nprovider = \"fireworks\"\n",
    ] {
        let p = temp_config_path("malformed");
        fs::write(&p, bad_toml).unwrap();
        assert!(
            load_config(&p).is_err(),
            "must reject malformed config:\n{bad_toml}"
        );
        let _ = fs::remove_dir_all(p.parent().unwrap());
    }

    // 3. Profile name validation
    assert!(validate_profile_name("g15-edge_01").is_ok());
    for bad_name in ["", "-bad", "--profile", "a.b", "a/b", "a b", "bad]"] {
        assert!(
            validate_profile_name(bad_name).is_err(),
            "must reject profile name `{bad_name}`"
        );
    }

    // 4. Oversized config file (> 256 KiB) rejected fail-closed without OOM
    let p_big = temp_config_path("oversized");
    let big = "#".repeat(300 * 1024);
    fs::write(&p_big, big).unwrap();
    assert!(load_config(&p_big).is_err());
    let _ = fs::remove_dir_all(p_big.parent().unwrap());
}
