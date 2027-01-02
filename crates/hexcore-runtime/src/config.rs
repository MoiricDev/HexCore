//! Persistent user defaults and non-destructive named profiles (`config.toml`, `O(B_cfg)`).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use hexcore_ports::egress_policy::RequestCompressionPolicy;
use hexcore_ports::provider::{ProviderPreset, ReasoningEffort, ServiceTier, SpotFallback};

use crate::config_codec::{
    self, escape_toml, parse_bool_toml, parse_canonical_u32_toml, parse_toml_string,
    read_bounded_utf8_file, strip_toml_comment,
};

/// Hard size cap for `config.toml` to stay `ulimit -v 524288` safe (`256 KiB`).
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "api_key",
    "bearer_token",
    "token",
    "secret",
    "password",
    "authorization",
    "acumen_api_key",
    "fireworks_api_key",
    "openai_api_key",
];

/// Non-secret profile override entry under `[profiles.<name>]` in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileConfig {
    pub provider: Option<ProviderPreset>,
    pub model: Option<String>,
    pub base_model: Option<String>,
    pub base_url: Option<String>,
    pub service_tier: Option<ServiceTier>,
    pub spot_fallback: Option<SpotFallback>,
    pub max_tokens: Option<u32>,
    pub max_retries: Option<u32>,
    pub show_reasoning: Option<bool>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub timeout_secs: Option<u32>,
    pub base_backoff_ms: Option<u32>,
    pub max_backoff_ms: Option<u32>,
    pub drex_model: Option<String>,
    pub embedding_model: Option<String>,
    pub embedding_dimensions: Option<u32>,
    pub request_compression: Option<RequestCompressionPolicy>,
}

/// Effective non-secret configuration after merging an optional named profile
/// over top-level defaults without cross-provider `model`/`base_url` bleed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedUserConfig {
    pub active_profile: Option<String>,
    pub provider: Option<ProviderPreset>,
    pub model: Option<String>,
    pub base_model: Option<String>,
    pub base_url: Option<String>,
    pub service_tier: Option<ServiceTier>,
    pub spot_fallback: Option<SpotFallback>,
    pub max_tokens: Option<u32>,
    pub max_retries: Option<u32>,
    pub show_reasoning: Option<bool>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub timeout_secs: Option<u32>,
    pub base_backoff_ms: Option<u32>,
    pub max_backoff_ms: Option<u32>,
    pub drex_model: Option<String>,
    pub embedding_model: Option<String>,
    pub embedding_dimensions: Option<u32>,
    pub request_compression: Option<RequestCompressionPolicy>,
}

/// Saved non-secret defaults and named profiles for `hexcore`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserConfig {
    pub active_profile: Option<String>,
    pub provider: Option<ProviderPreset>,
    pub model: Option<String>,
    pub base_model: Option<String>,
    pub base_url: Option<String>,
    pub service_tier: Option<ServiceTier>,
    pub spot_fallback: Option<SpotFallback>,
    pub max_tokens: Option<u32>,
    pub max_retries: Option<u32>,
    pub show_reasoning: Option<bool>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub timeout_secs: Option<u32>,
    pub base_backoff_ms: Option<u32>,
    pub max_backoff_ms: Option<u32>,
    pub drex_model: Option<String>,
    pub embedding_model: Option<String>,
    pub embedding_dimensions: Option<u32>,
    pub request_compression: Option<RequestCompressionPolicy>,
    pub profiles: BTreeMap<String, ProfileConfig>,
}

impl UserConfig {
    /// Resolves effective defaults for `profile_override` (CLI `--profile`), falling back
    /// to `self.active_profile` and then top-level defaults (`O(log P)`).
    ///
    /// When a profile switches `provider` away from top-level `self.provider`,
    /// top-level provider-specific fields (`model`, `base_url`, `service_tier`,
    /// `spot_fallback`) do not bleed into the selected profile.
    pub fn resolve_effective(
        &self,
        profile_override: Option<&str>,
    ) -> Result<ResolvedUserConfig, String> {
        let selected_name = match profile_override {
            Some(name) => {
                validate_profile_name(name)?;
                Some(name)
            }
            None => self.active_profile.as_deref(),
        };
        let Some(name) = selected_name else {
            return Ok(ResolvedUserConfig {
                active_profile: None,
                provider: self.provider,
                model: self.model.clone(),
                base_model: self.base_model.clone(),
                base_url: self.base_url.clone(),
                service_tier: self.service_tier,
                spot_fallback: self.spot_fallback,
                max_tokens: self.max_tokens,
                max_retries: self.max_retries,
                show_reasoning: self.show_reasoning,
                reasoning_effort: self.reasoning_effort,
                timeout_secs: self.timeout_secs,
                base_backoff_ms: self.base_backoff_ms,
                max_backoff_ms: self.max_backoff_ms,
                drex_model: self.drex_model.clone(),
                embedding_model: self.embedding_model.clone(),
                embedding_dimensions: self.embedding_dimensions,
                request_compression: self.request_compression,
            });
        };
        let Some(profile) = self.profiles.get(name) else {
            return Err(format!("unknown profile `{name}` in config.toml"));
        };
        let same_provider = profile.provider.is_none() || profile.provider == self.provider;
        let inh_str = |p: &Option<String>, top: &Option<String>| {
            p.clone()
                .or_else(|| same_provider.then(|| top.clone()).flatten())
        };
        let (timeout_secs, base_backoff_ms, max_backoff_ms) = (
            profile.timeout_secs.or(self.timeout_secs),
            profile.base_backoff_ms.or(self.base_backoff_ms),
            profile.max_backoff_ms.or(self.max_backoff_ms),
        );
        let emb_dims = profile
            .embedding_dimensions
            .or_else(|| same_provider.then_some(self.embedding_dimensions).flatten());
        let rp_def = hexcore_ports::provider::RetryPolicy::default();
        config_codec::validate_profile_runtime_bounds(
            timeout_secs,
            base_backoff_ms.or(Some(rp_def.base_backoff_ms as u32)),
            max_backoff_ms.or(Some(rp_def.max_backoff_ms as u32)),
            emb_dims,
            &format!("resolved profile `{name}`"),
        )?;
        Ok(ResolvedUserConfig {
            active_profile: Some(name.to_owned()),
            provider: profile.provider.or(self.provider),
            model: inh_str(&profile.model, &self.model),
            base_model: inh_str(&profile.base_model, &self.base_model),
            base_url: inh_str(&profile.base_url, &self.base_url),
            service_tier: profile
                .service_tier
                .or_else(|| same_provider.then_some(self.service_tier).flatten()),
            spot_fallback: profile
                .spot_fallback
                .or_else(|| same_provider.then_some(self.spot_fallback).flatten()),
            max_tokens: profile.max_tokens.or(self.max_tokens),
            max_retries: profile.max_retries.or(self.max_retries),
            show_reasoning: profile.show_reasoning.or(self.show_reasoning),
            reasoning_effort: profile
                .reasoning_effort
                .or_else(|| same_provider.then_some(self.reasoning_effort).flatten()),
            timeout_secs,
            base_backoff_ms,
            max_backoff_ms,
            drex_model: inh_str(&profile.drex_model, &self.drex_model),
            embedding_model: inh_str(&profile.embedding_model, &self.embedding_model),
            embedding_dimensions: emb_dims,
            request_compression: profile
                .request_compression
                .or_else(|| same_provider.then_some(self.request_compression).flatten()),
        })
    }
}

/// Validates a named profile identifier (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`, `O(|name|)`).
pub fn validate_profile_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(format!(
            "invalid profile name `{name}`: length must be 1..=64 ASCII characters"
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid profile name `{name}`: must start with an ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(format!(
            "invalid profile name `{name}`: only ASCII [A-Za-z0-9_-] characters are permitted"
        ));
    }
    Ok(())
}

/// Resolves the canonical `config.toml` path without hardcoded host paths.
pub fn default_config_path() -> Result<PathBuf, String> {
    if let Ok(explicit) = env::var("HEXCORE_CONFIG_PATH")
        && !explicit.trim().is_empty()
    {
        return Ok(PathBuf::from(explicit));
    }
    #[cfg(unix)]
    {
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return Ok(PathBuf::from(xdg).join("hexcore").join("config.toml"));
        }
        if let Ok(home) = env::var("HOME")
            && !home.trim().is_empty()
        {
            return Ok(PathBuf::from(home)
                .join(".config")
                .join("hexcore")
                .join("config.toml"));
        }
        Err(String::from(
            "cannot resolve config path: neither XDG_CONFIG_HOME nor HOME is set",
        ))
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return Ok(PathBuf::from(appdata).join("hexcore").join("config.toml"));
        }
        Err(String::from(
            "cannot resolve config path: APPDATA is not set",
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(String::from(
            "config path requires HEXCORE_CONFIG_PATH on this platform",
        ))
    }
}

fn reject_secret_key(key: &str, path: &Path) -> Result<(), String> {
    let lower = key.to_ascii_lowercase();
    if FORBIDDEN_SECRET_KEYS.contains(&lower.as_str())
        || lower.ends_with("_api_key")
        || lower.ends_with("_bearer_token")
    {
        return Err(format!(
            "refusing secret key `{key}` in {}; store credentials strictly in owner-only 0600 credentials.env or environment",
            path.display()
        ));
    }
    Ok(())
}

/// Loads `UserConfig` from `path`, returning defaults when the file does not exist.
///
/// Fails closed on secret keys, duplicate keys/sections, unknown keys/sections,
/// non-canonical integers, invalid profile names, or oversized files (`> 256 KiB`).
pub fn load_config(path: &Path) -> Result<UserConfig, String> {
    if !path.exists() {
        return Ok(UserConfig::default());
    }
    let raw = read_bounded_utf8_file(path, MAX_CONFIG_BYTES)?;
    let mut cfg = UserConfig::default();
    let mut current_profile: Option<String> = None;
    let mut top_keys: BTreeSet<String> = BTreeSet::new();
    let mut profile_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(format!(
                    "malformed TOML section header on line {} of {}",
                    line_idx + 1,
                    path.display()
                ));
            }
            let header = &trimmed[1..trimmed.len() - 1].trim();
            let Some(prof_name) = header.strip_prefix("profiles.") else {
                return Err(format!(
                    "unsupported TOML section `[{header}]` in {}; only `[profiles.<name>]` is allowed",
                    path.display()
                ));
            };
            validate_profile_name(prof_name)?;
            if cfg.profiles.contains_key(prof_name) {
                return Err(format!(
                    "duplicate profile section `[profiles.{prof_name}]` in {}",
                    path.display()
                ));
            }
            cfg.profiles
                .insert(prof_name.to_owned(), ProfileConfig::default());
            profile_keys.insert(prof_name.to_owned(), BTreeSet::new());
            current_profile = Some(prof_name.to_owned());
            continue;
        }

        let Some((k_raw, v_raw)) = trimmed.split_once('=') else {
            return Err(format!(
                "malformed TOML line {} in {}",
                line_idx + 1,
                path.display()
            ));
        };
        let key = k_raw.trim();
        if key.is_empty() {
            return Err(format!(
                "empty key on line {} in {}",
                line_idx + 1,
                path.display()
            ));
        }
        reject_secret_key(key, path)?;

        if let Some(ref prof_name) = current_profile {
            let seen = profile_keys
                .get_mut(prof_name)
                .ok_or_else(|| format!("missing key tracker for `{prof_name}`"))?;
            if !seen.insert(key.to_owned()) {
                return Err(format!(
                    "duplicate key `{key}` in `[profiles.{prof_name}]` of {}",
                    path.display()
                ));
            }
            let profile = cfg
                .profiles
                .get_mut(prof_name)
                .ok_or_else(|| format!("missing profile `{prof_name}`"))?;
            let scope = format!("`[profiles.{prof_name}]` of {}", path.display());
            apply_profile_kv(profile, key, v_raw, &scope, path)?;
        } else {
            if !top_keys.insert(key.to_owned()) {
                return Err(format!("duplicate key `{key}` in {}", path.display()));
            }
            if key == "active_profile" {
                let s = parse_toml_string(v_raw, key, path)?;
                validate_profile_name(&s)?;
                cfg.active_profile = Some(s);
            } else {
                let mut top_prof = ProfileConfig {
                    provider: cfg.provider,
                    model: cfg.model.take(),
                    base_model: cfg.base_model.take(),
                    base_url: cfg.base_url.take(),
                    service_tier: cfg.service_tier,
                    spot_fallback: cfg.spot_fallback,
                    max_tokens: cfg.max_tokens,
                    max_retries: cfg.max_retries,
                    show_reasoning: cfg.show_reasoning,
                    reasoning_effort: cfg.reasoning_effort,
                    timeout_secs: cfg.timeout_secs,
                    base_backoff_ms: cfg.base_backoff_ms,
                    max_backoff_ms: cfg.max_backoff_ms,
                    drex_model: cfg.drex_model.take(),
                    embedding_model: cfg.embedding_model.take(),
                    embedding_dimensions: cfg.embedding_dimensions,
                    request_compression: cfg.request_compression,
                };
                let scope = path.display().to_string();
                apply_profile_kv(&mut top_prof, key, v_raw, &scope, path)?;
                cfg.provider = top_prof.provider;
                cfg.model = top_prof.model;
                cfg.base_model = top_prof.base_model;
                cfg.base_url = top_prof.base_url;
                cfg.service_tier = top_prof.service_tier;
                cfg.spot_fallback = top_prof.spot_fallback;
                cfg.max_tokens = top_prof.max_tokens;
                cfg.max_retries = top_prof.max_retries;
                cfg.show_reasoning = top_prof.show_reasoning;
                cfg.reasoning_effort = top_prof.reasoning_effort;
                cfg.timeout_secs = top_prof.timeout_secs;
                cfg.base_backoff_ms = top_prof.base_backoff_ms;
                cfg.max_backoff_ms = top_prof.max_backoff_ms;
                cfg.drex_model = top_prof.drex_model;
                cfg.embedding_model = top_prof.embedding_model;
                cfg.embedding_dimensions = top_prof.embedding_dimensions;
                cfg.request_compression = top_prof.request_compression;
            }
        }
    }

    if let Some(ref active) = cfg.active_profile
        && !cfg.profiles.contains_key(active)
    {
        return Err(format!(
            "`active_profile = \"{active}\"` references undefined profile in {}",
            path.display()
        ));
    }

    let top_scope = path.display().to_string();
    config_codec::validate_profile_runtime_bounds(
        cfg.timeout_secs,
        cfg.base_backoff_ms,
        cfg.max_backoff_ms,
        cfg.embedding_dimensions,
        &top_scope,
    )?;
    for (name, prof) in &cfg.profiles {
        let scope = format!("`[profiles.{name}]` of {}", path.display());
        config_codec::validate_profile_runtime_bounds(
            prof.timeout_secs,
            prof.base_backoff_ms,
            prof.max_backoff_ms,
            prof.embedding_dimensions,
            &scope,
        )?;
    }

    Ok(cfg)
}

fn apply_profile_kv(
    dst: &mut ProfileConfig,
    key: &str,
    v_raw: &str,
    scope: &str,
    path: &Path,
) -> Result<(), String> {
    match key {
        "provider" => {
            dst.provider = Some(ProviderPreset::parse(&parse_toml_string(
                v_raw, key, path,
            )?)?)
        }
        "model" | "base_model" | "base_url" | "drex_model" | "embedding_model" => {
            let s = config_codec::parse_clean_toml_string(v_raw, key, path, scope)?;
            match key {
                "model" => dst.model = Some(s),
                "base_model" => dst.base_model = Some(s),
                "base_url" => dst.base_url = Some(s),
                "drex_model" => dst.drex_model = Some(s),
                _ => dst.embedding_model = Some(s),
            }
        }
        "service_tier" => {
            dst.service_tier = Some(ServiceTier::parse(&parse_toml_string(v_raw, key, path)?)?)
        }
        "spot_fallback" => {
            dst.spot_fallback = Some(SpotFallback::parse(&parse_toml_string(v_raw, key, path)?)?)
        }
        "max_tokens" => {
            let n = parse_canonical_u32_toml(v_raw, key, path)?;
            if n == 0 {
                return Err(format!("`max_tokens` must be >= 1 in {scope}"));
            }
            dst.max_tokens = Some(n);
        }
        "max_retries" => dst.max_retries = Some(parse_canonical_u32_toml(v_raw, key, path)?),
        "show_reasoning" => dst.show_reasoning = Some(parse_bool_toml(v_raw, key, path)?),
        "reasoning_effort" | "reasoning" => {
            dst.reasoning_effort = Some(ReasoningEffort::parse(&parse_toml_string(
                v_raw, key, path,
            )?)?);
        }
        "timeout_secs" | "base_backoff_ms" | "max_backoff_ms" | "embedding_dimensions" => {
            let n = parse_canonical_u32_toml(v_raw, key, path)?;
            match key {
                "timeout_secs" => dst.timeout_secs = Some(n),
                "base_backoff_ms" => dst.base_backoff_ms = Some(n),
                "max_backoff_ms" => dst.max_backoff_ms = Some(n),
                _ => dst.embedding_dimensions = Some(n),
            }
        }
        "request_compression" => {
            dst.request_compression = Some(config_codec::parse_request_compression_toml(
                v_raw, key, path,
            )?);
        }
        other => return Err(format!("unknown key `{other}` in {scope}")),
    }
    Ok(())
}

/// Writes `cfg` to `path` as clean TOML, preserving top-level defaults and `[profiles.<name>]` sections.
pub fn save_config(path: &Path, cfg: &UserConfig) -> Result<(), String> {
    if let Some(ref active) = cfg.active_profile {
        validate_profile_name(active)?;
        if !cfg.profiles.contains_key(active) {
            return Err(format!(
                "cannot save config: active_profile `{active}` is not defined in profiles"
            ));
        }
    }
    for name in cfg.profiles.keys() {
        validate_profile_name(name)?;
    }
    config_codec::validate_profile_runtime_bounds(
        cfg.timeout_secs,
        cfg.base_backoff_ms,
        cfg.max_backoff_ms,
        cfg.embedding_dimensions,
        "top-level config",
    )?;
    for (name, p) in &cfg.profiles {
        config_codec::validate_profile_runtime_bounds(
            p.timeout_secs,
            p.base_backoff_ms,
            p.max_backoff_ms,
            p.embedding_dimensions,
            &format!("profile `{name}`"),
        )?;
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let mut out = String::from("# HexCore user defaults (non-secret)\n");
    if let Some(ref active) = cfg.active_profile {
        out.push_str(&format!("active_profile = \"{}\"\n", escape_toml(active)));
    }
    let top_prof = ProfileConfig {
        provider: cfg.provider,
        model: cfg.model.clone(),
        base_model: cfg.base_model.clone(),
        base_url: cfg.base_url.clone(),
        service_tier: cfg.service_tier,
        spot_fallback: cfg.spot_fallback,
        max_tokens: cfg.max_tokens,
        max_retries: cfg.max_retries,
        show_reasoning: cfg.show_reasoning,
        reasoning_effort: cfg.reasoning_effort,
        timeout_secs: cfg.timeout_secs,
        base_backoff_ms: cfg.base_backoff_ms,
        max_backoff_ms: cfg.max_backoff_ms,
        drex_model: cfg.drex_model.clone(),
        embedding_model: cfg.embedding_model.clone(),
        embedding_dimensions: cfg.embedding_dimensions,
        request_compression: cfg.request_compression,
    };
    push_toml_fields(&mut out, &top_prof);
    for (name, prof) in &cfg.profiles {
        out.push_str(&format!("\n[profiles.{name}]\n"));
        push_toml_fields(&mut out, prof);
    }
    fs::write(path, out).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn push_toml_fields(out: &mut String, p: &ProfileConfig) {
    if let Some(prov) = p.provider {
        out.push_str(&format!("provider = \"{}\"\n", prov.as_str()));
    }
    for (k, v) in [
        ("model", p.model.as_deref()),
        ("base_model", p.base_model.as_deref()),
        ("base_url", p.base_url.as_deref()),
        ("drex_model", p.drex_model.as_deref()),
        ("embedding_model", p.embedding_model.as_deref()),
    ] {
        if let Some(s) = v {
            out.push_str(&format!("{k} = \"{}\"\n", escape_toml(s)));
        }
    }
    if let Some(t) = p.service_tier {
        out.push_str(&format!("service_tier = \"{}\"\n", t.as_str()));
    }
    if let Some(f) = p.spot_fallback {
        out.push_str(&format!("spot_fallback = \"{}\"\n", f.as_str()));
    }
    if let Some(c) = p.request_compression {
        out.push_str(&format!("request_compression = \"{}\"\n", c.as_str()));
    }
    for (k, v) in [
        ("max_tokens", p.max_tokens),
        ("max_retries", p.max_retries),
        ("timeout_secs", p.timeout_secs),
        ("base_backoff_ms", p.base_backoff_ms),
        ("max_backoff_ms", p.max_backoff_ms),
        ("embedding_dimensions", p.embedding_dimensions),
    ] {
        if let Some(n) = v {
            out.push_str(&format!("{k} = {n}\n"));
        }
    }
    if let Some(b) = p.show_reasoning {
        out.push_str(&format!("show_reasoning = {b}\n"));
    }
    if let Some(r) = p.reasoning_effort {
        out.push_str(&format!(
            "reasoning_effort = \"{}\"\n",
            r.as_config_string()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_user_config_toml() {
        let dir = env::temp_dir().join(format!("hexcore-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");

        let cfg = UserConfig {
            active_profile: None,
            provider: Some(ProviderPreset::Fireworks),
            model: Some(String::from(
                "accounts/fireworks/models/nemotron-3-5-lightning-30b-a3b",
            )),
            base_model: Some(String::from(
                "accounts/fireworks/models/deepseek-v4p1-flash-1214",
            )),
            base_url: None,
            service_tier: Some(ServiceTier::Spot),
            spot_fallback: Some(SpotFallback::None),
            max_tokens: Some(512),
            max_retries: Some(4),
            show_reasoning: Some(true),
            reasoning_effort: Some(ReasoningEffort::Max),
            timeout_secs: None,
            base_backoff_ms: None,
            max_backoff_ms: None,
            drex_model: None,
            embedding_model: None,
            embedding_dimensions: None,
            request_compression: None,
            profiles: BTreeMap::new(),
        };
        save_config(&path, &cfg).expect("save");
        let loaded = load_config(&path).expect("load");
        assert_eq!(loaded, cfg);

        let _ = fs::remove_dir_all(&dir);
    }
}
