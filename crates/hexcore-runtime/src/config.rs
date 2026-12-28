//! Persistent user defaults and non-destructive named profiles (`config.toml`)
//! shared across `hexcore-cli` and `xtask`.
//!
//! Stores non-secret top-level defaults (`active_profile`, `provider`, `model`,
//! `base_url`, `service_tier`, `spot_fallback`, `max_tokens`, `max_retries`,
//! `show_reasoning`) alongside `[profiles.<name>]` sections. Secret keys
//! (`api_key`, `bearer_token`, `token`, `secret`, `*_api_key`) are rejected
//! fail-closed and remain isolated in owner-only (`0600`) `credentials.env`.
//!
//! Time complexity: `O(B_cfg + P log P)` to parse or serialize `config.toml`
//! with `P` named profiles (`B_cfg <= 256 KiB`).
//! Space complexity: `O(B_cfg)`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use hexcore_ports::provider::{ProviderPreset, ReasoningEffort, ServiceTier, SpotFallback};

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
            });
        };
        let Some(profile) = self.profiles.get(name) else {
            return Err(format!("unknown profile `{name}` in config.toml"));
        };
        let same_provider = profile.provider.is_none() || profile.provider == self.provider;
        Ok(ResolvedUserConfig {
            active_profile: Some(name.to_owned()),
            provider: profile.provider.or(self.provider),
            model: profile.model.clone().or_else(|| {
                if same_provider {
                    self.model.clone()
                } else {
                    None
                }
            }),
            base_model: profile.base_model.clone().or_else(|| {
                if same_provider {
                    self.base_model.clone()
                } else {
                    None
                }
            }),
            base_url: profile.base_url.clone().or_else(|| {
                if same_provider {
                    self.base_url.clone()
                } else {
                    None
                }
            }),
            service_tier: profile.service_tier.or(if same_provider {
                self.service_tier
            } else {
                None
            }),
            spot_fallback: profile.spot_fallback.or(if same_provider {
                self.spot_fallback
            } else {
                None
            }),
            max_tokens: profile.max_tokens.or(self.max_tokens),
            max_retries: profile.max_retries.or(self.max_retries),
            show_reasoning: profile.show_reasoning.or(self.show_reasoning),
            reasoning_effort: profile.reasoning_effort.or(if same_provider {
                self.reasoning_effort
            } else {
                None
            }),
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

fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> Result<String, String> {
    let pre_meta =
        fs::metadata(path).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let ft = pre_meta.file_type();
        if ft.is_fifo() || ft.is_socket() {
            return Err(format!(
                "refusing non-regular FIFO/socket config file {}",
                path.display()
            ));
        }
    }
    if pre_meta.is_file() && pre_meta.len() > max_bytes as u64 {
        return Err(format!(
            "config file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if meta.is_file() && meta.len() > max_bytes as u64 {
        return Err(format!(
            "config file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "config file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("config file {} is not valid UTF-8: {e}", path.display()))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(raw: &str, key: &str, path: &Path) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(format!(
            "key `{key}` in {} must be a double-quoted TOML string",
            path.display()
        ));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                other => {
                    return Err(format!(
                        "invalid escape `{other:?}` in `{key}` in {}",
                        path.display()
                    ));
                }
            }
        } else if (ch as u32) < 0x20 || ch == '\x7f' {
            return Err(format!(
                "control character forbidden in `{key}` in {}",
                path.display()
            ));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_canonical_u32_toml(raw: &str, key: &str, path: &Path) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid canonical integer `{trimmed}` for `{key}` in {}",
            path.display()
        ));
    }
    if trimmed.len() > 1 && trimmed.starts_with('0') {
        return Err(format!(
            "leading zero forbidden for `{key}` (`{trimmed}`) in {}",
            path.display()
        ));
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| format!("invalid `{key}` `{trimmed}` in {}", path.display()))
}

fn parse_bool_toml(raw: &str, key: &str, path: &Path) -> Result<bool, String> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!(
            "invalid boolean `{other}` for `{key}` in {}",
            path.display()
        )),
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
                .expect("profile key tracker initialized");
            if !seen.insert(key.to_owned()) {
                return Err(format!(
                    "duplicate key `{key}` in `[profiles.{prof_name}]` of {}",
                    path.display()
                ));
            }
            let profile = cfg
                .profiles
                .get_mut(prof_name)
                .expect("profile initialized");
            match key {
                "provider" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    profile.provider = Some(ProviderPreset::parse(&s)?);
                }
                "model" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    if s.is_empty() {
                        return Err(format!("empty `model` in `[profiles.{prof_name}]`"));
                    }
                    profile.model = Some(s);
                }
                "base_model" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    if s.is_empty() {
                        return Err(format!("empty `base_model` in `[profiles.{prof_name}]`"));
                    }
                    profile.base_model = Some(s);
                }
                "base_url" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    if s.is_empty() {
                        return Err(format!("empty `base_url` in `[profiles.{prof_name}]`"));
                    }
                    profile.base_url = Some(s);
                }
                "service_tier" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    profile.service_tier = Some(ServiceTier::parse(&s)?);
                }
                "spot_fallback" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    profile.spot_fallback = Some(SpotFallback::parse(&s)?);
                }
                "max_tokens" => {
                    let n = parse_canonical_u32_toml(v_raw, key, path)?;
                    if n == 0 {
                        return Err(format!(
                            "`max_tokens` must be >= 1 in `[profiles.{prof_name}]`"
                        ));
                    }
                    profile.max_tokens = Some(n);
                }
                "max_retries" => {
                    profile.max_retries = Some(parse_canonical_u32_toml(v_raw, key, path)?);
                }
                "show_reasoning" => {
                    profile.show_reasoning = Some(parse_bool_toml(v_raw, key, path)?);
                }
                "reasoning_effort" | "reasoning" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    profile.reasoning_effort = Some(ReasoningEffort::parse(&s)?);
                }
                other => {
                    return Err(format!(
                        "unknown key `{other}` in `[profiles.{prof_name}]` of {}",
                        path.display()
                    ));
                }
            }
        } else {
            if !top_keys.insert(key.to_owned()) {
                return Err(format!("duplicate key `{key}` in {}", path.display()));
            }
            match key {
                "active_profile" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    validate_profile_name(&s)?;
                    cfg.active_profile = Some(s);
                }
                "provider" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    cfg.provider = Some(ProviderPreset::parse(&s)?);
                }
                "model" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    if s.is_empty() {
                        return Err(format!("empty `model` in {}", path.display()));
                    }
                    cfg.model = Some(s);
                }
                "base_model" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    if s.is_empty() {
                        return Err(format!("empty `base_model` in {}", path.display()));
                    }
                    cfg.base_model = Some(s);
                }
                "base_url" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    if s.is_empty() {
                        return Err(format!("empty `base_url` in {}", path.display()));
                    }
                    cfg.base_url = Some(s);
                }
                "service_tier" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    cfg.service_tier = Some(ServiceTier::parse(&s)?);
                }
                "spot_fallback" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    cfg.spot_fallback = Some(SpotFallback::parse(&s)?);
                }
                "max_tokens" => {
                    let n = parse_canonical_u32_toml(v_raw, key, path)?;
                    if n == 0 {
                        return Err(format!("`max_tokens` must be >= 1 in {}", path.display()));
                    }
                    cfg.max_tokens = Some(n);
                }
                "max_retries" => {
                    cfg.max_retries = Some(parse_canonical_u32_toml(v_raw, key, path)?);
                }
                "show_reasoning" => {
                    cfg.show_reasoning = Some(parse_bool_toml(v_raw, key, path)?);
                }
                "reasoning_effort" | "reasoning" => {
                    let s = parse_toml_string(v_raw, key, path)?;
                    cfg.reasoning_effort = Some(ReasoningEffort::parse(&s)?);
                }
                other => {
                    return Err(format!("unknown key `{other}` in {}", path.display()));
                }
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

    Ok(cfg)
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
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let mut out = String::from("# HexCore user defaults (non-secret)\n");
    if let Some(ref active) = cfg.active_profile {
        out.push_str(&format!("active_profile = \"{}\"\n", escape_toml(active)));
    }
    if let Some(p) = cfg.provider {
        out.push_str(&format!("provider = \"{}\"\n", p.as_str()));
    }
    if let Some(m) = &cfg.model {
        out.push_str(&format!("model = \"{}\"\n", escape_toml(m)));
    }
    if let Some(bm) = &cfg.base_model {
        out.push_str(&format!("base_model = \"{}\"\n", escape_toml(bm)));
    }
    if let Some(u) = &cfg.base_url {
        out.push_str(&format!("base_url = \"{}\"\n", escape_toml(u)));
    }
    if let Some(t) = cfg.service_tier {
        out.push_str(&format!("service_tier = \"{}\"\n", t.as_str()));
    }
    if let Some(f) = cfg.spot_fallback {
        out.push_str(&format!("spot_fallback = \"{}\"\n", f.as_str()));
    }
    if let Some(n) = cfg.max_tokens {
        out.push_str(&format!("max_tokens = {n}\n"));
    }
    if let Some(n) = cfg.max_retries {
        out.push_str(&format!("max_retries = {n}\n"));
    }
    if let Some(b) = cfg.show_reasoning {
        out.push_str(&format!("show_reasoning = {b}\n"));
    }
    if let Some(r) = cfg.reasoning_effort {
        out.push_str(&format!(
            "reasoning_effort = \"{}\"\n",
            r.as_config_string()
        ));
    }
    for (name, prof) in &cfg.profiles {
        out.push_str(&format!("\n[profiles.{name}]\n"));
        if let Some(p) = prof.provider {
            out.push_str(&format!("provider = \"{}\"\n", p.as_str()));
        }
        if let Some(m) = &prof.model {
            out.push_str(&format!("model = \"{}\"\n", escape_toml(m)));
        }
        if let Some(bm) = &prof.base_model {
            out.push_str(&format!("base_model = \"{}\"\n", escape_toml(bm)));
        }
        if let Some(u) = &prof.base_url {
            out.push_str(&format!("base_url = \"{}\"\n", escape_toml(u)));
        }
        if let Some(t) = prof.service_tier {
            out.push_str(&format!("service_tier = \"{}\"\n", t.as_str()));
        }
        if let Some(f) = prof.spot_fallback {
            out.push_str(&format!("spot_fallback = \"{}\"\n", f.as_str()));
        }
        if let Some(n) = prof.max_tokens {
            out.push_str(&format!("max_tokens = {n}\n"));
        }
        if let Some(n) = prof.max_retries {
            out.push_str(&format!("max_retries = {n}\n"));
        }
        if let Some(b) = prof.show_reasoning {
            out.push_str(&format!("show_reasoning = {b}\n"));
        }
        if let Some(r) = prof.reasoning_effort {
            out.push_str(&format!(
                "reasoning_effort = \"{}\"\n",
                r.as_config_string()
            ));
        }
    }
    fs::write(path, out).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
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
            profiles: BTreeMap::new(),
        };
        save_config(&path, &cfg).expect("save");
        let loaded = load_config(&path).expect("load");
        assert_eq!(loaded, cfg);

        let _ = fs::remove_dir_all(&dir);
    }
}
