//! Optional live Fireworks Drex Gate 1 preflight helper for `hexcore composite query`.

use hexcore_runtime::CompositeRetrievalPipeline;

#[cfg(feature = "cloud-openai")]
pub(crate) fn run_optional_drex(
    enabled: bool,
    pipe: &CompositeRetrievalPipeline,
    query: &str,
    context_text: &str,
) -> Result<Option<String>, (u8, String)> {
    use hexcore_ports::egress_policy::{EgressTrafficClass, RequestCompressionPolicy};
    use hexcore_ports::model::StratifiedPrompt;
    use hexcore_ports::provider::{ProviderPreset, ReasoningEffort, ServiceTier};
    use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

    if !enabled {
        return Ok(None);
    }
    let cfg_file = crate::config::default_config_path()
        .and_then(|p| crate::config::load_config(&p))
        .map_err(|e| (1, format!("drex config: {e}")))?;
    let effective = cfg_file
        .resolve_effective(None)
        .map_err(|e| (1, format!("drex profile: {e}")))?;
    let drex_model = effective
        .drex_model
        .filter(|m| !m.trim().is_empty())
        .ok_or_else(|| {
            (
                1,
                String::from("missing `drex_model` in config.toml for --drex preflight"),
            )
        })?;
    let preset = effective.provider.unwrap_or(ProviderPreset::Fireworks);
    let api_key = crate::credentials::resolve_api_key_noninteractive(preset)
        .map_err(|e| (1, format!("drex creds: {e}")))?;
    if preset.requires_api_key() && api_key.is_none() {
        return Err((1, format!("missing {} API key", preset.as_str())));
    }
    let mut cfg = OpenAiCompatConfig::from_preset(preset, api_key);
    if let Some(url) = effective.base_url {
        cfg.base_url = url;
    }
    cfg.model = drex_model.trim().to_owned();
    cfg.service_tier = effective.service_tier.unwrap_or(ServiceTier::Standard);
    cfg.reasoning_effort = ReasoningEffort::Low;
    if let Some(t) = effective.timeout_secs {
        cfg.timeout_secs = u64::from(t);
    }
    if let Some(r) = effective.max_retries {
        cfg.retry_policy.max_capacity_retries = r;
    }
    if let Some(fb) = effective.spot_fallback {
        cfg.retry_policy.spot_fallback = fb;
    }
    if let Some(b) = effective.base_backoff_ms {
        cfg.retry_policy.base_backoff_ms = u64::from(b);
    }
    if let Some(m) = effective.max_backoff_ms {
        cfg.retry_policy.max_backoff_ms = u64::from(m);
    }
    let compression = effective
        .request_compression
        .unwrap_or(RequestCompressionPolicy::None);
    let mut adapter = OpenAiCompatAdapter::new(cfg)
        .map_err(|e| (1, format!("drex init: {e:?}")))?
        .with_traffic_class(EgressTrafficClass::ControlPlane)
        .with_request_compression(compression);
    let prompt = StratifiedPrompt {
        zone1_immutable_prefix: b"Evaluate repository context sufficiency and route class."
            .to_vec(),
        zone2_event_surface: context_text.as_bytes().to_vec(),
        zone3_volatile_tail: query.as_bytes().to_vec(),
        cache_breakpoint_id: 1,
        active_turn_id: Some(1),
        sealed_zone2_bytes_len: context_text.len(),
        max_output_tokens: 0,
        attempt_id: 1,
        dialect: hexcore_ports::model::ModelDialect::generic(),
        session_affinity_key: Some(String::from("composite-cli:drex")),
        structured: None,
    };
    let route = pipe
        .evaluate_preflight_gate1(&prompt, Some(&mut adapter))
        .map_err(|e| (1, format!("drex gate1: {e:?}")))?;
    Ok(Some(format!("{route:?}")))
}

#[cfg(not(feature = "cloud-openai"))]
pub(crate) fn run_optional_drex(
    enabled: bool,
    _p: &CompositeRetrievalPipeline,
    _q: &str,
    _c: &str,
) -> Result<Option<String>, (u8, String)> {
    if enabled {
        return Err((
            1,
            String::from("--drex true requires `--features cloud-openai`"),
        ));
    }
    Ok(None)
}
