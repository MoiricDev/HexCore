//! Optional live Fireworks Drex Gate 1 preflight helper for `hexcore composite query`.

use hexcore_runtime::CompositeRetrievalPipeline;

#[cfg(feature = "cloud-openai")]
pub(crate) fn run_optional_drex(
    enabled: bool,
    pipe: &CompositeRetrievalPipeline,
    query: &str,
    context_text: &str,
) -> Result<Option<String>, (u8, String)> {
    use hexcore_ports::model::StratifiedPrompt;
    use hexcore_ports::provider::{
        FIREWORKS_BASE_URL, ProviderPreset, ReasoningEffort, ServiceTier,
    };
    use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig, RetryPolicy};

    if !enabled {
        return Ok(None);
    }
    let api_key = crate::credentials::resolve_api_key_noninteractive(ProviderPreset::Fireworks)
        .map_err(|e| (1, format!("fireworks creds: {e}")))?
        .ok_or_else(|| (1, String::from("missing fireworks API key")))?;
    let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: String::from(FIREWORKS_BASE_URL),
        model: String::from("accounts/fireworks/models/drex"),
        api_key: Some(api_key),
        service_tier: ServiceTier::Standard,
        reasoning_effort: ReasoningEffort::Low,
        retry_policy: RetryPolicy::default(),
        timeout_secs: 30,
    })
    .map_err(|e| (1, format!("drex init: {e:?}")))?;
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
