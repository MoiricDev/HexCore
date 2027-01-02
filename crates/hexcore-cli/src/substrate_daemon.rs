//! Persona-free substrate UDS daemon builder for `hexcore daemon`.

use std::path::Path;
use std::sync::atomic::AtomicU64;

use hexcore_app::CustodyMode;
use hexcore_ports::surface::WorkItemId;
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_runtime::{
    ModelHealthProbe, SessionConfig, SubstrateBackendPool, SurfaceChannel, run_substrate_pool_loop,
};
use hexcore_surface_http::{SurfaceDaemonConfig, SurfaceDaemonHandle};

#[cfg(feature = "cloud-openai")]
use {
    hexcore_ports::containment::SecretLeaseMaterial,
    hexcore_ports::egress_policy::RequestCompressionPolicy,
    hexcore_ports::provider::{FIREWORKS_DEFAULT_MODEL, ProviderPreset, ServiceTier},
    hexcore_runtime::resolve_lane_tier_with_fallback,
    llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig},
};

/// Resolves daemon config, accepting explicit `local-only` or `egress-permitted` custody flags
/// even without a `[profiles.<name>]` table in `config.toml`.
pub(crate) fn resolve_daemon_effective(
    saved: &hexcore_runtime::config::UserConfig,
    profile_override: Option<&str>,
) -> Result<hexcore_runtime::config::ResolvedUserConfig, String> {
    if let Some(name) = profile_override
        && !saved.profiles.contains_key(name)
        && let Some(custody) = CustodyMode::parse(name)
    {
        let mut eff = saved.resolve_effective(None)?;
        eff.active_profile = Some(String::from(custody.as_str()));
        return Ok(eff);
    }
    saved.resolve_effective(profile_override)
}

/// Applies an optional startup [`CustodyMode`] override onto `pool`.
#[cfg(feature = "cloud-openai")]
pub(crate) fn apply_initial_custody_mode(
    pool: &mut SubstrateBackendPool,
    active_profile: Option<&str>,
) {
    if let Some(custody) = active_profile.and_then(CustodyMode::parse) {
        pool.set_custody_mode(custody);
    }
}

/// Runs the resident UDS daemon backed by a [`SubstrateBackendPool`].
pub(crate) fn run_pool_resident_daemon(
    sock_path: &Path,
    session_cfg: &SessionConfig,
    spent_nusd: &AtomicU64,
    telemetry: &dyn TelemetryPort,
    pool: &mut SubstrateBackendPool,
    health_probe: Option<ModelHealthProbe>,
) -> Result<(), String> {
    let channel = SurfaceChannel::new(WorkItemId(1), 64, 4_096);
    let has_probe = health_probe.is_some();
    if let Some(probe) = health_probe {
        channel.set_model_health_probe(probe);
    }
    let v1_port = crate::bootstrap::build_daemon_v1_port(&channel);
    let unix_socket_path = sock_path.to_path_buf();
    let mut handle =
        SurfaceDaemonHandle::start_v1(SurfaceDaemonConfig { unix_socket_path }, v1_port)?;
    println!(
        "HexCore daemon UDS (0600): {}",
        handle.endpoints().unix_socket.display()
    );
    if has_probe {
        let warm_chan = channel.clone();
        if let Err(err) = std::thread::Builder::new()
            .name(String::from("hexcore-health-warm"))
            .spawn(move || {
                if let Some(Err(poll_err)) = warm_chan.refresh_model_health() {
                    eprintln!(
                        "initial model health poll failed (failing safe to active endpoint): {poll_err}"
                    );
                }
            })
        {
            eprintln!("failed to spawn async health warm thread: {err}");
        }
    }
    run_substrate_pool_loop(&channel, pool, session_cfg, spent_nusd, telemetry);
    handle.shutdown();
    Ok(())
}

#[cfg(feature = "cloud-openai")]
fn clone_secret(s: &SecretLeaseMaterial) -> SecretLeaseMaterial {
    SecretLeaseMaterial {
        header_name: s.header_name.clone(),
        raw_value: s.raw_value.clone(),
    }
}

#[cfg(feature = "cloud-openai")]
fn endpoint_tier_or_warn(
    endpoint: &'static str,
    model: &str,
    live: Option<&[String]>,
    base: &OpenAiCompatConfig,
) -> ServiceTier {
    let Some(live_ids) = live else {
        return base.service_tier;
    };
    let (eff, warn) = resolve_lane_tier_with_fallback(
        endpoint,
        model,
        live_ids,
        &base.base_url,
        base.service_tier,
    );
    if let Some(w) = warn {
        eprintln!("{}", w.warning);
    }
    eff
}

/// Builds an OpenAI-compatible [`SubstrateBackendPool`] with zero hardcoded persona lanes.
#[cfg(feature = "cloud-openai")]
pub(crate) fn build_cloud_substrate_pool(
    base_cfg: &OpenAiCompatConfig,
    preset: ProviderPreset,
    probe: Option<&ModelHealthProbe>,
    request_compression: Option<RequestCompressionPolicy>,
) -> Result<SubstrateBackendPool, String> {
    let live = probe.and_then(|p| p().ok());
    let primary_model = if !base_cfg.model.trim().is_empty() {
        base_cfg.model.clone()
    } else if preset == ProviderPreset::Fireworks {
        String::from(FIREWORKS_DEFAULT_MODEL)
    } else {
        String::from("local-endpoint")
    };
    let eff_tier = endpoint_tier_or_warn("ep-primary", &primary_model, live.as_deref(), base_cfg);
    let cfg = OpenAiCompatConfig {
        base_url: base_cfg.base_url.clone(),
        model: primary_model.clone(),
        api_key: base_cfg.api_key.as_ref().map(clone_secret),
        service_tier: eff_tier,
        reasoning_effort: base_cfg.reasoning_effort,
        retry_policy: base_cfg.retry_policy,
        timeout_secs: base_cfg.timeout_secs,
    };
    let mut adapter = OpenAiCompatAdapter::new(cfg)
        .map_err(|err| format!("endpoint adapter init failed for `{primary_model}`: {err:?}"))?;
    if let Some(c) = request_compression {
        adapter = adapter.with_request_compression(c);
    }
    let is_local = preset == ProviderPreset::Local;
    let custody = if is_local {
        CustodyMode::LocalOnly
    } else {
        CustodyMode::EgressPermitted
    };
    Ok(
        SubstrateBackendPool::single("ep-primary", primary_model, is_local, Box::new(adapter))
            .with_custody_mode(custody),
    )
}

#[cfg(all(test, feature = "cloud-openai"))]
mod tests {
    use hexcore_ports::provider::{FIREWORKS_BASE_URL, ReasoningEffort};
    use llm_openai_compat::RetryPolicy;

    use super::*;

    fn test_base_cfg(model: &str) -> OpenAiCompatConfig {
        OpenAiCompatConfig {
            base_url: String::from(FIREWORKS_BASE_URL),
            model: String::from(model),
            api_key: None,
            service_tier: ServiceTier::Flex,
            reasoning_effort: ReasoningEffort::Auto,
            retry_policy: RetryPolicy::default(),
            timeout_secs: 30,
        }
    }

    #[test]
    fn build_cloud_substrate_pool_registers_neutral_capability_addressed_endpoint() {
        let cfg = test_base_cfg(FIREWORKS_DEFAULT_MODEL);
        let pool = build_cloud_substrate_pool(&cfg, ProviderPreset::Fireworks, None, None)
            .expect("fireworks substrate pool builds cleanly");
        assert_eq!(pool.custody_mode(), CustodyMode::EgressPermitted);
        assert_eq!(pool.endpoint_count(), 1);
        assert_eq!(pool.active_endpoint_id(), Some("ep-primary"));
        assert_eq!(pool.active_model_id(), Some(FIREWORKS_DEFAULT_MODEL));
    }

    #[test]
    fn build_cloud_substrate_pool_locks_local_only_custody_for_local_preset() {
        let cfg = test_base_cfg("local-qwen-4b");
        let pool = build_cloud_substrate_pool(&cfg, ProviderPreset::Local, None, None)
            .expect("local substrate pool builds cleanly");
        assert_eq!(pool.custody_mode(), CustodyMode::LocalOnly);
        assert_eq!(pool.active_model_id(), Some("local-qwen-4b"));
    }
}
