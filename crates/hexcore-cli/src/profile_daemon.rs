//! Multi-lane System Profile (`runner`, `tandem`, `arbiter`) daemon builder for `hexcore daemon`.

use std::path::Path;
use std::sync::atomic::AtomicU64;

use hexcore_ports::surface::WorkItemId;
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_runtime::{
    ModelHealthProbe, ProfilePoolRouter, SessionConfig, SurfaceChannel, run_profile_pool_loop,
};
use hexcore_surface_http::{SurfaceDaemonConfig, SurfaceDaemonHandle};

#[cfg(feature = "cloud-openai")]
use hexcore_ports::containment::SecretLeaseMaterial;
#[cfg(feature = "cloud-openai")]
use hexcore_ports::provider::{
    FIREWORKS_DEFAULT_MODEL, ProviderPreset, ReasoningEffort, RetryPolicy, ServiceTier,
    SpotFallback,
};
#[cfg(feature = "cloud-openai")]
use hexcore_runtime::{
    FIREWORKS_GLM_ARBITER_MODEL, FIREWORKS_GLM_FLASH_MODEL, FIREWORKS_MINIMAX_MODEL,
    resolve_lane_tier_with_fallback,
};
#[cfg(feature = "cloud-openai")]
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

/// Resolves daemon config, allowing built-in system profiles even without a `[profiles.<name>]` table.
pub(crate) fn resolve_daemon_effective(
    saved: &hexcore_runtime::config::UserConfig,
    profile_override: Option<&str>,
) -> Result<hexcore_runtime::config::ResolvedUserConfig, String> {
    if let Some(name) = profile_override
        && !saved.profiles.contains_key(name)
        && let Some(sys) = hexcore_app::SystemProfileId::parse(name)
    {
        let mut eff = saved.resolve_effective(None)?;
        eff.active_profile = Some(String::from(sys.as_str()));
        return Ok(eff);
    }
    saved.resolve_effective(profile_override)
}

/// Applies the requested startup [`hexcore_app::SystemProfileId`] after dialect sizing completes.
#[cfg(feature = "cloud-openai")]
pub(crate) fn apply_initial_system_profile(
    pool: &mut ProfilePoolRouter,
    session_cfg: &mut SessionConfig,
    active_profile: Option<&str>,
) -> Result<(), String> {
    if let Some(sys_prof) = active_profile.and_then(hexcore_app::SystemProfileId::parse) {
        pool.set_active_profile(sys_prof)?;
        session_cfg.model_label = String::from(sys_prof.as_str());
    }
    Ok(())
}

/// Runs the resident UDS daemon backed by a multi-lane [`ProfilePoolRouter`].
pub(crate) fn run_pool_resident_daemon(
    sock_path: &Path,
    session_cfg: &SessionConfig,
    spent_nusd: &AtomicU64,
    telemetry: &dyn TelemetryPort,
    pool: &mut ProfilePoolRouter,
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
    // Warm model health asynchronously after UDS socket bind so downstream gateways connect
    // immediately without waiting on an upstream HTTPS `/models` round-trip.
    if has_probe {
        let warm_chan = channel.clone();
        if let Err(err) = std::thread::Builder::new()
            .name(String::from("hexcore-health-warm"))
            .spawn(move || {
                if let Some(Err(poll_err)) = warm_chan.refresh_model_health() {
                    eprintln!(
                        "initial model health poll failed (failing safe to active profile): {poll_err}"
                    );
                }
            })
        {
            eprintln!("failed to spawn async health warm thread: {err}");
        }
    }
    run_profile_pool_loop(&channel, pool, session_cfg, spent_nusd, telemetry);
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
fn build_lane_adapter(
    base: &OpenAiCompatConfig,
    model: &str,
    tier: ServiceTier,
    effort: ReasoningEffort,
    timeout_secs: u64,
    fail_fast: bool,
) -> Result<OpenAiCompatAdapter, String> {
    let retry_policy = if fail_fast {
        RetryPolicy {
            max_capacity_retries: 0,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
            spot_fallback: SpotFallback::None,
        }
    } else {
        base.retry_policy
    };
    OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: base.base_url.clone(),
        model: String::from(model),
        api_key: base.api_key.as_ref().map(clone_secret),
        service_tier: tier,
        reasoning_effort: effort,
        retry_policy,
        timeout_secs,
    })
    .map_err(|err| format!("lane adapter init failed for `{model}`: {err:?}"))
}

#[cfg(feature = "cloud-openai")]
fn lane_tier_or_warn(
    lane: &'static str,
    model: &str,
    live: Option<&[String]>,
    base: &OpenAiCompatConfig,
) -> ServiceTier {
    let Some(live_ids) = live else {
        return base.service_tier;
    };
    let (eff, warn) =
        resolve_lane_tier_with_fallback(lane, model, live_ids, &base.base_url, base.service_tier);
    if let Some(w) = warn {
        eprintln!("{}", w.warning);
    }
    eff
}

/// Builds a Fireworks / OpenAI-compatible multi-lane [`ProfilePoolRouter`] defaulting to `runner`.
#[cfg(feature = "cloud-openai")]
pub(crate) fn build_cloud_profile_pool(
    base_cfg: &OpenAiCompatConfig,
    preset: ProviderPreset,
    probe: Option<&ModelHealthProbe>,
) -> Result<ProfilePoolRouter, String> {
    let live = probe.and_then(|p| p().ok());
    let runner_model = if preset == ProviderPreset::Fireworks {
        String::from(FIREWORKS_DEFAULT_MODEL)
    } else {
        base_cfg.model.clone()
    };
    let runner_tier = lane_tier_or_warn("runner", &runner_model, live.as_deref(), base_cfg);
    let runner_adapter = build_lane_adapter(
        base_cfg,
        &runner_model,
        runner_tier,
        base_cfg.reasoning_effort,
        base_cfg.timeout_secs,
        false,
    )?;
    let mut pool = ProfilePoolRouter::single(Box::new(runner_adapter), runner_model);
    if preset == ProviderPreset::Fireworks {
        let synth_model = String::from(FIREWORKS_GLM_FLASH_MODEL);
        let synth_tier = lane_tier_or_warn("synthesis", &synth_model, live.as_deref(), base_cfg);
        let synth = build_lane_adapter(
            base_cfg,
            &synth_model,
            synth_tier,
            base_cfg.reasoning_effort,
            base_cfg.timeout_secs,
            false,
        )?;
        let decider = build_lane_adapter(
            base_cfg,
            &synth_model,
            synth_tier,
            ReasoningEffort::Low,
            base_cfg.timeout_secs.min(10),
            true,
        )?;
        let compressor = build_lane_adapter(
            base_cfg,
            &synth_model,
            synth_tier,
            ReasoningEffort::Low,
            base_cfg.timeout_secs.min(30),
            true,
        )?;
        pool = pool.with_synthesis_lanes(
            Box::new(synth),
            Box::new(decider),
            Box::new(compressor),
            synth_model,
        );
        let arb_model = String::from(FIREWORKS_GLM_ARBITER_MODEL);
        let arb_tier = lane_tier_or_warn("arbiter", &arb_model, live.as_deref(), base_cfg);
        let arbiter = build_lane_adapter(
            base_cfg,
            &arb_model,
            arb_tier,
            base_cfg.reasoning_effort,
            base_cfg.timeout_secs.max(240),
            false,
        )?;
        pool = pool.with_arbiter_lane(Box::new(arbiter), arb_model);
        let tb_model = String::from(FIREWORKS_MINIMAX_MODEL);
        let tb_tier = lane_tier_or_warn("tie_breaker", &tb_model, live.as_deref(), base_cfg);
        let tie_breaker = build_lane_adapter(
            base_cfg,
            &tb_model,
            tb_tier,
            base_cfg.reasoning_effort,
            base_cfg.timeout_secs,
            false,
        )?;
        pool = pool.with_tie_breaker_lane(Box::new(tie_breaker), tb_model);
    }

    Ok(pool)
}

#[cfg(all(test, feature = "cloud-openai"))]
mod tests {
    use hexcore_app::SystemProfileId;
    use hexcore_ports::provider::{FIREWORKS_BASE_URL, ServiceTier};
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
    fn build_cloud_profile_pool_wires_all_fireworks_lanes_and_tie_breaker() {
        let cfg = test_base_cfg(FIREWORKS_DEFAULT_MODEL);
        let pool = build_cloud_profile_pool(&cfg, ProviderPreset::Fireworks, None)
            .expect("fireworks pool builds cleanly");
        assert_eq!(pool.active_profile(), SystemProfileId::Runner);
        assert!(pool.has_tandem());
        assert!(pool.has_arbiter());
        assert!(pool.has_tie_breaker());
        let resolved = pool.resolved_models();
        assert_eq!(resolved.runner, FIREWORKS_DEFAULT_MODEL);
        assert_eq!(
            resolved.synthesis.as_deref(),
            Some(FIREWORKS_GLM_FLASH_MODEL)
        );
        assert_eq!(
            resolved.arbiter.as_deref(),
            Some(FIREWORKS_GLM_ARBITER_MODEL)
        );
        assert_eq!(
            resolved.tie_breaker.as_deref(),
            Some(FIREWORKS_MINIMAX_MODEL)
        );
    }

    #[test]
    fn build_cloud_profile_pool_stays_single_lane_for_non_fireworks_presets() {
        let cfg = test_base_cfg("local-qwen-4b");
        let pool = build_cloud_profile_pool(&cfg, ProviderPreset::Local, None)
            .expect("local pool builds cleanly");
        assert_eq!(pool.active_profile(), SystemProfileId::Runner);
        assert!(!pool.has_tandem());
        assert!(!pool.has_arbiter());
        assert!(!pool.has_tie_breaker());
        assert_eq!(pool.resolved_models().runner, "local-qwen-4b");
    }
}
