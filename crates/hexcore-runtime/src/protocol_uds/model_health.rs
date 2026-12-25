use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hexcore_app::lineage::{SpecialistRole, SystemProfileId, resolve_latest_for_role};
use hexcore_ports::provider::{
    ACUMEN_DEFAULT_MODEL, FIREWORKS_DEFAULT_MODEL, ProviderPreset, ServiceTier,
    is_fireworks_endpoint, resolve_provider_wire_target,
};

use crate::profile_router::ResolvedLaneModels;
use crate::session::{ModelRouter, PersistentSession, SessionConfig};

pub const FIREWORKS_GLM_FLASH_MODEL: &str = "accounts/fireworks/models/glm-5p3-flash";
pub const FIREWORKS_GLM_ARBITER_MODEL: &str = "accounts/fireworks/models/glm-5p4";
pub const FIREWORKS_MINIMAX_MODEL: &str = "accounts/fireworks/models/minimax-m4-1209";
pub const DEFAULT_MODEL_HEALTH_TTL: Duration = Duration::from_secs(60);
const FAILED_POLL_RETRY_TTL: Duration = Duration::from_secs(5);

/// Live provider health probe returning model IDs confirmed healthy by the active provider.
pub type ModelHealthProbe = Arc<dyn Fn() -> Result<Vec<String>, String> + Send + Sync>;

#[must_use]
pub fn infer_provider_preset(provider_label: &str, llm_fake: bool) -> Option<ProviderPreset> {
    let t = provider_label.trim();
    if llm_fake || t.is_empty() || t.eq_ignore_ascii_case("fake") {
        return None;
    }
    if is_fireworks_endpoint(t) {
        return Some(ProviderPreset::Fireworks);
    }
    let l = t.to_ascii_lowercase();
    if l.contains("acumen") {
        Some(ProviderPreset::Acumen)
    } else if l.contains("local") || l.contains("127.0.0.1") || l.contains("localhost") {
        Some(ProviderPreset::Local)
    } else {
        None
    }
}

#[must_use]
pub fn is_model_live(model_id: &str, live: &[String], provider: &str, tier: ServiceTier) -> bool {
    let t = model_id.trim();
    if t.is_empty() {
        return false;
    }
    let (wire, _) = resolve_provider_wire_target(provider, t, tier);
    if wire == t {
        let has_routers = live.iter().any(|id| id.starts_with("accounts/fireworks/routers/"));
        if tier == ServiceTier::Spot && has_routers {
            let slug = t.rsplit('/').next().unwrap_or(t);
            let spot_router = format!("accounts/fireworks/routers/{slug}-spot");
            let us_spot = format!("accounts/fireworks/routers/{slug}-us-spot");
            return live.iter().any(|id| id == &spot_router || id == &us_spot);
        }
        return live.iter().any(|id| id == t);
    }
    let has_routers = live
        .iter()
        .any(|id| id.starts_with("accounts/fireworks/routers/"));
    live.iter()
        .any(|id| id == &wire || (!has_routers && id == t))
}

fn base_live_models(live: &[String]) -> Vec<String> {
    live.iter()
        .filter(|id| !id.starts_with("accounts/fireworks/routers/"))
        .cloned()
        .collect()
}

fn filter_live_for_tier(live: &[String], provider: &str, tier: ServiceTier) -> Vec<String> {
    live.iter()
        .filter(|id| {
            !id.starts_with("accounts/fireworks/routers/")
                && is_model_live(id, live, provider, tier)
        })
        .cloned()
        .collect()
}

fn default_runner_for_cfg(cfg: &SessionConfig) -> String {
    match cfg.provider_preset {
        Some(ProviderPreset::Fireworks) => String::from(FIREWORKS_DEFAULT_MODEL),
        Some(ProviderPreset::Acumen) => String::from(ACUMEN_DEFAULT_MODEL),
        _ => String::from("local-runner"),
    }
}

type HealthCacheSlot = (Option<Instant>, Option<Result<Vec<String>, String>>);

pub struct ModelHealthRegistry {
    probe: Mutex<Option<(ModelHealthProbe, Duration)>>,
    cache: Mutex<HealthCacheSlot>,
}

impl ModelHealthRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            probe: Mutex::new(None),
            cache: Mutex::new((None, None)),
        }
    }

    pub fn set_probe(&self, probe: ModelHealthProbe, ttl: Duration) {
        *self.probe.lock().unwrap_or_else(|e| e.into_inner()) = Some((probe, ttl));
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = (None, None);
    }

    fn run_and_store(&self, probe: &ModelHealthProbe) -> Result<Vec<String>, String> {
        let res = probe().map(|mut ids| {
            ids.retain(|s| !s.trim().is_empty());
            ids.sort();
            ids.dedup();
            ids
        });
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) =
            (Some(Instant::now()), Some(res.clone()));
        res
    }

    pub fn refresh_now(&self) -> Option<Result<Vec<String>, String>> {
        let p = self
            .probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|x| Arc::clone(&x.0))?;
        Some(self.run_and_store(&p))
    }

    pub fn live_models_cached(&self) -> Option<Result<Vec<String>, String>> {
        let (probe, ttl) = {
            let slot = self.probe.lock().unwrap_or_else(|e| e.into_inner());
            let (p, t) = slot.as_ref()?;
            (Arc::clone(p), *t)
        };
        {
            let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let (Some(ts), Some(res)) = (c.0, c.1.as_ref()) {
                let cap = if res.is_ok() {
                    ttl
                } else {
                    ttl.min(FAILED_POLL_RETRY_TTL)
                };
                if ts.elapsed() < cap {
                    return Some(res.clone());
                }
            }
        }
        Some(self.run_and_store(&probe))
    }

    /// Resolves latest healthy backing models + per-lane effective tiers (falling back to
    /// `Standard` with explicit warnings when a chosen lane model lacks `Flex`/`Spot`).
    pub fn resolve_lanes_with_tiers(
        &self,
        cfg: &SessionConfig,
    ) -> Option<(ResolvedLaneModels, super::tier_policy::ResolvedLaneTiers)> {
        let live = self.live_models_cached()?.ok()?;
        let base_live = base_live_models(&live);
        let effective = if base_live.is_empty() { &live } else { &base_live };
        let runner = resolve_latest_for_role(effective, SpecialistRole::Runner, &cfg.provider_label)
            .unwrap_or_else(|| default_runner_for_cfg(cfg));
        let lanes = ResolvedLaneModels {
            runner,
            synthesis: resolve_latest_for_role(effective, SpecialistRole::Synthesis, &cfg.provider_label),
            arbiter: resolve_latest_for_role(effective, SpecialistRole::Arbiter, &cfg.provider_label),
            tie_breaker: resolve_latest_for_role(effective, SpecialistRole::TieBreaker, &cfg.provider_label),
        };
        let tiers = super::tier_policy::resolve_all_lane_tiers(
            &lanes,
            &live,
            &cfg.provider_label,
            cfg.service_tier,
        );
        Some((lanes, tiers))
    }

    /// Resolves latest healthy backing models for `Runner`, `Synthesis`, `Arbiter`, `TieBreaker`.
    pub fn resolve_lanes(&self, cfg: &SessionConfig) -> Option<ResolvedLaneModels> {
        let (lanes, tiers) = self.resolve_lanes_with_tiers(cfg)?;
        for w in &tiers.warnings {
            eprintln!("{}", w.warning);
        }
        Some(lanes)
    }

    /// Lists available `(SystemProfileId, context_window)` pairs filtered by live provider health.
    pub(crate) fn available_profiles(
        &self,
        cfg: Option<&SessionConfig>,
        pool_caps: Option<(bool, bool)>,
    ) -> Result<Vec<(SystemProfileId, u64)>, ()> {
        let Some(cfg) = cfg else {
            return Ok(vec![(SystemProfileId::Runner, 229_376)]);
        };
        match self.live_models_cached() {
            Some(Err(_)) => Err(()),
            Some(Ok(live)) => {
                let tier_live = filter_live_for_tier(&live, &cfg.provider_label, cfg.service_tier);
                let runner = resolve_latest_for_role(
                    &tier_live,
                    SpecialistRole::Runner,
                    &cfg.provider_label,
                );
                let synth = resolve_latest_for_role(
                    &tier_live,
                    SpecialistRole::Synthesis,
                    &cfg.provider_label,
                );
                let arb = resolve_latest_for_role(
                    &tier_live,
                    SpecialistRole::Arbiter,
                    &cfg.provider_label,
                );
                let mut out = Vec::new();
                if let Some(ref r) = runner {
                    let r_ctx = crate::catalog::default_usable_input_tokens(r);
                    out.push((SystemProfileId::Runner, r_ctx));
                    let pool_allows_tandem = pool_caps.is_none_or(|(t, _)| t);
                    let pool_allows_arb = pool_caps.is_none_or(|(_, a)| a);
                    if let Some(ref s) = synth
                        && pool_allows_tandem
                    {
                        let ctx = r_ctx.max(crate::catalog::default_usable_input_tokens(s));
                        out.push((SystemProfileId::Tandem, ctx));
                    }
                    if let Some(ref a) = arb
                        && pool_allows_arb
                    {
                        let ctx = r_ctx.max(crate::catalog::default_usable_input_tokens(a));
                        out.push((SystemProfileId::Arbiter, ctx));
                    }
                }
                Ok(out)
            }
            None => {
                let base_ctx = cfg.usable_input_tokens.max(1);
                let mut out = vec![(SystemProfileId::Runner, base_ctx)];
                if cfg.provider_preset == Some(ProviderPreset::Acumen)
                    || cfg.provider_label.to_ascii_lowercase().contains("acumen")
                {
                    out.push((SystemProfileId::Sovereign, base_ctx));
                }
                if let Some((has_t, has_a)) = pool_caps {
                    if has_t {
                        out.push((SystemProfileId::Tandem, base_ctx));
                    }
                    if has_a {
                        out.push((SystemProfileId::Arbiter, base_ctx));
                    }
                }
                Ok(out)
            }
        }
    }

    pub fn validate_profile_for_cfg(
        &self,
        requested: &str,
        cfg: &SessionConfig,
        pool_caps: Option<(bool, bool)>,
    ) -> Result<(SystemProfileId, String), String> {
        let t = requested.trim();
        let prov = cfg
            .provider_preset
            .map_or(cfg.provider_label.as_str(), |p| p.as_str());
        let reject = || format!("Profile `{t}` is unavailable on active provider `{prov}`");
        let Some(profile) = SystemProfileId::parse(t) else {
            return Err(reject());
        };
        let avail = self.available_profiles(Some(cfg), pool_caps);
        let is_live = match avail {
            Ok(list) => list.iter().any(|(p, _)| *p == profile),
            Err(()) => profile == SystemProfileId::Runner,
        };
        if !is_live {
            return Err(reject());
        }
        let backing = self
            .resolve_lanes(cfg)
            .map_or_else(|| default_runner_for_cfg(cfg), |l| l.runner);
        Ok((profile, backing))
    }
}

pub(crate) fn normalize_profile_label(label: &mut String) {
    *label = String::from(SystemProfileId::normalize_requested_profile_or_legacy(label).as_str());
}

pub(crate) fn apply_switch_model(
    model_id: &str,
    health: &ModelHealthRegistry,
    base_cfg: &mut SessionConfig,
    active: &mut PersistentSession,
    router: &mut ModelRouter<'_>,
) -> (bool, String) {
    let (profile, backing) = match health.validate_profile_for_cfg(model_id, base_cfg, None) {
        Ok(ok) => ok,
        Err(reason) => return (false, reason),
    };
    if router.is_unified()
        && let Err(e) = router.switch_model(&backing)
    {
        return (
            false,
            format!("Profile switch to `{}` rejected: {e}", profile.as_str()),
        );
    }
    base_cfg.model_label = String::from(profile.as_str());
    base_cfg.usable_input_tokens = crate::catalog::default_usable_input_tokens(&backing);
    base_cfg.pricing =
        crate::catalog::default_pricing_for_model_and_tier(&backing, base_cfg.service_tier);
    base_cfg.dialect = crate::catalog::resolve_model_dialect(&base_cfg.provider_label, &backing);
    active.apply_profile_selection(profile, &backing);
    (
        true,
        format!("Switched active profile to `{}`", profile.as_str()),
    )
}

pub(crate) fn sync_router_to_active_session(
    health: &ModelHealthRegistry,
    base_cfg: &SessionConfig,
    active: &mut PersistentSession,
    router: &mut ModelRouter<'_>,
) {
    let raw = active.config().model_label.clone();
    let migrated = SystemProfileId::normalize_requested_profile_or_legacy(&raw);
    let (effective, backing) =
        match health.validate_profile_for_cfg(migrated.as_str(), base_cfg, None) {
            Ok(ok) => ok,
            Err(_) => {
                let fallback_backing = health
                    .resolve_lanes(base_cfg)
                    .map_or_else(|| default_runner_for_cfg(base_cfg), |l| l.runner);
                (SystemProfileId::Runner, fallback_backing)
            }
        };
    active.apply_profile_selection(effective, &backing);
    if router.is_unified()
        && let Err(err) = router.switch_model(&backing)
    {
        eprintln!("session switch router sync failed for `{backing}`: {err}");
    }
}
