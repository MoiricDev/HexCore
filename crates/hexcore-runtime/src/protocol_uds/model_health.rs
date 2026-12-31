#![forbid(unsafe_code)]

//! Live provider endpoint health polling and persona-free model availability validation.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::catalog::prune_healthy_chat_models;
use hexcore_ports::provider::{
    ACUMEN_DEFAULT_MODEL, FIREWORKS_DEFAULT_MODEL, ProviderPreset, ServiceTier,
    is_fireworks_endpoint, resolve_provider_wire_target,
};

use crate::session::{ModelRouter, PersistentSession, SessionConfig};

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
    let has_routers = live
        .iter()
        .any(|id| id.starts_with("accounts/fireworks/routers/"));
    if wire == t {
        if tier == ServiceTier::Spot && has_routers {
            return super::tier_policy::has_spot_router(t, live);
        }
        return live.iter().any(|id| id == t);
    }
    live.iter()
        .any(|id| id == &wire || (!has_routers && id == t))
}

fn default_model_for_cfg(cfg: &SessionConfig) -> String {
    let trimmed = cfg.model_label.trim();
    if !trimmed.is_empty() {
        return String::from(trimmed);
    }
    match cfg.provider_preset {
        Some(ProviderPreset::Fireworks) => String::from(FIREWORKS_DEFAULT_MODEL),
        Some(ProviderPreset::Acumen) => String::from(ACUMEN_DEFAULT_MODEL),
        _ => String::from("local-endpoint"),
    }
}

fn is_cross_provider_mismatch(model_id: &str, cfg: &SessionConfig) -> bool {
    let lower = model_id.to_ascii_lowercase();
    match cfg.provider_preset {
        Some(ProviderPreset::Fireworks) => lower.contains("acumen") || lower.starts_with("local-"),
        Some(ProviderPreset::Acumen) => lower.starts_with("accounts/fireworks/"),
        _ => false,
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
        let mut p_guard = match self.probe.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        *p_guard = Some((probe, ttl));
        let mut c_guard = match self.cache.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        *c_guard = (None, None);
    }

    fn run_and_store(&self, probe: &ModelHealthProbe) -> Result<Vec<String>, String> {
        let res = probe().map(|mut ids| {
            ids.retain(|s| !s.trim().is_empty());
            ids.sort();
            ids.dedup();
            ids
        });
        let mut c_guard = match self.cache.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        *c_guard = (Some(Instant::now()), Some(res.clone()));
        res
    }

    pub fn refresh_now(&self) -> Option<Result<Vec<String>, String>> {
        let p = {
            let guard = match self.probe.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            guard.as_ref().map(|x| Arc::clone(&x.0))?
        };
        Some(self.run_and_store(&p))
    }

    pub fn live_models_cached(&self) -> Option<Result<Vec<String>, String>> {
        let (probe, ttl) = {
            let slot = match self.probe.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            let (p, t) = slot.as_ref()?;
            (Arc::clone(p), *t)
        };
        {
            let c = match self.cache.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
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

    /// Resolves effective per-endpoint [`ServiceTier`] overrides against live provider health,
    /// falling back to `Standard` with explicit warnings when an endpoint lacks `Flex`/`Spot`.
    pub fn resolve_endpoint_tiers(
        &self,
        endpoints: &[(&'static str, &str)],
        cfg: &SessionConfig,
    ) -> Option<(
        BTreeMap<String, ServiceTier>,
        Vec<super::tier_policy::LaneTierFallback>,
    )> {
        let live = self.live_models_cached()?.ok()?;
        let mut map = BTreeMap::new();
        let mut warnings = Vec::new();
        for &(endpoint_tag, model_id) in endpoints {
            let (eff, warn) = super::tier_policy::resolve_lane_tier_with_fallback(
                endpoint_tag,
                model_id,
                &live,
                &cfg.provider_label,
                cfg.service_tier,
            );
            map.insert(String::from(endpoint_tag), eff);
            map.insert(String::from(model_id), eff);
            if let Some(w) = warn {
                warnings.push(w);
            }
        }
        Some((map, warnings))
    }

    /// Lists healthy `(model_id, context_window)` pairs with superseded snapshots pruned.
    #[must_use]
    pub fn healthy_models(
        &self,
        cfg: Option<&SessionConfig>,
        pool_models: Option<&[(String, u64)]>,
    ) -> Option<Vec<(String, u64)>> {
        let Some(cfg) = cfg else {
            return Some(pool_models.map_or_else(Vec::new, |pm| pm.to_vec()));
        };
        match self.live_models_cached() {
            Some(Err(_)) => None,
            Some(Ok(live)) => {
                let tier_live = super::tier_policy::filter_live_for_tier(
                    &live,
                    &cfg.provider_label,
                    cfg.service_tier,
                );
                let pruned = prune_healthy_chat_models(&tier_live);
                let out = pruned
                    .into_iter()
                    .map(|m| {
                        let ctx = crate::catalog::default_usable_input_tokens(&m);
                        (m, ctx)
                    })
                    .collect();
                Some(out)
            }
            None => {
                if let Some(pm) = pool_models
                    && !pm.is_empty()
                {
                    return Some(pm.to_vec());
                }
                let base_ctx = cfg.usable_input_tokens.max(1);
                let primary = default_model_for_cfg(cfg);
                let mut out = vec![(primary.clone(), base_ctx)];
                for extra in &cfg.configured_models {
                    let t = extra.trim();
                    if !t.is_empty()
                        && !is_cross_provider_mismatch(t, cfg)
                        && !out.iter().any(|(m, _)| m == t)
                    {
                        out.push((
                            String::from(t),
                            crate::catalog::default_usable_input_tokens(t),
                        ));
                    }
                }
                Some(out)
            }
        }
    }

    /// Returns the primary healthy chat model from live health polling if available.
    #[must_use]
    pub fn primary_healthy_model(&self, cfg: &SessionConfig) -> Option<String> {
        let list = self.healthy_models(Some(cfg), None)?;
        if list.iter().any(|(m, _)| m == &cfg.model_label) {
            return Some(cfg.model_label.clone());
        }
        list.into_iter().next().map(|(m, _)| m)
    }

    pub fn validate_model_for_cfg(
        &self,
        requested: &str,
        cfg: &SessionConfig,
        pool_models: Option<&[(String, u64)]>,
    ) -> Result<String, String> {
        let t = requested.trim();
        let prov = cfg
            .provider_preset
            .map_or(cfg.provider_label.as_str(), |p| p.as_str());
        let reject = || format!("Model `{t}` is unavailable on active provider `{prov}`");
        if t.is_empty() {
            return Err(reject());
        }
        match self.healthy_models(Some(cfg), pool_models) {
            Some(list) => list
                .into_iter()
                .find(|(m, _)| m == t)
                .map(|(m, _)| m)
                .ok_or_else(reject),
            None => {
                if t == cfg.model_label.trim() {
                    Ok(String::from(t))
                } else {
                    Err(reject())
                }
            }
        }
    }
}

pub(crate) fn apply_switch_model(
    model_id: &str,
    health: &ModelHealthRegistry,
    base_cfg: &mut SessionConfig,
    active: &mut PersistentSession,
    router: &mut ModelRouter<'_>,
) -> (bool, String) {
    let backing = match health.validate_model_for_cfg(model_id, base_cfg, None) {
        Ok(ok) => ok,
        Err(reason) => return (false, reason),
    };
    if router.is_unified()
        && let Err(e) = router.switch_model(&backing)
    {
        return (false, format!("Model switch to `{backing}` rejected: {e}"));
    }
    active.apply_switched_model(&backing);
    (true, format!("Switched active model to `{backing}`"))
}

pub(crate) fn sync_router_to_active_session(
    health: &ModelHealthRegistry,
    base_cfg: &SessionConfig,
    active: &mut PersistentSession,
    router: &mut ModelRouter<'_>,
) {
    let raw = active.config().model_label.clone();
    let effective = match health.validate_model_for_cfg(&raw, base_cfg, None) {
        Ok(valid) => valid,
        Err(_) => health
            .primary_healthy_model(base_cfg)
            .unwrap_or_else(|| default_model_for_cfg(base_cfg)),
    };
    active.apply_switched_model(&effective);
    if router.is_unified()
        && let Err(err) = router.switch_model(&effective)
    {
        eprintln!("session switch router sync failed for `{effective}`: {err}");
    }
}
