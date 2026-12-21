use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hexcore_ports::provider::{
    ACUMEN_DEFAULT_MODEL, FIREWORKS_DEFAULT_MODEL, ProviderPreset, ServiceTier,
    is_fireworks_endpoint, resolve_provider_wire_target,
};

use crate::session::{ModelRouter, PersistentSession, SessionConfig};

pub const FIREWORKS_GLM_FLASH_MODEL: &str = "accounts/fireworks/models/glm-5p3-flash";
pub const FIREWORKS_NEMOTRON_MODEL: &str =
    "accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b";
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
pub const fn curated_models_for_provider(p: Option<ProviderPreset>) -> &'static [&'static str] {
    match p {
        Some(ProviderPreset::Fireworks) => &[
            FIREWORKS_DEFAULT_MODEL,
            FIREWORKS_GLM_FLASH_MODEL,
            FIREWORKS_NEMOTRON_MODEL,
        ],
        Some(ProviderPreset::Acumen) => &[ACUMEN_DEFAULT_MODEL],
        Some(ProviderPreset::Local) => &[],
        None => &[
            ACUMEN_DEFAULT_MODEL,
            FIREWORKS_DEFAULT_MODEL,
            FIREWORKS_GLM_FLASH_MODEL,
            FIREWORKS_NEMOTRON_MODEL,
        ],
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
        return live.iter().any(|id| id == t);
    }
    let has_routers = live
        .iter()
        .any(|id| id.starts_with("accounts/fireworks/routers/"));
    live.iter()
        .any(|id| id == &wire || (!has_routers && id == t))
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

    pub fn validate_for_cfg(&self, model_id: &str, cfg: &SessionConfig) -> Result<(), String> {
        let t = model_id.trim();
        let prov = cfg
            .provider_preset
            .map_or(cfg.provider_label.as_str(), |p| p.as_str());
        let reject = || format!("Model `{t}` is unavailable on active provider `{prov}`");
        if t.is_empty() {
            return Err(reject());
        }
        if let Some(live_res) = self.live_models_cached() {
            return match live_res {
                Ok(live) if is_model_live(t, &live, &cfg.provider_label, cfg.service_tier) => {
                    Ok(())
                }
                _ => Err(reject()),
            };
        }
        let cross = match cfg.provider_preset {
            Some(ProviderPreset::Fireworks) => t == ACUMEN_DEFAULT_MODEL,
            Some(ProviderPreset::Acumen) => t.starts_with("accounts/fireworks/"),
            Some(ProviderPreset::Local) => {
                t == ACUMEN_DEFAULT_MODEL || t.starts_with("accounts/fireworks/")
            }
            None => false,
        };
        if cross { Err(reject()) } else { Ok(()) }
    }
}

pub(crate) fn apply_switch_model(
    model_id: &str,
    health: &ModelHealthRegistry,
    base_cfg: &mut SessionConfig,
    active: &mut PersistentSession,
    router: &mut ModelRouter<'_>,
) -> (bool, String) {
    if let Err(reason) = health.validate_for_cfg(model_id, base_cfg) {
        return (false, reason);
    }
    match router.switch_model(model_id) {
        Ok(()) => {
            base_cfg.model_label = model_id.to_owned();
            base_cfg.usable_input_tokens = crate::catalog::default_usable_input_tokens(model_id);
            base_cfg.pricing =
                crate::catalog::default_pricing_for_model_and_tier(model_id, base_cfg.service_tier);
            base_cfg.dialect =
                crate::catalog::resolve_model_dialect(&base_cfg.provider_label, model_id);
            active.apply_switched_model(model_id);
            (true, format!("Switched active model to `{model_id}`"))
        }
        Err(e) => (
            false,
            format!("Model switch to `{model_id}` rejected: {e:?}"),
        ),
    }
}

pub(crate) fn sync_router_to_active_session(
    health: &ModelHealthRegistry,
    base_cfg: &SessionConfig,
    active: &mut PersistentSession,
    router: &mut ModelRouter<'_>,
) {
    let target = active.config().model_label.clone();
    let effective = if health.validate_for_cfg(&target, base_cfg).is_ok() {
        target
    } else {
        let fallback = base_cfg.model_label.clone();
        active.apply_switched_model(&fallback);
        fallback
    };
    if router.is_unified()
        && let Err(err) = router.switch_model(&effective)
    {
        eprintln!("session switch router sync failed for `{effective}`: {err}");
    }
}
