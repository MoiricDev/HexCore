//! Live provider model health-probe builders and resident daemon launcher.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use hexcore_ports::containment::SecretLeaseMaterial;
use hexcore_ports::provider::{ACUMEN_DEFAULT_MODEL, ProviderPreset};
use hexcore_ports::telemetry::TelemetryPort;
use hexcore_runtime::config::UserConfig;
use hexcore_runtime::{
    AcumenClient, AcumenConfig, AcumenTransportMode, ModelHealthProbe, SessionConfig,
    SubstrateBackendPool, configured_model_ids,
};
#[cfg(feature = "cloud-openai")]
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

#[cfg(feature = "cloud-openai")]
const HEALTH_PROBE_TIMEOUT_SECS: u64 = 4;
const HEALTH_PROBE_TIMEOUT_MS: u64 = 4_000;

pub(crate) fn run_resident_daemon<M: hexcore_ports::model::ModelBackendPort + Send + 'static>(
    sock_path: &Path,
    session_cfg: &SessionConfig,
    spent_nusd: &AtomicU64,
    telemetry: &dyn TelemetryPort,
    model_port: M,
    health_probe: Option<ModelHealthProbe>,
) -> Result<(), String> {
    let is_local = session_cfg.llm_fake_or_local();
    let mut pool = SubstrateBackendPool::single(
        "ep-primary",
        session_cfg.model_label.clone(),
        is_local,
        Box::new(model_port),
    );
    crate::substrate_daemon::run_pool_resident_daemon(
        sock_path,
        session_cfg,
        spent_nusd,
        telemetry,
        &mut pool,
        health_probe,
    )
}

fn clone_secret(s: &SecretLeaseMaterial) -> SecretLeaseMaterial {
    SecretLeaseMaterial {
        header_name: s.header_name.clone(),
        raw_value: s.raw_value.clone(),
    }
}

fn acumen_candidates(saved: &UserConfig, active: &str) -> Vec<String> {
    let mut ids = configured_model_ids(saved, Some(ProviderPreset::Acumen));
    if !active.trim().is_empty() {
        ids.push(active.to_owned());
    }
    ids.push(String::from(ACUMEN_DEFAULT_MODEL));
    ids.sort();
    ids.dedup();
    ids
}

#[cfg(feature = "cloud-openai")]
pub(crate) fn openai_health_probe(cfg: &OpenAiCompatConfig) -> Option<ModelHealthProbe> {
    let adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: cfg.base_url.clone(),
        model: cfg.model.clone(),
        api_key: cfg.api_key.as_ref().map(clone_secret),
        service_tier: cfg.service_tier,
        reasoning_effort: cfg.reasoning_effort,
        retry_policy: cfg.retry_policy,
        timeout_secs: HEALTH_PROBE_TIMEOUT_SECS,
    })
    .ok()?;
    Some(Arc::new(move || {
        adapter
            .list_models()
            .map(|ms| ms.into_iter().map(|m| m.id).collect())
            .map_err(|err| format!("provider /models health poll failed: {err:?}"))
    }))
}

pub(crate) fn acumen_http_health_probe(
    endpoint: &str,
    bearer_token: &SecretLeaseMaterial,
    model_id: &str,
    saved: &UserConfig,
) -> Option<ModelHealthProbe> {
    let transport = AcumenTransportMode::AuthenticatedMeshHttp {
        endpoint: endpoint.to_owned(),
        bearer_token: clone_secret(bearer_token),
    };
    let client = AcumenClient::new(AcumenConfig {
        transport,
        model_id: model_id.to_owned(),
        read_timeout_ms: HEALTH_PROBE_TIMEOUT_MS,
    })
    .ok()?;
    let live = acumen_candidates(saved, model_id);
    Some(Arc::new(move || {
        client
            .verify_edge_status()
            .map(|_| live.clone())
            .map_err(|err| format!("acumen edge health poll failed: {err:?}"))
    }))
}

pub(crate) fn acumen_uds_health_probe(
    sock: &str,
    model: &str,
    saved: &UserConfig,
) -> ModelHealthProbe {
    let (path, live) = (PathBuf::from(sock), acumen_candidates(saved, model));
    Arc::new(move || {
        if path.exists() {
            Ok(live.clone())
        } else {
            Err(format!(
                "acumen UDS socket `{}` unavailable",
                path.display()
            ))
        }
    })
}
