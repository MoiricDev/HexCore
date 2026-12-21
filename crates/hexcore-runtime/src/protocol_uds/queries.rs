use std::collections::BTreeMap;
use std::path::Path;

use hexcore_kernel::ledger::{SessionEvent, SessionLedger, WorkItemId};
use hexcore_ports::provider::{ACUMEN_DEFAULT_MODEL, ProviderPreset, ServiceTier};
use hexcore_protocol::{
    ModelInfo, ResponseResult, SessionInfo, VisibleRecord, VisibleRecordKind, WireError,
    WireErrorKind,
};

use super::helpers::wire_err;
use super::model_health::{curated_models_for_provider, is_model_live};
use super::state::{V1ChannelState, V1SessionState, read_active_session_file};
use crate::catalog::default_usable_input_tokens;
use crate::config::UserConfig;
use crate::session::PersistentSession;

#[must_use]
pub fn resolve_initial_active_name(
    wal_dir: Option<&Path>,
    sessions: &BTreeMap<String, PersistentSession>,
) -> String {
    wal_dir
        .and_then(read_active_session_file)
        .filter(|n| sessions.contains_key(n))
        .unwrap_or_else(|| {
            sessions
                .iter()
                .max_by_key(|(n, s)| {
                    let mut ms = 0u64;
                    if let Some(w) = s.shared_wal()
                        && let Some(v) = w
                            .lock()
                            .session_timestamps(WorkItemId(s.config().work_item_id))
                            .1
                    {
                        ms = v;
                    }
                    (ms, *n == "default")
                })
                .map_or_else(|| String::from("default"), |(n, _)| n.clone())
        })
}

#[must_use]
pub fn project_visible_records(ledger: &SessionLedger) -> Vec<VisibleRecord> {
    ledger
        .surface_branch()
        .into_iter()
        .filter_map(|rec| {
            let payload = match &rec.kind {
                SessionEvent::UserMessage { content } => VisibleRecordKind::UserMessage {
                    content: content.clone(),
                },
                SessionEvent::SteerInjected {
                    request_id,
                    content,
                } => VisibleRecordKind::SteerInjected {
                    request_id: request_id.0,
                    content: content.clone(),
                },
                SessionEvent::AssistantMessage {
                    visible_text,
                    reasoning_content,
                    interrupted,
                } => VisibleRecordKind::AssistantMessage {
                    visible_text: visible_text.clone(),
                    reasoning_content: reasoning_content.clone(),
                    interrupted: *interrupted,
                },
                SessionEvent::ToolCallProposed {
                    tool_call_id,
                    tool_name,
                    concrete_args_json,
                } => VisibleRecordKind::ToolCallProposed {
                    tool_call_id: tool_call_id.0,
                    tool_name: tool_name.clone(),
                    concrete_args_json: concrete_args_json.clone(),
                },
                SessionEvent::ToolCallSettled {
                    tool_call_id,
                    inline_preview,
                    handle_ref,
                    is_error,
                } => VisibleRecordKind::ToolCallSettled {
                    tool_call_id: tool_call_id.0,
                    inline_preview: inline_preview.clone(),
                    handle_ref: handle_ref.clone(),
                    is_error: *is_error,
                },
                SessionEvent::CompactionSummary {
                    summary_text,
                    covered_through_event,
                } => VisibleRecordKind::CompactionSummary {
                    summary_text: summary_text.clone(),
                    covered_through_event: covered_through_event.0,
                },
                _ => return None,
            };
            Some(VisibleRecord {
                id: rec.id.0,
                seq: rec.seq,
                parent_id: rec.parent_id.map(|p| p.0),
                turn_id: rec.turn_id.map(|t| t.0),
                payload,
            })
        })
        .collect()
}

pub fn hello(v1: &V1ChannelState, caps: &[String]) -> ResponseResult {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.client_seq = st.client_seq.saturating_add(1);
    let client_id = format!("c-{}", st.client_seq);
    let allows_soft = caps.iter().any(|c| c == "soft_interrupt");
    st.clients.insert(client_id.clone(), allows_soft);
    let head_seq: BTreeMap<u128, u64> = st
        .sessions
        .iter()
        .map(|(id, s)| (*id, s.head_seq))
        .collect();
    ResponseResult::Hello {
        client_id,
        server_major: 1,
        server_minor: 0,
        stream_epoch: st.stream_epoch.clone(),
        server_caps: vec![String::from("soft_interrupt")],
        active_work_item_id: st.active_work_item_id,
        head_seq,
    }
}

pub fn session_info_from(s: &V1SessionState, active_id: u128) -> SessionInfo {
    SessionInfo {
        work_item_id: s.work_item_id,
        name: s.name.clone(),
        model_id: s.model_id.clone(),
        active: s.work_item_id == active_id,
        turn_status: s.turn_status,
        created_ms: s.created_ms,
        last_activity_ms: s.last_activity_ms,
        parked_seq: s.parked.as_ref().map(|p| p.seq),
    }
}

pub fn list_sessions(v1: &V1ChannelState) -> ResponseResult {
    let st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let mut sessions: Vec<SessionInfo> = st
        .sessions
        .values()
        .map(|s| session_info_from(s, st.active_work_item_id))
        .collect();
    sessions.sort_by(|a, b| {
        b.last_activity_ms
            .cmp(&a.last_activity_ms)
            .then_with(|| b.active.cmp(&a.active))
            .then_with(|| a.name.cmp(&b.name))
    });
    ResponseResult::ListSessions { sessions }
}

pub fn session_info(v1: &V1ChannelState, work_item_id: u128) -> Result<ResponseResult, WireError> {
    let st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = st.sessions.get(&work_item_id) else {
        return Err(wire_err(
            WireErrorKind::UnknownWorkItem,
            format!("unknown work_item_id `{work_item_id}`"),
        ));
    };
    Ok(ResponseResult::SessionInfo {
        session: session_info_from(s, st.active_work_item_id),
    })
}

pub fn disconnect(v1: &V1ChannelState, client_id: &str) -> bool {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.clients.remove(client_id).is_some()
}

#[must_use]
pub fn configured_model_ids(
    cfg: &UserConfig,
    active_provider: Option<ProviderPreset>,
) -> Vec<String> {
    let mut ids = Vec::new();
    let mut has_acumen = cfg.provider == Some(ProviderPreset::Acumen);
    let mut push_if = |provider: ProviderPreset, model: Option<&str>| {
        if (active_provider.is_none() || active_provider == Some(provider))
            && let Some(t) = model.map(str::trim).filter(|s| !s.is_empty())
        {
            ids.push(t.to_owned());
        }
    };
    push_if(
        cfg.provider.unwrap_or(ProviderPreset::Fireworks),
        cfg.model.as_deref(),
    );
    for profile in cfg.profiles.values() {
        has_acumen |= profile.provider == Some(ProviderPreset::Acumen);
        let p = profile
            .provider
            .or(cfg.provider)
            .unwrap_or(ProviderPreset::Fireworks);
        push_if(p, profile.model.as_deref());
    }
    if active_provider == Some(ProviderPreset::Acumen) || (active_provider.is_none() && has_acumen)
    {
        ids.push(String::from(ACUMEN_DEFAULT_MODEL));
    }
    ids.sort();
    ids.dedup();
    ids
}

pub fn list_models(v1: &V1ChannelState) -> ResponseResult {
    let (active_model_id, prov_label, tier, mut ids) = {
        let st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
        let active = st
            .sessions
            .get(&st.active_work_item_id)
            .map_or_else(|| String::from("default"), |s| s.model_id.clone());
        let cfg = st.clock_cfg.as_ref();
        let preset = cfg.and_then(|c| c.provider_preset);
        let prov = cfg.map_or_else(String::new, |c| c.provider_label.clone());
        let tier = cfg.map_or(ServiceTier::Standard, |c| c.service_tier);
        let mut ids = vec![active.clone()];
        ids.extend(
            curated_models_for_provider(preset)
                .iter()
                .map(|&s| s.to_owned()),
        );
        ids.extend(st.configured_models.iter().cloned());
        if preset.is_none() {
            ids.extend(st.sessions.values().map(|s| s.model_id.clone()));
        }
        (active, prov, tier, ids)
    };
    ids.retain(|id| !id.trim().is_empty() && (id != "unconfigured" || *id == active_model_id));
    ids.sort();
    ids.dedup();
    match v1.model_health.live_models_cached() {
        Some(Ok(live)) => ids.retain(|id| is_model_live(id, &live, &prov_label, tier)),
        Some(Err(_)) => {
            ids = (!active_model_id.trim().is_empty())
                .then(|| active_model_id.clone())
                .into_iter()
                .collect()
        }
        None => {}
    }
    let models = ids
        .into_iter()
        .map(|id| ModelInfo {
            context_window: default_usable_input_tokens(&id),
            display_name: id.clone(),
            model_id: id,
        })
        .collect();
    ResponseResult::ListModels {
        models,
        active_model_id,
    }
}
