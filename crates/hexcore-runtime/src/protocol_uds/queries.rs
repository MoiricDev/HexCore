use std::collections::BTreeMap;
use std::path::Path;

use hexcore_kernel::ledger::{SessionEvent, SessionLedger, WorkItemId};
use hexcore_ports::provider::{ACUMEN_DEFAULT_MODEL, ProviderPreset};
use hexcore_protocol::{
    CAP_LATENT_MEMORY, CAP_SOFT_INTERRUPT, ModelInfo, ResponseResult, SessionInfo, VisibleRecord,
    VisibleRecordKind, WireError, WireErrorKind,
};

use super::helpers::wire_err;
use super::state::{V1ChannelState, V1SessionState, read_active_session_file};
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
                    content: crate::pre_ground::strip_legacy_preground_preambles(content),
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
        server_caps: vec![
            String::from(CAP_SOFT_INTERRUPT),
            String::from(CAP_LATENT_MEMORY),
        ],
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

fn short_display_slug(model_id: &str) -> String {
    match model_id.rsplit('/').next() {
        Some(s) if !s.is_empty() => String::from(s),
        _ => String::from(model_id),
    }
}

pub fn list_models(v1: &V1ChannelState) -> ResponseResult {
    let (raw_active, clock_cfg, pool_models) = {
        let st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
        let active = st
            .sessions
            .get(&st.active_work_item_id)
            .map_or_else(|| String::from("unconfigured"), |s| s.model_id.clone());
        (active, st.clock_cfg.clone(), st.pool_models.clone())
    };
    if raw_active == "unconfigured" && clock_cfg.is_none() {
        return ResponseResult::ListModels {
            models: Vec::new(),
            active_model_id: raw_active,
        };
    }
    let fallback_ctx = clock_cfg
        .as_ref()
        .map_or(229_376, |c| c.usable_input_tokens.max(1));

    let entries = match v1
        .model_health
        .healthy_models(clock_cfg.as_ref(), pool_models.as_deref())
    {
        Some(list) if !list.is_empty() => list,
        _ => vec![(raw_active.clone(), fallback_ctx)],
    };
    let active_model_id = if entries.iter().any(|(m, _)| m == &raw_active) {
        raw_active
    } else {
        entries[0].0.clone()
    };
    let models = entries
        .into_iter()
        .map(|(model_id, ctx)| ModelInfo {
            display_name: short_display_slug(&model_id),
            model_id,
            context_window: ctx,
        })
        .collect();
    ResponseResult::ListModels {
        models,
        active_model_id,
    }
}
