#![forbid(unsafe_code)]

//! Glass-box UDS `EvidencePublished` receipts for substrate endpoint dispatch decisions.

use hexcore_protocol::{EventPayload, EvidenceAdmission};

use super::emit::emit_v1_event;
use super::state::V1ChannelState;
use crate::substrate_pool::SubstrateRouteReceipt;

fn short_model_slug(raw: &str) -> &str {
    match raw.rsplit('/').next() {
        Some(s) => s,
        None => raw,
    }
}

/// Formats `(title, summary)` for a `substrate · route` glass-box attribution card.
#[must_use]
pub fn format_route_evidence(receipt: &SubstrateRouteReceipt) -> (String, String) {
    let title = format!("substrate · {}", receipt.custody_mode.as_str());
    let mut parts = Vec::new();
    let model = short_model_slug(&receipt.selected_model);
    parts.push(format!("{}={model}", receipt.selected_endpoint_id));
    if let Some(ref dec_ep) = receipt.decision_endpoint_id {
        parts.push(format!("decider={dec_ep}"));
    }
    if receipt.cached_tokens > 0 || receipt.kv_hit_pct > 0 {
        parts.push(format!("kv_hit={}%", receipt.kv_hit_pct));
    }
    parts.push(format!(
        "overhead_us={}",
        receipt.stage_timings_us.total_hexcore_overhead_us()
    ));
    (title, parts.join(" · "))
}

/// Records eligible models published by an attached [`crate::SubstrateBackendPool`].
pub fn set_v1_pool_models(v1: &V1ChannelState, models: Vec<(String, u64)>) {
    let mut st = match v1.inner.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    st.pool_models = (!models.is_empty()).then_some(models);
    v1.cvar.notify_all();
}

/// Emits a `substrate · <custody>` `EvidencePublished` receipt onto the V1 UDS stream.
pub fn emit_v1_route_evidence(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    receipt: &SubstrateRouteReceipt,
) {
    let (title, summary) = format_route_evidence(receipt);
    let admission = if receipt.verification_disagreement {
        EvidenceAdmission::Assumed
    } else {
        EvidenceAdmission::Checked
    };
    emit_v1_event(
        v1,
        wi,
        EventPayload::EvidencePublished {
            turn_id,
            title,
            summary,
            artifact_ref: None,
            admission,
            exit: None,
        },
    );
}
