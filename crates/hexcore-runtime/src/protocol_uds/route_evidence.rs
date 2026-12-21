//! Glass-box UDS `EvidencePublished` receipts for System Profile routing decisions.

use hexcore_protocol::{EventPayload, EvidenceAdmission};

use super::emit::emit_v1_event;
use super::state::V1ChannelState;
use crate::profile_router::RouteReceipt;

fn short_model_slug(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
}

/// Formats `(title, summary)` for a `profile · <slug>` glass-box attribution card.
#[must_use]
pub fn format_route_evidence(receipt: &RouteReceipt) -> (String, String) {
    let title = format!("profile · {}", receipt.profile.as_str());
    let mut parts = Vec::new();
    if let Some(ref sidecar) = receipt.sidecar_summary {
        parts.push(sidecar.clone());
    }
    let model = short_model_slug(&receipt.primary_model);
    parts.push(format!("{}={model}", receipt.primary_lane));
    if receipt.cached_tokens > 0 || receipt.kv_hit_pct > 0 {
        parts.push(format!("kv_hit={}%", receipt.kv_hit_pct));
    }
    if let Some(ref arb) = receipt.arbiter_summary {
        parts.push(arb.clone());
    }
    (title, parts.join(" · "))
}

/// Records whether the attached [`crate::ProfilePoolRouter`] provides tandem/arbiter lanes.
pub fn set_v1_pool_capabilities(v1: &V1ChannelState, has_tandem: bool, has_arbiter: bool) {
    let mut st = v1.inner.lock().unwrap_or_else(|e| e.into_inner());
    st.pool_capabilities = Some((has_tandem, has_arbiter));
    v1.cvar.notify_all();
}

/// Emits a `profile · <slug>` `EvidencePublished` receipt onto the V1 UDS stream.
pub fn emit_v1_route_evidence(v1: &V1ChannelState, wi: u128, turn_id: u64, receipt: &RouteReceipt) {
    let (title, summary) = format_route_evidence(receipt);
    let admission = if receipt.council_disagreement {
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
