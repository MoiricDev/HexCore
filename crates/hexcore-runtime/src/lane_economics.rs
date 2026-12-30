#![forbid(unsafe_code)]

//! Per-endpoint model attribution, token/cost economics, and parked-turn endpoint recovery.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use hexcore_app::CustodyMode;
use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::provider::ServiceTier;

use crate::session::{SessionConfig, SessionOutcome};
use crate::substrate_pool::SubstrateRouteReceipt;

const PARK_CTX_CAP: usize = 64;

/// Token, cache, cost, and wall-time receipt for a single substrate endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneEconomics {
    pub lane: String,
    pub model: String,
    pub tokens: TokenBreakdown,
    pub cost_nusd: u64,
    pub wall_ms: u64,
}

impl LaneEconomics {
    #[must_use]
    pub fn from_usage(
        lane: impl Into<String>,
        model: impl Into<String>,
        tokens: TokenBreakdown,
        cost_nusd: u64,
        wall_ms: u64,
    ) -> Self {
        Self {
            lane: lane.into(),
            model: model.into(),
            tokens,
            cost_nusd,
            wall_ms,
        }
    }

    #[must_use]
    pub fn kv_hit_pct(&self) -> u8 {
        kv_hit_pct_of(self.tokens)
    }

    #[must_use]
    pub const fn cost_uusd(&self) -> u64 {
        self.cost_nusd.div_ceil(1_000)
    }

    pub fn accumulate(&mut self, tokens: TokenBreakdown, cost_nusd: u64, wall_ms: u64) {
        self.tokens.accum_assign(&tokens);
        self.cost_nusd = self.cost_nusd.saturating_add(cost_nusd);
        self.wall_ms = self.wall_ms.saturating_add(wall_ms);
    }
}

/// Real backing endpoint identity preserved across a tool-approval park/resume boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedTurnContext {
    pub custody_mode: CustodyMode,
    pub endpoint_id: String,
    pub primary_model: String,
}

fn park_ctx_map() -> &'static Mutex<BTreeMap<u128, ParkedTurnContext>> {
    static MAP: OnceLock<Mutex<BTreeMap<u128, ParkedTurnContext>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn record_parked_turn_context(wi: u128, receipt: &SubstrateRouteReceipt) {
    let ctx = ParkedTurnContext {
        custody_mode: receipt.custody_mode,
        endpoint_id: receipt.selected_endpoint_id.clone(),
        primary_model: receipt.selected_model.clone(),
    };
    let mut guard = match park_ctx_map().lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    if guard.len() >= PARK_CTX_CAP
        && !guard.contains_key(&wi)
        && let Some(oldest) = guard.keys().next().copied()
    {
        guard.remove(&oldest);
    }
    guard.insert(wi, ctx);
}

pub fn take_parked_turn_context(wi: u128) -> Option<ParkedTurnContext> {
    let mut guard = match park_ctx_map().lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    guard.remove(&wi)
}

#[must_use]
pub(crate) fn short_slug(raw: &str) -> &str {
    match raw.rsplit('/').next() {
        Some(s) => s,
        None => raw,
    }
}

#[must_use]
pub(crate) fn is_custody_slug(raw: &str) -> bool {
    matches!(raw, "local-only" | "egress-permitted")
}

#[must_use]
pub(crate) fn resolve_real_model<'a>(candidate: &'a str, fallback: Option<&'a str>) -> &'a str {
    if !candidate.is_empty() && !is_custody_slug(candidate) {
        return candidate;
    }
    if let Some(fb) = fallback
        && !fb.is_empty()
        && !is_custody_slug(fb)
    {
        return fb;
    }
    candidate
}

#[must_use]
pub(crate) fn kv_hit_pct_of(tokens: TokenBreakdown) -> u8 {
    tokens
        .cached_read
        .saturating_mul(100)
        .checked_div(tokens.billed_input)
        .map_or(0, |p| p.min(100) as u8)
}

fn push_kv_str(out: &mut String, first: bool, key: &str, val: &str) {
    if !first {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    push_json_escaped(out, val);
}

fn resolve_endpoint_tier(
    endpoint: &str,
    model: &str,
    req: ServiceTier,
    tiers: Option<&BTreeMap<String, ServiceTier>>,
) -> ServiceTier {
    let Some(t) = tiers else { return req };
    match t.get(endpoint).or_else(|| t.get(model)) {
        Some(&eff) => eff,
        None => req,
    }
}

fn push_lane_entry(
    out: &mut String,
    origin: &str,
    custody: &str,
    req_eff: (ServiceTier, ServiceTier),
    econ: &LaneEconomics,
) {
    let (req, eff) = req_eff;
    let tk = econ.tokens;
    out.push('{');
    for (i, (k, v)) in [
        ("lane", econ.lane.as_str()),
        ("model", short_slug(&econ.model)),
        ("origin", origin),
        ("requested_tier", req.as_str()),
        ("effective_tier", eff.as_str()),
        ("tier", eff.as_str()),
        ("custody", custody),
    ]
    .into_iter()
    .enumerate()
    {
        push_kv_str(out, i == 0, k, v);
    }
    out.push_str(&format!(
        ",\"input\":{},\"cached_read\":{},\"output\":{},\"reasoning\":{},\"visible_output\":{},\"kv_hit_pct\":{},\"cost_uusd\":{},\"wall_ms\":{}}}",
        tk.billed_input,
        tk.cached_read,
        tk.billed_output,
        tk.reasoning_tokens,
        tk.visible_output_tokens,
        econ.kv_hit_pct(),
        econ.cost_uusd(),
        econ.wall_ms
    ));
}

pub(crate) fn push_lanes_array_json(
    out: &mut String,
    cfg: &SessionConfig,
    receipt: Option<&SubstrateRouteReceipt>,
    resolved: (Option<&BTreeMap<String, ServiceTier>>, Option<&str>),
    provider_custody: (&str, &str),
    outcome: &SessionOutcome,
    wall_ms: u64,
) {
    let (tiers, fallback_model) = resolved;
    let (provider, custody) = provider_custody;
    let req = cfg.service_tier;
    out.push_str(",\"lanes\":[");
    if let Some(r) = receipt {
        if !r.endpoint_economics.is_empty() {
            for (i, le) in r.endpoint_economics.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let eff = resolve_endpoint_tier(&le.lane, &le.model, req, tiers);
                push_lane_entry(out, provider, custody, (req, eff), le);
            }
        } else {
            let model = resolve_real_model(&r.selected_model, fallback_model);
            let pe = resolve_endpoint_tier(&r.selected_endpoint_id, model, req, tiers);
            let primary = LaneEconomics::from_usage(
                r.selected_endpoint_id.clone(),
                model,
                outcome.tokens,
                outcome.cost_nusd,
                wall_ms,
            );
            push_lane_entry(out, provider, custody, (req, pe), &primary);
        }
    } else {
        let model = match fallback_model {
            Some(fb) if !fb.is_empty() && !is_custody_slug(fb) => fb,
            _ => resolve_real_model(&cfg.model_label, fallback_model),
        };
        let re = resolve_endpoint_tier("primary", model, req, tiers);
        let primary =
            LaneEconomics::from_usage("primary", model, outcome.tokens, outcome.cost_nusd, wall_ms);
        push_lane_entry(out, provider, custody, (req, re), &primary);
    }
    out.push(']');
}

/// Filters/ranks synthesized facts and splits warranted vs contested outcomes (`O(C)`).
pub(crate) fn partition_and_filter_outcomes(
    outcomes: Vec<hexcore_kernel::aletheia::ResolutionOutcome>,
    filter_tokens: Option<&[String]>,
    warranted: &mut Vec<hexcore_kernel::aletheia::WarrantedFact>,
    contested: &mut Vec<(
        hexcore_kernel::aletheia::ClaimWitness,
        hexcore_kernel::aletheia::ClaimWitness,
    )>,
) {
    warranted.clear();
    contested.clear();
    for outcome in outcomes {
        match outcome {
            hexcore_kernel::aletheia::ResolutionOutcome::Warranted(f) => warranted.push(f),
            hexcore_kernel::aletheia::ResolutionOutcome::Contested(a, b) => contested.push((a, b)),
            _ => {}
        }
    }
    if let Some(tokens) = filter_tokens {
        crate::pre_ground::filter_and_rank_facts(warranted, tokens);
    }
}
