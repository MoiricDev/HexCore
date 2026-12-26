#![forbid(unsafe_code)]

//! Per-lane model attribution, token/cost economics, and parked-turn lane recovery.
//!
//! Time complexity: `O(L)` over the bounded active lanes on a turn (`L <= 4`).
//! Space complexity: `O(1)` per lane; bounded `64`-slot parked-turn map.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::provider::ServiceTier;

use crate::profile_sidecar::RouteReceipt;
use crate::protocol_uds::ResolvedLaneTiers;
use crate::session::{SessionConfig, SessionOutcome};

const PARK_CTX_CAP: usize = 64;

/// Token, cache, cost, and wall-time receipt for a single backing model lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneEconomics {
    pub lane: &'static str,
    pub model: String,
    pub tokens: TokenBreakdown,
    pub cost_nusd: u64,
    pub wall_ms: u64,
}

impl LaneEconomics {
    #[must_use]
    pub fn from_usage(
        lane: &'static str,
        model: impl Into<String>,
        tokens: TokenBreakdown,
        cost_nusd: u64,
        wall_ms: u64,
    ) -> Self {
        Self {
            lane,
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

/// Real backing lane identity preserved across a tool-approval park/resume boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedTurnContext {
    pub profile: SystemProfileId,
    pub primary_lane: &'static str,
    pub primary_model: String,
}

fn park_ctx_map() -> &'static Mutex<BTreeMap<u128, ParkedTurnContext>> {
    static MAP: OnceLock<Mutex<BTreeMap<u128, ParkedTurnContext>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn record_parked_turn_context(wi: u128, receipt: &RouteReceipt) {
    let ctx = ParkedTurnContext {
        profile: receipt.profile,
        primary_lane: receipt.primary_lane,
        primary_model: receipt.primary_model.clone(),
    };
    let mut guard = park_ctx_map().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= PARK_CTX_CAP
        && !guard.contains_key(&wi)
        && let Some(oldest) = guard.keys().next().copied()
    {
        guard.remove(&oldest);
    }
    guard.insert(wi, ctx);
}

pub fn take_parked_turn_context(wi: u128) -> Option<ParkedTurnContext> {
    park_ctx_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&wi)
}

#[must_use]
pub(crate) fn short_slug(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
}

#[must_use]
pub(crate) fn is_profile_slug(raw: &str) -> bool {
    matches!(raw, "runner" | "tandem" | "arbiter" | "sovereign")
}

#[must_use]
pub(crate) fn resolve_real_model<'a>(candidate: &'a str, fallback: Option<&'a str>) -> &'a str {
    if !candidate.is_empty() && !is_profile_slug(candidate) {
        return candidate;
    }
    if let Some(fb) = fallback
        && !fb.is_empty()
        && !is_profile_slug(fb)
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

pub(crate) fn short_hex8(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(crate) fn attach_receipt_lanes(
    receipt: &mut RouteReceipt,
    primary_tokens: TokenBreakdown,
    primary_cost_nusd: u64,
    primary_ms: u64,
    sidecar_econ: Option<LaneEconomics>,
) {
    receipt.lane_economics.push(LaneEconomics::from_usage(
        receipt.primary_lane,
        receipt.primary_model.clone(),
        primary_tokens,
        primary_cost_nusd,
        primary_ms,
    ));
    if let Some(sc) = sidecar_econ {
        receipt.lane_economics.push(sc);
    }
}

pub(crate) fn record_repair_lane(
    receipt: &mut RouteReceipt,
    usage: TokenBreakdown,
    cost_nusd: u64,
    wall_ms: u64,
) {
    if let Some(entry) = receipt
        .lane_economics
        .iter_mut()
        .find(|le| le.lane == receipt.primary_lane)
    {
        entry.accumulate(usage, cost_nusd, wall_ms);
    } else {
        receipt.lane_economics.push(LaneEconomics::from_usage(
            receipt.primary_lane,
            receipt.primary_model.clone(),
            usage,
            cost_nusd,
            wall_ms,
        ));
    }
}

fn push_kv_str(out: &mut String, first: bool, key: &str, val: &str) {
    if !first {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    push_json_escaped(out, val);
}

fn resolve_lane_tier(
    lane: &str,
    req: ServiceTier,
    tiers: Option<&ResolvedLaneTiers>,
) -> ServiceTier {
    let Some(t) = tiers else { return req };
    match lane {
        "runner" => t.runner,
        "synthesis" | "sidecar" => t.synthesis.unwrap_or(req),
        "arbiter" => t.arbiter.unwrap_or(req),
        "tie_breaker" => t.tie_breaker.unwrap_or(req),
        _ => req,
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
        ("lane", econ.lane),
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
    receipt: Option<&RouteReceipt>,
    resolved: (Option<&ResolvedLaneTiers>, Option<&str>),
    provider_custody: (&str, &str),
    outcome: &SessionOutcome,
    wall_ms: u64,
) {
    let (tiers, fallback_runner) = resolved;
    let (provider, custody) = provider_custody;
    let req = cfg.service_tier;
    out.push_str(",\"lanes\":[");
    if let Some(r) = receipt {
        if !r.lane_economics.is_empty() {
            for (i, le) in r.lane_economics.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let eff = resolve_lane_tier(le.lane, req, tiers);
                push_lane_entry(out, provider, custody, (req, eff), le);
            }
        } else {
            let pe = resolve_lane_tier(r.primary_lane, req, tiers);
            let model = resolve_real_model(&r.primary_model, fallback_runner);
            let primary = LaneEconomics::from_usage(
                r.primary_lane,
                model,
                outcome.tokens,
                outcome.cost_nusd,
                wall_ms,
            );
            push_lane_entry(out, provider, custody, (req, pe), &primary);
            if let Some(ref s) = r.sidecar_summary {
                let se = resolve_lane_tier("sidecar", req, tiers);
                let sc = LaneEconomics::from_usage(
                    "sidecar",
                    s.clone(),
                    TokenBreakdown::default(),
                    0,
                    0,
                );
                out.push(',');
                push_lane_entry(out, provider, custody, (req, se), &sc);
            }
            if let Some(ref a) = r.arbiter_summary {
                let ae = resolve_lane_tier("arbiter", req, tiers);
                let arb = LaneEconomics::from_usage(
                    "arbiter",
                    a.clone(),
                    TokenBreakdown::default(),
                    0,
                    0,
                );
                out.push(',');
                push_lane_entry(out, provider, custody, (req, ae), &arb);
            }
        }
    } else {
        let re = resolve_lane_tier("runner", req, tiers);
        let model = resolve_real_model(&cfg.model_label, fallback_runner);
        let primary =
            LaneEconomics::from_usage("runner", model, outcome.tokens, outcome.cost_nusd, wall_ms);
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
