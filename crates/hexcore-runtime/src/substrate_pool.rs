#![forbid(unsafe_code)]

//! Persona-free, capability- and metric-addressed [`SubstrateBackendPool`] for HexCore.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;

use hexcore_app::CustodyMode;
use hexcore_kernel::retrieval_funnel::ConformalStepOutcome;
use hexcore_kernel::substrate::{
    SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE, SUBSTRATE_CAP_STRUCTURED_DECISION,
    SubstrateEndpointMetrics, select_substrate_endpoint_index,
};
use hexcore_kernel::telemetry::HexCoreStageTimingsUs;
use hexcore_ports::model::ModelBackendPort;
use hexcore_ports::provider::{ReasoningEffort, ServiceTier};

use crate::catalog::default_usable_input_tokens;
use crate::lane_economics::LaneEconomics;
use crate::profile_gate::{
    Gate0ConformalGuard, Gate0Decision, Gate0LoopShiftOutcome, sync_endpoint_descriptor,
};
use crate::session::{ModelRouter, PersistentSession, ToolExecTrace};

/// Formats a compact failure witness line preferring structured `cargo_verify` diagnostics.
#[must_use]
pub fn format_failed_tool_witness(tc: &ToolExecTrace) -> String {
    crate::verify_diag::format_witness_line(&tc.tool_name, &tc.result_json)
}

/// Registered substrate backend endpoint addressed by opaque `endpoint_id`, capability mask, and metrics.
pub struct RegisteredEndpoint {
    pub endpoint_id: String,
    pub model_id: String,
    pub metrics: SubstrateEndpointMetrics,
    pub backend: Box<dyn ModelBackendPort + Send>,
}

/// Glass-box substrate dispatch receipt emitted after a turn completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubstrateRouteReceipt {
    pub custody_mode: CustodyMode,
    pub selected_endpoint_id: String,
    pub selected_model: String,
    pub decision_endpoint_id: Option<String>,
    pub gate0_decision: Gate0Decision,
    pub kv_hit_pct: u8,
    pub cached_tokens: u64,
    pub verification_disagreement: bool,
    pub stage_timings_us: HexCoreStageTimingsUs,
    pub endpoint_economics: Vec<LaneEconomics>,
}

/// Flat capability- and metric-addressed backend pool with zero persona classes.
pub struct SubstrateBackendPool {
    pub(crate) endpoints: Vec<RegisteredEndpoint>,
    pub(crate) custody_mode: CustodyMode,
    pub(crate) pinned_endpoint_id: Option<String>,
    pub(crate) last_session_run_id: Option<String>,
    pub(crate) gate0_guard: Gate0ConformalGuard,
    pub(crate) pending_hybrid_recall_us: u32,
    pub(crate) pending_rerank_lru_us: u32,
}

impl SubstrateBackendPool {
    #[must_use]
    pub fn new(custody_mode: CustodyMode) -> Self {
        Self {
            endpoints: Vec::new(),
            custody_mode,
            pinned_endpoint_id: None,
            last_session_run_id: None,
            gate0_guard: Gate0ConformalGuard::new(),
            pending_hybrid_recall_us: 0,
            pending_rerank_lru_us: 0,
        }
    }

    #[must_use]
    pub fn single(
        endpoint_id: impl Into<String>,
        model_id: impl Into<String>,
        is_local: bool,
        backend: Box<dyn ModelBackendPort + Send>,
    ) -> Self {
        let metrics = SubstrateEndpointMetrics {
            capability_bits: SUBSTRATE_CAP_DELIBERATIVE
                | SUBSTRATE_CAP_STRUCTURED_DECISION
                | SUBSTRATE_CAP_COMPRESSOR,
            wealth_q16: 65_536,
            loop_shift_q16: 0,
            latency_us: 0,
            cost_nusd: 0,
            is_local,
        };
        Self::new(CustodyMode::EgressPermitted).with_endpoint(
            endpoint_id,
            model_id,
            metrics,
            backend,
        )
    }

    #[must_use]
    pub fn with_custody_mode(mut self, custody_mode: CustodyMode) -> Self {
        self.custody_mode = custody_mode;
        self
    }
    pub fn set_custody_mode(&mut self, custody_mode: CustodyMode) {
        self.custody_mode = custody_mode;
    }
    #[must_use]
    pub const fn custody_mode(&self) -> CustodyMode {
        self.custody_mode
    }
    #[must_use]
    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }
    #[must_use]
    pub fn endpoint_ids(&self) -> Vec<String> {
        self.endpoints
            .iter()
            .map(|e| e.endpoint_id.clone())
            .collect()
    }
    #[must_use]
    pub fn active_endpoint_id(&self) -> Option<&str> {
        self.select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE)
            .map(|idx| self.endpoints[idx].endpoint_id.as_str())
    }
    #[must_use]
    pub fn active_model_id(&self) -> Option<&str> {
        self.select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE)
            .map(|idx| self.endpoints[idx].model_id.as_str())
    }
    #[must_use]
    pub fn with_endpoint(
        mut self,
        endpoint_id: impl Into<String>,
        model_id: impl Into<String>,
        metrics: SubstrateEndpointMetrics,
        backend: Box<dyn ModelBackendPort + Send>,
    ) -> Self {
        self.register_endpoint(endpoint_id, model_id, metrics, backend);
        self
    }

    pub fn register_endpoint(
        &mut self,
        endpoint_id: impl Into<String>,
        model_id: impl Into<String>,
        metrics: SubstrateEndpointMetrics,
        backend: Box<dyn ModelBackendPort + Send>,
    ) -> &mut Self {
        self.endpoints.push(RegisteredEndpoint {
            endpoint_id: endpoint_id.into(),
            model_id: model_id.into(),
            metrics,
            backend,
        });
        self
    }

    #[must_use]
    pub fn eligible_models_for_uds(&self) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        for ep in &self.endpoints {
            if (self.custody_mode.allows_egress() || ep.metrics.is_local)
                && (ep.metrics.capability_bits & SUBSTRATE_CAP_DELIBERATIVE) != 0
                && !out.iter().any(|(m, _)| m == &ep.model_id)
            {
                out.push((
                    ep.model_id.clone(),
                    default_usable_input_tokens(&ep.model_id),
                ));
            }
        }
        out
    }

    pub fn pin_endpoint(&mut self, target: Option<&str>) -> Result<String, String> {
        let Some(raw) = target.map(str::trim).filter(|s| !s.is_empty()) else {
            self.pinned_endpoint_id = None;
            return self
                .select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE)
                .map(|idx| self.endpoints[idx].model_id.clone())
                .ok_or_else(|| String::from("no eligible deliberative endpoint available"));
        };
        if let Some(ep) = self.endpoints.iter().find(|ep| {
            (ep.endpoint_id == raw || ep.model_id == raw)
                && (self.custody_mode.allows_egress() || ep.metrics.is_local)
                && (ep.metrics.capability_bits & SUBSTRATE_CAP_DELIBERATIVE) != 0
        }) {
            self.pinned_endpoint_id = Some(ep.endpoint_id.clone());
            return Ok(ep.model_id.clone());
        }
        if let Some(idx) = self.select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE) {
            self.endpoints[idx]
                .backend
                .switch_model(raw)
                .map_err(|e| format!("endpoint model switch rejected: {e:?}"))?;
            sync_endpoint_descriptor(self.endpoints[idx].backend.as_mut(), raw);
            self.endpoints[idx].model_id = String::from(raw);
            return Ok(String::from(raw));
        }
        Err(format!(
            "endpoint or model `{raw}` is unavailable under `{}`",
            self.custody_mode.as_str()
        ))
    }

    pub fn update_endpoint_metrics(
        &mut self,
        endpoint_id: &str,
        wealth_q16: u64,
        loop_shift_q16: u32,
        latency_us: u64,
        cost_nusd: u64,
    ) -> bool {
        let Some(ep) = self
            .endpoints
            .iter_mut()
            .find(|e| e.endpoint_id == endpoint_id)
        else {
            return false;
        };
        ep.metrics.wealth_q16 = wealth_q16;
        ep.metrics.loop_shift_q16 = loop_shift_q16;
        ep.metrics.latency_us = latency_us;
        ep.metrics.cost_nusd = cost_nusd;
        true
    }

    #[must_use]
    pub fn endpoint_metrics(&self, endpoint_id: &str) -> Option<SubstrateEndpointMetrics> {
        self.endpoints
            .iter()
            .find(|e| e.endpoint_id == endpoint_id)
            .map(|e| e.metrics)
    }

    #[must_use]
    pub fn select_endpoint_index(&self, required_caps: u32) -> Option<usize> {
        if let Some(ref pinned) = self.pinned_endpoint_id
            && let Some(idx) = self.endpoints.iter().position(|ep| {
                &ep.endpoint_id == pinned
                    && (ep.metrics.capability_bits & required_caps) == required_caps
                    && (self.custody_mode.allows_egress() || ep.metrics.is_local)
            })
        {
            return Some(idx);
        }
        let metrics: Vec<SubstrateEndpointMetrics> =
            self.endpoints.iter().map(|e| e.metrics).collect();
        select_substrate_endpoint_index(self.custody_mode.allows_egress(), required_caps, &metrics)
    }

    pub fn observe_gate0_conformal(
        &mut self,
        p_hat_bps: u16,
        warranted: bool,
    ) -> ConformalStepOutcome {
        self.gate0_guard.observe(p_hat_bps, warranted)
    }

    pub fn observe_gate0_loop_shift(
        &mut self,
        delta_kl_t: u32,
        council_jsd_q16: Option<u32>,
    ) -> Gate0LoopShiftOutcome {
        self.gate0_guard
            .observe_loop_shift(delta_kl_t, council_jsd_q16)
    }

    #[must_use]
    pub const fn gate0_conformal_escalated(&self) -> bool {
        self.gate0_guard.is_escalated()
    }
    pub fn record_retrieval_timings(&mut self, hybrid_recall_us: u32, rerank_lru_us: u32) {
        self.pending_hybrid_recall_us = hybrid_recall_us;
        self.pending_rerank_lru_us = rerank_lru_us;
    }

    pub fn set_reasoning_effort(&mut self, effort: ReasoningEffort) -> Result<(), String> {
        let Some(primary_idx) = self.select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE) else {
            return Err(String::from("no eligible deliberative endpoint"));
        };
        self.endpoints[primary_idx]
            .backend
            .set_reasoning_effort(effort)
            .map_err(|e| format!("{e:?}"))?;
        for (idx, ep) in self.endpoints.iter_mut().enumerate() {
            if idx != primary_idx
                && (ep.metrics.capability_bits & SUBSTRATE_CAP_DELIBERATIVE) != 0
                && let Err(err) = ep.backend.set_reasoning_effort(effort)
            {
                eprintln!(
                    "endpoint `{}` reasoning sync skipped: {err:?}",
                    ep.endpoint_id
                );
            }
        }
        Ok(())
    }

    pub fn apply_endpoint_service_tiers(
        &mut self,
        tiers: &BTreeMap<String, ServiceTier>,
        fallback: ServiceTier,
    ) {
        for ep in &mut self.endpoints {
            let tier = match tiers
                .get(&ep.endpoint_id)
                .or_else(|| tiers.get(&ep.model_id))
            {
                Some(&t) => t,
                None => fallback,
            };
            if let Err(err) = ep.backend.set_service_tier(tier) {
                eprintln!("endpoint `{}` tier sync skipped: {err:?}", ep.endpoint_id);
            }
        }
    }

    pub fn primary_router(&mut self) -> Result<ModelRouter<'_>, String> {
        let idx = self
            .select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE)
            .ok_or_else(|| String::from("no eligible deliberative endpoint"))?;
        Ok(ModelRouter::from_backend(
            self.endpoints[idx].backend.as_mut(),
        ))
    }

    pub fn compact_zone2(
        &mut self,
        session: &mut PersistentSession,
        target_pct: u8,
        spent_nusd: &AtomicU64,
    ) -> Result<(u8, u8), String> {
        let idx = self
            .select_endpoint_index(SUBSTRATE_CAP_COMPRESSOR)
            .or_else(|| self.select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE))
            .ok_or_else(|| String::from("no eligible compression endpoint"))?;
        let mut router = ModelRouter::from_backend(self.endpoints[idx].backend.as_mut());
        session.compact_zone2_now(target_pct, &mut router, spent_nusd)
    }
}
