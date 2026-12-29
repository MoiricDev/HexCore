//! Gate-0 sidecar bypass, sticky toolless `Tandem` state, and lane descriptor sync.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::retrieval_funnel::{
    CONFORMAL_EPROCESS_ETA_BPS, CONFORMAL_EPROCESS_ETA_PPM, ConformalEProcessTracker,
    ConformalStepOutcome, DEFAULT_LOOP_SHIFT_THRESHOLD_Q16, LOOP_SHIFT_CALIBRATION_P_HAT_BPS,
    LoopShiftFilter, LoopShiftObservation,
};
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::{ModelBackendPort, ServingCustody};
use hexcore_ports::telemetry::TelemetryPort;

use crate::profile_sidecar::{RouteReceipt, SidecarPlanOutcome};
use crate::session::attempt::{AttemptCallback, AttemptStreamEvent};
use crate::session::{ModelRouter, PersistentSession, SessionOutcome};
use crate::transducer::TransducerIntent;

const GREETINGS: &[&str] = &[
    "hi",
    "hello",
    "hey",
    "yo",
    "sup",
    "thanks",
    "thank you",
    "thx",
    "ty",
    "ok",
    "okay",
    "bye",
    "goodbye",
    "gm",
    "gn",
];
const CODE_EXTS: &[&str] = &[
    ".rs", ".toml", ".ts", ".tsx", ".js", ".py", ".md", ".json", ".yaml", ".yml", ".sh", ".nix",
    ".sql", ".css", ".html", ".c", ".h", ".cpp", ".go",
];
const ACTION_KEYWORDS: &[&str] = &[
    "inspect",
    "verify",
    "edit",
    "fix",
    "patch",
    "write",
    "refactor",
    "implement",
    "compile",
    "build",
    "cargo",
    "clippy",
    "test",
    "tests",
    "grep",
    "search",
    "find",
    "read",
    "file",
    "files",
    "repo",
    "codebase",
    "commit",
    "diff",
    "pr",
    "issue",
    "github",
    "shell",
    "run",
    "execute",
    "check",
    "audit",
    "benchmark",
    "web",
    "http",
    "https",
    "url",
    "docs",
    "fetch",
    "lookup",
    "browse",
    "latest",
    "news",
    "release",
    "paper",
    "arxiv",
    "cite",
    "error",
    "panic",
    "bug",
    "crash",
    "trace",
    "log",
    "deploy",
    "restart",
];

const SIDE_EFFECT_KEYWORDS: &[&str] = &[
    "edit",
    "fix",
    "patch",
    "write",
    "refactor",
    "implement",
    "commit",
    "shell",
    "run",
    "execute",
    "deploy",
    "restart",
];

/// Locked Gate-0 conformal supermartingale floor mixing weight (`eta = 0.002`, `20 bps`).
pub const GATE0_CONFORMAL_ETA_BPS: u64 = CONFORMAL_EPROCESS_ETA_BPS;
/// Locked Gate-0 conformal supermartingale floor mixing weight in parts-per-million (`2,000 / 1,000,000`).
pub const GATE0_CONFORMAL_ETA_PPM: u64 = CONFORMAL_EPROCESS_ETA_PPM;
/// Mandatory span + cross-family arbiter verification hop depth required under Ville alarm on side-effecting turns.
pub const SIDE_EFFECT_ONE_HOP_VERIFICATION_HOPS: u8 = 1;

/// Combined step telemetry emitted by [`Gate0ConformalGuard::observe_loop_shift`] (`O(1)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gate0LoopShiftOutcome {
    pub filter: LoopShiftObservation,
    pub conformal: ConformalStepOutcome,
}

/// Verification gate emitted for side-effecting turns when Ville's conformal alarm is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideEffectVerificationGate {
    /// Turn is read-only or conformal supermartingale wealth remains below `W_t >= 20`.
    StandardExecution,
    /// Ville alarm (`W_t >= 20`) active on a side-effecting turn: triggers mandatory
    /// 1-hop byte-span inclusion and cross-family arbiter verification (`verification_hops == 1`).
    RequireOneHopSpanAndArbiter {
        wealth_q16: u64,
        filtered_shift_q16: u32,
        council_jsd_q16: Option<u32>,
        verification_hops: u8,
    },
}

/// Gate-0 escalation decision combining prompt anchors with the conformal e-process (`eta = 0.002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate0Decision {
    /// Safe to bypass `decider_lane` (slash command, calibrated greeting, or calibrated warm chat).
    BypassDecider,
    /// Prompt carries code/file/verify anchors or cold context requires `decider_lane`.
    EscalateAnchored,
    /// Conformal e-process (`CONFORMAL_EPROCESS_ETA_BPS == 20`) tripped Ville's alarm,
    /// forcing escalation to `decider_lane` even on otherwise toolless prompts.
    EscalateConformalAlarm { wealth_q16: u64, brier_err_bps: u32 },
}

/// Stateful Gate-0 escalation guard backed by [`LoopShiftFilter`] and [`ConformalEProcessTracker`] (`eta = 0.002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate0ConformalGuard {
    tracker: ConformalEProcessTracker,
    loop_filter: LoopShiftFilter,
    last_outcome: ConformalStepOutcome,
    last_filtered_shift_q16: u32,
    last_council_jsd_q16: Option<u32>,
}

impl Default for Gate0ConformalGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Gate0ConformalGuard {
    /// Initializes an unescalated Gate-0 conformal guard (`O(1)`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tracker: ConformalEProcessTracker::new(),
            loop_filter: LoopShiftFilter::new(DEFAULT_LOOP_SHIFT_THRESHOLD_Q16),
            last_outcome: ConformalStepOutcome {
                wealth_q16: 65_536,
                brier_err_bps: 0,
                ville_alarm: false,
            },
            last_filtered_shift_q16: 0,
            last_council_jsd_q16: None,
        }
    }

    /// Returns the locked floor mixing weight in basis points (`20`, i.e., `eta = 0.002`) (`O(1)`).
    #[must_use]
    pub const fn eta_bps(&self) -> u64 {
        GATE0_CONFORMAL_ETA_BPS
    }

    /// Records one `(p_hat_bps, warranted)` outcome into the unreflected conformal supermartingale (`O(1)`).
    pub fn observe(&mut self, p_hat_bps: u16, warranted: bool) -> ConformalStepOutcome {
        let out = self.tracker.observe(p_hat_bps, warranted);
        self.last_outcome = out;
        out
    }

    /// Feeds `(delta_kl_t, council_jsd_q16)` through the Lag-1 [`LoopShiftFilter`] into the
    /// `eta = 0.002` (`2,000 / 1,000,000`) wealth-floored [`ConformalEProcessTracker`] (`O(1)`).
    pub fn observe_loop_shift(
        &mut self,
        delta_kl_t: u32,
        council_jsd_q16: Option<u32>,
    ) -> Gate0LoopShiftOutcome {
        let filter = self.loop_filter.observe(delta_kl_t, council_jsd_q16);
        let conformal = self
            .tracker
            .observe(LOOP_SHIFT_CALIBRATION_P_HAT_BPS, !filter.exceeded_threshold);
        self.last_outcome = conformal;
        self.last_filtered_shift_q16 = filter.filtered_shift_q16;
        self.last_council_jsd_q16 = council_jsd_q16;
        Gate0LoopShiftOutcome { filter, conformal }
    }

    /// Evaluates whether a side-effecting turn must trigger mandatory 1-hop span + arbiter verification (`O(1)`).
    #[must_use]
    pub const fn evaluate_side_effect_turn(
        &self,
        is_side_effecting: bool,
    ) -> SideEffectVerificationGate {
        if is_side_effecting && self.tracker.is_ville_alarm() {
            SideEffectVerificationGate::RequireOneHopSpanAndArbiter {
                wealth_q16: self.tracker.wealth_q16(),
                filtered_shift_q16: self.last_filtered_shift_q16,
                council_jsd_q16: self.last_council_jsd_q16,
                verification_hops: SIDE_EFFECT_ONE_HOP_VERIFICATION_HOPS,
            }
        } else {
            SideEffectVerificationGate::StandardExecution
        }
    }

    /// Infers side-effect intent from `user_text` (or `explicit_side_effect`) and triggers
    /// mandatory 1-hop span/arbiter verification whenever Ville's `W_t >= 20` alarm is active (`O(|user_text|)`).
    #[must_use]
    pub fn evaluate_prompt_side_effect_gate(
        &self,
        user_text: &str,
        explicit_side_effect: bool,
    ) -> SideEffectVerificationGate {
        let has_side_effect = explicit_side_effect
            || user_text.split_whitespace().any(|tok| {
                let clean = tok
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                    .to_ascii_lowercase();
                SIDE_EFFECT_KEYWORDS.contains(&clean.as_str())
            });
        self.evaluate_side_effect_turn(has_side_effect)
    }

    /// Returns `true` when Ville's anytime-valid alarm forces Gate-0 escalation (`O(1)`).
    #[must_use]
    pub const fn is_escalated(&self) -> bool {
        self.tracker.is_ville_alarm()
    }

    /// Returns the most recent conformal supermartingale step outcome (`O(1)`).
    #[must_use]
    pub const fn last_outcome(&self) -> ConformalStepOutcome {
        self.last_outcome
    }

    /// Evaluates Gate-0 bypass vs. escalation for `user_text`, refusing bypass on non-slash
    /// prompts whenever Ville's conformal alarm is active (`O(|user_text|)`).
    #[must_use]
    pub fn evaluate(
        &self,
        user_text: &str,
        sealed_zone2_bytes: usize,
        last_primary_lane: Option<&'static str>,
        repos: &BTreeMap<String, PathBuf>,
    ) -> Gate0Decision {
        let trimmed = user_text.trim();
        if trimmed.is_empty() || trimmed.starts_with('/') {
            return Gate0Decision::BypassDecider;
        }
        if self.tracker.is_ville_alarm() {
            return Gate0Decision::EscalateConformalAlarm {
                wealth_q16: self.tracker.wealth_q16(),
                brier_err_bps: self.tracker.brier_err_bps(),
            };
        }
        if is_short_greeting(trimmed)
            || (sealed_zone2_bytes > 0
                && last_primary_lane == Some("synthesis")
                && !prompt_has_tool_or_code_anchor(trimmed, repos))
        {
            Gate0Decision::BypassDecider
        } else {
            Gate0Decision::EscalateAnchored
        }
    }
}

/// Returns `true` iff `user_text` is a non-empty, non-slash turn eligible for Gate-0 conformal tracking (`O(|user_text|)`).
#[must_use]
pub fn should_observe_gate0_turn(user_text: &str) -> bool {
    let trimmed = user_text.trim();
    !trimmed.is_empty() && !trimmed.starts_with('/')
}

/// Returns `true` iff a completed routed turn succeeded cleanly without council disagreement (`O(1)`).
#[must_use]
pub fn is_turn_outcome_warranted(
    has_error: bool,
    status: &str,
    council_disagreement: bool,
) -> bool {
    !has_error && status == "ok" && !council_disagreement
}

/// Persistent sticky-lane and parked-turn metadata held by [`crate::profile_router::ProfilePoolRouter`].
#[derive(Debug, Default)]
pub(crate) struct PoolStickyState {
    last_session_run_id: Option<String>,
    pub(crate) last_primary_lane: Option<&'static str>,
    parked_user_text: Option<String>,
    parked_intent: Option<TransducerIntent>,
    pub(crate) gate0_guard: Gate0ConformalGuard,
}

impl PoolStickyState {
    pub(crate) fn sync_session(&mut self, run_id: &str, sealed_zone2_bytes: usize) {
        if self
            .last_session_run_id
            .as_deref()
            .is_some_and(|prev| prev != run_id)
        {
            self.gate0_guard = Gate0ConformalGuard::new();
        }
        if self.last_session_run_id.as_deref() != Some(run_id) || sealed_zone2_bytes == 0 {
            self.last_session_run_id = Some(run_id.to_owned());
            self.last_primary_lane = None;
            if sealed_zone2_bytes == 0 {
                self.parked_user_text = None;
                self.parked_intent = None;
            }
        }
    }

    pub(crate) fn record_turn(
        &mut self,
        run_id: &str,
        primary_lane: &'static str,
        parked: bool,
        user_text: &str,
        intent: Option<TransducerIntent>,
    ) {
        self.last_session_run_id = Some(run_id.to_owned());
        self.last_primary_lane = Some(primary_lane);
        if parked {
            self.parked_user_text = Some(user_text.to_owned());
            self.parked_intent = intent;
        } else {
            self.parked_user_text = None;
            self.parked_intent = None;
        }
    }

    pub(crate) fn take_parked_meta(&mut self) -> (Option<String>, Option<TransducerIntent>) {
        (self.parked_user_text.take(), self.parked_intent.take())
    }
}

fn is_short_greeting(trimmed: &str) -> bool {
    let cleaned = trimmed
        .trim_end_matches(['!', '.', '?', ','])
        .trim()
        .to_ascii_lowercase();
    GREETINGS.contains(&cleaned.as_str())
}

fn token_looks_like_path_or_file(raw: &str) -> bool {
    let tok = raw.trim_matches(|c: char| ".,:;?!()[]{}\"'".contains(c));
    if let Some((head, tail)) = tok.split_once('/')
        && !head.is_empty()
        && !tail.is_empty()
    {
        return true;
    }
    let lower = tok.to_ascii_lowercase();
    CODE_EXTS
        .iter()
        .any(|ext| lower.ends_with(ext) && lower.len() > ext.len())
}

fn word_signals_tool_or_verify(raw: &str) -> bool {
    let clean = raw
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .to_ascii_lowercase();
    ACTION_KEYWORDS.contains(&clean.as_str())
}

fn prompt_has_tool_or_code_anchor(user_text: &str, repos: &BTreeMap<String, PathBuf>) -> bool {
    if crate::composite_pipeline::query_has_concrete_code_anchors(user_text)
        || user_text.contains("://")
        || user_text.contains("::")
        || user_text.contains('`')
        || user_text.contains("()")
        || repos
            .keys()
            .any(|name| user_text.contains(&format!("{name}:")))
    {
        return true;
    }
    user_text
        .split_whitespace()
        .any(|tok| token_looks_like_path_or_file(tok) || word_signals_tool_or_verify(tok))
}

/// Gate-0 deterministic pre-filter bypassing `decider_lane` on slash commands, short greetings,
/// and warm toolless synthesis follow-ups without concrete code/file/verify anchors, while
/// forcing escalation whenever `guard`'s conformal e-process (`eta = 0.002`) trips Ville's alarm.
#[must_use]
pub(crate) fn gate0_should_bypass_decider(
    user_text: &str,
    sealed_zone2_bytes: usize,
    last_primary_lane: Option<&'static str>,
    repos: &BTreeMap<String, PathBuf>,
    guard: &Gate0ConformalGuard,
) -> bool {
    matches!(
        guard.evaluate(user_text, sealed_zone2_bytes, last_primary_lane, repos),
        Gate0Decision::BypassDecider
    )
}

/// Constructs a zero-cost sidecar bypass outcome routing clean chat to `synthesis_lane`.
#[must_use]
pub(crate) fn bypassed_sidecar_outcome() -> SidecarPlanOutcome {
    SidecarPlanOutcome {
        plan: None,
        intent: Some(TransducerIntent::Chat),
        tools_needed: false,
        summary: None,
        usage: TokenBreakdown::default(),
        cost_nusd: 0,
        lane_econ: None,
    }
}

/// Returns `true` when routing primary output to `synthesis_lane` preserves warm KV prefixes.
#[must_use]
pub(crate) fn should_route_to_synthesis(
    intent: TransducerIntent,
    sealed_zone2_bytes_len: usize,
    tools_needed: bool,
    last_primary_lane: Option<&'static str>,
) -> bool {
    matches!(intent, TransducerIntent::Chat)
        && !tools_needed
        && (sealed_zone2_bytes_len == 0 || last_primary_lane == Some("synthesis"))
}

/// Synchronizes a backend lane's [`ModelDescriptor`] after `switch_model`, preserving local custody.
pub(crate) fn sync_lane_descriptor(lane: &mut dyn ModelBackendPort, model_id: &str) {
    let existing_custody = lane.descriptor().custody;
    let mut desc = crate::catalog::resolve_model_descriptor("", model_id);
    if matches!(existing_custody, ServingCustody::PinnedEngine { .. }) {
        desc.custody = existing_custody;
        desc.dialect.custody = existing_custody;
    }
    lane.set_descriptor(desc);
}

/// Borrowed lanes for [`dispatch_primary_with_cb`].
pub(crate) struct PrimaryDispatchLanes<'a> {
    pub runner: &'a mut dyn ModelBackendPort,
    pub synth: Option<&'a mut dyn ModelBackendPort>,
    pub decider: Option<&'a mut dyn ModelBackendPort>,
    pub compressor: Option<&'a mut dyn ModelBackendPort>,
    pub runner_model: &'a str,
    pub synth_model: Option<&'a str>,
}

/// Executes a single-lane turn (`Sovereign`, `Runner`, or `Tandem` without synthesis lanes).
pub(crate) fn run_single_lane_turn<S: OsSandboxPort>(
    lane: (&mut dyn ModelBackendPort, &str, SystemProfileId),
    sticky: &mut PoolStickyState,
    turn: (&mut PersistentSession, &str, &AtomicU64, &dyn TelemetryPort),
    on_attempt: Option<AttemptCallback<'_>>,
    sandbox: &mut S,
) -> (SessionOutcome, RouteReceipt) {
    let (runner, runner_model, profile) = lane;
    let (session, user_text, spent_nusd, telemetry) = turn;
    let t0 = std::time::Instant::now();
    let mut router = ModelRouter::from_backend(runner);
    let outcome = session.run_user_turn_v1(
        user_text,
        &mut router,
        spent_nusd,
        telemetry,
        on_attempt,
        sandbox,
    );
    sticky.record_turn(
        &session.config().run_id,
        "runner",
        session.parked_checkpoint().is_some(),
        user_text,
        None,
    );
    let receipt = crate::perf_telemetry::finalize_single_receipt(
        profile,
        runner_model.to_owned(),
        &outcome,
        t0,
    );
    (outcome, receipt)
}

/// Dispatches primary turn execution onto either `synthesis_lane` or `runner_lane`.
pub(crate) fn dispatch_primary_with_cb<S: OsSandboxPort>(
    clean_seam: bool,
    lanes: PrimaryDispatchLanes<'_>,
    turn: (
        &mut PersistentSession,
        &str,
        Option<crate::transducer::QueryPlan>,
    ),
    ctx: (
        &AtomicU64,
        &dyn TelemetryPort,
        &mut Option<AttemptCallback<'_>>,
    ),
    sandbox: &mut S,
) -> (&'static str, String, SessionOutcome) {
    let (session, user_text, plan) = turn;
    let (spent_nusd, telemetry, on_attempt) = ctx;
    let has_cb = on_attempt.is_some();
    let mut fwd =
        |ev: AttemptStreamEvent<'_>| on_attempt.as_deref_mut().map_or(Ok(()), |cb| cb(ev));
    let cb_opt = has_cb.then_some(&mut fwd as AttemptCallback<'_>);
    if clean_seam && let Some(s_lane) = lanes.synth {
        let model = lanes.synth_model.unwrap_or(lanes.runner_model).to_owned();
        session.sync_lane_model_params(&model);
        let mut router = ModelRouter::new(s_lane.as_deliberative_mut());
        let out = session.run_user_turn_with_plan(
            (user_text, plan),
            &mut router,
            spent_nusd,
            telemetry,
            cb_opt,
            sandbox,
        );
        session.sync_lane_model_params(lanes.runner_model);
        return ("synthesis", model, out);
    }
    let mut router = ModelRouter::new(lanes.runner.as_deliberative_mut());
    if let Some(dec) = lanes.decider.and_then(|b| b.as_decider_mut()) {
        router = router.with_decider(dec);
    }
    if let Some(comp) = lanes.compressor.and_then(|b| b.as_compressor_mut()) {
        router = router.with_compressor(comp);
    }
    let out = session.run_user_turn_with_plan(
        (user_text, plan),
        &mut router,
        spent_nusd,
        telemetry,
        cb_opt,
        sandbox,
    );
    ("runner", lanes.runner_model.to_owned(), out)
}
