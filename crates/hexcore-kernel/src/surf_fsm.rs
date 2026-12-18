//! Pure Sans-I/O 6-state Web-Surfing FSM with per-state capability masks and hop budgets.
//!
//! Enforces strict physical separation between discovery, URL triage, quarantined fetch,
//! claim extraction, and synthesis/backtracking so raw fetch, write, or execution tools
//! cannot be invoked outside their legal FSM states.
//!
//! Time complexity: `O(1)` worst-case and amortized per [`SurfFsm::step`] and mask query.
//! Space complexity: `O(1)` fixed stack footprint (zero heap allocations).

/// Capability bit: read confined local workspace or cache only.
pub const CAP_LOCAL_READ: u8 = 1 << 0;
/// Capability bit: emit bounded discovery search queries (no raw page fetch).
pub const CAP_SEARCH_DISCOVER: u8 = 1 << 1;
/// Capability bit: fetch quarantined external HTTPS payloads via `WebKnowledgePort`.
pub const CAP_FETCH_QUARANTINED: u8 = 1 << 2;
/// Capability bit: run zero-tool deterministic claim extraction and span verification.
pub const CAP_EXTRACT_CLAIMS: u8 = 1 << 3;
/// Capability bit: raw filesystem write or command execution (permanently disabled in web-surfing).
pub const CAP_WRITE_EXEC: u8 = 1 << 4;

/// Legal states of the 6-phase Web-Surfing FSM plus terminal [`SurfState::Done`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SurfState {
    LocalCheck,
    SearchDiscover,
    TriageUrls,
    FetchQuarantined,
    ExtractAndVerify,
    SynthesizeOrBacktrack,
    Done,
}

impl SurfState {
    /// Canonical lowercase identifier for ledger and telemetry records (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalCheck => "local_check",
            Self::SearchDiscover => "search_discover",
            Self::TriageUrls => "triage_urls",
            Self::FetchQuarantined => "fetch_quarantined",
            Self::ExtractAndVerify => "extract_and_verify",
            Self::SynthesizeOrBacktrack => "synthesize_or_backtrack",
            Self::Done => "done",
        }
    }

    /// Returns the exact capability mask permitted in this state (`O(1)`).
    #[must_use]
    pub const fn capabilities(self) -> SurfCapabilityMask {
        SurfCapabilityMask::for_state(self)
    }
}

/// Per-state capability bitmask proving raw fetch, write, and exec tools are physically
/// disabled outside their legal states (`O(1)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SurfCapabilityMask(u8);

impl SurfCapabilityMask {
    /// Empty mask granting zero tool affordances.
    pub const NONE: Self = Self(0);

    /// Computes the exact legal capability mask for `state` (`O(1)`).
    ///
    /// `CAP_WRITE_EXEC` is structurally excluded from every state.
    #[must_use]
    pub const fn for_state(state: SurfState) -> Self {
        match state {
            SurfState::LocalCheck => Self(CAP_LOCAL_READ),
            SurfState::SearchDiscover => Self(CAP_SEARCH_DISCOVER),
            SurfState::TriageUrls => Self::NONE,
            SurfState::FetchQuarantined => Self(CAP_FETCH_QUARANTINED),
            SurfState::ExtractAndVerify => Self(CAP_EXTRACT_CLAIMS),
            SurfState::SynthesizeOrBacktrack | SurfState::Done => Self::NONE,
        }
    }

    /// Raw bit representation (`O(1)`).
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `cap` is enabled in this mask (`O(1)`).
    #[must_use]
    pub const fn allows(self, cap: u8) -> bool {
        (self.0 & cap) == cap && cap != 0
    }

    /// Returns `true` iff local read is enabled (`LocalCheck` only).
    #[must_use]
    pub const fn allows_local_read(self) -> bool {
        self.allows(CAP_LOCAL_READ)
    }

    /// Returns `true` iff discovery query generation is enabled (`SearchDiscover` only).
    #[must_use]
    pub const fn allows_search_discover(self) -> bool {
        self.allows(CAP_SEARCH_DISCOVER)
    }

    /// Returns `true` iff quarantined HTTPS fetch is enabled (`FetchQuarantined` only).
    #[must_use]
    pub const fn allows_fetch_quarantined(self) -> bool {
        self.allows(CAP_FETCH_QUARANTINED)
    }

    /// Returns `true` iff zero-tool claim extraction is enabled (`ExtractAndVerify` only).
    #[must_use]
    pub const fn allows_extract_claims(self) -> bool {
        self.allows(CAP_EXTRACT_CLAIMS)
    }

    /// Returns `true` iff raw write/exec is enabled (always `false` for all [`SurfState`]s).
    #[must_use]
    pub const fn allows_write_exec(self) -> bool {
        self.allows(CAP_WRITE_EXEC)
    }
}

/// Hard hop, URL, and tie-breaker budget governing a [`SurfFsm`] session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SurfBudget {
    pub max_hops: u8,
    pub hops_used: u8,
    pub max_urls: u8,
    pub tie_breaker_used: bool,
}

impl SurfBudget {
    /// Constructs a fresh budget with `hops_used = 0` and `tie_breaker_used = false` (`O(1)`).
    #[must_use]
    pub const fn new(max_hops: u8, max_urls: u8) -> Self {
        Self {
            max_hops,
            hops_used: 0,
            max_urls,
            tie_breaker_used: false,
        }
    }

    /// Remaining fetch/discovery hops before hard termination (`O(1)`).
    #[must_use]
    pub const fn remaining_hops(self) -> u8 {
        self.max_hops.saturating_sub(self.hops_used)
    }

    /// Returns `true` when at least one hop remains in budget (`O(1)`).
    #[must_use]
    pub const fn can_hop(self) -> bool {
        self.hops_used < self.max_hops
    }
}

impl Default for SurfBudget {
    fn default() -> Self {
        Self::new(3, 4)
    }
}

/// Epistemic resolution verdict fed into [`SurfState::SynthesizeOrBacktrack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SurfResolution {
    Warranted,
    Contested,
    Empty,
}

/// Deterministic input events driving [`SurfFsm::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SurfEvent {
    LocalHit,
    LocalMiss,
    UrlsDiscovered { count: u8 },
    UrlsTriaged { selected: u8 },
    ChunksFetched { count: u8 },
    ClaimsExtracted { verified_count: u16 },
    SynthesisEvaluated(SurfResolution),
}

/// Deterministic effect command emitted by [`SurfFsm::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SurfAction {
    /// Local evidence satisfied the query; no network access needed.
    FinishLocal,
    /// Build prioritized public discovery URLs for the current query.
    DiscoverUrls,
    /// Rank and filter discovered URLs up to `limit` (`<= budget.max_urls`).
    TriageUrls { limit: u8 },
    /// Fetch up to `max_urls` quarantined HTTPS payloads.
    FetchQuarantined { max_urls: u8 },
    /// Run zero-tool claim extraction and span verification on fetched chunks.
    ExtractAndVerify,
    /// Evaluate Aletheia resolution across `verified_count` span-verified claims.
    Synthesize { verified_count: u16 },
    /// Perform the single permitted query rewrite/fallback hop after an empty result.
    RewriteQuery,
    /// Perform the single permitted Tier-1 tie-breaker hop after a contested result.
    Tier1TieBreaker,
    /// Emit warranted claims and terminate.
    EmitWarranted,
    /// Emit contested claims (tie-breaker already spent or budget exhausted) and terminate.
    EmitContested,
    /// Fail closed as `Indeterminate` after empty evidence or exhausted budget.
    FailClosedIndeterminate,
    /// Event is illegal in `state`; state is preserved and zero capabilities are granted.
    RejectedTransition { state: SurfState, event: SurfEvent },
}

/// Pure Sans-I/O 6-state Web-Surfing FSM (`O(1)` transitions, zero allocation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SurfFsm {
    state: SurfState,
    budget: SurfBudget,
    rewrite_used: bool,
}

impl SurfFsm {
    /// Creates a new FSM starting in [`SurfState::LocalCheck`] (`O(1)`).
    #[must_use]
    pub const fn new(budget: SurfBudget) -> Self {
        Self {
            state: SurfState::LocalCheck,
            budget,
            rewrite_used: false,
        }
    }

    /// Current FSM state (`O(1)`).
    #[must_use]
    pub const fn state(&self) -> SurfState {
        self.state
    }

    /// Active capability mask for the current state (`O(1)`).
    #[must_use]
    pub const fn capabilities(&self) -> SurfCapabilityMask {
        self.state.capabilities()
    }

    /// Current hop/URL/tie-breaker budget snapshot (`O(1)`).
    #[must_use]
    pub const fn budget(&self) -> SurfBudget {
        self.budget
    }

    /// Returns `true` once the single empty-result query rewrite has been consumed (`O(1)`).
    #[must_use]
    pub const fn rewrite_used(&self) -> bool {
        self.rewrite_used
    }

    /// Returns `true` iff the FSM has reached [`SurfState::Done`] (`O(1)`).
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, SurfState::Done)
    }

    /// Advances the FSM deterministically in `O(1)` time and `O(1)` space.
    pub fn step(&mut self, event: SurfEvent) -> SurfAction {
        match (self.state, event) {
            (SurfState::LocalCheck, SurfEvent::LocalHit) => {
                self.state = SurfState::Done;
                SurfAction::FinishLocal
            }
            (SurfState::LocalCheck, SurfEvent::LocalMiss) => {
                if self.budget.can_hop() && self.budget.max_urls > 0 {
                    self.state = SurfState::SearchDiscover;
                    SurfAction::DiscoverUrls
                } else {
                    self.state = SurfState::Done;
                    SurfAction::FailClosedIndeterminate
                }
            }
            (SurfState::SearchDiscover, SurfEvent::UrlsDiscovered { count }) => {
                if count > 0 && self.budget.max_urls > 0 {
                    let limit = if count < self.budget.max_urls {
                        count
                    } else {
                        self.budget.max_urls
                    };
                    self.state = SurfState::TriageUrls;
                    SurfAction::TriageUrls { limit }
                } else {
                    self.try_rewrite_or_fail_closed(true)
                }
            }
            (SurfState::TriageUrls, SurfEvent::UrlsTriaged { selected }) => {
                if selected > 0 && self.budget.max_urls > 0 {
                    let max_urls = if selected < self.budget.max_urls {
                        selected
                    } else {
                        self.budget.max_urls
                    };
                    self.state = SurfState::FetchQuarantined;
                    SurfAction::FetchQuarantined { max_urls }
                } else {
                    self.try_rewrite_or_fail_closed(true)
                }
            }
            (SurfState::FetchQuarantined, SurfEvent::ChunksFetched { count }) => {
                self.budget.hops_used = self.budget.hops_used.saturating_add(1);
                if count > 0 {
                    self.state = SurfState::ExtractAndVerify;
                    SurfAction::ExtractAndVerify
                } else {
                    self.try_rewrite_or_fail_closed(false)
                }
            }
            (SurfState::ExtractAndVerify, SurfEvent::ClaimsExtracted { verified_count }) => {
                self.state = SurfState::SynthesizeOrBacktrack;
                SurfAction::Synthesize { verified_count }
            }
            (
                SurfState::SynthesizeOrBacktrack,
                SurfEvent::SynthesisEvaluated(SurfResolution::Warranted),
            ) => {
                self.state = SurfState::Done;
                SurfAction::EmitWarranted
            }
            (
                SurfState::SynthesizeOrBacktrack,
                SurfEvent::SynthesisEvaluated(SurfResolution::Contested),
            ) => {
                if !self.budget.tie_breaker_used
                    && self.budget.can_hop()
                    && self.budget.max_urls > 0
                {
                    self.budget.tie_breaker_used = true;
                    self.state = SurfState::SearchDiscover;
                    SurfAction::Tier1TieBreaker
                } else {
                    self.state = SurfState::Done;
                    SurfAction::EmitContested
                }
            }
            (
                SurfState::SynthesizeOrBacktrack,
                SurfEvent::SynthesisEvaluated(SurfResolution::Empty),
            ) => self.try_rewrite_or_fail_closed(false),
            (state, event) => SurfAction::RejectedTransition { state, event },
        }
    }

    /// Attempts the single allowed query rewrite/fallback hop, failing closed `Indeterminate`
    /// once exhausted (`O(1)`).
    fn try_rewrite_or_fail_closed(&mut self, consume_hop: bool) -> SurfAction {
        if consume_hop {
            self.budget.hops_used = self.budget.hops_used.saturating_add(1);
        }
        if !self.rewrite_used && self.budget.can_hop() && self.budget.max_urls > 0 {
            self.rewrite_used = true;
            self.state = SurfState::SearchDiscover;
            SurfAction::RewriteQuery
        } else {
            self.state = SurfState::Done;
            SurfAction::FailClosedIndeterminate
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_masks_physically_disable_tools_outside_legal_states() {
        let all_states = [
            SurfState::LocalCheck,
            SurfState::SearchDiscover,
            SurfState::TriageUrls,
            SurfState::FetchQuarantined,
            SurfState::ExtractAndVerify,
            SurfState::SynthesizeOrBacktrack,
            SurfState::Done,
        ];
        for state in all_states {
            let mask = state.capabilities();
            assert!(
                !mask.allows_write_exec(),
                "CAP_WRITE_EXEC must never be enabled in {state:?}"
            );
            assert_eq!(mask.allows_local_read(), state == SurfState::LocalCheck);
            assert_eq!(
                mask.allows_search_discover(),
                state == SurfState::SearchDiscover
            );
            assert_eq!(
                mask.allows_fetch_quarantined(),
                state == SurfState::FetchQuarantined
            );
            assert_eq!(
                mask.allows_extract_claims(),
                state == SurfState::ExtractAndVerify
            );
        }
        assert_eq!(
            SurfState::TriageUrls.capabilities(),
            SurfCapabilityMask::NONE
        );
        assert_eq!(
            SurfState::SynthesizeOrBacktrack.capabilities(),
            SurfCapabilityMask::NONE
        );
        assert_eq!(SurfState::Done.capabilities(), SurfCapabilityMask::NONE);
    }

    #[test]
    fn local_hit_finishes_without_network_hops() {
        let mut fsm = SurfFsm::new(SurfBudget::default());
        assert_eq!(fsm.state(), SurfState::LocalCheck);
        assert!(fsm.capabilities().allows_local_read());
        assert!(!fsm.capabilities().allows_fetch_quarantined());

        let action = fsm.step(SurfEvent::LocalHit);
        assert_eq!(action, SurfAction::FinishLocal);
        assert!(fsm.is_done());
        assert_eq!(fsm.budget().hops_used, 0);
        assert_eq!(fsm.capabilities(), SurfCapabilityMask::NONE);
    }

    #[test]
    fn happy_path_traverses_all_six_states_and_emits_warranted() {
        let mut fsm = SurfFsm::new(SurfBudget::new(3, 2));

        assert_eq!(fsm.step(SurfEvent::LocalMiss), SurfAction::DiscoverUrls);
        assert_eq!(fsm.state(), SurfState::SearchDiscover);

        assert_eq!(
            fsm.step(SurfEvent::UrlsDiscovered { count: 5 }),
            SurfAction::TriageUrls { limit: 2 }
        );
        assert_eq!(fsm.state(), SurfState::TriageUrls);

        assert_eq!(
            fsm.step(SurfEvent::UrlsTriaged { selected: 3 }),
            SurfAction::FetchQuarantined { max_urls: 2 }
        );
        assert_eq!(fsm.state(), SurfState::FetchQuarantined);

        assert_eq!(
            fsm.step(SurfEvent::ChunksFetched { count: 2 }),
            SurfAction::ExtractAndVerify
        );
        assert_eq!(fsm.state(), SurfState::ExtractAndVerify);
        assert_eq!(fsm.budget().hops_used, 1);

        assert_eq!(
            fsm.step(SurfEvent::ClaimsExtracted { verified_count: 4 }),
            SurfAction::Synthesize { verified_count: 4 }
        );
        assert_eq!(fsm.state(), SurfState::SynthesizeOrBacktrack);

        assert_eq!(
            fsm.step(SurfEvent::SynthesisEvaluated(SurfResolution::Warranted)),
            SurfAction::EmitWarranted
        );
        assert!(fsm.is_done());
    }

    #[test]
    fn contested_triggers_single_tier1_tie_breaker_then_emits_contested() {
        let mut fsm = SurfFsm::new(SurfBudget::new(3, 4));
        assert_eq!(fsm.step(SurfEvent::LocalMiss), SurfAction::DiscoverUrls);
        assert_eq!(
            fsm.step(SurfEvent::UrlsDiscovered { count: 2 }),
            SurfAction::TriageUrls { limit: 2 }
        );
        assert_eq!(
            fsm.step(SurfEvent::UrlsTriaged { selected: 2 }),
            SurfAction::FetchQuarantined { max_urls: 2 }
        );
        assert_eq!(
            fsm.step(SurfEvent::ChunksFetched { count: 2 }),
            SurfAction::ExtractAndVerify
        );
        assert_eq!(
            fsm.step(SurfEvent::ClaimsExtracted { verified_count: 2 }),
            SurfAction::Synthesize { verified_count: 2 }
        );

        // First Contested -> 1 Tier-1 tie-breaker hop
        assert_eq!(
            fsm.step(SurfEvent::SynthesisEvaluated(SurfResolution::Contested)),
            SurfAction::Tier1TieBreaker
        );
        assert_eq!(fsm.state(), SurfState::SearchDiscover);
        assert!(fsm.budget().tie_breaker_used);
        assert_eq!(fsm.budget().hops_used, 1);

        // Run second hop -> still Contested -> terminates with EmitContested (no 2nd tie-breaker)
        assert_eq!(
            fsm.step(SurfEvent::UrlsDiscovered { count: 1 }),
            SurfAction::TriageUrls { limit: 1 }
        );
        assert_eq!(
            fsm.step(SurfEvent::UrlsTriaged { selected: 1 }),
            SurfAction::FetchQuarantined { max_urls: 1 }
        );
        assert_eq!(
            fsm.step(SurfEvent::ChunksFetched { count: 1 }),
            SurfAction::ExtractAndVerify
        );
        assert_eq!(
            fsm.step(SurfEvent::ClaimsExtracted { verified_count: 1 }),
            SurfAction::Synthesize { verified_count: 1 }
        );
        assert_eq!(
            fsm.step(SurfEvent::SynthesisEvaluated(SurfResolution::Contested)),
            SurfAction::EmitContested
        );
        assert!(fsm.is_done());
        assert_eq!(fsm.budget().hops_used, 2);
    }

    #[test]
    fn empty_triggers_single_query_rewrite_then_fails_closed_indeterminate() {
        let mut fsm = SurfFsm::new(SurfBudget::new(3, 4));
        assert_eq!(fsm.step(SurfEvent::LocalMiss), SurfAction::DiscoverUrls);
        assert_eq!(
            fsm.step(SurfEvent::UrlsDiscovered { count: 2 }),
            SurfAction::TriageUrls { limit: 2 }
        );
        assert_eq!(
            fsm.step(SurfEvent::UrlsTriaged { selected: 2 }),
            SurfAction::FetchQuarantined { max_urls: 2 }
        );
        assert_eq!(
            fsm.step(SurfEvent::ChunksFetched { count: 1 }),
            SurfAction::ExtractAndVerify
        );
        assert_eq!(
            fsm.step(SurfEvent::ClaimsExtracted { verified_count: 0 }),
            SurfAction::Synthesize { verified_count: 0 }
        );

        // First Empty -> 1 query rewrite
        assert_eq!(
            fsm.step(SurfEvent::SynthesisEvaluated(SurfResolution::Empty)),
            SurfAction::RewriteQuery
        );
        assert_eq!(fsm.state(), SurfState::SearchDiscover);
        assert!(fsm.rewrite_used());

        // Second Empty -> fails closed Indeterminate
        assert_eq!(
            fsm.step(SurfEvent::UrlsDiscovered { count: 1 }),
            SurfAction::TriageUrls { limit: 1 }
        );
        assert_eq!(
            fsm.step(SurfEvent::UrlsTriaged { selected: 1 }),
            SurfAction::FetchQuarantined { max_urls: 1 }
        );
        assert_eq!(
            fsm.step(SurfEvent::ChunksFetched { count: 1 }),
            SurfAction::ExtractAndVerify
        );
        assert_eq!(
            fsm.step(SurfEvent::ClaimsExtracted { verified_count: 0 }),
            SurfAction::Synthesize { verified_count: 0 }
        );
        assert_eq!(
            fsm.step(SurfEvent::SynthesisEvaluated(SurfResolution::Empty)),
            SurfAction::FailClosedIndeterminate
        );
        assert!(fsm.is_done());
    }

    #[test]
    fn zero_budget_and_exhausted_hops_fail_closed_and_reject_illegal_events() {
        let mut zero_fsm = SurfFsm::new(SurfBudget::new(0, 4));
        assert_eq!(
            zero_fsm.step(SurfEvent::LocalMiss),
            SurfAction::FailClosedIndeterminate
        );
        assert!(zero_fsm.is_done());
        assert_eq!(
            zero_fsm.step(SurfEvent::LocalHit),
            SurfAction::RejectedTransition {
                state: SurfState::Done,
                event: SurfEvent::LocalHit,
            }
        );

        // Single-hop budget: Contested cannot tie-break because hops_used == max_hops
        let mut one_hop = SurfFsm::new(SurfBudget::new(1, 2));
        assert_eq!(one_hop.step(SurfEvent::LocalMiss), SurfAction::DiscoverUrls);
        // Illegal jump straight to ChunksFetched is rejected without changing state
        assert_eq!(
            one_hop.step(SurfEvent::ChunksFetched { count: 1 }),
            SurfAction::RejectedTransition {
                state: SurfState::SearchDiscover,
                event: SurfEvent::ChunksFetched { count: 1 },
            }
        );
        assert_eq!(one_hop.state(), SurfState::SearchDiscover);
        assert_eq!(
            one_hop.step(SurfEvent::UrlsDiscovered { count: 1 }),
            SurfAction::TriageUrls { limit: 1 }
        );
        assert_eq!(
            one_hop.step(SurfEvent::UrlsTriaged { selected: 1 }),
            SurfAction::FetchQuarantined { max_urls: 1 }
        );
        assert_eq!(
            one_hop.step(SurfEvent::ChunksFetched { count: 1 }),
            SurfAction::ExtractAndVerify
        );
        assert_eq!(one_hop.budget().remaining_hops(), 0);
        assert_eq!(
            one_hop.step(SurfEvent::ClaimsExtracted { verified_count: 1 }),
            SurfAction::Synthesize { verified_count: 1 }
        );
        assert_eq!(
            one_hop.step(SurfEvent::SynthesisEvaluated(SurfResolution::Contested)),
            SurfAction::EmitContested
        );
        assert!(!one_hop.budget().tie_breaker_used);
        assert!(one_hop.is_done());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_surf_state() -> SurfState {
        match kani::any::<u8>() % 7 {
            0 => SurfState::LocalCheck,
            1 => SurfState::SearchDiscover,
            2 => SurfState::TriageUrls,
            3 => SurfState::FetchQuarantined,
            4 => SurfState::ExtractAndVerify,
            5 => SurfState::SynthesizeOrBacktrack,
            _ => SurfState::Done,
        }
    }

    fn any_surf_resolution() -> SurfResolution {
        match kani::any::<u8>() % 3 {
            0 => SurfResolution::Warranted,
            1 => SurfResolution::Contested,
            _ => SurfResolution::Empty,
        }
    }

    fn any_surf_event() -> SurfEvent {
        match kani::any::<u8>() % 7 {
            0 => SurfEvent::LocalHit,
            1 => SurfEvent::LocalMiss,
            2 => SurfEvent::UrlsDiscovered { count: kani::any() },
            3 => SurfEvent::UrlsTriaged {
                selected: kani::any(),
            },
            4 => SurfEvent::ChunksFetched { count: kani::any() },
            5 => SurfEvent::ClaimsExtracted {
                verified_count: kani::any(),
            },
            _ => SurfEvent::SynthesisEvaluated(any_surf_resolution()),
        }
    }

    fn reachable_budget_invariant(fsm: &SurfFsm) -> bool {
        match fsm.state {
            SurfState::SearchDiscover | SurfState::TriageUrls | SurfState::FetchQuarantined => {
                fsm.budget.hops_used < fsm.budget.max_hops && fsm.budget.max_urls > 0
            }
            SurfState::ExtractAndVerify | SurfState::SynthesizeOrBacktrack => {
                fsm.budget.hops_used <= fsm.budget.max_hops && fsm.budget.max_urls > 0
            }
            SurfState::LocalCheck | SurfState::Done => fsm.budget.hops_used <= fsm.budget.max_hops,
        }
    }

    #[kani::proof]
    fn prove_surf_capability_masks_fail_closed() {
        let state = any_surf_state();
        let mask = state.capabilities();

        assert!(!mask.allows_write_exec());
        assert_eq!(mask.allows_local_read(), state == SurfState::LocalCheck);
        assert_eq!(
            mask.allows_search_discover(),
            state == SurfState::SearchDiscover
        );
        assert_eq!(
            mask.allows_fetch_quarantined(),
            state == SurfState::FetchQuarantined
        );
        assert_eq!(
            mask.allows_extract_claims(),
            state == SurfState::ExtractAndVerify
        );
        if matches!(
            state,
            SurfState::TriageUrls | SurfState::SynthesizeOrBacktrack | SurfState::Done
        ) {
            assert_eq!(mask, SurfCapabilityMask::NONE);
        }
    }

    #[kani::proof]
    fn prove_surf_inductive_hop_bound_and_no_quarantine_skip() {
        let initial = SurfFsm::new(SurfBudget::new(kani::any(), kani::any()));
        assert!(reachable_budget_invariant(&initial));

        let pre_state = any_surf_state();
        let pre_budget = SurfBudget {
            max_hops: kani::any(),
            hops_used: kani::any(),
            max_urls: kani::any(),
            tie_breaker_used: kani::any(),
        };
        let pre_rewrite: bool = kani::any();
        let mut fsm = SurfFsm {
            state: pre_state,
            budget: pre_budget,
            rewrite_used: pre_rewrite,
        };
        kani::assume(reachable_budget_invariant(&fsm));

        let event = any_surf_event();
        let action = fsm.step(event);

        // Inductive preservation: hops_used never exceeds max_hops for any u8 budget.
        assert!(reachable_budget_invariant(&fsm));
        assert!(fsm.budget().hops_used <= fsm.budget().max_hops);

        // Done is an absorbing terminal state; illegal transitions mutate nothing.
        if pre_state == SurfState::Done {
            assert!(matches!(action, SurfAction::RejectedTransition { .. }));
            assert_eq!(fsm.state(), SurfState::Done);
        }
        if matches!(action, SurfAction::RejectedTransition { .. }) {
            assert_eq!(fsm.state(), pre_state);
            assert_eq!(fsm.budget(), pre_budget);
            assert_eq!(fsm.rewrite_used(), pre_rewrite);
        }

        // Quarantine cannot be skipped: ExtractAndVerify is only reachable from FetchQuarantined
        // with non-zero fetched chunks, and FetchQuarantined is only reachable from TriageUrls.
        if fsm.state() == SurfState::ExtractAndVerify && pre_state != SurfState::ExtractAndVerify {
            assert_eq!(pre_state, SurfState::FetchQuarantined);
            assert!(matches!(event, SurfEvent::ChunksFetched { count } if count > 0));
        }
        if let SurfAction::FetchQuarantined { max_urls } = action {
            assert_eq!(pre_state, SurfState::TriageUrls);
            assert!(max_urls > 0 && max_urls <= pre_budget.max_urls);
        }
    }

    #[kani::proof]
    #[kani::unwind(13)]
    fn prove_surf_bounded_step_termination() {
        let max_hops: u8 = kani::any();
        let max_urls: u8 = kani::any();
        kani::assume(max_hops <= 2);

        let mut fsm = SurfFsm::new(SurfBudget::new(max_hops, max_urls));
        let max_valid_steps = 5usize * (max_hops as usize) + 1;

        let mut step_idx = 0usize;
        while step_idx < max_valid_steps && !fsm.is_done() {
            let event = any_surf_event();
            let action = fsm.step(event);
            kani::assume(!matches!(action, SurfAction::RejectedTransition { .. }));
            assert!(fsm.budget().hops_used <= max_hops);
            assert!(!fsm.capabilities().allows_write_exec());
            step_idx += 1;
        }

        assert!(fsm.is_done());
        assert_eq!(fsm.capabilities(), SurfCapabilityMask::NONE);
        assert!(fsm.budget().hops_used <= max_hops);
    }
}
