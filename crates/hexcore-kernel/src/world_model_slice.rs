//! Pure Sans-I/O 7-primitive World Model slice (`C4 = 0`, zero floats).
//!
//! Models `execution_authority` transitions as exact co-occurrence counts over
//! canonical `(class, pre)` keys with closed, content-addressed FNV-1a
//! justification citations and deterministic `BTreeMap` storage.
//!
//! # Invariants
//! - **I1**: `pre` is sorted and deduplicated; `fingerprint` is computed, never stored.
//! - **I2**: Append-only; repeated `fingerprint` is an idempotent no-op.
//! - **I3**: Every `Prediction::justification` fingerprint resolves to a stored transition.
//! - **I4**: `support == 0 => Confidence::Unknown` (never extrapolate from empty support).
//! - **I5**: `valid_from() == observed_at` for this tier.
//! - **I6**: Deterministic `#![no_std]` + `alloc` core; no clocks, RNG, I/O, or floats.
//! - **I7**: No probability field is ever emitted — raw integer counts only.
//!
//! # Complexity
//! - `handle`: `O(K log K + K log N)` where `K = |pre|` and `N` is stored transitions.
//! - `simulate`: `O(K log K + K log N + M)` where `M` is bucket support.
//! - `disputes`: `O((C + A) log C + D)` where `C = |canon|`, `A = |asserted|`, `D` is disputes.
//! - Space: `O(N * K_avg)` across stored transitions and exact `(class, pre)` buckets.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const FNV_OFFSET_BASIS_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;

/// Belief state delta produced by an observed transition (primitive #7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BeliefDelta {
    pub added: Vec<String>,
    pub retired: Vec<String>,
}

/// Self-contained 7-primitive execution transition record.
///
/// `fingerprint` is intentionally omitted from stored fields (I1/I2) and
/// computed deterministically via [`Transition::fingerprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    /// Sorted, deduplicated precondition belief IDs (primitive #1, I1).
    pub pre: Vec<String>,
    /// Action class / port name (primitive #2).
    pub class: String,
    /// ExecutionReceipt trace pointer (primitive #3).
    pub trace: String,
    /// Binary execution outcome (primitive #4).
    pub exited_ok: bool,
    /// Harness turn cost charged to this action (primitive #5).
    pub cost_turns: u32,
    /// Monotonic observation timestamp; equals `valid_from` (primitive #6, I5).
    pub observed_at: u64,
    /// Post-state belief additions and retirements (primitive #7).
    pub delta: BeliefDelta,
}

impl Transition {
    /// Constructs a canonical [`Transition`] with sorted, deduplicated `pre` (`O(K log K)`).
    #[must_use]
    pub fn new(
        mut pre: Vec<String>,
        class: String,
        trace: String,
        exited_ok: bool,
        cost_turns: u32,
        observed_at: u64,
        delta: BeliefDelta,
    ) -> Self {
        pre.sort();
        pre.dedup();
        Self {
            pre,
            class,
            trace,
            exited_ok,
            cost_turns,
            observed_at,
            delta,
        }
    }

    /// Ensures `pre` is sorted and deduplicated in place (`O(K log K)`).
    pub fn normalize_pre(&mut self) {
        self.pre.sort();
        self.pre.dedup();
    }

    /// Returns the bitemporal validity start (`valid_from == observed_at`, I5) (`O(1)`).
    #[must_use]
    pub const fn valid_from(&self) -> u64 {
        self.observed_at
    }

    /// Computes the deterministic 64-bit FNV-1a content address over all 7 primitives (`O(B)`).
    ///
    /// Every variable-length slice and string is length-prefixed so field
    /// boundaries are unambiguous and every primitive is independently witnessed.
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        let mut hash = FNV_OFFSET_BASIS_64;
        fnv1a_str_slice(&mut hash, &self.pre);
        fnv1a_str(&mut hash, &self.class);
        fnv1a_str(&mut hash, &self.trace);
        fnv1a_bytes(&mut hash, &[u8::from(self.exited_ok)]);
        fnv1a_bytes(&mut hash, &self.cost_turns.to_le_bytes());
        fnv1a_bytes(&mut hash, &self.observed_at.to_le_bytes());
        fnv1a_str_slice(&mut hash, &self.delta.added);
        fnv1a_str_slice(&mut hash, &self.delta.retired);
        hash
    }
}

/// Inbound driving event carrying a completed execution observation (`C2 = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionCompleted {
    pub pre: Vec<String>,
    pub class: String,
    pub trace: String,
    pub exited_ok: bool,
    pub cost_turns: u32,
    pub observed_at: u64,
    pub delta: BeliefDelta,
}

impl ActionCompleted {
    /// Converts into a canonical [`Transition`] with sorted, deduplicated `pre` (`O(K log K)`).
    #[must_use]
    pub fn into_transition(self) -> Transition {
        Transition::new(
            self.pre,
            self.class,
            self.trace,
            self.exited_ok,
            self.cost_turns,
            self.observed_at,
            self.delta,
        )
    }
}

/// Outbound Sans-I/O persistence effect emitted by [`handle`] (`C3 = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorldSliceEffect {
    Persist(Transition),
}

/// Discrete support tier for a [`Prediction`] (`C4 = 0`, zero continuous thresholds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Zero matching transitions in the exact `(class, pre)` bucket (I4).
    Unknown,
    /// Non-empty support below `min_support`.
    Weak,
    /// Support meets or exceeds `min_support` (with `support > 0`).
    Strong,
}

/// Pure count-based prediction with closed justification citations (I3, I4, I7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prediction {
    pub confidence: Confidence,
    pub support: usize,
    pub ok: usize,
    pub justification: Vec<u64>,
}

/// Subject-predicate-object claim used for deterministic dispute detection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SliceClaim {
    pub subject: String,
    pub predicate: String,
    pub object: String,
}

/// Deterministic in-memory state for the 7-primitive World Model slice (`C5 = 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorldSliceState {
    transitions: BTreeMap<u64, Transition>,
    index: BTreeMap<(String, Vec<String>), Vec<u64>>,
    total_ok: u64,
    predictions_total: u64,
    predictions_unknown: u64,
    strong_predictions_total: u64,
    strong_predictions_ok: u64,
}

impl WorldSliceState {
    /// Creates an empty [`WorldSliceState`] (`O(1)`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of unique stored transitions (`O(1)`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.transitions.len()
    }

    /// Returns `true` when no transitions are stored (`O(1)`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.transitions.is_empty()
    }

    /// Resolves a justification fingerprint to its stored [`Transition`] (`O(log N)`).
    #[must_use]
    pub fn get(&self, fingerprint: u64) -> Option<&Transition> {
        self.transitions.get(&fingerprint)
    }

    /// Iterates over all `(fingerprint, &Transition)` entries in deterministic order (`O(N)`).
    pub fn transitions(&self) -> impl Iterator<Item = (u64, &Transition)> {
        self.transitions.iter().map(|(&fp, tr)| (fp, tr))
    }

    /// Idempotently replays a persisted [`Transition`] into state without emitting effects
    /// (`O(K log K + K log N)`).
    ///
    /// Returns `true` if the transition was newly inserted, or `false` if its computed
    /// fingerprint was already present (I2).
    pub fn ingest_replay(&mut self, mut transition: Transition) -> bool {
        transition.normalize_pre();
        let fp = transition.fingerprint();
        if self.transitions.contains_key(&fp) {
            return false;
        }
        if transition.exited_ok {
            self.total_ok = self.total_ok.saturating_add(1);
        }
        let key = (transition.class.clone(), transition.pre.clone());
        self.index.entry(key).or_default().push(fp);
        self.transitions.insert(fp, transition);
        true
    }

    /// Records the realized outcome of a prior prediction for F1/F2 falsifier telemetry (`O(1)`).
    pub fn record_prediction_outcome(&mut self, predicted: Confidence, actual_ok: bool) {
        self.predictions_total = self.predictions_total.saturating_add(1);
        if predicted == Confidence::Unknown {
            self.predictions_unknown = self.predictions_unknown.saturating_add(1);
        }
        if predicted == Confidence::Strong {
            self.strong_predictions_total = self.strong_predictions_total.saturating_add(1);
            if actual_ok {
                self.strong_predictions_ok = self.strong_predictions_ok.saturating_add(1);
            }
        }
    }

    /// Returns the F1 unknown-prediction rate in integer basis points (`0..=10_000`) (`O(1)`).
    ///
    /// Returns `0` when no prediction outcomes have been recorded yet.
    #[must_use]
    pub fn unknown_rate_bps(&self) -> u16 {
        if self.predictions_total == 0 {
            return 0;
        }
        let bps = (u128::from(self.predictions_unknown) * 10_000)
            / u128::from(self.predictions_total);
        u16::try_from(bps).unwrap_or(10_000)
    }

    /// Returns the F2 `Strong`-prediction accuracy in integer basis points (`0..=10_000`),
    /// or `None` when no `Strong` predictions have been evaluated yet (`O(1)`).
    #[must_use]
    pub fn strong_accuracy_bps(&self) -> Option<u16> {
        if self.strong_predictions_total == 0 {
            return None;
        }
        let bps = (u128::from(self.strong_predictions_ok) * 10_000)
            / u128::from(self.strong_predictions_total);
        Some(u16::try_from(bps).unwrap_or(10_000))
    }

    /// Returns the observed base rate of `exited_ok` across stored transitions in basis points
    /// (`0..=10_000`), or `None` when no transitions are stored (`O(1)`).
    #[must_use]
    pub fn base_ok_rate_bps(&self) -> Option<u16> {
        let total = self.transitions.len() as u128;
        if total == 0 {
            return None;
        }
        let bps = (u128::from(self.total_ok) * 10_000) / total;
        Some(u16::try_from(bps).unwrap_or(10_000))
    }

    /// Returns `true` when falsifier F1 trips (`N >= 50` transitions and `unknown_rate_bps > 8000`)
    /// (`O(1)`).
    #[must_use]
    pub fn f1_tripped(&self) -> bool {
        self.transitions.len() >= 50 && self.unknown_rate_bps() > 8_000
    }

    /// Returns `true` when falsifier F2 trips (`Strong` accuracy strictly below observed base
    /// `exited_ok` rate) (`O(1)`).
    #[must_use]
    pub fn f2_tripped(&self) -> bool {
        match (self.strong_accuracy_bps(), self.base_ok_rate_bps()) {
            (Some(strong), Some(base)) => strong < base,
            _ => false,
        }
    }
}

/// Pure Sans-I/O reducer ingesting an [`ActionCompleted`] event (`O(K log K + K log N)`).
///
/// Canonicalizes `pre` (I1), deduplicates by computed FNV-1a fingerprint (I2), and emits
/// `vec![WorldSliceEffect::Persist(transition)]` only when the transition is new.
#[must_use]
pub fn handle(state: &mut WorldSliceState, ev: ActionCompleted) -> Vec<WorldSliceEffect> {
    let transition = ev.into_transition();
    if state.ingest_replay(transition.clone()) {
        vec![WorldSliceEffect::Persist(transition)]
    } else {
        Vec::new()
    }
}

/// Pure co-occurrence query over exact `(class, canonical_pre)` keys (`O(K log K + K log N + M)`).
///
/// Obeys I3 (every justification fingerprint resolves in `state`), I4 (`support == 0 => Unknown`),
/// and I7 (counts only, zero probability field).
#[must_use]
pub fn simulate(
    state: &WorldSliceState,
    pre: &[String],
    class: &str,
    min_support: usize,
    max_justification: usize,
) -> Prediction {
    let mut canonical_pre = pre.to_vec();
    canonical_pre.sort();
    canonical_pre.dedup();
    let key = (String::from(class), canonical_pre);

    let Some(bucket) = state.index.get(&key) else {
        return Prediction {
            confidence: Confidence::Unknown,
            support: 0,
            ok: 0,
            justification: Vec::new(),
        };
    };

    let support = bucket.len();
    if support == 0 {
        return Prediction {
            confidence: Confidence::Unknown,
            support: 0,
            ok: 0,
            justification: Vec::new(),
        };
    }

    let ok = bucket
        .iter()
        .filter(|fp| state.transitions.get(fp).is_some_and(|t| t.exited_ok))
        .count();

    let confidence = if support >= min_support {
        Confidence::Strong
    } else {
        Confidence::Weak
    };

    let justification = bucket
        .iter()
        .take(max_justification)
        .copied()
        .collect();

    Prediction {
        confidence,
        support,
        ok,
        justification,
    }
}

/// Detects conflicting claims sharing `(subject, predicate)` with distinct `object` values
/// (`O((C + A) log C + D)`).
#[must_use]
pub fn disputes(canon: &[SliceClaim], asserted: &[SliceClaim]) -> Vec<(SliceClaim, SliceClaim)> {
    let mut by_key: BTreeMap<(&str, &str), Vec<&SliceClaim>> = BTreeMap::new();
    for claim in canon {
        by_key
            .entry((claim.subject.as_str(), claim.predicate.as_str()))
            .or_default()
            .push(claim);
    }

    let mut out = Vec::new();
    for candidate in asserted {
        if let Some(canon_claims) =
            by_key.get(&(candidate.subject.as_str(), candidate.predicate.as_str()))
        {
            for &canon_claim in canon_claims {
                if canon_claim.object != candidate.object {
                    out.push((canon_claim.clone(), candidate.clone()));
                }
            }
        }
    }
    out
}

fn fnv1a_bytes(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(FNV_PRIME_64);
    }
}

fn fnv1a_str(hash: &mut u64, s: &str) {
    fnv1a_bytes(hash, &(s.len() as u64).to_le_bytes());
    fnv1a_bytes(hash, s.as_bytes());
}

fn fnv1a_str_slice(hash: &mut u64, items: &[String]) {
    fnv1a_bytes(hash, &(items.len() as u64).to_le_bytes());
    for item in items {
        fnv1a_str(hash, item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn sample_event(
        pre: &[&str],
        class: &str,
        trace: &str,
        exited_ok: bool,
        cost_turns: u32,
        observed_at: u64,
    ) -> ActionCompleted {
        ActionCompleted {
            pre: pre.iter().map(|s| String::from(*s)).collect(),
            class: String::from(class),
            trace: String::from(trace),
            exited_ok,
            cost_turns,
            observed_at,
            delta: BeliefDelta {
                added: vec![String::from("verified:check")],
                retired: Vec::new(),
            },
        }
    }

    #[test]
    fn i1_pre_canonicalization_and_fingerprint_determinism() {
        let mut state = WorldSliceState::new();
        let ev1 = sample_event(&["b", "a", "b"], "cargo_verify", "trc_1", true, 1, 100);
        let ev2 = sample_event(&["a", "b"], "cargo_verify", "trc_1", true, 1, 100);

        let effects1 = handle(&mut state, ev1);
        assert_eq!(effects1.len(), 1);
        let WorldSliceEffect::Persist(tr) = &effects1[0];
        assert_eq!(tr.pre, vec![String::from("a"), String::from("b")]);
        assert_eq!(tr.valid_from(), 100); // I5

        // Exact same canonical transition is an idempotent no-op (I2).
        let effects2 = handle(&mut state, ev2);
        assert!(effects2.is_empty());
        assert_eq!(state.len(), 1);
    }

    #[test]
    fn all_seven_primitives_are_independent_fingerprint_witnesses() {
        let base = Transition::new(
            vec![String::from("b1")],
            String::from("cargo_verify"),
            String::from("trc_1"),
            true,
            1,
            1_000,
            BeliefDelta {
                added: vec![String::from("ok:1")],
                retired: vec![String::from("stale:0")],
            },
        );
        let base_fp = base.fingerprint();

        let mut w_pre = base.clone();
        w_pre.pre = vec![String::from("b2")];
        assert_ne!(w_pre.fingerprint(), base_fp);

        let mut w_class = base.clone();
        w_class.class = String::from("cargo_test");
        assert_ne!(w_class.fingerprint(), base_fp);

        let mut w_trace = base.clone();
        w_trace.trace = String::from("trc_2");
        assert_ne!(w_trace.fingerprint(), base_fp);

        let mut w_ok = base.clone();
        w_ok.exited_ok = false;
        assert_ne!(w_ok.fingerprint(), base_fp);

        let mut w_cost = base.clone();
        w_cost.cost_turns = 2;
        assert_ne!(w_cost.fingerprint(), base_fp);

        let mut w_obs = base.clone();
        w_obs.observed_at = 1_001;
        assert_ne!(w_obs.fingerprint(), base_fp);

        let mut w_delta = base.clone();
        w_delta.delta.added.push(String::from("ok:2"));
        assert_ne!(w_delta.fingerprint(), base_fp);
    }

    #[test]
    fn i3_i4_i7_simulate_counts_and_closed_citations() {
        let mut state = WorldSliceState::new();
        let query_pre = vec![String::from("b2"), String::from("b1")];

        // I4: empty neighborhood => Unknown, support 0, empty justification.
        let empty = simulate(&state, &query_pre, "cargo_verify", 3, 5);
        assert_eq!(empty.confidence, Confidence::Unknown);
        assert_eq!(empty.support, 0);
        assert_eq!(empty.ok, 0);
        assert!(empty.justification.is_empty());

        // Insert 2 transitions -> Weak (< min_support=3).
        let _ = handle(
            &mut state,
            sample_event(&["b1", "b2"], "cargo_verify", "trc_1", true, 1, 10),
        );
        let _ = handle(
            &mut state,
            sample_event(&["b2", "b1"], "cargo_verify", "trc_2", false, 2, 20),
        );
        let weak = simulate(&state, &query_pre, "cargo_verify", 3, 5);
        assert_eq!(weak.confidence, Confidence::Weak);
        assert_eq!(weak.support, 2);
        assert_eq!(weak.ok, 1);
        assert_eq!(weak.justification.len(), 2);
        // I3: closed citation — every fingerprint resolves to a stored transition.
        for fp in &weak.justification {
            assert!(state.get(*fp).is_some());
        }

        // Insert 3rd transition -> Strong (>= min_support=3), bounded justification.
        let _ = handle(
            &mut state,
            sample_event(&["b1", "b2"], "cargo_verify", "trc_3", true, 1, 30),
        );
        let strong = simulate(&state, &query_pre, "cargo_verify", 3, 2);
        assert_eq!(strong.confidence, Confidence::Strong);
        assert_eq!(strong.support, 3);
        assert_eq!(strong.ok, 2);
        assert_eq!(strong.justification.len(), 2);
        for fp in &strong.justification {
            let tr = state.get(*fp).expect("citation must resolve");
            assert_eq!(tr.class, "cargo_verify");
        }
    }

    #[test]
    fn disputes_detects_same_subject_predicate_different_object() {
        let canon = vec![
            SliceClaim {
                subject: String::from("crate:kernel"),
                predicate: String::from("unsafe_policy"),
                object: String::from("forbid"),
            },
            SliceClaim {
                subject: String::from("crate:kernel"),
                predicate: String::from("deps"),
                object: String::from("zero"),
            },
        ];
        let asserted = vec![
            SliceClaim {
                subject: String::from("crate:kernel"),
                predicate: String::from("unsafe_policy"),
                object: String::from("allow"),
            },
            SliceClaim {
                subject: String::from("crate:kernel"),
                predicate: String::from("deps"),
                object: String::from("zero"),
            },
            SliceClaim {
                subject: String::from("crate:memory"),
                predicate: String::from("unsafe_policy"),
                object: String::from("allow"),
            },
        ];

        let found = disputes(&canon, &asserted);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0.object, "forbid");
        assert_eq!(found[0].1.object, "allow");
    }

    #[test]
    fn f1_and_f2_falsifier_telemetry_in_basis_points() {
        let mut state = WorldSliceState::new();
        assert_eq!(state.unknown_rate_bps(), 0);
        assert_eq!(state.strong_accuracy_bps(), None);
        assert!(!state.f1_tripped());
        assert!(!state.f2_tripped());

        // Populate 50 transitions (40 ok => 8000 bps base ok rate).
        for i in 0u64..50 {
            let ok = i < 40;
            let _ = handle(
                &mut state,
                sample_event(&["p"], "cargo_verify", &format!("trc_{i}"), ok, 1, i),
            );
        }
        assert_eq!(state.base_ok_rate_bps(), Some(8_000));

        // 9 Unknown + 1 Strong (wrong) => unknown_rate = 9000 bps (>8000 -> F1 trips),
        // strong_accuracy = 0 bps (<8000 -> F2 trips).
        for _ in 0..9 {
            state.record_prediction_outcome(Confidence::Unknown, true);
        }
        state.record_prediction_outcome(Confidence::Strong, false);

        assert_eq!(state.unknown_rate_bps(), 9_000);
        assert_eq!(state.strong_accuracy_bps(), Some(0));
        assert!(state.f1_tripped());
        assert!(state.f2_tripped());

        // 4 more Strong outcomes that succeed => strong accuracy = 4/5 = 8000 bps (not < base 8000),
        // unknown rate = 9/14 = 6428 bps (<= 8000).
        for _ in 0..4 {
            state.record_prediction_outcome(Confidence::Strong, true);
        }
        assert_eq!(state.unknown_rate_bps(), 6_428);
        assert_eq!(state.strong_accuracy_bps(), Some(8_000));
        assert!(!state.f1_tripped());
        assert!(!state.f2_tripped());
    }
}
