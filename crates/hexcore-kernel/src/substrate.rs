//! Persona-free substrate pre-grounding, capability-bitmask endpoint scoring,
//! directed counterfactual relation checks, and zero-allocation sequential state folding.
//!
//! All operations execute in `#![no_std]` with `#![forbid(unsafe_code)]` and `0` heap allocations.
//!
//! - `compute_net_voc_q16`: `O(1)` time, `O(1)` stack space.
//! - `select_substrate_endpoint_index`: `O(N)` time over `N` endpoints, `O(1)` stack space.
//! - `verify_directed_relation_against_facts`: `O(|facts|)` time, `O(1)` stack space.
//! - `project_deterministic_state_delta`: `O(|transitions| * K)` (`K <= 32`) time, `O(1)` stack space.

use crate::retrieval_funnel::CONFORMAL_EPROCESS_VILLE_ALARM_Q16;

/// Endpoint capability bit: primary deliberative token streaming.
pub const SUBSTRATE_CAP_DELIBERATIVE: u32 = 0x0000_0001;
/// Endpoint capability bit: structured JSON-Schema / typed decision transduction.
pub const SUBSTRATE_CAP_STRUCTURED_DECISION: u32 = 0x0000_0002;
/// Endpoint capability bit: Zone-2 span compaction.
pub const SUBSTRATE_CAP_COMPRESSOR: u32 = 0x0000_0004;
/// Endpoint capability bit: independent counterfactual / span verification.
pub const SUBSTRATE_CAP_VERIFY: u32 = 0x0000_0008;
/// Endpoint capability bit: dense embedding projection.
pub const SUBSTRATE_CAP_EMBED: u32 = 0x0000_0010;

/// Maximum distinct registers tracked in a stack-resident [`DeterministicStateTable`].
pub const MAX_PREGROUND_REGISTERS: usize = 32;

/// Quantitative capability and runtime telemetry snapshot for one substrate endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubstrateEndpointMetrics {
    pub capability_bits: u32,
    pub wealth_q16: u64,
    pub loop_shift_q16: u32,
    pub latency_us: u64,
    pub cost_nusd: u64,
    pub is_local: bool,
}

/// Computes Q16.16 Net Value-of-Computation: `delta_risk_q16 - ((lambda_q16 * cost_q16) >> 16)` (`O(1)`).
#[must_use]
pub const fn compute_net_voc_q16(delta_risk_q16: u32, lambda_q16: u32, cost_q16: u32) -> i64 {
    let penalty_q16 = ((lambda_q16 as u64) * (cost_q16 as u64)) >> 16;
    (delta_risk_q16 as i64) - (penalty_q16 as i64)
}

/// Selects the optimal eligible endpoint index purely by capability bitmask, physical custody
/// boundary, conformal Ville alarm state, `loop_shift_q16`, `cost_nusd`, and `latency_us` (`O(N)`).
#[must_use]
pub fn select_substrate_endpoint_index(
    allows_egress: bool,
    required_caps: u32,
    endpoints: &[SubstrateEndpointMetrics],
) -> Option<usize> {
    let mut best_idx: Option<usize> = None;
    let mut best_rank: (bool, u32, u64, u64) = (true, u32::MAX, u64::MAX, u64::MAX);

    for (idx, ep) in endpoints.iter().enumerate() {
        if (ep.capability_bits & required_caps) != required_caps {
            continue;
        }
        if !allows_egress && !ep.is_local {
            continue;
        }
        let alarmed = ep.wealth_q16 >= CONFORMAL_EPROCESS_VILLE_ALARM_Q16;
        let rank = (alarmed, ep.loop_shift_q16, ep.cost_nusd, ep.latency_us);
        match best_idx {
            None => {
                best_idx = Some(idx);
                best_rank = rank;
            }
            Some(_) => {
                if rank < best_rank {
                    best_idx = Some(idx);
                    best_rank = rank;
                }
            }
        }
    }
    best_idx
}

/// Borrowed `(subject, predicate, object)` directed relation edge (`0` heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectedFactEdge<'a> {
    pub subject: &'a str,
    pub predicate: &'a str,
    pub object: &'a str,
}

/// Deterministic verdict comparing a directed relation claim against observed fact edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeterministicRelationVerdict {
    /// Exact `(subject, predicate, object)` edge exists in `facts`.
    Confirmed,
    /// Inverse `(object, predicate, subject)` edge exists while `(subject, predicate, object)` does not.
    InvertedPremise,
    /// Neither direct nor inverted edge exists for `predicate` in `facts`.
    Unverified,
}

/// Checks `claim` against `facts`, flagging directionally reversed premises (`(B, p, A)` when only
/// `(A, p, B)` is warranted) as [`DeterministicRelationVerdict::InvertedPremise`] (`O(|facts|)`).
#[must_use]
pub fn verify_directed_relation_against_facts(
    claim: DirectedFactEdge<'_>,
    facts: &[DirectedFactEdge<'_>],
) -> DeterministicRelationVerdict {
    let mut has_inverse = false;
    for edge in facts {
        if edge.predicate == claim.predicate {
            if edge.subject == claim.subject && edge.object == claim.object {
                return DeterministicRelationVerdict::Confirmed;
            }
            if edge.subject == claim.object && edge.object == claim.subject {
                has_inverse = true;
            }
        }
    }
    if has_inverse {
        DeterministicRelationVerdict::InvertedPremise
    } else {
        DeterministicRelationVerdict::Unverified
    }
}

/// Atomic state-transition operation over a signed `i64` register (`O(1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOp {
    Set(i64),
    Add(i64),
}

/// Sequential state-transition step applied to `register_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterTransition {
    pub register_id: u16,
    pub op: RegisterOp,
}

/// Canonical `(register_id, value)` entry inside [`DeterministicStateTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RegisterSlot {
    pub register_id: u16,
    pub value: i64,
}

/// Fail-closed error returned by [`project_deterministic_state_delta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateDeltaError {
    RegisterCapacityExceeded { capacity: usize },
    ArithmeticOverflow { register_id: u16 },
}

/// Stack-resident final-state register table sorted by `register_id` (`0` heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeterministicStateTable {
    slots: [RegisterSlot; MAX_PREGROUND_REGISTERS],
    len: usize,
}

impl Default for DeterministicStateTable {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicStateTable {
    /// Creates an empty stack-resident state table (`O(1)`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [RegisterSlot {
                register_id: 0,
                value: 0,
            }; MAX_PREGROUND_REGISTERS],
            len: 0,
        }
    }

    /// Number of populated registers (`O(1)`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when zero registers have been written (`O(1)`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Canonical slice of populated `(register_id, value)` slots sorted by `register_id` (`O(1)`).
    #[must_use]
    pub fn slots(&self) -> &[RegisterSlot] {
        &self.slots[..self.len]
    }

    /// Looks up `register_id` in the folded table (`O(log K)` via binary search, `K <= 32`).
    #[must_use]
    pub fn get(&self, register_id: u16) -> Option<i64> {
        self.slots()
            .binary_search_by_key(&register_id, |s| s.register_id)
            .ok()
            .map(|idx| self.slots[idx].value)
    }
}

/// Folds sequential `(register_id, op)` transitions into a canonical stack-resident
/// [`DeterministicStateTable`] with `0` heap allocations and checked arithmetic (`O(|T| * K)`).
pub fn project_deterministic_state_delta(
    transitions: &[RegisterTransition],
) -> Result<DeterministicStateTable, StateDeltaError> {
    let mut table = DeterministicStateTable::new();
    for step in transitions {
        match table
            .slots()
            .binary_search_by_key(&step.register_id, |s| s.register_id)
        {
            Ok(idx) => {
                let next_val = match step.op {
                    RegisterOp::Set(v) => v,
                    RegisterOp::Add(delta) => table.slots[idx].value.checked_add(delta).ok_or(
                        StateDeltaError::ArithmeticOverflow {
                            register_id: step.register_id,
                        },
                    )?,
                };
                table.slots[idx].value = next_val;
            }
            Err(insert_at) => {
                if table.len >= MAX_PREGROUND_REGISTERS {
                    return Err(StateDeltaError::RegisterCapacityExceeded {
                        capacity: MAX_PREGROUND_REGISTERS,
                    });
                }
                let init_val = match step.op {
                    RegisterOp::Set(v) | RegisterOp::Add(v) => v,
                };
                let mut pos = table.len;
                while pos > insert_at {
                    table.slots[pos] = table.slots[pos - 1];
                    pos -= 1;
                }
                table.slots[insert_at] = RegisterSlot {
                    register_id: step.register_id,
                    value: init_val,
                };
                table.len += 1;
            }
        }
    }
    Ok(table)
}
