#![forbid(unsafe_code)]

//! Room-1 black-box verification oracles for persona-free `#![no_std]` substrate primitives
//! in `hexcore_kernel::substrate` and microsecond stage telemetry in `hexcore_kernel::telemetry`.

use hexcore_kernel::retrieval_funnel::CONFORMAL_EPROCESS_VILLE_ALARM_Q16;
use hexcore_kernel::substrate::{
    DeterministicRelationVerdict, DeterministicStateTable, DirectedFactEdge,
    MAX_PREGROUND_REGISTERS, RegisterOp, RegisterSlot, RegisterTransition,
    SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE, SUBSTRATE_CAP_EMBED,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SUBSTRATE_CAP_VERIFY, StateDeltaError,
    SubstrateEndpointMetrics, compute_net_voc_q16, project_deterministic_state_delta,
    select_substrate_endpoint_index, verify_directed_relation_against_facts,
};
use hexcore_kernel::telemetry::{HEXCORE_FAST_PATH_BUDGET_US, HexCoreStageTimingsUs};

#[test]
fn capability_bits_and_net_voc_q16_handle_signed_boundaries_without_overflow() {
    let all = [
        SUBSTRATE_CAP_DELIBERATIVE,
        SUBSTRATE_CAP_STRUCTURED_DECISION,
        SUBSTRATE_CAP_COMPRESSOR,
        SUBSTRATE_CAP_VERIFY,
        SUBSTRATE_CAP_EMBED,
    ];
    for i in 0..all.len() {
        assert_ne!(all[i], 0);
        assert!(all[i].is_power_of_two());
        for j in (i + 1)..all.len() {
            assert_eq!(all[i] & all[j], 0);
        }
    }

    // Exact Q16.16 Net VoC: delta_risk_q16 - ((lambda_q16 * cost_q16) >> 16).
    assert_eq!(compute_net_voc_q16(65_536, 65_536, 32_768), 32_768);
    assert_eq!(compute_net_voc_q16(32_768, 65_536, 32_768), 0);
    assert_eq!(compute_net_voc_q16(16_384, 2 * 65_536, 32_768), -49_152);
    // Extreme u32::MAX multiplication must widen through u64 before shifting, never wrapping.
    let extreme = compute_net_voc_q16(0, u32::MAX, u32::MAX);
    let expected_penalty = ((u64::from(u32::MAX) * u64::from(u32::MAX)) >> 16) as i64;
    assert_eq!(extreme, -expected_penalty);
}

#[test]
fn select_substrate_endpoint_index_enforces_custody_capabilities_and_quantitative_rank() {
    let req = SUBSTRATE_CAP_DELIBERATIVE | SUBSTRATE_CAP_STRUCTURED_DECISION;
    let endpoints = [
        // 0: remote, missing STRUCTURED_DECISION capability -> ineligible for `req`.
        SubstrateEndpointMetrics {
            capability_bits: SUBSTRATE_CAP_DELIBERATIVE,
            wealth_q16: 65_536,
            loop_shift_q16: 0,
            latency_us: 100,
            cost_nusd: 10,
            is_local: false,
        },
        // 1: remote, Ville alarmed (wealth == 20.0 in Q16) -> penalized behind un-alarmed endpoints.
        SubstrateEndpointMetrics {
            capability_bits: req,
            wealth_q16: CONFORMAL_EPROCESS_VILLE_ALARM_Q16,
            loop_shift_q16: 0,
            latency_us: 50,
            cost_nusd: 1,
            is_local: false,
        },
        // 2: remote, just below Ville alarm (`20 * 65_536 - 1`), higher loop_shift_q16.
        SubstrateEndpointMetrics {
            capability_bits: req,
            wealth_q16: CONFORMAL_EPROCESS_VILLE_ALARM_Q16 - 1,
            loop_shift_q16: 4_096,
            latency_us: 100,
            cost_nusd: 5,
            is_local: false,
        },
        // 3: remote, un-alarmed, low loop_shift_q16, higher cost_nusd.
        SubstrateEndpointMetrics {
            capability_bits: req,
            wealth_q16: 65_536,
            loop_shift_q16: 1_024,
            latency_us: 90,
            cost_nusd: 500,
            is_local: false,
        },
        // 4: remote, un-alarmed, low loop_shift_q16, equal lower cost_nusd, higher latency_us.
        SubstrateEndpointMetrics {
            capability_bits: req,
            wealth_q16: 65_536,
            loop_shift_q16: 1_024,
            latency_us: 400,
            cost_nusd: 200,
            is_local: false,
        },
        // 5: remote, un-alarmed, low loop_shift_q16, equal lower cost_nusd, lowest latency_us -> best under egress!
        SubstrateEndpointMetrics {
            capability_bits: req,
            wealth_q16: 65_536,
            loop_shift_q16: 1_024,
            latency_us: 250,
            cost_nusd: 200,
            is_local: false,
        },
        // 6: local endpoint -> sole eligible candidate when `allows_egress == false`.
        SubstrateEndpointMetrics {
            capability_bits: req | SUBSTRATE_CAP_COMPRESSOR,
            wealth_q16: 65_536,
            loop_shift_q16: 8_192,
            latency_us: 900,
            cost_nusd: 0,
            is_local: true,
        },
    ];

    assert_eq!(
        select_substrate_endpoint_index(false, req, &endpoints),
        Some(6)
    );
    assert_eq!(
        select_substrate_endpoint_index(false, req, &endpoints[..6]),
        None
    );
    assert_eq!(
        select_substrate_endpoint_index(true, req, &endpoints[..6]),
        Some(5)
    );
    assert_eq!(
        select_substrate_endpoint_index(true, req, &endpoints[..5]),
        Some(4)
    );
    assert_eq!(
        select_substrate_endpoint_index(true, req, &endpoints[..4]),
        Some(3)
    );
    assert_eq!(
        select_substrate_endpoint_index(true, req, &endpoints[..3]),
        Some(2)
    );
    assert_eq!(
        select_substrate_endpoint_index(true, req, &endpoints[..2]),
        Some(1)
    );
    assert_eq!(
        select_substrate_endpoint_index(true, SUBSTRATE_CAP_VERIFY, &endpoints),
        None
    );
}

#[test]
fn verify_directed_relation_detects_confirmed_inverted_premise_and_unverified() {
    let facts = [
        DirectedFactEdge {
            subject: "hexcore-runtime",
            predicate: "depends_on",
            object: "hexcore-kernel",
        },
        DirectedFactEdge {
            subject: "node_b",
            predicate: "peers_with",
            object: "node_a",
        },
        DirectedFactEdge {
            subject: "node_a",
            predicate: "peers_with",
            object: "node_b",
        },
    ];

    assert_eq!(
        verify_directed_relation_against_facts(
            DirectedFactEdge {
                subject: "hexcore-runtime",
                predicate: "depends_on",
                object: "hexcore-kernel",
            },
            &facts,
        ),
        DeterministicRelationVerdict::Confirmed
    );
    // Reversed premise `(hexcore-kernel, depends_on, hexcore-runtime)` is caught deterministically.
    assert_eq!(
        verify_directed_relation_against_facts(
            DirectedFactEdge {
                subject: "hexcore-kernel",
                predicate: "depends_on",
                object: "hexcore-runtime",
            },
            &facts,
        ),
        DeterministicRelationVerdict::InvertedPremise
    );
    // Even if inverse appears earlier in `facts`, a later exact match MUST return `Confirmed`.
    assert_eq!(
        verify_directed_relation_against_facts(
            DirectedFactEdge {
                subject: "node_a",
                predicate: "peers_with",
                object: "node_b",
            },
            &facts,
        ),
        DeterministicRelationVerdict::Confirmed
    );
    // Different predicate or unknown entities return `Unverified`.
    assert_eq!(
        verify_directed_relation_against_facts(
            DirectedFactEdge {
                subject: "hexcore-kernel",
                predicate: "reexports",
                object: "hexcore-runtime",
            },
            &facts,
        ),
        DeterministicRelationVerdict::Unverified
    );
}

#[test]
fn project_deterministic_state_delta_sorts_folds_and_enforces_capacity_and_overflow_bounds() {
    let empty = DeterministicStateTable::default();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.get(7), None);

    let folded = project_deterministic_state_delta(&[
        RegisterTransition {
            register_id: 20,
            op: RegisterOp::Add(15),
        },
        RegisterTransition {
            register_id: 5,
            op: RegisterOp::Set(100),
        },
        RegisterTransition {
            register_id: 12,
            op: RegisterOp::Set(-40),
        },
        RegisterTransition {
            register_id: 5,
            op: RegisterOp::Add(-25),
        },
        RegisterTransition {
            register_id: 20,
            op: RegisterOp::Set(9),
        },
        RegisterTransition {
            register_id: 12,
            op: RegisterOp::Add(50),
        },
    ])
    .expect("valid state delta fold");

    assert!(!folded.is_empty());
    assert_eq!(folded.len(), 3);
    assert_eq!(
        folded.slots(),
        &[
            RegisterSlot {
                register_id: 5,
                value: 75
            },
            RegisterSlot {
                register_id: 12,
                value: 10
            },
            RegisterSlot {
                register_id: 20,
                value: 9
            },
        ]
    );
    assert_eq!(folded.get(5), Some(75));
    assert_eq!(folded.get(12), Some(10));
    assert_eq!(folded.get(20), Some(9));
    assert_eq!(folded.get(99), None);

    // Exact capacity boundary (`MAX_PREGROUND_REGISTERS == 32`): 32 distinct registers + in-place update ok, 33rd fails.
    assert_eq!(MAX_PREGROUND_REGISTERS, 32);
    let mut at_cap = Vec::new();
    for reg in (0..32u16).rev() {
        at_cap.push(RegisterTransition {
            register_id: reg,
            op: RegisterOp::Set(i64::from(reg) * 10),
        });
    }
    at_cap.push(RegisterTransition {
        register_id: 15,
        op: RegisterOp::Add(3),
    });
    let full_table = project_deterministic_state_delta(&at_cap).expect("32 registers fit");
    assert_eq!(full_table.len(), 32);
    assert_eq!(full_table.get(15), Some(153));

    at_cap.push(RegisterTransition {
        register_id: 32,
        op: RegisterOp::Set(1),
    });
    assert_eq!(
        project_deterministic_state_delta(&at_cap),
        Err(StateDeltaError::RegisterCapacityExceeded { capacity: 32 })
    );

    // Checked signed overflow fails closed on both positive and negative overflow.
    assert_eq!(
        project_deterministic_state_delta(&[
            RegisterTransition {
                register_id: 3,
                op: RegisterOp::Set(i64::MAX),
            },
            RegisterTransition {
                register_id: 3,
                op: RegisterOp::Add(1),
            },
        ]),
        Err(StateDeltaError::ArithmeticOverflow { register_id: 3 })
    );
    assert_eq!(
        project_deterministic_state_delta(&[
            RegisterTransition {
                register_id: 9,
                op: RegisterOp::Set(i64::MIN),
            },
            RegisterTransition {
                register_id: 9,
                op: RegisterOp::Add(-1),
            },
        ]),
        Err(StateDeltaError::ArithmeticOverflow { register_id: 9 })
    );
}

#[test]
fn hexcore_stage_timings_us_enforces_sub_millisecond_fast_path_budget_and_u64_sum() {
    assert_eq!(HEXCORE_FAST_PATH_BUDGET_US, 1_000);
    let fast = HexCoreStageTimingsUs {
        pre_ground_us: 100,
        anchor_detect_us: 99,
        hybrid_recall_us: 300,
        rerank_lru_us: 250,
        warrant_verify_us: 250,
        deterministic_shortcircuits: 1,
        neural_tokens_saved: 140,
    };
    assert_eq!(fast.total_hexcore_overhead_us(), 999);
    assert!(fast.within_gate0_fast_path_budget());

    let at_ceiling = HexCoreStageTimingsUs {
        anchor_detect_us: 100,
        ..fast
    };
    assert_eq!(at_ceiling.total_hexcore_overhead_us(), 1_000);
    assert!(!at_ceiling.within_gate0_fast_path_budget());

    let wide = HexCoreStageTimingsUs {
        pre_ground_us: u32::MAX,
        anchor_detect_us: u32::MAX,
        hybrid_recall_us: u32::MAX,
        rerank_lru_us: u32::MAX,
        warrant_verify_us: u32::MAX,
        deterministic_shortcircuits: 0,
        neural_tokens_saved: 0,
    };
    assert_eq!(wide.total_hexcore_overhead_us(), u64::from(u32::MAX) * 5);
    assert!(!wide.within_gate0_fast_path_budget());
}
