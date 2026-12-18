use hexcore_arena::{CountingAlloc, ScalingBudget, StepArena, check_alloc_scaling};
use hexcore_kernel::context::{
    ProjectionConfig, RuleOverflowPolicy, SessionPrefix, SignatureDomain, VolatileTail,
    project_context_in,
};
use hexcore_kernel::ledger::{RequestId, TurnId, TurnStatus, WorkItemId};
use hexcore_kernel::step::{CoreInput, CoreState, TokenBudgetSnapshot, step};
use hexcore_verification::{audit_candidate_diff_escapes, audit_locked_spec_diff};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc::new();

fn build_synthetic_rust_source(lines: usize) -> String {
    let mut out = String::with_capacity(lines * 48);
    out.push_str("#![forbid(unsafe_code)]\n");
    for i in 0..lines {
        out.push_str(&format!(
            "pub fn f_{i}(x: u64) -> u64 {{ x.saturating_add({i}) }}\n"
        ));
    }
    out
}

/// Sequential end-to-end differential allocation ratchet (single test fn so parallel
/// test threads cannot pollute process-wide `CountingAlloc` counters).
#[test]
fn alloc_scaling_ratchet_enforces_zero_alloc_linear_and_rejects_quadratic() {
    let linear_budget = ScalingBudget::Linear {
        small_n: 32,
        large_n: 512,
        max_ratio: 20,
    };

    // 1. Strict ZeroAlloc on StepArena slab allocations (`Vec::new_in(&arena)` + `reset()`).
    let mut arena = StepArena::new(512 * 1024, true).expect("step arena");
    let (_, d32_slab) = ALLOC.measure(|| {
        for _ in 0..32 {
            let mut buf: Vec<u8, &StepArena> = Vec::with_capacity_in(4096, &arena);
            buf.extend_from_slice(&[0x5Au8; 2048]);
            assert_eq!(buf.len(), 2048);
            drop(buf);
            let _ = arena.reset().expect("reset");
        }
    });
    let (_, d512_slab) = ALLOC.measure(|| {
        for _ in 0..512 {
            let mut buf: Vec<u8, &StepArena> = Vec::with_capacity_in(4096, &arena);
            buf.extend_from_slice(&[0x5Au8; 2048]);
            assert_eq!(buf.len(), 2048);
            drop(buf);
            let _ = arena.reset().expect("reset");
        }
    });
    check_alloc_scaling(
        "step_arena::slab_bump_reset",
        ScalingBudget::ZeroAlloc,
        d32_slab,
        d512_slab,
    )
    .expect("StepArena bump + reset hot path must perform 0 global heap allocations");

    // 2. Linear scaling on `project_context_in` (Vecs live in StepArena; inner `String`s scale O(N)).
    let prefix = SessionPrefix::new(
        String::from("You are HexCore."),
        String::from("workspace-readonly"),
        &["# Rules\nLinear scaling on projection hot path.\n"],
        RuleOverflowPolicy::ClampUtf8Boundary,
        Vec::new(),
        Vec::new(),
    )
    .expect("prefix");
    let cfg = ProjectionConfig {
        target_domain: SignatureDomain::None,
        origin_domain: SignatureDomain::None,
        require_intra_turn_reasoning: false,
        fold_sealed_reasoning: true,
        inline_tool_token_cap: 16_384,
        shadow_bytes_per_token: 3,
    };
    let mut state = CoreState::new(WorkItemId(11), 8);
    step(
        &mut state,
        CoreInput::Submit {
            request_id: RequestId(1),
            turn_id: TurnId(1),
            text: String::from("linear projection check"),
        },
    )
    .expect("submit");
    let epoch = state.lease.epoch;
    step(
        &mut state,
        CoreInput::LeaseReady {
            epoch,
            budget: TokenBudgetSnapshot {
                usable_input_tokens: 32_768,
                pressure_tokens: 512,
                shadow_delta_tokens: 0,
            },
        },
    )
    .expect("lease ready");
    step(
        &mut state,
        CoreInput::CompactionSettled {
            compacted_summary_event: None,
        },
    )
    .expect("compaction");

    let (_, d32_proj) = ALLOC.measure(|| {
        for _ in 0..32 {
            let projected = project_context_in(
                &state.ledger,
                &prefix,
                Some(TurnId(1)),
                TurnStatus::Active,
                VolatileTail::default(),
                &cfg,
                &arena,
            )
            .expect("project_context_in");
            assert!(!projected.zone2_entries.is_empty());
            drop(projected);
            let _ = arena.reset().expect("reset");
        }
    });
    let (_, d512_proj) = ALLOC.measure(|| {
        for _ in 0..512 {
            let projected = project_context_in(
                &state.ledger,
                &prefix,
                Some(TurnId(1)),
                TurnStatus::Active,
                VolatileTail::default(),
                &cfg,
                &arena,
            )
            .expect("project_context_in");
            assert!(!projected.zone2_entries.is_empty());
            drop(projected);
            let _ = arena.reset().expect("reset");
        }
    });
    check_alloc_scaling(
        "step_arena::project_context_in",
        linear_budget,
        d32_proj,
        d512_proj,
    )
    .expect("project_context_in must stay strictly linear across N=32 -> 512");

    // 3. Linear scaling on anti-escape + spec-lock diff scanners (N=32 vs N=512 functions).
    let src_32 = build_synthetic_rust_source(32);
    let src_512 = build_synthetic_rust_source(512);
    let (res_32, d32_scan) = ALLOC.measure(|| {
        audit_candidate_diff_escapes("crates/hexcore-kernel/src/synth.rs", &src_32)?;
        audit_locked_spec_diff("crates/hexcore-kernel/src/synth.rs", &src_32, &src_32)
    });
    assert!(res_32.is_ok());
    let (res_512, d512_scan) = ALLOC.measure(|| {
        audit_candidate_diff_escapes("crates/hexcore-kernel/src/synth.rs", &src_512)?;
        audit_locked_spec_diff("crates/hexcore-kernel/src/synth.rs", &src_512, &src_512)
    });
    assert!(res_512.is_ok());
    check_alloc_scaling(
        "verification::anti_escape_and_spec_lock",
        linear_budget,
        d32_scan,
        d512_scan,
    )
    .expect("verification scanners must stay within linear allocation ratio");

    // 4. Differential falsifier: an intentional O(N^2) nested `.clone()` loop MUST trip the ratchet.
    let items_32: Vec<String> = (0..32).map(|i| format!("item-{i:04}")).collect();
    let items_512: Vec<String> = (0..512).map(|i| format!("item-{i:04}")).collect();
    let (_, d32_quad) = ALLOC.measure(|| {
        let mut acc = 0usize;
        for a in &items_32 {
            for b in &items_32 {
                let copy = format!("{a}:{b}");
                acc = acc.wrapping_add(copy.len());
            }
        }
        acc
    });
    let (_, d512_quad) = ALLOC.measure(|| {
        let mut acc = 0usize;
        for a in &items_512 {
            for b in &items_512 {
                let copy = format!("{a}:{b}");
                acc = acc.wrapping_add(copy.len());
            }
        }
        acc
    });
    let quad_err = check_alloc_scaling("quadratic_clone_loop", linear_budget, d32_quad, d512_quad)
        .expect_err("O(N^2) allocation loop must fail linear scaling ratchet");
    assert!(quad_err.contains("violated Linear bound"), "{quad_err}");
}
