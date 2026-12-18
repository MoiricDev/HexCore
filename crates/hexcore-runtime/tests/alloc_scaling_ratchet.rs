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

/// End-to-end differential allocation ratchet backed by thread-isolated
/// `CountingAlloc::measure` counters.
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

#[test]
fn counting_alloc_measure_is_immune_to_cross_thread_noise() {
    use std::hint::black_box;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    let started = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let noise_iters = Arc::new(AtomicUsize::new(0));

    let s = Arc::clone(&started);
    let st = Arc::clone(&stop);
    let ni = Arc::clone(&noise_iters);
    let noisemaker = thread::spawn(move || {
        let mut count = 0usize;
        while !st.load(Ordering::Relaxed) {
            let mut v = Vec::<u8>::with_capacity(256 + (count % 512));
            v.extend_from_slice(&[0xCDu8; 200]);
            let msg = format!("bg-noise-{count}-{}", v.len());
            black_box((&v, &msg));
            drop(msg);
            drop(v);
            count = count.wrapping_add(1);
            if count == 16 {
                s.store(true, Ordering::Release);
            }
        }
        ni.store(count, Ordering::Relaxed);
    });

    while !started.load(Ordering::Acquire) {
        thread::yield_now();
    }

    let mut arena = StepArena::new(512 * 1024, true).expect("step arena");
    let (_, d32) = ALLOC.measure(|| {
        for _ in 0..32 {
            let mut buf: Vec<u8, &StepArena> = Vec::with_capacity_in(4096, &arena);
            buf.extend_from_slice(&[0x5Au8; 2048]);
            assert_eq!(buf.len(), 2048);
            drop(buf);
            let _ = arena.reset().expect("reset");
        }
    });
    let (_, d512) = ALLOC.measure(|| {
        for _ in 0..512 {
            let mut buf: Vec<u8, &StepArena> = Vec::with_capacity_in(4096, &arena);
            buf.extend_from_slice(&[0x5Au8; 2048]);
            assert_eq!(buf.len(), 2048);
            drop(buf);
            let _ = arena.reset().expect("reset");
        }
    });

    stop.store(true, Ordering::Release);
    noisemaker.join().expect("noisemaker thread join");
    let completed = noise_iters.load(Ordering::Relaxed);
    assert!(
        completed >= 16,
        "background noise thread must have allocated concurrently (got {completed} iters)"
    );

    assert_eq!(d32.allocs, 0, "unexpected cross-thread noise: {d32:?}");
    assert_eq!(d32.bytes, 0, "unexpected cross-thread noise: {d32:?}");
    assert_eq!(
        d32.peak_live_bytes, 0,
        "unexpected cross-thread noise: {d32:?}"
    );
    assert_eq!(d512.allocs, 0, "unexpected cross-thread noise: {d512:?}");
    assert_eq!(d512.bytes, 0, "unexpected cross-thread noise: {d512:?}");
    assert_eq!(
        d512.peak_live_bytes, 0,
        "unexpected cross-thread noise: {d512:?}"
    );
    check_alloc_scaling(
        "step_arena::under_bg_noise",
        ScalingBudget::ZeroAlloc,
        d32,
        d512,
    )
    .expect("StepArena hot path must remain ZeroAlloc under heavy concurrent thread churn");
}

#[test]
fn counting_alloc_measure_counts_same_thread_allocs_and_reallocs() {
    use std::hint::black_box;

    let ((), d_box) = ALLOC.measure(|| {
        let b = Box::new([0xABu8; 256]);
        black_box(&b);
        drop(b);
    });
    assert!(
        d_box.allocs >= 1,
        "expected same-thread Box alloc to be counted: {d_box:?}"
    );
    assert!(
        d_box.bytes >= 256,
        "expected same-thread Box bytes >= 256: {d_box:?}"
    );
    assert!(
        d_box.peak_live_bytes >= 256,
        "expected same-thread Box peak >= 256: {d_box:?}"
    );
    let err = check_alloc_scaling(
        "same_thread_box",
        ScalingBudget::ZeroAlloc,
        Default::default(),
        d_box,
    )
    .expect_err("real same-thread allocation must trip ZeroAlloc");
    assert!(err.contains("violated ZeroAlloc"), "{err}");

    let (len, d_realloc) = ALLOC.measure(|| {
        let mut v = Vec::<u8>::with_capacity(64);
        v.extend_from_slice(&[1u8; 64]);
        v.reserve_exact(1024);
        v.extend_from_slice(&[2u8; 512]);
        let l = v.len();
        black_box(&v);
        drop(v);
        l
    });
    assert_eq!(len, 576);
    assert!(
        d_realloc.allocs >= 2,
        "expected Vec alloc + realloc to be counted: {d_realloc:?}"
    );
    assert!(
        d_realloc.bytes >= 1024,
        "expected Vec realloc bytes >= 1024: {d_realloc:?}"
    );
    assert!(
        d_realloc.peak_live_bytes >= 1024,
        "expected Vec peak >= 1024: {d_realloc:?}"
    );
}

#[test]
fn counting_alloc_handles_thread_teardown_nested_measure_and_unwind() {
    use std::hint::black_box;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::thread;

    // 1. Spawn/join threads that allocate, measure, and drop across TLS teardown.
    let mut handles = Vec::new();
    for tid in 0..8 {
        handles.push(thread::spawn(move || {
            let (buf, delta) = ALLOC.measure(|| {
                let mut v = Vec::<u8>::with_capacity(128 + tid * 32);
                v.resize(128 + tid * 32, tid as u8);
                let s = format!("thread-{tid}-len-{}", v.len());
                black_box(&s);
                drop(s);
                v
            });
            assert!(delta.allocs >= 2, "thread {tid} delta: {delta:?}");
            assert!(
                delta.peak_live_bytes >= 128 + tid * 32,
                "thread {tid} peak: {delta:?}"
            );
            // Return buffer so the main thread frees an allocation created on another thread.
            buf
        }));
    }
    let received: Vec<Vec<u8>> = handles
        .into_iter()
        .map(|h| h.join().expect("worker join"))
        .collect();

    // Freeing cross-thread allocations during measure must neither panic nor count as new allocs.
    let ((), d_cross_free) = ALLOC.measure(|| {
        drop(received);
    });
    assert_eq!(
        d_cross_free.allocs, 0,
        "cross-thread drop: {d_cross_free:?}"
    );
    assert_eq!(d_cross_free.bytes, 0, "cross-thread drop: {d_cross_free:?}");

    // 2. Nested measure preserves outer peak when inner peak is smaller AND when inner peak is larger.
    let (inner_small, outer_small) = ALLOC.measure(|| {
        let big = Box::new([0x11u8; 512]);
        black_box(&big);
        let ((), inner) = ALLOC.measure(|| {
            let small = Box::new([0x22u8; 64]);
            black_box(&small);
            drop(small);
        });
        drop(big);
        inner
    });
    assert!(inner_small.allocs >= 1 && inner_small.bytes >= 64);
    assert!(
        inner_small.peak_live_bytes < 512,
        "inner peak must exclude outer live allocation: {inner_small:?}"
    );
    assert!(
        outer_small.peak_live_bytes >= 512 + 64,
        "outer peak must preserve combined max peak: {outer_small:?}"
    );

    let (inner_big, outer_big) = ALLOC.measure(|| {
        let small = Box::new([0x33u8; 128]);
        black_box(&small);
        let ((), inner) = ALLOC.measure(|| {
            let huge = Box::new([0x44u8; 2048]);
            black_box(&huge);
            drop(huge);
        });
        drop(small);
        inner
    });
    assert!(inner_big.peak_live_bytes >= 2048, "{inner_big:?}");
    assert!(
        outer_big.peak_live_bytes >= 2048 + 128,
        "outer peak must preserve larger inner peak: {outer_big:?}"
    );

    // 3. Unwind safety: PeakGuard restores outer peak even when inner measure panics.
    let (panic_res, outer_unwind) = ALLOC.measure(|| {
        let hold = Box::new([0x55u8; 256]);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = ALLOC.measure(|| {
                let spike = Box::new([0x66u8; 1536]);
                black_box(&spike);
                panic!("intentional inner unwind");
            });
        }));
        black_box(&hold);
        drop(hold);
        res
    });
    assert!(panic_res.is_err());
    assert!(
        outer_unwind.peak_live_bytes >= 1536 + 256,
        "PeakGuard must preserve peak across inner panic unwind: {outer_unwind:?}"
    );
    assert!(outer_unwind.allocs >= 2, "{outer_unwind:?}");
}
