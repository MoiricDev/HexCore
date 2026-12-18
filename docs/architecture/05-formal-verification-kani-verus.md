# Formal Verification Architecture: Two-Tier Kani and Verus Anti-Gaming Discipline

Unit tests and property tests execute sampled inputs. A policy gate or state machine can pass every test case while still containing an integer overflow, a skipped quarantine transition, or a non-monotonic cost formula that lets an agent split or inflate requests to slip past a spending cap. HexCore closes that gap by pairing two complementary formal verifiers over its `#![no_std]` kernel (`crates/hexcore-kernel`) and port contracts (`crates/hexcore-ports`):

1. **Tier 1 (Kani bounded symbolic model checking).** Compiles the actual Rust Mid-level Intermediate Representation (MIR) of `hexcore-kernel` and `hexcore-ports` into a C Bounded Model Checker (CBMC) goto program, unwinds loops to an explicit bound, bit-blasts every integer and pointer operation into a Boolean satisfiability (SAT) formula, and exhaustively checks every reachable execution path for panics, arithmetic overflow, out-of-bounds slices, and violated assertions.
2. **Tier 2 (Verus unbounded SMT deductive verification).** Translates executable Rust functions, pure ghost specifications (`spec fn`), and proof lemmas (`proof fn`) into Satisfiability Modulo Theories (SMT) queries solved by Z3 over mathematical integers (`int`) and unbounded sequences (`Seq<T>`), proving algebraic laws that cannot be bit-blasted for arbitrary collection sizes or loop counts.

## Physical Mechanism and Proof Boundary

CBMC bit-blasts fixed-width machine words directly. That makes Tier 1 ideal for straight-line fixed-point arithmetic, finite-state machine transition tables, and inductive single-step proofs where every `u64`, `u32`, `u16`, or `u8` input is explored simultaneously without sampling. Bit-blasting hits a physical wall once a function allocates arbitrary-length `Vec` or `BTreeMap` structures, because each dynamic allocation multiplies symbolic heap states and forces a small loop-unwinding bound.

Verus operates at a different layer. Instead of unrolling every heap allocation into a circuit, Z3 reasons symbolically over quantified mathematical integers and inductive sequence definitions. The tradeoff is manual specification effort: proofs live in explicit `spec fn` and `proof fn` annotations and require the external `verus` toolchain. Splitting verification across both tiers keeps continuous integration (CI) fast and grounded in production Rust while reserving unbounded algebraic proofs for the exact invariants where bounded unwinding stops.

| Property Class | Target Kernel Module | Tier 1 (Kani / CBMC) | Tier 2 (Verus / Z3) |
| :--- | :--- | :--- | :--- |
| Fail-closed budget gates and zero overflow | `crates/hexcore-kernel/src/cloud_policy.rs` | Exhaustive over all `u64`/`u32` inputs | Mirror spec + monotonicity lemmas (`formal/verus/cloud_policy_verus.rs`) |
| Step-budget termination and quarantine lock | `crates/hexcore-kernel/src/surf_fsm.rs` | Inductive invariant over all `u8` budgets + bounded termination (`max_hops <= 2`) | Arbitrary-length trace induction over unbounded `max_hops` |
| Fixed-point `Q0.16` Value-of-Computation gate | `crates/hexcore-kernel/src/aletheia.rs` | Exhaustive monotonicity and fail-closed checks over all `u16`/`u64` inputs | Mathematical real-to-`Q0.16` rounding error bounds |
| Paraconsistent bitemporal claim lattice | `crates/hexcore-kernel/src/aletheia.rs` | Commutativity and tier dominance for bounded `N = 2` claims | Commutativity, associativity, and idempotence over arbitrary `N` claims |
| Replay idempotence and falsifier bounds | `crates/hexcore-kernel/src/world_model_slice.rs` | Bounded count arithmetic checks | Replay idempotence (`I2`), closed citations (`I3`), and `F1`/`F2` non-gaming bounds over arbitrary `N` transitions |

## Tier 1: Kani Proofs in Production Rust

Every Tier 1 proof lives inside `#[cfg(kani)] mod kani_proofs` directly inside the owning kernel or port module. Placing proofs beside the implementation prevents specification drift because CBMC compiles the exact production functions rather than a hand-copied model.

- **Cloud offload policy (`cloud_policy.rs`).** Proves for all unconstrained `u64` and `u32` inputs that unreaped orphans always return `OffloadDecision::Deny(DenyReason::UnreapedOrphans { .. })`, exceeding the daily cap never returns `Allow`, reaching the monthly trajectory or remaining headroom fails closed, no arithmetic panics or overflows occur (including `day_of_month == 0` and `u64::MAX`), and lowering job cost never revokes `Allow`.
- **Web-surfing finite-state machine (`surf_fsm.rs`).** Establishes that `CAP_WRITE_EXEC` is absent from all seven states, capability bits match their owning states, illegal transitions mutate nothing, `Done` is absorbing, `ExtractAndVerify` cannot be reached without passing through `FetchQuarantined` with non-zero fetched chunks, `hops_used <= max_hops` holds inductively for every `u8` budget, and valid traces terminate in at most `5 * max_hops + 1` steps.
- **Aletheia lattice and `Q0.16` gate (`aletheia.rs`).** Proves zero overflow and local-freshness short-circuiting for `evaluate_voc_net_gate`, monotonic response to uncertainty, utility, probe cost, and threshold changes, out-of-bounds and digest-mismatch rejection in `verify_span_inclusion`, disjointness between active and expired claims, and commutativity plus authority dominance for two-claim resolution.
- **Epistemic, lease, agenda, dialect, and port contracts.** Existing `#[cfg(kani)]` harnesses in `epistemic.rs`, `lease.rs`, `agenda.rs`, `context/reasoning.rs`, `context/dialect.rs`, and `hexcore-ports/src/verification.rs` remain in the same suite.

### Staging and CI Execution

HexCore pins `rust-version = "1.100.1"` across workspace crates, while Kani `0.68.0` bundles an internal nightly compiler (`rustc 1.100.0-nightly`). Running raw `cargo kani` at the workspace root fails Cargo's minimum supported Rust version (MSRV) check before CBMC starts. The pure-Rust `xtask` runner (`cargo xtask prove`) resolves that mismatch inside the harness rather than pushing environment workarounds onto operators:

1. `xtask/src/prove.rs` queries `cargo metadata --format-version 1 --locked` to locate the pinned `signet-kernel` source directory with zero hardcoded host paths.
2. It stages `signet-kernel`, `hexcore-kernel`, and `hexcore-ports` into an isolated temporary workspace (cleaned automatically on `Drop`), strips `rust-version`, and adds `#![cfg_attr(kani, feature(allocator_api, drop_guard, never_type))]`.
3. It runs `cargo kani -p hexcore-kernel -p hexcore-ports` (optionally filtered with `--harness <name>` or `--only-kani`).

GitHub Actions executes this staged verification in `.github/workflows/formal-verification.yml` on pull requests touching `crates/hexcore-kernel/**`, `crates/hexcore-ports/**`, `formal/**`, `xtask/src/prove.rs`, or the workflow file itself, on pushes to `develop`, and on manual `workflow_dispatch`. Separating formal verification into its own workflow keeps the fast offline `CI/ci` lane quick while gating kernel and port changes automatically.

## Tier 2: Verus Anti-Gaming Specifications

Bounded model checking cannot prove properties universally quantified over arbitrary collection sizes `N`. Tier 2 targets three unbounded invariants where gaming or drift would silently weaken epistemic integrity:

1. **Cloud budget monotonicity (`formal/verus/cloud_policy_verus.rs`, 25 verified obligations).** Proves over unbounded mathematical integers (`int`) that `evaluate_cloud_offload` matches `eval_cloud_offload_spec`, that unreaped orphans always deny, that daily-cap, monthly-trajectory, and headroom violations never allow launch, and that higher job cost or higher prior spend can never flip a non-`Allow` verdict into `Allow`.
2. **Aletheia lattice & `Q0.16` VoC gate (`formal/verus/aletheia_lattice_verus.rs`, 26 verified obligations).** Proves commutativity, idempotence, strict partial order of `SourceTier`, equal-tier contradiction preservation (`Contested` can never be silently overwritten to `Warranted`), and `Q0.16` VoC fail-closed monotonicity with zero arithmetic overflow across all `u16`/`u64` inputs.
3. **World model falsifier non-gaming (`formal/verus/world_model_falsifier_verus.rs`, 17 verified obligations).** Proves exact `0..=10_000` integer basis-point bounds with zero overflow for all `num <= den <= u64::MAX`, cold-store honesty (`N < 50`), abstention-evasion detection (`F1` always catches `unknown_rate_bps > 8000` once `N >= 50`), below-base-rate strong-claim detection (`F2`), and monotonicity in `strong_predictions_ok`.

### Workspace Isolation and Exact Verus Invocation

All Verus files live under `formal/verus/` outside `Cargo.toml` workspace members. Keeping them outside the Cargo workspace guarantees that `cargo check`, `cargo test`, `cargo clippy`, `cargo doc`, and `cargo xtask arch` stay completely offline and free of external `vstd` dependencies when the `verus` binary is not installed.

Run all Verus specs via `xtask` (also executed automatically in `.github/workflows/formal-verification.yml` alongside Kani):

```text
cargo xtask prove --only-verus
verus --crate-type=lib formal/verus/cloud_policy_verus.rs
```

## Anti-Gaming Safeguards and Five-State Reporting

Formal proofs can still be gamed if a harness silently collapses its domain. Three rules govern every Kani and Verus artifact in HexCore:

- **No vacuous assumptions.** Every `kani::assume(...)` precondition must remain satisfiable across the intended domain, and Kani's built-in reachability check must confirm assertions are reachable rather than trivially skipped by contradictory assumptions.
- **No spec-only theater.** Every Verus `proof fn` must tie back to an executable mirror of a production `#![no_std]` kernel function, and any behavioral change in `crates/hexcore-kernel` must update its paired Tier 1 Kani proof and Tier 2 Verus spec in the same pull request.
- **Strict five-state epistemic honesty.** Every verification receipt reports exact commands using `passed`, `failed`, `not_run`, `skipped`, or `inconclusive`. If `cargo-kani` or `verus` is absent from `PATH`, the receipt MUST report `not_run` with the missing binary named explicitly and MUST NEVER substitute `passed`.
