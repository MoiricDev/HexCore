---
name: swarm-reaper
description: Run an Oracle-Locked Adversarial Reaper pass over a swarm/<epic> or feature branch to strip dead exports, facade shims, duplicate helpers, and performative abstractions while keeping all tests and xtask fitness gates read-only.
---

# Oracle-Locked Adversarial Reaper Protocol

Use this skill during **Phase 3 (Reap)** before opening or merging any multi-agent `swarm/<epic>` or refactoring PR into `develop`.

## 1. Immutable Oracle Lock (Hard Boundary)
- Treat `tests/**`, `crates/*/tests/**`, `adapters/*/tests/**`, `xtask/src/**`, and `Cargo.lock` as **strictly read-only** during code deletion (`git diff -- '**/tests/**' xtask/src Cargo.lock` must remain empty).
- Only `xtask/RATCHET.toml` may be updated inside `xtask/`, and exclusively via `cargo xtask arch --tighten-baseline`.
- Never weaken assertions, add `#[ignore]`, introduce `#[allow(dead_code)]`, or add silent fallback defaults (`.unwrap_or(0)`, `.unwrap_or_default()`, `let _ =`) to make deletions compile.

## 2. Deletion & Consolidation Targets
1. **Unreachable Exports & Facades**: Narrow `pub` items to `pub(crate)` or private when unused outside their defining crate; delete dead re-exports, unused wrapper structs, and write-only UI fields whose values never change rendered pixels or wire frames.
2. **Duplicate Helpers**: Consolidate overlapping file/process/JSON helpers onto a single owner in the lowest legal hexagonal ring and record deleted paths under `Reused / Deleted:` in the PR description.
3. **Performative Complexity**: Replace unbenchmarked exotic structures or ceremonial trait wrappers with direct linear `Vec` / slice / `BTreeMap` operations, and delete trivial `O(1)` docstrings on field getters.

## 3. Verification & Ratchet Tightening Loop
Run the closed-world verification gate after every deletion batch:
```bash
cargo xtask arch --tighten-baseline
cargo xtask policy
cargo xtask lint-doc
cargo xtask tests
```
If any file shrank by `>= 25` lines or reduced its error-mask count, commit the tightened `xtask/RATCHET.toml` watermark in the same change so subsequent waves cannot refill reclaimed complexity budget.
