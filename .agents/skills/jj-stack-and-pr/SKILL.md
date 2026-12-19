---
name: jj-stack-and-pr
description: Manage colocated Jujutsu (jj) commits, 3-phase Contract-Locked Map-Reduce-Reap swarm workspaces targeting swarm/<epic>, stacked pull requests into develop, and release-candidate promotion into main.
---

# Jujutsu Stack, Contract-Locked Swarm, and PR Workflow

## 1. Non-Interactive `jj` Discipline
- Always pass `--no-pager` (`jj --no-pager status`, `jj --no-pager log -r 'all()' --limit 10`) so non-interactive terminals never block on a pager.
- Keep `origin` on SSH (`git@github.com:<owner>/<repo>.git`) when pushing `.github/workflows/*.yml`.
- Preserve `Cargo.lock` byte-for-byte unless an explicit dependency change is approved (`--locked --offline` runs on every CI job).

## 2. 3-Phase Contract-Locked Map-Reduce-Reap (Parallel Agents)
Parallel workers must never build isolated UI facades, shadow state containers, or standalone CLI subcommands to avoid merge conflicts. Use `swarm/<epic>` integration branches:

1. **Phase 1 — Architect Contract Lock (`1` writer)**:
   - Land the pure `hexcore-ports` contract diff (`<= 200` lines/file, zero runtime loops) and a failing end-to-end integration test (`<= 150` LOC) exercising `SubmissionPort -> InteractiveSurfaceDriver -> PersistentSession -> WalLedgerStore -> EventStreamPort` on `swarm/<epic>` first.
2. **Phase 2 — Disjoint Map-Reduce (`<= 3` parallel workers)**:
   - Create one isolated `jj` workspace per worker (never `git worktree` on colocated `jj`):
     ```bash
     jj --no-pager workspace add <scratch-dir>/hexcore-ws-<slice> -r swarm/<epic>@origin
     ```
   - Assign strictly disjoint crate/file write-sets (`<= 400` net production LOC per worker). Workers may not edit `tests/` locked in Phase 1, add `CliMode` variants, or add `#[allow(...)]` / `.unwrap_or(0)` masks.
   - Push each slice to `swarm/<epic>` and immediately clean up with `jj --no-pager workspace forget hexcore-ws-<slice>`.
3. **Phase 3 — Oracle-Locked Adversarial Reaper (`1` reaper)**:
   - Execute `.agents/skills/swarm-reaper/SKILL.md` on `swarm/<epic>` (`tests/**` and `xtask/**` read-only) to delete dead exports, duplicate helpers, and transitional shims, tightening `xtask/RATCHET.toml` via `cargo xtask arch --tighten-baseline` whenever files shrink by `>= 25` lines.

## 3. Feature & Stacked PRs Into `develop`
1. Every PR body's `## Time and Space Complexity` section must declare worst-case bounds plus `Live Call Path:` and `Reused / Deleted:`.
2. Push and enable auto-squash on `develop` PRs (`<= 400` net production LOC unless `[EPIC-APPROVED]`):
   ```bash
   jj --no-pager bookmark set feat/issue-<N> -r @-
   jj --no-pager git push --bookmark feat/issue-<N>
   gh pr create --base develop --head feat/issue-<N> --title "..." --body "..."
   gh pr merge --auto --squash --delete-branch
   ```

## 4. Release Formalization (`develop` -> `release/vX.Y-rc.N` -> `main`)
- Squash-merge `feat/*` and `swarm/*` into `develop`, and **rebase-merge** `release/vX.Y-rc.N -> main` after `@kmosoti` CODEOWNER approval so `main` stays linear without force-pushes.
