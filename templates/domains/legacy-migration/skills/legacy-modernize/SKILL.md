---
name: legacy-modernize
description: Use when onboarding legacy repos to set ratchets, rank hotspots, pin characterization tests, and run Parallel Change slices. Skip greenfield repos.
---

# Legacy Codebase Modernization Playbook

Bring an existing repository up to current standards incrementally while preserving production contracts and choosing the safest Git history strategy.

## Skip
Skip when the repo is greenfield with no legacy behavior to pin, or the task is docs-only and does not touch legacy slices.

## Phase 1: Choose Git History Alignment (Wait for User Decision)
- **Option A — Controlled History Rewrite (Solo / Private / Pre-Public Only):** `git bundle` backup -> `git filter-repo` or clean launch squash -> re-run tests -> `--force-with-lease` only after explicit approval.
- **Option B — Clean Forward Epoch (Active Team / Public / Pinned):** Tag `archive/pre-standards`; isolate mass formatting or mechanical codemods in dedicated commits listed in `.git-blame-ignore-revs`; enforce Conventional Commits forward.
- **Option C — Leaked Secret:** Revoke/rotate first, backup bundle, purge with `git filter-repo`.

## Phase 2: Baseline, ROI Metrics & Quality Ratchet
1. Capture before-state baselines: lint warnings, cognitive complexity, `jscpd` clone %, dead code, CVEs, defect-churn rate, and hot-path latency.
2. Populate Canonical Examples and Legacy Quarantine in `AGENTS.md`; fail CI on delta regression; enforce full rules on new files.

## Phase 3: Map Churn x Complexity Hotspots
Rank the top 5–10 high-churn + high-complexity files (plus bug-reverted files and team pain points). Leave ugly low-churn stable files untouched.

## Phase 4: Characterize, Expand, Overlap, Migrate, Contract
For each hotspot (PR `<= 400` lines; for repo-wide mechanical/AST migrations across many modules, delegate to `codemod-migrate`):
1. **Characterization & Approval first:** Invoke `safe-refactor` to pin unmodified observed behavior at **pinch points** *before* editing production code. Lock those assertions.
2. **Expand (Branch by Abstraction):** Introduce a narrow seam, facade, or versioned adapter (`v1` delegating to `v2`) plus backward-compatibility tests. Use **Sprout** or **Wrap** when adding new behavior around untestable cores; use the **Mikado Method** if edits cascade.
3. **Overlap & Migrate:** Run old and new paths together (shadow, dual-write, or feature-flag canary) until characterization, compatibility tests, and overlap comparisons agree.
4. **Verify & Critique:** Run characterization + affected suite + hot-path before/after benchmark + fresh-context Refiner-Critique review + `sync-docs`.
5. **Contract & Ratchet Down:** Remove superseded legacy code only after zero callers remain; record before/after ROI metrics, tighten CI ratchets, and delete retired quarantine entries.

## Kill-List
- Editing a hotspot before characterization or approval tests pass on the unmodified code.
- Cutting over with no overlap comparison or backward-compatibility tests.
- Weakening characterization assertions to make the slice pass.
