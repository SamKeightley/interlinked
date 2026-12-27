---
name: legacy-modernize
description: Use when onboarding legacy repos to set ratchets, rank hotspots, and pin characterization tests first. Skip greenfield repos.
---

# Legacy Codebase Modernization Playbook

Bring an existing repository up to current standards while choosing the safest Git history strategy.

## Skip
Skip when the repo is greenfield with no legacy behavior to pin, or the task is docs-only and does not touch legacy slices.

## Phase 1: Choose Git History Alignment (Wait for User Decision)
- **Option A — Controlled History Rewrite (Solo / Private / Pre-Public Only):** `git bundle` backup → `git filter-repo` or clean launch squash → re-run tests → `--force-with-lease` only after explicit approval.
- **Option B — Clean Forward Epoch (Active Team / Public / Pinned):** Tag `archive/pre-standards`; isolate mass formatting in one commit listed in `.git-blame-ignore-revs`; enforce Conventional Commits forward.
- **Option C — Leaked Secret:** Revoke/rotate first, backup bundle, purge with `git filter-repo`.

## Phase 2: Baseline & Quality Ratchet
1. Capture lint, complexity, `jscpd` clone %, dead-code, and CVE baselines.
2. Populate Canonical Examples and Legacy Quarantine; fail CI on delta regression; enforce full rules on new files.

## Phase 3: Map Churn × Complexity Hotspots
Rank the top 5–10 high-churn + high-complexity files. Leave ugly low-churn stable files alone.

## Phase 4: Characterize, Overlap, Then Slice
For each hotspot (PR `<= 400` lines):
1. **Characterization first:** Invoke `safe-refactor` to pin unmodified observed behavior *before* editing production code. Lock those assertions.
2. Extract one vertical slice behind a narrow seam/ACL.
3. **Safe overlap:** Run old and new paths together (shadow or compare-at-seam) until characterization + overlap comparison agree.
4. Verify characterization + affected suite + fresh-context review + `sync-docs`.
5. After merge, lower CI ratchets and delete retired quarantine entries.

## Kill-List
- Editing a hotspot before characterization tests pass on the unmodified code.
- Cutting over with no overlap comparison.
- Weakening characterization assertions to make the slice pass.
