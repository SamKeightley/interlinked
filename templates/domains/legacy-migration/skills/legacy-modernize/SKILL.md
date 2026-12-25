---
name: legacy-modernize
description: >-
  Use this skill when onboarding an existing messy or large legacy repository
  onto modern engineering standards—building a Day-1 quality ratchet baseline,
  ranking Git churn x complexity hotspots, establishing a clean Git history
  epoch via .git-blame-ignore-revs, and executing Strangler Fig modernization slices.
---

# Legacy Codebase Modernization Playbook

Bring any existing repository up to best-in-class standards systematically without breaking production or destroying Git history.

## Phase 1: Establish the Epoch & Baseline Ratchet

1. **Tag the pre-standards baseline** (with user approval): e.g., `git tag archive/pre-standards`.
2. **Capture current baselines:** Measure current compiler/lint warnings, cognitive complexity outliers, `jscpd` clone %, dead-code counts, and dependency vulnerabilities.
3. **Quarantine & Guard:** Populate **Canonical Examples** and **Legacy Quarantine** in `AGENTS.md`, and configure CI to fail on any **delta regression** (one-way ratchet) plus enforce full rules on newly added files.
4. **Isolate mechanical sweeps:** If running a one-time repo-wide formatter/codemod, commit it by itself (zero behavioral edits) and append its full 40-char SHA to `.git-blame-ignore-revs`.

## Phase 2: Map Churn × Complexity Hotspots

1. Query recent Git churn (e.g., top 20 most-modified source files over the last 6–12 months via `git log --format=format: --name-only`).
2. Intersect high-churn files with high cognitive complexity, bug-fix frequency, or security sensitivity.
3. Rank the **top 5–10 hotspots** and ignore ugly low-churn code that works reliably.

## Phase 3: Execute Vertical Slices (One PR Per Slice)

For each prioritized hotspot (keeping each PR `<= 400` lines):
1. Invoke `safe-refactor` to pin unmodified legacy behavior with **characterization tests** and map all callers structurally.
2. Extract one vertical slice behind a narrow seam/Anti-Corruption Layer mirroring Canonical Examples.
3. Verify characterization tests + affected suite + fresh-context diff review + `sync-docs`.

## Phase 4: Ratchet Down & Retire Quarantine

1. After each modernized slice merges, lower the CI ratchet ceilings to lock in the gain permanently.
2. Delete superseded legacy files and remove them from `AGENTS.md` **Legacy Quarantine**.
