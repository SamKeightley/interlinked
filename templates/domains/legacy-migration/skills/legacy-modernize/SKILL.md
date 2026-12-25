---
name: legacy-modernize
description: >-
  Use this skill when onboarding an existing messy or large legacy repository
  onto modern engineering standards—choosing the right Git history strategy
  (controlled rewrite vs. forward epoch), building a Day-1 CI ratchet baseline,
  ranking churn x complexity hotspots, and executing Strangler Fig slices.
---

# Legacy Codebase Modernization Playbook

Bring any existing repository up to best-in-class standards systematically while choosing the safest Git history strategy for the repository's real-world context.

## Phase 1: Choose Git History Alignment (Wait for User Decision)

Assess collaborator/fork/pin exposure and present the applicable option with pros & cons:
- **Option A — Controlled History Rewrite (Solo / Private / Pre-Public Repo Only):**
  1. Create a full recovery backup first: `git bundle create ../<repo>-backup.bundle --all` and a backup branch.
  2. Use `git filter-repo` (e.g., `--message-callback` to strip AI `Co-Authored-By:` trailers and normalize messages) or `git rebase -i --root` / clean launch squash to conform history from commit #1.
  3. Re-run the full build/test suite on rewritten `HEAD` and re-sign commits if signing is enabled.
  4. Push with `--force-with-lease` only after explicit approval, then recreate clean tags.
- **Option B — Clean Forward Epoch (Active Team / Public / Pinned Repo):**
  1. Tag the pre-standards baseline (e.g., `git tag archive/pre-standards`).
  2. Isolate any one-time mass formatting/codemod sweep into a single commit (zero behavioral edits) and append its full 40-char SHA to `.git-blame-ignore-revs`.
  3. Enforce Conventional Commits and atomic PRs strictly from that epoch forward via CI.
- **Option C — Leaked Secret Emergency (Any Repo):** Revoke/rotate the secret immediately first, create a backup bundle, purge with `git filter-repo`, and push via `--force-with-lease`.

## Phase 2: Baseline & Quality Ratchet

1. Capture current baselines: compiler/lint warnings, cognitive complexity outliers, `jscpd` clone %, dead-code counts, and dependency vulnerabilities.
2. Populate **Canonical Examples** and **Legacy Quarantine** in `AGENTS.md`, and configure CI to fail on any **delta regression** (one-way ratchet) plus enforce full rules on newly added files.

## Phase 3: Map Churn × Complexity Hotspots

1. Query recent Git churn (top 20 most-modified source files over the last 6–12 months via `git log --format=format: --name-only`).
2. Intersect high-churn files with high cognitive complexity, bug-fix frequency, or security sensitivity; rank the **top 5–10 hotspots** and leave ugly low-churn stable files alone.

## Phase 4: Execute Vertical Slices & Ratchet Down

For each prioritized hotspot (keeping each PR `<= 400` lines):
1. Invoke `safe-refactor` to pin unmodified legacy behavior with **characterization tests** and map all callers structurally.
2. Extract one vertical slice behind a narrow seam/Anti-Corruption Layer mirroring Canonical Examples.
3. Verify characterization tests + affected suite + fresh-context diff review + `sync-docs`.
4. After merge, lower CI ratchet thresholds and delete retired entries from `AGENTS.md` **Legacy Quarantine**.
