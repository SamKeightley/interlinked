---
description: Safe migration standards for adopting strict quality, architecture, and risk-stratified Git history alignment on existing legacy codebases using CI ratchets, churn x complexity hotspots, and Strangler Fig slices.
---

# Legacy Codebase & History Migration Standards

- **Never "stop the world" for a big-bang rewrite:** Modernize incrementally alongside normal delivery using **Quality Ratchets + Hotspot Triage + Strangler Fig** vertical slices.
- **Freeze the bleeding with diff-scoped enforcement & CI ratchets:** Baseline existing lint, complexity, clone (`jscpd`), dead-code, and vulnerability counts on Day 1. Enforce full modern standards strictly on **every new file and touched line**, and fail CI if *any* repo-wide metric worsens.
- **Target Churn × Complexity hotspots only:** Leave ugly, stable legacy files untouched unless needed. Use `git log` change frequency × complexity/bug rate to prioritize the top 5–10% **High-Churn + High-Complexity** files causing the bulk of defects.
- **Quarantine legacy patterns explicitly:** List superseded directories/patterns under **Legacy Quarantine** in `AGENTS.md` so agents never imitate them, and delete quarantine entries as each slice is retired.
- **Choose Git history alignment by repo risk (never guess—present options & pros/cons):**
  - *Solo / private / pre-public repo (no external forks or active collaborators):* Offer a **Controlled History Rewrite** (`git bundle` backup → `git filter-repo` to strip AI trailers / clean messages, or a clean launch squash → re-verify tests & re-sign → `--force-with-lease`) so commit history conforms from commit #1.
  - *Active team / public / pinned repo:* Draw a **Clean Forward Epoch**—tag `archive/pre-standards`, isolate any one-time mass formatting/codemod pass into one commit logged in **`.git-blame-ignore-revs`**, and enforce Conventional Commits + atomic PRs strictly forward via CI.
  - *Leaked secrets (any repo):* Rotate/revoke credentials first, backup bundle, then purge via `git filter-repo`.
