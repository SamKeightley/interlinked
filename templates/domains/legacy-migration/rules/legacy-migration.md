---
description: Safe migration standards for adopting strict quality, architecture, and Git hygiene on existing legacy codebases using CI ratchets, churn x complexity hotspots, Strangler Fig slices, and .git-blame-ignore-revs.
---

# Legacy Codebase & History Migration Standards

- **Never "stop the world" for a big-bang rewrite:** Modernize incrementally alongside normal delivery using **Quality Ratchets + Hotspot Triage + Strangler Fig** vertical slices.
- **Freeze the bleeding with diff-scoped enforcement & CI ratchets:** Baseline existing lint, complexity, clone (`jscpd`), dead-code, and vulnerability counts on Day 1. Enforce full modern standards strictly on **every new file and touched line**, and fail CI if *any* repo-wide metric worsens.
- **Target Churn × Complexity hotspots only:** Leave ugly, stable legacy files untouched unless needed. Use `git log` change frequency × complexity/bug rate to prioritize the top 5–10% **High-Churn + High-Complexity** files causing the bulk of defects.
- **Quarantine legacy patterns explicitly:** List superseded directories/patterns under **Legacy Quarantine** in `AGENTS.md` so agents never imitate them, and delete quarantine entries as each slice is retired.
- **Preserve shared Git history (draw an epoch line):** Never rewrite published/shared commit history (except to purge leaked secrets with immediate key rotation). Instead: tag the pre-standards baseline (e.g., `archive/pre-standards`), isolate any one-time mechanical formatting/codemod pass into a single commit logged in **`.git-blame-ignore-revs`**, and enforce Conventional Commits + atomic PRs strictly from that epoch forward.
