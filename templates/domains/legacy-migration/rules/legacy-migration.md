---
description: Safe legacy migration standards covering characterization-first overlap, Day-1 CI ratchets, churn x complexity hotspots, Strangler Fig slices, and risk-stratified Git history alignment.
---

# Legacy Codebase & History Migration Standards

- **Skip:** Greenfield repos with no legacy behavior to pin, and docs-only edits that do not touch legacy slices. Characterization is mandatory before editing untested legacy production code.
- **Characterization first (Feathers):** Before changing untested or undocumented legacy behavior, pin *observed* current outputs with characterization tests. Lock those assertions. Never weaken them to force a slice green.
- **Safe overlap:** Run old and new paths together (shadow, dual-write, or compare-at-seam) until characterization plus overlap comparison agree. Cut over only after the overlap window is clean. Never "stop the world" for a big-bang rewrite.
- **Never halt delivery:** Modernize via **Quality Ratchets + Hotspot Triage + Strangler Fig** slices alongside normal work.
- **Diff-scoped enforcement:** Baseline lint, complexity, clones, dead code, and CVEs on Day 1. Enforce modern standards on every new file and touched line; fail CI if any repo-wide metric worsens.
- **Churn × Complexity hotspots only:** Leave ugly stable files alone. Prioritize the top 5–10% high-churn + high-complexity files.
- **Quarantine legacy patterns** in `AGENTS.md`; delete entries as slices retire.
- **Git history alignment (present options; never guess):**
  - Solo/private/pre-public: Controlled History Rewrite after `git bundle` backup, re-verify, then `--force-with-lease` only with approval.
  - Active team/public/pinned: Clean Forward Epoch — tag `archive/pre-standards`, isolate mass formatting in one `.git-blame-ignore-revs` commit, enforce Conventional Commits forward.
  - Leaked secrets: rotate/revoke first, backup, then `git filter-repo`.

## Kill-List
- Editing untested legacy production code before characterization tests exist and pass.
- Cutting over a slice with no overlap comparison against the old path.
- Big-bang rewrites or metric regressions on untouched files.
