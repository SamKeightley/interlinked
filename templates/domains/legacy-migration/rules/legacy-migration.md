---
description: Safe legacy migration standards covering characterization-first overlap, Parallel Change, Feathers seams/Mikado trees, Day-1 CI ratchets, hotspots, and Git history alignment.
---

# Legacy Codebase & History Migration Standards

- **Skip:** Greenfield repos with no legacy behavior to pin, and docs-only edits that do not touch legacy slices. Characterization is mandatory before editing untested legacy production code.
- **Characterization & Approval tests first (Feathers):** Before changing untested or undocumented legacy behavior, pin *observed* current outputs at **pinch points** with characterization or Approval / Golden-Master tests. Lock those assertions; never weaken them to force a slice green.
- **Break dependencies without big-bang rewrites:** Use **Seams**, **Sprout Method/Class**, **Wrap Method/Class**, and **Branch by Abstraction** to isolate legacy cores. When a change cascades across modules, switch to the **Mikado Method** (record prerequisite failures, revert to green immediately, work leaves bottom-up).
- **Parallel Change (Expand -> Migrate -> Contract):** For shared interfaces, public APIs, or persisted formats, add the new contract alongside the old (old delegating to new with backward-compatibility tests and deprecation notes), migrate callers incrementally behind adapters or flags, and remove legacy paths only after zero callers remain.
- **Safe overlap & measurable ROI:** Run old and new paths together (shadow, dual-write, or compare-at-seam) until characterization plus overlap comparison agree. Define measurable before/after targets (cognitive complexity, clone %, defect churn, hot-path latency) before starting.
- **Diff-scoped enforcement & Churn x Complexity hotspots only:** Baseline lint, complexity, clones, dead code, and CVEs on Day 1. Enforce modern standards on every new file and touched line; fail CI if any repo-wide metric worsens. Leave stable low-churn ugly files alone — prioritize the top 5–10% high-churn + high-complexity hotspots.
- **Quarantine legacy patterns** in `AGENTS.md`; delete entries as slices retire. For repo-wide mechanical transforms, use AST codemods (`codemod-migrate`) rather than regex replace.
- **Git history alignment (present options; never guess):**
  - Solo/private/pre-public: Controlled History Rewrite after `git bundle` backup, re-verify, then `--force-with-lease` only with approval.
  - Active team/public/pinned: Clean Forward Epoch — tag `archive/pre-standards`, isolate mass formatting or mechanical codemods in dedicated commits listed in `.git-blame-ignore-revs`, enforce Conventional Commits forward.
  - Leaked secrets: rotate/revoke first, backup, then `git filter-repo`.

## Kill-List
- Editing untested legacy production code before characterization or approval tests pass.
- Cutting over a slice with no overlap comparison or backward-compatibility check.
- Refactoring stable low-churn files unrelated to active work, or running big-bang rewrites.
