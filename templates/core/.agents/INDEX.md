# Agent Rules & Skills Index

> Load only the rules and skills relevant to your current task. Keep root `AGENTS.md` strictly under 100 lines by registering all stack packs, domain packs, and new skills here instead of inline in `AGENTS.md`. Enforce zero-token mechanical checks in [`.agents/fitness.json`](./fitness.json), per-repo autonomy & command-family allowlists in [`.agents/autonomy.json`](./autonomy.json), deterministic lifecycle hooks in [`.agents/hooks.json`](./hooks.json), and ruled-out experiments in [`docs/decisions/TOMBSTONES.md`](../docs/decisions/TOMBSTONES.md).

## Core Rules (`.agents/rules/`)

- [`engineering.md`](./rules/engineering.md) — Deep modules, Functional Core / Imperative Shell, Rule of Three vs. knowledge-DRY, build-vs-buy minimalism, & fitness functions.
- [`agent-legibility.md`](./rules/agent-legibility.md) — The 7 Laws of Dual-Sympathy (Human + Agent) Code: LoB, literal grep-ability, inverted-pyramid files, & token efficiency.
- [`verification.md`](./rules/verification.md) — Evidence-based completion, `Single → Affected → Full` test progression, immutable characterization tests, and 2-hypothesis stop rule.
- [`security.md`](./rules/security.md) — OWASP ASVS 5.0 / NIST SSDF / CWE Top 25 defaults: boundary parsing, deny-by-default auth, resource bounds, and secrets hygiene.
- [`git-workflow.md`](./rules/git-workflow.md) — Protected `main`, worktrees, parallel ownership, atomic commits, zero AI co-author trailers, `.git-blame-ignore-revs`, & Draft PRs.
- [`documentation.md`](./rules/documentation.md) — Diátaxis separation, Google Style Guide voice, cognitive ergonomics, and same-PR code-to-docs parity.

## Core On-Demand Skills (`.agents/skills/`)

| Skill | When to Use |
| :--- | :--- |
| [`orient-codebase`](./skills/orient-codebase/SKILL.md) | Cold-start orientation (LSP/dep-graph first), `.agents/handoff.md`, & Tombstone ledger scan. |
| [`spec-feature`](./skills/spec-feature/SKILL.md) | Lean 1-page Given/When/Then spec & Walking-Skeleton vertical slice before ambiguous/Tier 3 builds. |
| [`threat-model`](./skills/threat-model/SKILL.md) | Shift-left STRIDE/LINDDUN & attack-tree modeling across trust boundaries, authz, keys, & Lethal Trifecta. |
| [`agent-orchestration`](./skills/agent-orchestration/SKILL.md) | Opt-in fan-out for disjoint shards: leases, workers, and fan-in. |
| [`review-change`](./skills/review-change/SKILL.md) | Diff or PR review for spec fit, risk, tests, and docs; no drive-by rewrites. |
| [`plan-and-verify`](./skills/plan-and-verify/SKILL.md) | Tier 2/3 spine: blast radius, plan, implement, verify, and evidence. |
| [`safe-refactor`](./skills/safe-refactor/SKILL.md) | Legacy/brownfield refactors: characterization tests, impact map, Strangler Fig slices. |
| [`systematic-debug`](./skills/systematic-debug/SKILL.md) | 4-phase root-cause debugging for unclear bugs or failures surviving 2 hypotheses. |
| [`convergent-audit`](./skills/convergent-audit/SKILL.md) | Bounded security & fault audit with deterministic gate, retraction pass, & sign-off. |
| [`performance-audit`](./skills/performance-audit/SKILL.md) | Measure-first bottleneck, algorithmic, & data-oriented optimization. |
| [`git-pr-workflow`](./skills/git-pr-workflow/SKILL.md) | Splitting diffs into atomic commits, PR slicing/stacking, & opening Draft PRs. |
| [`sync-docs`](./skills/sync-docs/SKILL.md) | Same-PR code-to-docs parity, Diátaxis authoring, & doctest/link verification. |
| [`compound-and-prune`](./skills/compound-and-prune/SKILL.md) | Capturing landmines, graduating rules to linters/fitness functions, & pruning bloat. |
| [`garbage-collect`](./skills/garbage-collect/SKILL.md) | Periodic entropy sweeps & doc-gardening via `interlinked.py doctor`, retiring expired landmines, & small cleanup PRs. |
| [`audit-context`](./skills/audit-context/SKILL.md) | Verifying commands, links, canonical examples, `INDEX.md`, & `<100`-line root budget. |
| [`session-handoff`](./skills/session-handoff/SKILL.md) | Writing a compact gitignored `.agents/handoff.md` before context rot or tool switches. |
| [`record-decision`](./skills/record-decision/SKILL.md) | Recording concise Architecture Decision Records (ADRs) in `docs/decisions/`. |

## Installed Stack & Domain Packs

<!-- Appended during bootstrap or incremental pack installation. -->
