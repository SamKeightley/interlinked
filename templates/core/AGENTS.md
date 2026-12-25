# {{PROJECT_NAME}}

> {{PROJECT_SUMMARY}}

- **Stack:** {{TECH_STACK}}
- **Single Source of Truth:** This file and `.agents/` govern all coding agents. Check `.agents/handoff.md` (if present) and any local `AGENTS.md` in subdirectories you touch.

## Commands

| Task | Command |
| :--- | :--- |
| Install | `{{CMD_INSTALL}}` |
| Dev | `{{CMD_DEV}}` |
| Single Test | `{{CMD_TEST_SINGLE}}` |
| Affected / Package Test | `{{CMD_TEST_AFFECTED}}` |
| Full Test | `{{CMD_TEST}}` |
| Lint / Format | `{{CMD_LINT}}` |
| Typecheck | `{{CMD_TYPECHECK}}` |
| Build | `{{CMD_BUILD}}` |

## Boundaries

| Policy | Scope |
| :--- | :--- |
| **Do freely** | Read code, trace callers/graphs, run local tests/linters/builds, make focused edits within scope. |
| **Ask first** | Add/upgrade dependencies, alter public APIs or DB schemas, rename/delete shared modules, change CI/infra, or do broad refactors. |
| **Never do** | Commit secrets/env files, run destructive resets (`reset --hard`, `DROP`, force-push) unapproved, weaken/skip checks or characterization tests, imitate quarantined legacy code, or guess past 2 failed bug hypotheses. |

## Task-Tier Routing

| Tier | Scope | Required Rigor |
| :--- | :--- | :--- |
| **Tier 1** | Localized fix / 1–2 files | Edit directly, run single test + lint, report concisely. No ceremony. |
| **Tier 2** | Multi-file feature or refactor | Brief plan + blast-radius check (`plan-and-verify` / `safe-refactor`), affected suite, fresh-context diff review. |
| **Tier 3** | Schema, auth, infra, architecture | Explicit approval upfront, full suite, fresh-context verifier, log ADR (`record-decision`). |

## Canonical Examples vs. Legacy Quarantine

| Pattern | Canonical Reference (Mirror This) |
| :--- | :--- |
{{CANONICAL_EXAMPLE_ROWS}}

- **Legacy Quarantine (Do Not Imitate):** {{LEGACY_QUARANTINE}}

## Known Landmines & Non-Obvious Rules

{{KNOWN_LANDMINES}}

## Context Routing (Load On Demand)

- **Rules (`.agents/rules/`):** [`engineering.md`](./.agents/rules/engineering.md) (scope, fitness functions) · [`verification.md`](./.agents/rules/verification.md) (evidence, 2-hypothesis stop) · [`security.md`](./.agents/rules/security.md) (ASVS/CWE defaults)
- **Skills (`.agents/skills/`):**
  - [`orient-codebase`](./.agents/skills/orient-codebase/SKILL.md) — Structural-first orientation (LSP/dep-graph) & handoff pickup.
  - [`plan-and-verify`](./.agents/skills/plan-and-verify/SKILL.md) — Planning, blast-radius check, & fresh-context review (Tier 2/3).
  - [`safe-refactor`](./.agents/skills/safe-refactor/SKILL.md) — Characterization tests, impact mapping, & Strangler Fig extraction.
  - [`systematic-debug`](./.agents/skills/systematic-debug/SKILL.md) — 4-phase root-cause debugging.
  - [`convergent-audit`](./.agents/skills/convergent-audit/SKILL.md) — Bounded security & fault audit with retraction pass & sign-off.
  - [`performance-audit`](./.agents/skills/performance-audit/SKILL.md) — Measure-first bottleneck & complexity optimization.
  - [`compound-and-prune`](./.agents/skills/compound-and-prune/SKILL.md) — Capture landmines, graduate to linters/fitness functions, prune bloat.
  - [`audit-context`](./.agents/skills/audit-context/SKILL.md) — Verify commands, links, examples, and <=100-line budget.
  - [`session-handoff`](./.agents/skills/session-handoff/SKILL.md) — Write crisp `.agents/handoff.md` before switching sessions/tools.
  - [`record-decision`](./.agents/skills/record-decision/SKILL.md) — Log ADRs under `docs/decisions/`.
- **Docs:** [`docs/architecture.md`](./docs/architecture.md) · [`docs/assurance-ledger.md`](./docs/assurance-ledger.md) · [`docs/decisions/`](./docs/decisions/0000-template.md)
