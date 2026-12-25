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
| Full Test | `{{CMD_TEST}}` |
| Lint / Format | `{{CMD_LINT}}` |
| Typecheck | `{{CMD_TYPECHECK}}` |
| Build | `{{CMD_BUILD}}` |

## Boundaries

| Policy | Scope |
| :--- | :--- |
| **Do freely** | Read code, inspect git history, run local tests/linters/builds, make focused edits within scope. |
| **Ask first** | Add/upgrade dependencies, alter public APIs or DB schemas, rename/delete shared modules, change CI/infra, or do broad refactors. |
| **Never do** | Commit secrets/env files, run destructive resets (`reset --hard`, `DROP`, force-push) unapproved, weaken/skip checks to pass, or guess past 2 failed bug hypotheses. |

## Task-Tier Routing

| Tier | Scope | Required Rigor |
| :--- | :--- | :--- |
| **Tier 1** | Localized fix / 1–2 files | Edit directly, run single test + lint, report concisely. No ceremony. |
| **Tier 2** | Multi-file feature or refactor | Brief plan + assumptions upfront (`plan-and-verify`), run full relevant suite. |
| **Tier 3** | Schema, auth, infra, architecture | Explicit user approval before editing, full suite, log ADR (`record-decision`). |

## Canonical Examples (Mirror Code, Not Prose)

| Pattern | Reference File |
| :--- | :--- |
{{CANONICAL_EXAMPLE_ROWS}}

## Known Landmines & Non-Obvious Rules

{{KNOWN_LANDMINES}}

## Context Routing (Load On Demand)

- **Rules (`.agents/rules/`):** [`engineering.md`](./.agents/rules/engineering.md) (scope, tooling > prose) · [`verification.md`](./.agents/rules/verification.md) (evidence, 2-hypothesis stop) · [`security.md`](./.agents/rules/security.md) (ASVS/CWE defaults)
- **Skills (`.agents/skills/`):**
  - [`orient-codebase`](./.agents/skills/orient-codebase/SKILL.md) — Fast cold-start orientation & handoff pickup.
  - [`plan-and-verify`](./.agents/skills/plan-and-verify/SKILL.md) — Planning & verification for Tier 2/3 work.
  - [`systematic-debug`](./.agents/skills/systematic-debug/SKILL.md) — 4-phase root-cause debugging.
  - [`convergent-audit`](./.agents/skills/convergent-audit/SKILL.md) — Bounded security & fault audit with retraction pass & sign-off.
  - [`performance-audit`](./.agents/skills/performance-audit/SKILL.md) — Measure-first bottleneck & complexity optimization.
  - [`compound-and-prune`](./.agents/skills/compound-and-prune/SKILL.md) — Capture landmines, graduate rules to tooling, prune bloat.
  - [`audit-context`](./.agents/skills/audit-context/SKILL.md) — Verify commands, links, examples, and <=100-line budget.
  - [`session-handoff`](./.agents/skills/session-handoff/SKILL.md) — Write crisp `.agents/handoff.md` before switching sessions/tools.
  - [`record-decision`](./.agents/skills/record-decision/SKILL.md) — Log ADRs under `docs/decisions/`.
- **Docs:** [`docs/architecture.md`](./docs/architecture.md) · [`docs/assurance-ledger.md`](./docs/assurance-ledger.md) · [`docs/decisions/`](./docs/decisions/0000-template.md)
