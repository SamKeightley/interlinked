# {{PROJECT_NAME}}

> {{PROJECT_SUMMARY}}

- **Stack:** {{TECH_STACK}}
- **Canonical Agent Config:** This file (`AGENTS.md`) and `.agents/` are the single source of truth for all coding agents.

## Quick Commands

| Task | Command |
| :--- | :--- |
| Install | `{{CMD_INSTALL}}` |
| Dev | `{{CMD_DEV}}` |
| Test | `{{CMD_TEST}}` |
| Lint / Format | `{{CMD_LINT}}` |
| Typecheck | `{{CMD_TYPECHECK}}` |
| Build | `{{CMD_BUILD}}` |

## Repository Map

| Path | Responsibility |
| :--- | :--- |
{{REPO_MAP_ROWS}}

## Autonomy & Guardrails

| Category | Policy |
| :--- | :--- |
| **Do freely** | Read files, inspect git history, run local tests/linters/builds, make focused edits within task scope. |
| **Ask first** | Add or upgrade dependencies, change public APIs or database schemas, rename/delete shared modules, modify CI/CD or infra, or make broad cross-cutting refactors. |
| **Never do** | Commit secrets or `.env` files, run destructive git/data resets (`reset --hard`, `DROP`, force-push) without explicit approval, disable/skip failing checks to appear green. |

### Project-Specific Rules
{{PROJECT_GUARDRAILS}}

## Working Loop & Definition of Done

1. **Orient first:** Read relevant files and check existing patterns before editing.
2. **Plan non-trivial work:** For multi-file or ambiguous tasks, state assumptions and a brief plan before changing code.
3. **Keep diffs tight:** Solve the requested problem cleanly without unrelated formatting or drive-by refactors.
4. **Verify with evidence:** Run the applicable test, lint, typecheck, and build commands before claiming completion.
5. **Report clearly:** Summarize what changed, which commands ran (and their results), and any remaining risks or follow-ups.

## Context Routing (Load On Demand)

Read these only when relevant to the current task:

- **Rules (`.agents/rules/`):**
  - [`engineering.md`](./.agents/rules/engineering.md) — Scope discipline, code quality, and dependency hygiene.
  - [`verification.md`](./.agents/rules/verification.md) — Testing, reproduction, and completion standards.
  - [`security.md`](./.agents/rules/security.md) — Secrets handling, input boundaries, and safe operations.
- **Skills (`.agents/skills/`):**
  - [`orient-codebase`](./.agents/skills/orient-codebase/SKILL.md) — Fast cold-start orientation and updating project maps.
  - [`plan-and-verify`](./.agents/skills/plan-and-verify/SKILL.md) — Planning and verifying non-trivial or multi-file changes.
  - [`record-decision`](./.agents/skills/record-decision/SKILL.md) — Writing Architecture Decision Records (ADRs).
- **Project Docs (`docs/`):**
  - [`docs/architecture.md`](./docs/architecture.md) — System boundaries, data flow, and key invariants.
  - [`docs/decisions/`](./docs/decisions/0000-template.md) — Recorded architectural decisions.
