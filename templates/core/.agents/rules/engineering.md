---
description: Scope discipline, canonical-example mimicry, deterministic tooling over prose, error handling, and dependency hygiene.
---

# Engineering Standards

- **Mirror canonical examples:** Before creating a new module, endpoint, or test, read the closest reference file listed in `AGENTS.md` (or neighboring code) and follow its exact structure and idioms.
- **Deterministic tooling over prose:** If a formatting, typing, or architectural convention can be enforced by a linter, formatter, compiler flag, or test, prefer configuring tooling rather than adding prose rules.
- **Minimal, cohesive diffs:** Touch only files required for the task. Never bundle unrelated formatting, renames, or speculative refactors.
- **Fail loudly at boundaries:** Handle boundary errors explicitly with actionable context. Never swallow exceptions silently or mask failures with fabricated fallback values.
- **Dependency discipline:** Prefer the standard library and existing dependencies. Before adding a package, confirm with the user and justify why existing tools are insufficient.
- **Keep living context honest:** If your change invalidates a command, canonical example, or boundary in `AGENTS.md` or `docs/architecture.md`, update it in the same change.
