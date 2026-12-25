---
description: Core engineering standards for scope discipline, maintainability, error handling, and dependency hygiene.
---

# Engineering Standards

- **Match existing conventions:** Before introducing a new pattern, helper, or abstraction, inspect neighboring code and follow the repository's established style and idioms.
- **Minimal, cohesive diffs:** Touch only the files required for the task. Do not reformat unrelated files, rename untouched symbols, or bundle speculative refactors unless requested.
- **Prefer clarity over cleverness:** Write straightforward code with explicit naming and narrow interfaces. Avoid premature abstractions for one-off logic.
- **Fail loudly and explicitly:** Handle boundary errors cleanly with actionable context. Never swallow exceptions silently or mask failures with fabricated fallback values.
- **Dependency discipline:** Prefer the standard library and existing project dependencies. Before adding a new package, confirm with the user and explain why existing tools are insufficient.
- **Keep docs synchronized:** When you change a public contract, directory layout, or core command, update `AGENTS.md` or `docs/architecture.md` in the same change.
