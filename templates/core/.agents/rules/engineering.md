---
description: Scope discipline, canonical-example mimicry, legacy quarantine, architectural fitness functions, error handling, and dependency hygiene.
---

# Engineering Standards

- **Mirror canonical examples, never quarantined legacy code:** Before creating a new module, endpoint, or test, read the closest Canonical Example in `AGENTS.md`—never imitate patterns sitting in **Legacy Quarantine** just because they are adjacent to your edit.
- **Deterministic tooling & fitness functions over prose:** Enforce formatting, typing, and module-dependency boundaries via linters, compiler flags, and architectural fitness functions rather than prose rules.
- **Map blast radius before editing shared interfaces:** When changing a public signature, shared type, or core utility in a large codebase, trace all consumers (via LSP/code-graph/workspace tools) and update producer and callers atomically.
- **Minimal, cohesive diffs:** Touch only files required for the task. Never bundle unrelated formatting, renames, or speculative refactors.
- **Fail loudly at boundaries:** Handle boundary errors explicitly with actionable context. Never swallow exceptions silently or mask failures with fabricated fallback values.
- **Dependency discipline:** Prefer the standard library and existing dependencies. Before adding a package, confirm with the user and justify why existing tools are insufficient.
- **Keep living context honest:** If your change invalidates a command, canonical example, quarantine rule, or boundary in `AGENTS.md` or `docs/architecture.md`, update it in the same change.
