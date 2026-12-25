---
description: Core software design standards covering Ousterhout deep modules, Functional Core / Imperative Shell, Rule of Three vs. knowledge-DRY, cognitive complexity, legacy quarantine, and fitness functions.
---

# Engineering Standards

- **Prefer deep modules over shallow wrappers (Ousterhout):** Hide substantial complexity behind simple, narrow interfaces and pull edge-case handling *downward* inside modules. Avoid splitting cohesive logic into fragmented 3-line pass-through wrappers.
- **Functional Core, Imperative Shell:** Keep pure business rules, calculations, and state transitions side-effect-free and deterministic (trivially testable without mocks); isolate I/O, DB, HTTP, and UI in thin outer adapters.
- **Knowledge-DRY vs. Rule of Three (AHA):** Enforce **strict single-source-of-truth DRY** for business rules, schemas, constants, and security checks. For coincidental code similarity, wait for **3 concrete instances** before abstracting—never merge unrelated paths into a flag-heavy generic helper.
- **Make illegal states unrepresentable & cap complexity:** Encode invariants in types/enums where supported, separate commands from queries (CQS), and keep function **Cognitive Complexity <= 10–15**.
- **Mirror canonical examples, never quarantined legacy code:** Follow the closest Canonical Example in `AGENTS.md`—never imitate patterns in **Legacy Quarantine** just because they sit next to your edit.
- **Deterministic tooling & fitness functions over prose:** Enforce style, typing, duplication (`jscpd`), dead code, and module-dependency boundaries via automated tools and fitness functions rather than English prose.
- **Map blast radius & keep diffs tight:** Trace all callers structurally before altering shared signatures, fail loudly at boundaries, justify new dependencies upfront, and update living docs in the same change.
