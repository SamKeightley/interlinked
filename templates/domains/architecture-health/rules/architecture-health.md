---
description: Structural code health standards enforcing Ousterhout deep modules, Functional Core / Imperative Shell, Day-1 Quality Ratchets, cognitive complexity caps, clone detection, and dead-code elimination.
---

# Architecture Health & Day-1 Quality Ratchet

- **Deep modules & downward complexity (Ousterhout):** Every module should offer a small, intuitive interface hiding real internal complexity. Reject "classitis" (chains of shallow pass-through wrappers) and parameter-bloated catch-all helpers.
- **Functional Core, Imperative Shell:** Keep core domain rules pure, deterministic, and I/O-free; isolate frameworks, databases, network clients, and UI behind thin adapter boundaries.
- **Make illegal states unrepresentable:** Use sum types/enums, newtypes, and boundary parsers so invariants are checked at compile time or ingestion—never duplicated across 10 call sites.
- **Day-1 Quality Ratchet (One-Way Gate):** Configure automated baselines on Commit #1 (or baseline current brownfield debt) so no PR may ever regress:
  - **Cognitive Complexity:** Keep functions `<= 10–15` (Clippy, ESLint/SonarJS, Ruff `C901`, `gocognit`, `clang-tidy`).
  - **Duplication / Clone Ceiling:** Track real copy-paste duplication mechanically with `jscpd` while respecting **Knowledge-DRY** (1 source of truth for rules) and **Rule of Three** (avoid premature flag-heavy abstractions).
  - **Zero Dead Code:** Eliminate unused files, exports, branches, and dependencies (`knip`, `cargo-udeps`/`dead_code`, `vulture`, `deadcode`).
  - **Architectural Fitness Functions:** Enforce module/layer import directions mechanically in CI.
