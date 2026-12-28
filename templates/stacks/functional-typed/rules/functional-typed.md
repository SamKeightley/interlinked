---
description: Typed functional standards covering total functions, exhaustive pattern matching, tail recursion, strict accumulator evaluation, and explicit error boundaries.
---

# Typed Functional Assurance Standards

- **Totality:** Turn non-exhaustive matches and unused bindings into compiler errors. Replace partial `head` / `fromJust` / unsafe casts with explicit option or result types.
- **Tail recursion:** Annotate unbounded recursive traversals with compiler-checked tail calls.
- **Strict accumulators:** Use strict left folds on accumulators so lazy thunks cannot grow without bound.
- **Error boundaries:** Keep algebraic effects and recoverable errors explicit at module boundaries.
