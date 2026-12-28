---
name: functional-typed-assurance
description: Enforces total functions, exhaustive matches, and strict folds. Use when editing OCaml, Haskell, Gleam, F#, or Scala. Skip untyped scripts.
---

# Typed Functional Assurance

Verify a typed functional change stays total, exhaustive, and stack/heap predictable.

## Steps

1. Confirm compiler flags treat non-exhaustive matches and unused bindings as errors.
2. Replace partial library calls with explicit option/result handling.
3. Confirm unbounded recursion is tail-call checked and accumulators use strict folds.
4. Run the stack's full test and lint commands. Report `PASS` or `BLOCKED`.
