---
name: functional-typed-assurance
description: "Enforces total functions, exhaustive matches, tail calls, and strict folds. Use when editing OCaml, Haskell, Gleam, F#, or Scala. Skip untyped scripts."
---

# Typed Functional Assurance

Run a Quote-First totality, exhaustiveness, tail-recursion, and space-leak audit aligned with `.agents/rules/functional-typed.md`.

## Ground Rules

- **Quote-First Evidence:** Cite exact `file:line` sites for every pattern match, recursive loop, fold accumulator, and FFI/effect boundary in the diff.
- **Make Illegal States Unrepresentable:** Partial functions and runtime type-coercion escape hatches defeat static soundness.

## Steps

1. **Exhaustiveness & Warning-Error Gates:** Confirm compiler flags promote non-exhaustive pattern matches and unused bindings to hard errors (`-Wall -Werror`, Dune `warn-error`, `-Wconf:any:e`).
2. **Eliminate Partial & Unsafe Escapes:** Quote and replace partial calls (`head`, `tail`, `fromJust`, `List.hd`, `Option.get`) and unsafe coercions (`unsafePerformIO`, `unsafeCoerce`, `Obj.magic`) with total `Option`/`Result` types.
3. **Tail-Call & Strict-Accumulator Proofs:** Confirm unbounded recursion carries compiler-verified tail-call annotations (`[@tailcall]`, `@tailrec`) and accumulators use strict left folds (`foldl'`, bang patterns) so lazy thunks cannot leak heap space.
4. **Explicit Effect Boundaries & Gates:** Confirm recoverable errors stay typed at module boundaries and run full test/typecheck gates. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
