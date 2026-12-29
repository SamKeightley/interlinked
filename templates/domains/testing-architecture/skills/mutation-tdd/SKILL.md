---
name: mutation-tdd
description: Hardens logic and tests via public-seam Red-Green TDD, characterization, fuzzing, and mutation checks. Use on executable edits. Skip docs-only diffs.
---

# Spec-First TDD & Mutation Hardening

Prove that tests catch real bugs rather than merely executing lines.

## Skip
Skip when the diff is docs-only, generated, or has no executable logic. Do **not** skip characterization when editing untested legacy behavior.

## Workflow A: Building or Changing Logic

0. **Lock the Public Test Seam & Test Tier:** Target the exported public module/package contract—never widen visibility or test private helpers directly. Keep inner-loop tests fast and in-process; isolate CLI/IPC/process contracts in bounded subprocess tests (explicit timeout + temp dir), and back unowned Tier 4 external services with recorded, schema-validated wire fixtures behind a narrow port.
1. **Characterize first when behavior is untested:** Pin observed current outputs with characterization tests before editing production code. Never weaken those assertions later.
2. **Write executable acceptance criteria:** Concrete input → expected output and error cases from requirements, not from implementation.
3. **Observe Red (Beck):** Cover 4 quadrants (happy, boundary/empty, error, idempotency/concurrency). Run the **Single Test** command and verify failure for the expected reason.
4. **Implement Minimal Green**, then refactor without changing test intent.
5. **Match oracle to risk:**
   - Low risk: example tests are enough.
   - Medium risk (parsers, codecs, state machines, money/authz): add property checks for round-trip, idempotence, and invariants; shrink failures into regression cases.
   - High risk / no closed-form oracle: differential tests vs. a simple reference, or metamorphic relations (permutation, scaling/shift, monotonic filters) with explicit tolerances.
   - Deep binary envelopes/crypto/parsers: gate checksum/magic-header bypasses behind `#[cfg(fuzzing)]` / `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` so coverage-guided fuzzers reach inner state machines, paired with normal-build replay of minimized crashers and Wycheproof/malformed edge vectors through the un-bypassed path.
   - Browser/UI E2E: enforce reconnaissance-then-action (`networkidle`/readiness gate before DOM queries), assert non-occlusion and viewport bounds via `getBoundingClientRect()` + `elementFromPoint` against fixed headers/sticky shells, and normalize HiDPI coordinates by `devicePixelRatio` into CSS pixels.

## Workflow B: Proving Existing Tests Have Teeth

1. **Run mutation testing on the target slice:**
   - Rust: `cargo mutants --in-diff <diff>` or `--file <path>`
   - TypeScript/JS: `npx stryker run --incremental`
   - Python: `mutmut run --paths-to-mutate <path>`
   - Go: `gremlins unleash` · C/C++: `mull-runner`
   - **Fallback:** Isolated `git worktree`/scratch copy with a **fresh** target dir; apply 10–20 compile-safe semantic mutants on critical guards; record killed vs. surviving; delete the copy afterward.
2. **Triage survivors:** Equivalent mutants → document and skip. Real survivors → test blind spot.
3. **Kill survivors in tests only** (or delete dead production code the survivor exposed).
4. **Report:** total / killed / equivalent / surviving. Target: `0` unexplained survivors on core domain logic.

## Kill-List
- Changing production code before characterization or a failing spec test exists.
- Testing private helpers directly instead of locking the public module seam, or hand-rolling drifted mocks for Tier 4 external wire protocols.
- Property suites on trivial glue, or example-only tests on parsers/money/authz.
- Weakening characterization assertions to make a refactor pass.
- Leaving ungated fuzzing checksum bypasses active in normal/release builds, or running UI E2E clicks without readiness, fixed-shell occlusion, and `devicePixelRatio` checks.
