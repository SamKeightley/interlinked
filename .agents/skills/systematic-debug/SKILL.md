---
name: systematic-debug
description: Use on unclear bugs or failures surviving 2 hypotheses to bisect causes and lock a test. Skip when the first targeted fix works.
---

# Systematic Debug

Isolate root causes methodically without thrashing or introducing speculative patches.

- **Diagnosis vs. Repair Authority:** When asked solely to diagnose, investigate, or triage a failure, stop at verified root-cause evidence and reproduction steps without mutating repository files, configuration, or runtime state.

## Phase 1: Reproduce Reliably

1. Capture the exact failure signal (error message, exit code, stack trace, or failing assertion).
2. Create or run the smallest possible reproducer—ideally using the **Single Test** command from `AGENTS.md`.
3. Do not edit production code until you can reliably observe the failure.

## Phase 2: Bayesian Maximum-Entropy-Split Isolation

1. Read the failing code path and surrounding boundary inputs/state—do not assume what a helper returns without inspecting it.
2. **Bisect, never linearly guess:** Every diagnostic probe must split the remaining causal search space roughly in half (maximizing Shannon information gain):
   - *Temporal split:* Run `git bisect` to pinpoint the exact introducing commit.
   - *Seam binary search:* Probe the midpoint boundary (API edge, parser output, state transition) to rule out half the call path per check.
   - *Input shrinking (Zeller's `ddmin`):* Delta-debug or binary-shrink failing inputs/configs to the minimal reproducer.
   - *Optimizer, UB & cross-ISA split:* When behavior diverges across `-O0` vs. `-O2`/`-O3`, Clang vs. GCC, or `x86_64` (TSO) vs. `aarch64` (weakly ordered), run `-O0` `ASan+UBSan` (`-fno-sanitize-recover=all`) and `-O1` `TySan` / `TSan` *first* to rule out source Undefined Behavior or missing memory barriers before bisecting compiler passes (`-mllvm -opt-bisect-limit` / UB-gated `cvise`).
3. Check `AGENTS.md` **Known Landmines** and `docs/decisions/TOMBSTONES.md` (if present) to avoid re-exploring already ruled-out branches.
4. **Tagged `[DBG-<id>]` probes & missing-observability escalation:** Tag all temporary diagnostic prints or assertions with `[DBG-<id>]` for deterministic pre-commit removal; when isolation stalls because production code swallows errors, lacks trace/correlation context, or hardcodes wall-clock/RNG calls, escalate or introduce a clean permanent observability/determinism seam rather than guessing blindly.

## Phase 3: Falsifiable Hypotheses (2-Cycle Stop Rule)

1. State one clear, falsifiable hypothesis that maximizes information gain across remaining suspects: *"If X is the root cause, then probing/changing Y will produce Z (eliminating half the search space)."*
   - **Confusable-Sibling (`|R`) Elimination:** When multiple sibling hypotheses $r \in |R|$ remain observationally confusable with $p$ at the current seam, either run a discriminating probe separating $p$ from every $r \in |R|$ at the active stakes tier or report the coarsened disjunction $(p \lor r)$ honestly.
2. Test that single hypothesis cleanly (never bundle three speculative fixes at once).
3. **Stop Condition:** If **two consecutive hypotheses fail**, or the same gate fails three times in a row, stop speculative edits. Summarize:
   - What is verified true,
   - Which hypotheses were ruled out and why,
   - The most likely remaining suspects or missing diagnostic info—and ask the user before continuing.

## Phase 4: Minimal Fix & Regression Lock

1. Fix the underlying root cause (not just the symptom) with the smallest clean diff.
2. **Add or keep a focused regression test** that fails without the fix and passes with it, and run it **immediately** after applying the edit.
3. **Verify zero userspace/consumer regressions:** Run affected downstream caller, CLI/API/wire, or ABI compatibility suites plus the full verification suite from `AGENTS.md` so the fix never breaks userspace.
4. **Flake-Amplification Stress Gate & `[DBG-<id>]` Cleanup:** Before declaring any concurrency race, ordering hazard, timeout, or intermittent flake fixed, pass a `10-50x` repeat or concurrency-stress run (and race detector where supported)—a single green run is never proof—and confirm `git diff` contains zero leftover `[DBG-<id>]` instrumentation before committing.
5. **Post-Fix Variant Analysis Sweep:** Generalize the confirmed bug signature one constraint at a time (same unguarded input shape, missing rollback/lock, boundary condition, or helper misuse) across sibling modules via literal/AST search (`ripgrep` / LSP references) so latent sibling bugs are eliminated in the same pass or tracked explicitly.
6. If the bug stemmed from a non-obvious environment, API, or architecture trap, invoke `compound-and-prune` to prevent future sessions from hitting it again.
