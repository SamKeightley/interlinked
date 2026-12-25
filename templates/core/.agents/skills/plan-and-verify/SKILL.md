---
name: plan-and-verify
description: >-
  Use this skill for Tier 2 (multi-file feature or refactor) and Tier 3
  (schema, auth, infra, or architectural) tasks to plan changes upfront,
  keep diffs focused, and verify outcomes systematically. Skip for Tier 1
  localized fixes.
---

# Plan and Verify

Execute non-trivial changes reliably without over-engineering simple edits.

## Steps

1. **Confirm tier, scope, and assumptions:**
   - Identify the user goal, acceptance criteria, and likely files affected.
   - Check relevant canonical example files from `AGENTS.md` and any sharded subdirectory `AGENTS.md`.
   - Surface ambiguous requirements or risky trade-offs *before* editing.
2. **Draft a compact plan:**
   - Outline 3–6 ordered steps, target files, and the exact verification commands (single-test + full suite).
   - For Tier 3 changes (schema, public API, auth, infra, new dependencies), wait for explicit user approval before editing.
3. **Implement incrementally:**
   - Make focused edits mirroring existing patterns; avoid drive-by refactors.
4. **Run verification loop:**
   - Iterate with the fast **Single Test** command first.
   - If two hypotheses fail on a stubborn error, stop guessing and switch to `systematic-debug`.
   - Run the full applicable check suite (tests, lint, typecheck, build) after final edits.
5. **Self-review & compound:**
   - Inspect `git diff` for stray debug logs, unintended edits, or missing edge cases.
   - If you hit a non-obvious trap or made a Tier 3 choice, consider running `compound-and-prune` or `record-decision`.
6. **Report with evidence:**
   - Summarize changes, exact commands run with pass/fail status, and any open risks.
