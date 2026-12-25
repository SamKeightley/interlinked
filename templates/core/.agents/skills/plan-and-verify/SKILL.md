---
name: plan-and-verify
description: >-
  Use this skill for non-trivial features, multi-file refactors, or bug fixes
  with unclear root causes to plan changes upfront, keep diffs focused, and
  verify outcomes systematically.
---

# Plan and Verify

Execute complex changes reliably with low rework.

## Steps

1. **Confirm scope and assumptions:**
   - Identify the exact user goal, acceptance criteria, and files likely affected.
   - Surface any ambiguous requirements or risky trade-offs *before* editing.
2. **Draft a compact plan:**
   - Outline the ordered steps (typically 3–6 bullets), files to create/modify, and the exact verification commands that will prove correctness.
   - For high-impact changes (schema, public API, dependencies, architecture), get user confirmation before coding.
3. **Implement incrementally:**
   - Make focused edits matching existing codebase patterns.
   - Keep changes cohesive—avoid mixing unrelated cleanups with functional edits.
4. **Run verification loop:**
   - Run targeted tests for the modified area first.
   - Fix all root causes cleanly (never suppress checks or weaken tests).
   - Run the broader check suite from `AGENTS.md` (tests, lint, typecheck, build).
5. **Self-review the diff:**
   - Inspect `git diff` (or changed files) for stray debug logs, accidental edits, missing edge cases, or outdated docs.
6. **Report results:**
   - Summarize the changes, exact commands run with pass/fail status, and any follow-ups.
