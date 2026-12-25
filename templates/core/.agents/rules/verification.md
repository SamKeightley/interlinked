---
description: Evidence-based verification, single-test-first iteration, test integrity, and the 2-hypothesis stop condition.
---

# Verification Standards

- **No unverified claims:** Never claim code builds, passes tests, or fixes a bug unless you ran the exact verification command *after* your final edit and observed the output.
- **Single-test first, full suite last:** Iterate using the fast **Single Test** command in `AGENTS.md`, then run the full relevant suite (tests, lint, typecheck, build) before handoff.
- **Reproduce before fixing:** For bugs, reproduce the failure (ideally with a focused failing test) before editing code, then verify the test passes afterward.
- **2-Hypothesis Stop Condition:** If two targeted hypotheses fail to resolve a bug or failing test, **stop making speculative edits**. Summarize verified facts, ruled-out causes, and invoke `systematic-debug` or escalate to the user.
- **Protect test integrity:** Never weaken assertions, delete failing tests, add blanket linter ignores, or mock away the behavior under test just to appear green.
- **Be explicit about gaps:** If a check cannot run (missing credentials, external service, unconfigured runner), state clearly what was *not* verified and why.
- **Report concrete evidence:** List the exact commands executed and their pass/fail results in your handoff.
