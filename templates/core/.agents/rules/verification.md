---
description: Evidence-based verification, testing discipline, and completion reporting standards.
---

# Verification Standards

- **No unverified claims:** Never claim code builds, passes tests, or fixes a bug unless you actually ran the relevant verification command after your final edit and observed the output.
- **Reproduce before fixing:** For bugs, reproduce the failure (ideally with a focused failing test) before implementing the fix, then confirm the test passes afterward.
- **Protect test integrity:** Never weaken assertions, delete failing tests, add blanket linter ignores, or mock away the behavior under test just to make a suite pass.
- **Targeted then broad checks:** Run fast targeted tests while iterating, then run the full relevant check suite (test, lint, typecheck, build) before finishing.
- **Be honest about gaps:** If a check cannot be run (missing credentials, external service, unconfigured runner), state explicitly what was *not* verified and why.
- **Report concrete evidence:** In your final handoff, list the exact commands executed and their pass/fail outcome.
