---
name: ui-implement
description: Implements and verifies UI with tokens, five states, keyboard flow, and a11y-tree checks. Applies when changing views or widgets. Skip non-UI backend work.
---

# Implement and Verify UI

Build or change a view, then prove the five states, tokens, keyboard path, and accessibility tree in a browser or toolkit inspector.

Read [references/ui-checks.md](references/ui-checks.md) for Nielsen, WCAG 2.2, and CWV checks. Use `ui-audit` for a convergent quality audit.

## Ground Rules

- **Five states or it is unfinished:** Loading, Empty, Error, Populated, Overflow/narrow.
- **Tokens, not magic values:** Color, type, space, radius, and elevation come from the token tiers.
- **Keyboard and a11y tree:** Visual screenshot plus accessibility-tree inspection.

## Steps

1. **Separate view from logic:** Presentational components stay small. Fetching and domain rules live in hooks, stores, or controllers.
2. **Apply tokens and hierarchy:** No hardcoded hex or one-off pixel offsets outside token definitions. Do not rely on color alone for state.
3. **Implement the five states:** Skeleton for loading, empty with a next action, error with retry, populated, and overflow/long text/narrow viewport.
4. **Make it operable:** Native controls, visible focus, `Tab`/`Shift+Tab`/`Enter`/`Esc`, modal focus trap and restore. Accessible name starts with the visible label.
5. **Protect CWV and races:** Cancel stale requests, reserve media dimensions (CLS), keep handlers light (INP), and prioritize LCP.
6. **Verify in the browser:** Walk the five states, complete the primary task keyboard-only, inspect the a11y tree, and check a narrow viewport. Report `PASS` or `BLOCKED` with evidence.
