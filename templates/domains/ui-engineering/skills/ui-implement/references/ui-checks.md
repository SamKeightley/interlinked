# UI Implement Checks

Use with `ui-implement`. These are pass/fail checks distilled from Nielsen heuristics, WCAG 2.2 AA, and Core Web Vitals.

## Five states

- [ ] Loading: skeleton or placeholder; no layout jump when data arrives.
- [ ] Empty: explains the empty set and offers a next action.
- [ ] Error: human-readable message plus retry or recovery.
- [ ] Populated: primary task is obvious.
- [ ] Overflow / long text / narrow viewport: no clipped controls or unreachable actions.

## Tokens and hierarchy

- [ ] Color, type, spacing, radii, and elevation use Primitive → Semantic → Component tokens.
- [ ] No hardcoded hex or arbitrary pixel offsets outside token definitions.
- [ ] State is not conveyed by color alone.
- [ ] Visual hierarchy matches the primary task.

## Nielsen checks

- [ ] Visibility of status: loading, saving, and errors are visible.
- [ ] Match the real world: labels use user language, not internal jargon.
- [ ] User control: cancel, undo, or back exists for destructive or long actions.
- [ ] Consistency: the same action looks and behaves the same across views.
- [ ] Error prevention: destructive actions confirm or are reversible.
- [ ] Recognition over recall: actions are visible; shortcuts are extra.
- [ ] Help users recover: errors say what happened and what to do next.

## WCAG 2.2 AA

- [ ] Native interactive elements (`button`, `a`, `label`); no clickable `div`/`span`.
- [ ] Text contrast >= 4.5:1; large text and UI chrome >= 3:1.
- [ ] Target size >= 24×24 CSS px.
- [ ] Visible high-contrast focus ring; focus order matches visual order.
- [ ] Keyboard: `Tab`, `Shift+Tab`, `Enter`/`Space`, arrows where expected, `Esc` closes overlays.
- [ ] Modal traps focus and restores it on close.
- [ ] Accessible name starts with the visible label; role and state match the control.
- [ ] Off-focus status changes use a live region when needed.

## CWV and races

- [ ] Media and async containers reserve dimensions (CLS).
- [ ] LCP hero is prioritized; below-the-fold media is lazy.
- [ ] Interaction handlers stay light (INP / frame budget).
- [ ] Stale async requests cancel on unmount or rapid input change.
