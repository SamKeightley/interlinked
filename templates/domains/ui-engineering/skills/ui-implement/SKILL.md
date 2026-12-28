---
name: ui-implement
description: Implements and verifies UI with visitor modes, tokens, motion gates, 5 states, and a11y-tree checks. Use when changing views. Skip non-UI backend work.
---

# Implement and Verify UI

Build or change a view, then prove its visitor-mode fit, tokens, motion/gesture physics, five states, keyboard path, and accessibility tree in a browser or toolkit inspector.

Read [references/ui-checks.md](references/ui-checks.md) for optical, motion, multi-script, Nielsen, WCAG 2.2, and CWV checks. Use `ui-audit` for a convergent quality audit.

## Ground Rules

- **Declare the route visitor mode first:** `Persuade` (landing/pricing), `Operate` (workspace/dashboard: `<= 4` visual groups, `1.125–1.2` fixed `rem` scale, `0ms` load choreography), `Read` (`60–75ch`, `1.5–1.7` leading), or `Experience` (showcase).
- **Five states + 8-state forms:** Loading, Empty, Error, Populated, Overflow/narrow; forms validate on first `blur`, then recover live on `input`.
- **`oklab` tokens & optical craft, zero AI slop:** 3-tier tokens, `color-mix(in oklab, ...)`, no `#000000`, `<= 2` accent uses, border *or* shadow, concentric radii, and zero purple-gradient / kicker-chip clichés.
- **Frequency-gated motion, keyboard & a11y tree:** `0ms` for `100+/day` and all keyboard actions; screenshot paired with accessibility-tree inspection.

## Steps

1. **Select visitor mode & separate view from logic:** Keep presentational components small; isolate fetching and domain rules in hooks, stores, or controllers; wire mutations through command-bus IDs where applicable.
2. **Apply `oklab` tokens, optical geometry & multi-script typography:** Enforce `>= 11px` UI text (`>= 16px` mobile inputs without `maximum-scale=1`), $M_{\text{top}} > M_{\text{bottom}}$ heading rhythm, $R_{\text{inner}} = \max(0, R_{\text{outer}} - \text{gap})$, CJK leading `>= 1.3–1.4`, RTL/CJK `letter-spacing: 0`, and `<bdi>` around mixed-direction strings.
3. **Implement the five states & 8-state forms:** Skeleton for loading, empty with next action, error with retry, populated, overflow/narrow, and blur-then-input field recovery.
4. **Gate motion & two-phase gestures:** Keep keyboard/`100+/day` transitions at `0ms`. Use `--ease-out`/`--ease-in-out`/`--ease-drawer` (never `ease-in`, `transition: all`, or `scale(0)`), exits ~20% faster, `visibility: hidden`/`inert` when closed, stationary hover boxes + Accot-Zhai submenu triangles, and Track (`0ms` layer transform, `setPointerCapture`, `10px` hysteresis, no parent CSS-var writes) vs. Release (`>50ms` dwell zeroing, signed flick before distance, $\zeta = 1.0`/`0.8` springs, `overshootClamping: true`).
5. **Make it operable & protect CWV/races:** Native controls, visible focus, `Tab`/`Shift+Tab`/`Enter`/`Esc`, modal focus trap/restore, accessible name starting with visible label, `AbortController` cleanup, reserved media dimensions (CLS), and light handlers (INP).
6. **Verify in the browser with `break-ui` inputs:** Walk the five states, stress with ZWJ emoji, stacked diacritics, RTL, long compounds, `0/1/1000+` items, `320px`, and `200%` zoom, complete the primary task keyboard-only, and inspect the a11y tree. Report `PASS` or `BLOCKED` with evidence.
