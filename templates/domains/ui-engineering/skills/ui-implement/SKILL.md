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
- **`oklab` tokens & optical craft, zero AI slop:** 3-tier tokens (`primitive -> semantic -> component`, checking component default props before emitting overrides), `color-mix(in oklab, ...)`, no `#000000`, `<= 2` accent uses, border *or* shadow, concentric radii, trigger-to-toast verb identity, and zero purple-gradient / gradient-mesh / glow-card / generic-icon-grid / kicker-chip clichés.
- **Frequency-gated motion, mid-flight interruptibility, keyboard & a11y tree:** `0ms` for `100+/day` and all keyboard actions; zero `isAnimating` lockouts or toggle `@keyframes`; `pointer-events: none` at exit $t = 0$; screenshot paired with accessibility-tree inspection.

## Steps

1. **Select visitor mode & separate view from logic:** Keep presentational components small; isolate fetching and domain rules in hooks, stores, or controllers; wire mutations through command-bus IDs where applicable.
2. **Apply `oklab` tokens, optical geometry & multi-script typography:** Translate Figma/design specs into `primitive -> semantic -> component` tokens after verifying existing component default props (zero redundant overrides), ban gradient-mesh/glow-card/icon-grid filler chrome, and align toast confirmation verbs with trigger button labels. Enforce `>= 11px` UI text (`>= 16px` mobile inputs without `maximum-scale=1`), $M_{\text{top}} > M_{\text{bottom}}$ heading rhythm, $R_{\text{inner}} = \max(0, R_{\text{outer}} - \text{gap})$, CJK leading `>= 1.3–1.4`, RTL/CJK `letter-spacing: 0`, and `<bdi>` around mixed-direction strings.
3. **Implement the five states & 8-state forms:** Skeleton for loading, empty with next action, error with retry, populated, overflow/narrow, and blur-then-input field recovery.
4. **Gate motion, mid-flight interruptibility & physical gestures:** Keep keyboard/`100+/day` transitions at `0ms`. Use `--ease-out`/`--ease-in-out`/`--ease-drawer` (never `ease-in`, `transition: all`, `scale(0)`, `isAnimating` lockouts, or CSS `@keyframes` on retargetable toggles), exits ~20% faster with `pointer-events: none` at exit $t = 0$ and `visibility: hidden`/`inert` when closed, concurrent `popLayout` sibling reflow during item exit, monotonic `performance.now()` hold-to-confirm progress, single-owner animation subtree teardown, stationary hover boxes + Accot-Zhai submenu triangles, and Track (`0ms` layer transform, `setPointerCapture`, `10px` hysteresis, no parent CSS-var writes) vs. Release (`>50ms` dwell zeroing, signed flick before distance, exponential fling projection $d \approx 0.998$/ms to snap anchors, rational rubber-banding $\Delta' = (c \cdot d \cdot R)/(d + c \cdot R)$ with $c \approx 0.55$, independent 1D $X$/$Y$ springs for 2D drags, $\zeta = 1.0`/`0.8` springs, `overshootClamping: true`).
5. **Make it operable & protect Zero-CLS/CWV/races:** Native controls, visible focus, `Tab`/`Shift+Tab`/`Enter`/`Esc`, modal focus trap/restore, accessible name starting with visible label, `AbortController` cleanup, reserved media dimensions, metric-matched fallback `@font-face` (`size-adjust`, `ascent-override`, `descent-override`), `inline-grid` (`grid-area: 1 / 1`) widest-state label reservation + `tabular-nums`, `100svh` (static chrome) vs. `100dvh` (interactive viewport), zero `100vw` scrollbar overflow, and light handlers (INP).
6. **Verify in the browser with `break-ui` inputs:** Walk the five states, verify mid-flight toggle reversals at 30% and 70% completion, stress with ZWJ emoji, stacked diacritics, RTL, German/CJK expansion, long compounds, `0/1/1000+` items, `320px`, `200%` and `300%` zoom, rapid double-submit + back-navigation, complete the primary task keyboard-only (confirming focus return), and inspect the a11y tree. Report `PASS` or `BLOCKED` with evidence.
