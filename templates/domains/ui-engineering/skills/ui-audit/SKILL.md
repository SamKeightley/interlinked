---
name: ui-audit
description: Audits UIs via unanchored critique, tokens, 5 states, WCAG, and break-ui fixtures. Use when auditing existing views. Skip when implementing a new view.
---

# Convergent UI Engineering Audit

Verify that a UI is constructed to production engineering standards—not merely "looks good" in a happy-path screenshot.

## Ground Rules

- **Unanchored Dual-Path Critique First:** Complete holistic visitor-mode, cognitive-load, optical, and motion evaluation *before* running lint or `axe-core` scanners so clean automated lint counts never anchor or excuse poor UX judgment.
- **Zero-Findings Permission:** If holistic critique, automated gates, keyboard flows, `break-ui` stress fixtures, state checks, and token checks all pass, issue **`PASS — Production-Ready UI`** without inventing cosmetic churn.
- **Automated Scanners Are Not Enough:** Automated engines like `axe-core` catch ~57% of total WCAG issue volume (~30–40% of distinct WCAG success criteria), leaving keyboard, focus, and semantic criteria uncovered; always combine automated scans with the manual/browser **Keyboard Tab & Focus Test** and accessibility-tree inspection.

## Phase 1: Unanchored Holistic, Optical & Motion Critique

1. **Visitor Mode & Cowan Working-Memory Check:** Identify the route's mode (`Persuade`, `Operate`, `Read`, or `Experience`). Flag `Operate` views exceeding `<= 4` visual chunks per viewport, breaking fixed `1.125–1.2` `rem` scales, or playing page-load choreography (`0ms` required), and `Read` views violating `60–75ch` measure or `1.5–1.7` leading.
2. **Optical Craft & Anti-Slop Scan:** Flag pure `#000000`, `> 2` visible accent uses (`> 10%` surface share), double elevation (border + shadow together), non-concentric nested radii ($R_{\text{inner}} \ne \max(0, R_{\text{outer}} - \text{gap})$), inverted heading margins ($M_{\text{top}} \le M_{\text{bottom}}$), shifting hover hit-boxes, missing Accot-Zhai submenu aiming triangles, mismatched trigger-button-to-toast verbs, or AI-slop clichés (indigo/violet defaults, purple-cyan gradients, gradient text, decorative gradient-mesh blobs, glow-border cards, generic 3-column icon-box filler grids, side-tab stripes on rounded cards, repetitive eyebrow kicker pills, fabricated metrics).
3. **Motion Frequency, Interruptibility & Two-Phase Gesture Audit:** Flag any animation on `100+/day` or keyboard-triggered actions (`⌘K`, tabs, arrows, shortcuts -> `0ms` mandatory), `ease-in`, `transition: all`, `scale(0)` (require `scale(0.90–0.97)` + trigger `transform-origin` + `visibility: hidden`/`inert` when closed), `isAnimating` input lockouts or CSS `@keyframes` on rapidly retargetable toggles (verify velocity-preserving reversal at 30% and 70% completion), missing `pointer-events: none` at exit onset $t = 0$, non-monotonic hold-to-confirm timers, multi-owner animation subtrees lacking deterministic unmount teardown, ancestor CSS-var updates during gesture Track ($O(N)$ style recalc), missing `>50ms` dwell velocity reset, missing exponential fling projection ($d \approx 0.998$/ms to snap anchors) or rational overscroll rubber-banding ($\Delta' = (c \cdot d \cdot R)/(d + c \cdot R)$, $c \approx 0.55$), coupled 2D drag springs (require independent 1D $X$/$Y$ springs), blocked sibling reflow waiting on exit completion instead of concurrent `popLayout` reflow, or unclamped dismissal springs.

## Phase 2: Automated Structural & Accessibility Gate

1. Run build/typecheck and lint checks (including JSX/HTML a11y lint rules and style/token linters if configured).
2. Run `axe-core` (via Playwright/Vitest/DevTools) and Lighthouse (for web apps) on target views; confirm **0 critical/serious a11y violations** and **>= 90** Lighthouse Accessibility & Performance scores where applicable.

## Phase 3: Architecture, Token & Multi-Script Inspection

1. **Token, Viewport & `oklab` Drift Check:** Scan changed UI files for hardcoded hex colors, arbitrary pixel spacing, unmapped Figma/design literals or redundant overrides duplicating component default props, polar `in oklch` neutral mixes (require `color-mix(in oklab, ...)`), `100vw` widths causing horizontal overflow under visible vertical scrollbars, misused `100vh` where `100svh` (static chrome) or `100dvh` (interactive viewport) is required, text below the `11px` functional floor, mobile `<input>`/`<select>`/`<textarea>` below `16px` (or `maximum-scale=1` zoom bans), non-zero `letter-spacing` on Arabic/RTL or CJK (require CJK display leading `>= 1.3–1.4`), or missing `<bdi>` around mixed-direction strings.
2. **Component Separation & 8-State Forms:** Flag monolithic views mixing raw transport/DB queries into layout markup, and verify forms implement all 8 states with first-`blur` validation followed by live `input` recovery.
3. **Async Race & Cleanup Check:** Verify async fetches/subscriptions and animation owners cancel/tear down cleanly on unmount or rapid input change.

## Phase 4: The 5-State, Keyboard & Adversarial `break-ui` Walkthrough

Verify each audited screen or interactive widget across:
1. **5 States + Adversarial `break-ui` Fixtures:** Walk Loading, Empty, Error (with retry), Populated, and Overflow while injecting multi-codepoint ZWJ emoji, stacked combining diacritics, mixed RTL Arabic/Hebrew + LTR identifiers, unbreakable long German compounds/URLs, German/CJK string expansion, `0 / 1 / 1000+` collection cardinalities, `320px` viewport width, `200%` and `300%` browser zoom, rapid double-submit, and mid-flow back/forward navigation.
2. **Keyboard-Only Flow & A11y Tree:** Complete the primary task using *only* `Tab`, `Shift+Tab`, `Enter`/`Space`, `Arrow` keys, and `Esc`—confirming real toolkit focus, visible focus rings, logical tab order, modal focus trapping and exact focus return to the trigger on dismissal, and accessibility-tree roles/names/states.
3. **Layout & Frame Stability (Slow-4G & Visible Scrollbars):** Confirm zero unexpected layout shifts (**CLS**) under Slow-4G throttling and visible classic scrollbars—verifying metric-matched fallback `@font-face` (`size-adjust`, `ascent-override`, `descent-override`) and `inline-grid` (`grid-area: 1 / 1`) + `tabular-nums` widest-state label reservation—alongside responsive interaction latency (**INP** / smooth desktop frame budget).

## Phase 5: Verdict

Fix confirmed structural, accessibility, optical, motion, or state blockers (with component/a11y regression tests) and report an explicit **`PASS`** or **`BLOCKED`** verdict with concrete evidence.
