# UI Implement Checks

Use with `ui-implement`. These are pass/fail checks distilled from visitor-mode ergonomics, perceptual optical craft, compositor/gesture physics, Nielsen heuristics, WCAG 2.2 AA, and Core Web Vitals.

## Visitor mode and cognitive load

- [ ] Route declares one mode: `Persuade` (landing/pricing), `Operate` (workspace/dashboard), `Read` (docs/prose), or `Experience` (showcase).
- [ ] `Operate` views stay within `<= 4` distinct visual groups per viewport, use a compact fixed `rem` scale (`1.125–1.2`), and run `0ms` page-load choreography.
- [ ] `Read` views hold `60–75ch` measure and `1.5–1.7` body leading.

## Five states, 8-state forms, and `break-ui` stress

- [ ] Loading: skeleton or placeholder; no layout jump when data arrives.
- [ ] Empty: explains the empty set and offers a next action.
- [ ] Error: human-readable message plus retry or recovery.
- [ ] Populated: primary task is obvious across `0`, `1`, and `1000+` item cardinalities.
- [ ] Overflow / stress (`break-ui`): survives ZWJ emoji, stacked diacritics, mixed RTL Arabic/Hebrew, unbreakable German compounds/URLs, `320px` width, and `200%` zoom with zero clipped controls.
- [ ] Extended `break-ui` stress matrix: survives `300%` browser zoom, ~35% German and compact CJK text expansion, rapid double-submit + browser back/forward navigation, and deterministic keyboard-only focus return.
- [ ] Forms handle all 8 states (idle, focus, dirty, validating, invalid, valid, disabled, readonly): first error defers until `blur`, then clears live on `input`.

## Tokens, `oklab` color, optical craft, and anti-slop

- [ ] Color, type, spacing, radii, and elevation use Primitive → Semantic → Component tokens with no hardcoded hex or arbitrary pixel offsets.
- [ ] Figma/design specs map into `primitive -> semantic -> component` tokens after verifying existing component default props (zero redundant prop/class overrides).
- [ ] Color mixing uses `color-mix(in oklab, ...)` (never polar `in oklch` across low-chroma neutrals); pure `#000000` is absent.
- [ ] Accents stay `<= 2` visible uses per screen (`5–10%` share vs. `90–95%` neutrals); state is not conveyed by color alone.
- [ ] Single elevation mechanism per surface (border *or* shadow, never both) and concentric nested radii ($R_{\text{inner}} = \max(0, R_{\text{outer}} - \text{gap})$).
- [ ] Heading vertical rhythm satisfies $M_{\text{top}} > M_{\text{bottom}}$; functional UI text is `>= 11px`; mobile `<input>`/`<select>`/`<textarea>` is `>= 16px` without `maximum-scale=1`.
- [ ] Multi-script: CJK display leading `>= 1.3–1.4` with `letter-spacing: 0`; Arabic/RTL enforces `letter-spacing: 0` unconditionally and wraps mixed-direction strings in `<bdi>`.
- [ ] Hover hit-boxes stay stationary under the pointer; nested submenus use Accot-Zhai safe-aiming triangles.
- [ ] Trigger-to-toast verb identity holds (feedback copy echoes the trigger verb rather than generic "Success!").
- [ ] Zero AI-slop visuals: no default indigo/violet theme, purple-cyan hero gradients, gradient text, decorative gradient-mesh blobs, glow-border cards, generic 3-column icon-box filler grids, side-tab stripes on rounded cards, eyebrow kicker pills above every heading, or fabricated metrics.

## Motion frequency gate and two-phase gestures

- [ ] Actions used `100+/day` and all keyboard-initiated transitions (`⌘K`/`Ctrl+K`, tabs, list arrows, shortcuts) run in `0ms` (no animation).
- [ ] Animated transitions touch only compositor properties (`transform`, `opacity`), use canonical curves (`--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`, `--ease-in-out: cubic-bezier(0.77, 0, 0.175, 1)`, `--ease-drawer: cubic-bezier(0.32, 0.72, 0, 1)`), exit ~20% faster than entrance, and honor `prefers-reduced-motion`.
- [ ] No `ease-in`, `transition: all`, or `scale(0)`; overlays enter from `scale(0.90–0.97)` + `opacity: 0` at trigger `transform-origin` and set `visibility: hidden` + `inert` when closed.
- [ ] Mid-flight interruptibility & exit input hygiene: zero `isAnimating` input lockouts or CSS `@keyframes` on retargetable toggles (reversals verified at 30% and 70% completion); exiting overlays apply `pointer-events: none` at onset $t = 0$; hold-to-confirm uses monotonic `performance.now()`; single animation owner per subtree tears down cleanly on unmount.
- [ ] Direct manipulation splits Track (`0ms` 1:1 layer `transform`, `setPointerCapture`, `10px` hysteresis, zero ancestor CSS-var updates) from Release (final-sample velocity zeroed after `>50ms` dwell, signed flick checked before distance, $\zeta = 1.0$ UI / $\zeta = 0.8$ momentum springs, `overshootClamping: true` on dismiss).
- [ ] Physical projection & concurrent reflow: release flings project via exponential decay ($d \approx 0.998$/ms) to the nearest snap anchor; boundary overscroll uses rational rubber-banding $\Delta' = (c \cdot d \cdot R)/(d + c \cdot R)$ ($c \approx 0.55$); 2D drags run independent 1D $X$ and $Y$ springs; sibling layout reflows concurrently (`popLayout`) with exiting items.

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
- [ ] Slow-4G & visible-scrollbar zero-CLS: fallback `@font-face` defines `size-adjust`, `ascent-override`, and `descent-override`; stateful labels/counters reserve widest bounds via `inline-grid` (`grid-area: 1 / 1`) + `tabular-nums`; viewport height uses `100svh` (static chrome) vs. `100dvh` (interactive viewport) and never `100vw` where classic vertical scrollbars cause horizontal overflow.
- [ ] LCP hero is prioritized; below-the-fold media is lazy.
- [ ] Interaction handlers stay light (INP / frame budget).
- [ ] Stale async requests cancel on unmount or rapid input change.
