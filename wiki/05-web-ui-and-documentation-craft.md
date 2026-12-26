# 05. Web, UI/UX & Documentation Craft

> Engineering world-class web platforms, structurally sound accessible interfaces, and publication-grade technical documentation backed by human cognitive psychology and mechanical code parity.

← [04. Systems, Networking & Mechanical Sympathy](./04-systems-networking-and-mechanical-sympathy.md) · [Wiki Home](./Home.md) · Next: [06. Git/PR Hygiene & Legacy Migration →](./06-git-pr-hygiene-and-legacy-migration.md)

---

## 1. Full-Stack Web Platform Engineering (`web-engineering` + `web-audit`)

Great websites start with the web platform itself before adding framework JavaScript:

- **Use the Platform (Progressive Enhancement):** Favor native HTML forms, URLs/history, `<dialog>`, Popover API, CSS Grid/Container Queries, and native validation before pulling heavy client JS libraries.
- **Match Rendering Mode to Intent:** Use **SSG / SSR / Islands** for content, marketing, and docs; reserve heavy **SPAs** for genuinely stateful applications, governed by explicit JS bundle budgets and route-level code splitting.
- **Browser Defense-in-Depth Headers:** Enforce strict **CSP** (nonces/hashes, avoiding `unsafe-inline`), **HSTS**, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HttpOnly`/`Secure`/`SameSite` cookies, CSRF protection, explicit **CORS allowlists** (never `*` with credentials), and **SRI** (`integrity=`) on external scripts.
- **Caching, Assets & SEO:** Serve content-hashed assets with `Cache-Control: public, max-age=31536000, immutable`, enable Brotli/zstd, serve `AVIF`/`WebP` with `srcset` + `fetchpriority="high"` on the LCP hero + `loading="lazy"` below the fold, subset fonts with `font-display: swap`, and provide canonical URLs, Open Graph, JSON-LD, and true HTTP status codes (`301`/`404`/`410`).

---

## 2. Structural UI/UX Engineering (`ui-engineering` + `ui-audit`)

Visually polished AI UIs often hide deep structural defects. Pair HCI visual craft with six non-negotiable engineering invariants:

| Dimension | Required Production Standard |
| :--- | :--- |
| **Component Architecture** | Separate presentational components, state/data hooks or controllers, and domain logic—no 800-line monolithic views. |
| **3-Tier Design Tokens** | Drive all colors, typography, spacing, and radii from **Primitive → Semantic → Component** tokens (zero hardcoded magic hex/px values). |
| **Mandatory 5 UI States** | Handle **(1) Loading** (skeleton), **(2) Empty** (actionable), **(3) Error** (recoverable retry), **(4) Populated**, and **(5) Long-Text / Narrow Viewport Overflow**. |
| **WCAG 2.2 AA Accessibility** | Native semantic elements (`<button>`, `<a>`, `<main>`, `<nav>`) over clickable `<div>`s (*"No ARIA is better than bad ARIA"*); `>= 4.5:1` text contrast; `>= 24×24px` targets; visible focus rings; **`axe-core` + full Keyboard Tab/Esc Walkthrough**. |
| **Async & Race Safety** | Cancel stale fetches/subscriptions cleanly (`AbortController`/task handles) on unmount or rapid input changes. |
| **Anchor-Based Minimal-State UI** | Anchor transient UI state (filters, tabs, pagination, modal/drawer selection) in URL query/hash params and native DOM/CSS primitives (`:target`, `<details>`, Popover, CSS Anchor Positioning) before introducing client state stores. |
| **Rendering Budgets** | Explicit media dimensions/aspect ratios (zero **CLS**), fast **LCP**, and non-blocking interaction handlers protecting **INP** / 60fps desktop frame budgets. |

### Anti-AI-Slop UI Craft Checklist

Eliminate default LLM UI clichés before shipping:

| AI-Slop Anti-Pattern | Production Craft Replacement |
| :--- | :--- |
| Generic purple/indigo neon gradients on dark glassmorphic cards everywhere | Purposeful domain palette built on 3-tier tokens with disciplined neutral surfaces and 1 intentional accent |
| Equal-weight 3-column icon-card grids repeating generic hero marketing copy | Information-hierarchical layout matching real user tasks (tables, dense workspaces, or focused single-column flows) |
| Decorative pulsing badges, fake Sparklines, and unrequested floating chat widgets | Only data-bearing visual elements backed by real state and explicit empty/error states |
| Identical rounded-xl drop-shadow cards nested inside cards ("cardception") | Clear typographic scale, hairline borders, and whitespace rhythm instead of nested containers |
| Unaligned magic spacing (`mt-7`, `p-[13px]`) and orphaned hover-only controls | Strict spacing scale tokens + keyboard-accessible visible primary actions |

---

## 3. Professional Documentation, Visuals & Cognitive Psychology (`documentation.md` + `sync-docs`)

Documentation is an engineering surface governed by three standards plus cognitive ergonomics:

### A. Diátaxis + Google Developer Style Guide
- **Diátaxis 4 Lanes:** Strictly separate **Tutorials** (guided learning to one guaranteed outcome), **How-To Guides** (task recipes), **Reference** (accurate API/CLI lookup—auto-generated whenever possible), and **Explanation** (architecture/trade-offs).
- **Voice & Tone:** Peer-to-peer, polite, warm-neutral, active voice, present tense, imperative instructions (*"Run `X`"*). Never use friction words (*"simply"*, *"just"*, *"obviously"*, *"easily"*).
- **Dual Human + Agent Publishing (`HTML` + `.md` + `llms.txt`):** Serve human-friendly HTML alongside clean raw Markdown mirrors (`.md` endpoints or content negotiation) and a curated root `/llms.txt` index so coding agents consume canonical docs at a fraction of HTML token cost without scraping chrome.

### B. Human Cognitive Ergonomics & Visual Craft
- **F-Pattern Scanning (Nielsen Norman Group):** Readers scan across the top and skim the **left edge**. Front-load key nouns/verbs on the left of headings, bullets, and table column 1; cap paragraphs at **2–4 lines**; put the working command or answer first (**Inverted Pyramid**).
- **Cognitive Load & Typography:** Use clean unbroken heading hierarchy (`H1 → H2 → H3`), generous vertical whitespace, aligned tables, monospace strictly for code/symbols/flags, and sparse non-stacked callout alerts (`NOTE`/`TIP`/`WARNING`).
- **Time-to-First-Success & Curse of Knowledge:** Deliver a copy-pasteable working result within 60 seconds; explicitly list **Prerequisites**, **Expected Output** (*"Verify: running `Y` prints `Z`"*), **"When NOT to Use"** boundaries, and verbatim error strings in troubleshooting tables.
- **Publication-Grade Charts, Visuals & HTML/CSS-as-Source Social Cards (Dual Coding + Tufte):** Pair complex architecture, flows, and quantitative metrics with purposeful Mermaid diagrams or version-controlled vector **SVGs**—maximizing **data-ink ratio** (zero 3D chartjunk, zero truncated axes), using direct labels, explicit units, descriptive `alt` text, and colorblind-safe high-contrast palettes (Okabe-Ito/Viridis, `>= 3:1` graphical contrast). Author Open Graph / social preview cards as version-controlled **HTML/CSS templates** rendered deterministically to PNG/SVG in CI rather than opaque binary design files.

### C. Same-PR Code-to-Docs Parity
- Any change to public APIs, CLI flags, config keys, env vars, schemas, or user-visible behavior is incomplete until matching docs and visuals update in the **same PR**.
- Enforce parity mechanically with auto-generated references (OpenAPI, Rustdoc, TypeDoc), runnable **doctests** (`cargo test --doc`, `pytest --doctest-modules`, Go `Example*`), and CI link/asset verification. Delete stale docs immediately when features are removed.
