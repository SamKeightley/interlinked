---
description: Production web engineering standards covering progressive enhancement, rendering modes, HTTP security headers (CSP, HSTS, CORS, SRI), caching and asset budgets, technical SEO, and network resilience.
---

# Web Platform Engineering Standards

- **Use the platform first (Progressive Enhancement):** Prefer native HTML forms, URLs/history, `<dialog>`, Popover API, CSS Grid/Container Queries, and native validation before reaching for heavy client-side JS libraries.
- **Match rendering mode to page intent:** Use **SSG / SSR / Islands** for content, marketing, and documentation pages; reserve client-heavy **SPAs** strictly for rich stateful apps, and enforce explicit JS bundle budgets and route-level code splitting.
- **Browser defense-in-depth headers:** Enforce strict **CSP** (with nonces/hashes; avoid `unsafe-inline`/`unsafe-eval`), **HSTS**, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HttpOnly` + `Secure` + `SameSite` cookies, CSRF protection, explicit **CORS allowlists** (never `*` with credentials), and **SRI** (`integrity=`) for third-party scripts.
- **Caching, compression & asset engineering:** Serve content-hashed static assets with `Cache-Control: public, max-age=31536000, immutable`; use `ETag`/`stale-while-revalidate` for dynamic data; enable Brotli/zstd; serve `AVIF`/`WebP` with `srcset`, `fetchpriority="high"` on the LCP hero, `loading="lazy"` below the fold, and subsetted fonts with `font-display: swap`.
- **Technical SEO & honest HTTP semantics:** Provide canonical URLs (`<link rel="canonical">`), accurate `<title>`/meta descriptions, Open Graph tags, **JSON-LD** structured data, `robots.txt`/XML sitemaps, and true HTTP status codes (`301`/`308`/`404`/`410`—never soft-404s).
- **Network resilience:** Set explicit request timeouts, use idempotent retries with exponential backoff + jitter, handle offline/slow-network states cleanly, and roll back failed optimistic updates.
