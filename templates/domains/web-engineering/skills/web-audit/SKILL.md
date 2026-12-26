---
name: web-audit
description: Use before shipping web apps or sites to audit CSP/HSTS/CORS headers, caching, JS/media/font budgets, technical SEO, and resilience.
---

# Convergent Web Platform Audit

Verify that a website or web app is engineered to production web standards beyond surface UI polish.

## Ground Rules

- **Zero-Findings Permission:** If headers, caching, bundles, SEO metadata, and resilience checks meet standards, issue **`PASS — Production-Ready Web Platform`** without speculative nitpicks.
- Pair with `ui-audit` (from `ui-engineering`) when also auditing visual tokens, component structure, and WCAG 2.2 accessibility.

## Checks

1. **HTTP Security Headers & Cookies:**
   - Inspect response headers (or middleware/edge config) for strict **CSP**, **HSTS**, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, explicit CORS allowlists, CSRF tokens, and `HttpOnly`/`Secure`/`SameSite` cookies.
   - Verify third-party `<script>`/`<link>` tags use SRI (`integrity=`) or are self-hosted.
2. **Rendering, Bundles & Asset Hygiene:**
   - Check JS/CSS bundle sizes, route-level splitting, unused client JS on static/content pages, and font loading (`font-display: swap`, preloaded critical assets).
   - Verify images use modern formats (`AVIF`/`WebP`), explicit dimensions (`width`/`height` or `aspect-ratio`), `fetchpriority="high"` on LCP hero, and `loading="lazy"` below the fold.
3. **Caching & Compression:**
   - Confirm content-hashed assets send `Cache-Control: public, max-age=31536000, immutable`, dynamic routes set explicit caching/revalidation policies, and Brotli/gzip is enabled.
4. **Technical SEO & Semantics:**
   - Check `<title>`, meta description, canonical URL, Open Graph metadata, JSON-LD validity, `robots.txt`, sitemap, and accurate `404`/`301` status codes.
5. **Verdict:** Fix confirmed blockers with automated header/build tests and report **`PASS`** or **`BLOCKED`** with concrete evidence.
