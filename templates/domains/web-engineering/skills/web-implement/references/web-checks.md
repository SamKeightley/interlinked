# Web Implement Checks

Use with `web-implement`. Keep the skill procedural; tick these during browser verification.

## Platform and rendering

- [ ] Native HTML/CSS covers the interaction unless a documented gap requires JS.
- [ ] Rendering mode matches page intent (SSG/SSR/islands vs SPA).
- [ ] Route-level code splitting is in place; static pages do not ship unused client JS.
- [ ] Forms work without JS or degrade with a documented fallback.

## Headers and cookies

- [ ] CSP is present; `unsafe-inline` / `unsafe-eval` are absent unless a documented exception exists.
- [ ] HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy` are set.
- [ ] CORS is an explicit allowlist; `*` is never paired with credentials.
- [ ] Session cookies are `HttpOnly`, `Secure`, and `SameSite`.
- [ ] CSRF protection covers cookie-authenticated mutations.
- [ ] Third-party scripts use SRI or are self-hosted.

## Caching, compression, media

- [ ] Hashed static assets send `Cache-Control: public, max-age=31536000, immutable`.
- [ ] HTML and API responses set an explicit cache or revalidation policy.
- [ ] Brotli or gzip is enabled for text assets.
- [ ] Images use AVIF/WebP where supported, explicit dimensions, LCP `fetchpriority="high"`, and `loading="lazy"` below the fold.
- [ ] Fonts are subsetted with `font-display: swap`.

## HTTP semantics and SEO

- [ ] Canonical URL, `<title>`, and meta description are present and accurate.
- [ ] Open Graph tags exist for shareable pages.
- [ ] Missing pages return `404`/`410`; redirects use `301`/`308`. Soft-404s fail the check.
- [ ] `robots.txt` and sitemap match the public routes when the site is indexable.

## Browser verification

- [ ] Primary flow works on the changed routes in a real browser.
- [ ] Console shows no unexpected CSP violations.
- [ ] Failed fetch or offline path shows a recoverable error, not a blank view.
- [ ] Optimistic updates roll back on failure.
