---
name: web-implement
description: Implements web changes with platform HTML, headers, caching, and browser checks. Applies when shipping pages or routes. Skip backend-only API work.
---

# Implement and Verify Web Changes

Ship a page, route, or asset change using platform features first, then prove it in a real browser.

Read [references/web-checks.md](references/web-checks.md) for the header, cache, and asset checklist. Use `web-audit` for a pre-ship convergent audit.

## Ground Rules

- **Platform first:** Native HTML, URLs, forms, and CSS before client JS libraries.
- **Browser evidence:** A passing unit test is not enough for routing, headers, caching, or rendering mode.
- Pair with `ui-implement` when the change also alters layout, tokens, or interaction.

## Steps

1. **Match rendering to intent:** Content and docs use SSG/SSR/islands. Reserve client-heavy SPAs for stateful apps. Split routes; keep unused JS off static pages.
2. **Implement with the platform:** Forms, history URLs, native validation, and progressive enhancement. Add JS only where the platform cannot do the job.
3. **Set headers and cookies:** CSP with nonces/hashes, HSTS, `nosniff`, Referrer-Policy, Permissions-Policy, explicit CORS allowlists, CSRF, and `HttpOnly`/`Secure`/`SameSite` cookies. SRI or self-host third-party scripts.
4. **Cache and compress assets:** Content-hashed static assets get `Cache-Control: public, max-age=31536000, immutable`. Dynamic routes get explicit revalidation. Enable Brotli/zstd. Serve modern images with dimensions, LCP `fetchpriority`, and lazy below-the-fold media.
5. **Verify in the browser:** Load the changed routes. Confirm status codes, canonical/title, cache headers, CSP (no unexpected violations), and the primary user flow. Check a slow-network or failed-request path.
6. **Report:** Commands, URLs, header evidence, and `PASS` or `BLOCKED`.
