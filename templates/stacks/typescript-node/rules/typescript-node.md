---
description: High-assurance TypeScript and Node.js standards covering strict compiler gates, runtime boundary validation, injection/XSS/prototype-pollution prevention, and property-based testing.
---

# TypeScript / Node Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Type Safety:** `tsc --noEmit` with `strict: true`, `noUncheckedIndexedAccess: true`, and `exactOptionalPropertyTypes` where supported.
- **Static & Security Lint:** ESLint (`@typescript-eslint` + security rules) and Semgrep/CodeQL when configured.
- **Supply Chain:** `<pkg-manager> audit --audit-level=high` (always respect the repo's lockfile and package manager—never mix `npm`/`pnpm`/`yarn`/`bun`).

## TypeScript / Node Kill-List
- **Runtime boundary parsing:** TypeScript types vanish at runtime. Never trust `JSON.parse(...) as MyType`, request bodies, query params, or env vars—parse them with a runtime schema (e.g., Zod, Valibot, TypeBox) at the boundary.
- **No unsafe type escapes:** Avoid `any`, `@ts-ignore`, and unchecked `as` assertions in production code; narrow `unknown` explicitly.
- **Injection & XSS defense:** Never use `eval`, `new Function`, `child_process.exec` with interpolated strings (use `execFile`/`spawn` with argv arrays and `shell: false`), raw SQL interpolation, or unsanitized `dangerouslySetInnerHTML` / `innerHTML`.
- **Prototype pollution & ReDoS:** Guard dynamic object key lookups (`Object.hasOwn`, `Map`, or allowlisted keys; reject `__proto__`/`constructor`/`prototype`). Avoid catastrophic-backtracking regexes on untrusted input and enforce input length caps.
- **Async & timeout hygiene:** Never leave floating unawaited promises; attach `AbortSignal.timeout(...)` to outbound HTTP/IPC calls and enforce request body size limits on servers.

## Verification, Fitness Functions & Efficiency
- **Architectural Fitness Functions:** Enforce layer and package boundaries mechanically with `dependency-cruiser`, `eslint-plugin-boundaries`, or `no-restricted-imports`; on monorepos, verify downstream blast radius via workspace filters (`pnpm --filter ...<pkg> test`, `nx affected -t test`, or `turbo run test --filter=...<pkg>`).
- **Property-Based Testing:** Use `fast-check` for parsers, validators, serializers, and core domain invariants.
- **Event-loop protection:** Never run synchronous I/O (`*Sync`) or heavy synchronous CPU loops on request-handling paths; benchmark before micro-optimizing and fix N+1 queries or unbounded in-memory caches first.
