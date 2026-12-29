---
name: node-runtime-and-type-audit
description: "Audits TypeScript strictness, stream backpressure, AbortSignal propagation, and SSR state isolation. Use on TS or Node diffs. Skip static assets."
---

# Audit TypeScript Strictness and Node Runtime Safety

Run a Quote-First boundary, concurrency, and state-isolation audit aligned with `.agents/rules/typescript-node.md`.

## Ground Rules

- **Quote-First Boundary Proof:** Cite exact `file:line` sites for every external input decode, outbound I/O call, stream pipe, and module-level state binding.
- **Types Erase at Runtime:** Static TypeScript types are zero defense at HTTP, env, queue, IPC, or `JSON.parse` boundaries—require runtime schema decoding from `unknown`.
- **Non-Blocking & Request-Isolated:** Never stall the Node/worker event loop or share mutable request context across concurrent renders.

## Steps

1. **Boundary Decoding & Type Escapes:** Quote every `JSON.parse`, request payload, query/header read, and `process.env` lookup. Require Zod/Valibot/TypeBox validation from `unknown`; reject `as any`, `@ts-ignore`, unverified `@ts-expect-error`, and unchecked `as T` casts.
2. **`AbortSignal` & Stream Backpressure:** Confirm outbound `fetch`/RPC/DB calls forward caller `AbortSignal` or `AbortSignal.timeout(...)`, servers enforce body byte limits, and readable/writable streams connect via `stream/promises` `pipeline()` (never unmanaged `.pipe()` or full-RAM buffering on large payloads).
3. **SSR/Worker State & Event-Loop Isolation:** Reject module-scoped mutable singletons, auth contexts, or unbounded `Map` caches that bleed across concurrent SSR/Edge/Node requests, and reject synchronous `*Sync` I/O or heavy CPU loops on request paths.
4. **Module Graph & Prototype Safety:** Verify `import type` (`verbatimModuleSyntax`) keeps type-only edges out of runtime bundles/cycles and dynamic key lookups use `Object.hasOwn` or `Map` to block `__proto__` pollution.
5. **Mechanical Gates & Verdict:** Run `tsc --noEmit`, ESLint, and affected unit/integration suites. Report `PASS` or `BLOCKED` with quoted `file:line` evidence and command outputs.
