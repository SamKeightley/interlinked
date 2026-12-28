---
description: Public API, RPC, IPC, and CLI contract standards covering RFC 9457 errors, atomic idempotency state machines, stateful lifecycle verification, Hyrum observables, SemVer, additive evolution, cursor pagination, and CLI ergonomics.
---

# API, Protocol & CLI Contract Standards

- **Skip:** Internal refactors that leave every public observable (wire fields, status codes, headers, error strings, CLI flags/exit codes, SDK types, persisted schemas) byte-identical. Still run `contract-and-compat` when any observable can change.
- **Hyrum observables are the contract:** Treat every documented *and* observed behavior as depended-upon: field presence/order, default values, enum strings, status codes, headers, error `type`/`detail` text, pagination cursors, and timing-visible side effects. Persist golden corpora of prior-release observables; a schema-only diff is insufficient when an observable moved.
- **Uniform, machine-readable error contracts:** Return one structured error envelope on every endpoint (HTTP: RFC 9457 `type`, `title`, `status`, `detail`, `instance`, plus safe `correlation_id`). Never return HTTP `200 OK` with `{ "error": ... }` or leak stack traces.
- **Atomic idempotency state machine:** Honor `Idempotency-Key` (or deterministic client request IDs) on non-idempotent mutations by atomically claiming unique `(principal_scope, endpoint, idempotency_key)` as `in_progress` with canonical `payload_hash` *before* side effects (closing TOCTOU races). Return `422` on `payload_hash` mismatch, enforce an explicit `409` (`Retry-After`) or `202` concurrent in-flight policy, persist a 3-state `succeeded | failed | unknown` outcome for deterministic replay/reconciliation, and set key TTL strictly beyond the maximum client + DLQ retry horizon.
- **Outbox + fencing receipts:** Persist outbound mutations in a local monotonic outbox with per-record receipts (`recorded` / `duplicate` / `fenced`). Prefer full-state idempotent upserts over fragile deltas; keep machine fields (`retryable`, `retry_after_ms`) separate from diagnostic `reason` strings.
- **Stateful producer-consumer sequence verification:** Exercise resource lifecycles across chained `POST → PUT/PATCH → DELETE → GET` sequences (including sub-resources), proving four invariants: **(1) no use-after-delete** (deleted IDs never resurrect or remain mutable), **(2) zero child/quota leak on failed create**, **(3) strict parent-hierarchy scoping** (`/parents/{A}/children/{child_of_B}` fails `404`), and **(4) strict tenant isolation**.
- **Prefix-typed opaque IDs, cursor pagination, response bounds:** Issue prefix-tagged IDs (`ord_...`) without sequential DB counters; treat ID shape as validation, never authorization. Never return unbounded collections; prefer opaque cursors over `OFFSET`; enforce default/max page limits, `413` payload caps, and `429` + `Retry-After`.
- **Additive-first evolution & SemVer gates:** Additive optional fields with safe defaults may ship as a **minor** bump. Rename, remove, tighten, repurpose, or change an observable default/status/error string only with a **major** bump (or an explicit `N`/`N-1` dual-publish window). Patch bumps must be behavior-preserving. Generate OpenAPI/Protobuf/JSON Schema from source and gate PRs with `buf breaking` / OpenAPI diff against persisted `N-1` golden corpora.
- **CLI/protocol negotiation:** Expose protocol `min`/`max` versions separate from per-record `schemaVersion`. Structured CLI output goes to `stdout` (`--json`); progress/logs/errors to `stderr`; non-zero exit codes; accurate `--help`.

## Kill-List
- Silent observable changes under a patch/minor bump, including undocumented defaults, error strings, or status codes.
- Editing persisted `N-1` golden fixtures to force a failing compatibility test green.
- Post-effect idempotency recording (TOCTOU double-apply), key reuse without `payload_hash` check, use-after-delete/cross-parent ID leaks, or unbounded list responses.
