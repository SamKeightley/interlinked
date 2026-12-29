---
name: contract-and-compat
description: Use before merging API/CLI/SDK/wire changes to audit Hyrum observables, SemVer, and N/N-1 diffs. Skip internal-only refactors.
---

# Contract & Wire Compatibility Audit

## Trigger & Scope
Run before merging changes to HTTP/gRPC/GraphQL APIs, CLI flags/JSON outputs, SDK surfaces, C-ABI headers, or persisted wire schemas.

**Skip when:** The diff is an internal refactor whose public observables (fields, status codes, headers, error strings, CLI flags/exits, SDK types, persisted schemas) are proven identical against the `N-1` golden corpus.

## Deterministic Pre-Flight
- Generate fresh schema artifacts from source (OpenAPI, Protobuf, JSON Schema, CLI `--help`/JSON schemas, or C-ABI symbol tables).
- Locate the persisted `N-1` schema baseline **and** golden observable corpus (requests, responses, status codes, headers, error envelopes). Fail fast if either baseline is missing for a versioned interface.
- Run breaking-change linters (`buf breaking`, `oasdiff breaking`, `cargo-semver-checks`, ABI diff) and record exact exit codes.

## Protocol
1. **Hyrum Observable Diff:** Compare generated schemas *and* replayed golden transcripts. Flag any change to field presence, defaults, enum strings, status codes, headers, error `type`/`detail`, cursor encoding, or CLI exit codes—even when the schema linter is silent.
2. **SemVer Bump Match:** Additive optional fields with safe defaults require at least a **minor** bump. Any rename/remove/tighten/repurpose or observable default/status/error change requires a **major** bump or an explicit dual-publish window. Patch = behavior-preserving.
3. **Error Envelope & Idempotency:** Every error path returns one structured envelope (RFC 9457 for HTTP; structured `stderr` + non-zero exits for CLIs). Non-idempotent mutations honor `Idempotency-Key`, replay identical receipts, and reject payload mismatches with `409`/`422`.
4. **Pagination & Bounds:** List endpoints enforce default/max page sizes, opaque cursors over `OFFSET`, `413` caps, and `429` + `Retry-After`.
5. **CLI & SDK Hygiene:** Machine output on `stdout` (`--json`); diagnostics on `stderr`; generated SDK types compile against the new schema. Verify the 6-verb agent-CLI contract: unauthenticated crash-free `doctor --json` readiness probe, progressive `discover -> resolve -> read/context (--fields projection) -> narrow write (--dry-run) -> read-only raw` escape hatch, exit `0` with `[]` on empty query matches, deterministic `ENV`/`config`/`flag` precedence, and zero interactive TTY hangs when `stdin` is non-TTY.
6. **Edge API/MCP Gateway & Control-Plane Rollouts:** Confirm API-key project/quota attribution is strictly separated from cryptographic caller authentication (`JWT` / `OAuth2` / `RFC 9449 DPoP`), verify `100%` gateway OIDC backend-auth injection before removing direct backend public bindings, block shared control-plane quota-metric removals until all active rollouts drain, and audit OpenAPI-to-MCP bridges for preserved `operationId` mapping, traversal-safe path-parameter translation, and per-route auth scopes.

## Kill-List
- HTTP `200 OK` wrapping `{ "error": ... }`, or leaked stack traces / SQL fragments.
- Silent observable changes under a patch/minor bump.
- Editing persisted `N-1` golden fixtures to force a failing compatibility test green.
- Non-TTY interactive CLI hangs, non-zero exit codes on empty `[]` query matches, API-key-as-caller-identity shortcuts, or premature quota-metric / backend-binding removal during gateway rollouts.

## Oracle / Self-Disproof
- **`N` / `N-1` Cross-Decode:** Decode `N-1` golden requests/events with `N` code AND decode `N` outputs with `N-1` decoders (ignore unknown optional fields); assert semantic equivalence of observables.
- **Adversarial Probe:** Replay an identical `Idempotency-Key` concurrently and with a mutated body; send oversized limits/payloads and malformed JSON; prove RFC 9457 / exit-code compliance.
- **Out-of-Tree `/tmp` CLI & Non-TTY Smoke Gate:** Invoke `doctor --json`, empty-match queries, and missing-credential commands from an out-of-tree `/tmp` working directory with non-TTY closed `stdin`; assert zero repo-`cwd` coupling, exit `0` + `[]` on empty queries, and immediate structured errors rather than prompt hangs.

## Hard Verdict
- **`PASS — Contract & Compatibility Verified`** only when schema diffs, observable diffs, SemVer bump, `N`/`N-1` proofs, and adversarial probes all succeed.
- Otherwise **`BLOCKED — Contract Regression`** citing exact breaking symbols, observables, or missing bounds.
