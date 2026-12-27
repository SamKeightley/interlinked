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
5. **CLI & SDK Hygiene:** Machine output on `stdout` (`--json`); diagnostics on `stderr`; generated SDK types compile against the new schema.

## Kill-List
- HTTP `200 OK` wrapping `{ "error": ... }`, or leaked stack traces / SQL fragments.
- Silent observable changes under a patch/minor bump.
- Editing persisted `N-1` golden fixtures to force a failing compatibility test green.

## Oracle / Self-Disproof
- **`N` / `N-1` Cross-Decode:** Decode `N-1` golden requests/events with `N` code AND decode `N` outputs with `N-1` decoders (ignore unknown optional fields); assert semantic equivalence of observables.
- **Adversarial Probe:** Replay an identical `Idempotency-Key` concurrently and with a mutated body; send oversized limits/payloads and malformed JSON; prove RFC 9457 / exit-code compliance.

## Hard Verdict
- **`PASS — Contract & Compatibility Verified`** only when schema diffs, observable diffs, SemVer bump, `N`/`N-1` proofs, and adversarial probes all succeed.
- Otherwise **`BLOCKED — Contract Regression`** citing exact breaking symbols, observables, or missing bounds.
