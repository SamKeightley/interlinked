---
name: sdk-compat
description: Audits Hyrum's Law, SemVer, and consumer-smoke for public APIs. Use when changing a library or SDK surface. Skip app-only code.
---

# SDK Compatibility Audit

Apply `.agents/rules/library-and-sdk-craft.md`. Treat every observable public behavior as a compatibility surface (Hyrum's Law), then gate the release with SemVer and an out-of-workspace consumer smoke.

## Skip
Skip application-only code with no published crate, package, or SDK surface. Pair with `contract-and-compat` when HTTP/CLI/wire schemas also change.

## Steps
1. **Inventory the surface:** Diff public types, functions, feature flags, CLI flags, C-ABI symbols, error strings, defaults, and documented side effects against the last release.
2. **Classify with Hyrum's Law:** Mark additive vs breaking, including undocumented observables consumers may pin (field order, panic/error text, timing, log lines). Undocumented observables stay stable unless declared unstable.
3. **SemVer gate:** Run the ecosystem checker (`cargo-semver-checks`, API Extractor, `abidiff`, `apidiff`). Minor/patch releases must not break callers. Removals need a one-release deprecation alias unless that distorts the API.
4. **Consumer-smoke:** Build and run the standalone `consumer-smoke/` project outside the workspace so feature unification and path deps cannot hide breakage. Pin multi-package Git deps to one SHA or tag.
5. **Matrix & docs:** Verify MSRV/runtime matrix in CI. Compile and execute README and API examples.

## Verdict
Issue **`PASS — SDK Compatibility Verified`** with the diff tool, SemVer class, and consumer-smoke result. Otherwise **`BLOCKED`** citing the breaking observable.
