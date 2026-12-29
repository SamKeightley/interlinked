---
name: nix-and-hermetic-builds-assurance
description: "Checks flake locks, derivation purity, strictDeps cross-inputs, and closure hygiene. Use when editing Nix or Bazel hermetic builds. Skip app-only edits."
---

# Nix and Hermetic Build Assurance

Run a Quote-First lockfile, sandbox-purity, cross-input, and CI-parity check aligned with `.agents/rules/nix-and-hermetic-builds.md`.

## Ground Rules

- **Quote-First Evidence:** Cite exact `file:line` attributes for every input hash, `src` filter, build-input list, and CI workflow invocation.
- **Zero Ambient Host State:** Builds and evaluations must never touch network, `$HOME`, `builtins.currentTime`, `builtins.currentSystem`, or IFD.

## Steps

1. **Lockfile & Hash Integrity:** Confirm every flake, fetcher, or Bazel module input carries a pinned content hash with zero `fakeHash` placeholders.
2. **Sandbox Purity & Narrow `src`:** Confirm derivations respect `SOURCE_DATE_EPOCH`, ban IFD, and scope `src` via `lib.fileset.toSource` rather than whole-repo `self` / `./.`.
3. **`strictDeps = true` & Closure Guards:** Confirm `strictDeps = true` separates `nativeBuildInputs` from `buildInputs`, `disallowedReferences` blocks `-dev`/compiler bloat, and `final: prev:` overlays read modified attrs from `prev` and deps from `final`.
4. **CI & `passthru.tests` Parity:** Confirm `passthru.tests` and CI invoke the exact pinned environment (`nix flake check --no-write-lock-file`). Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
