---
name: hermetic-build-audit
description: "Audits Nix/Bazel strictDeps cross-inputs, closure bloat, IFD/fileset purity, and overlay recursion. Use on build diffs. Skip app-only code edits."
---

# Audit Nix and Hermetic Build Purity, Closures, and Cross-Inputs

Run a Quote-First hermeticity, cross-compilation splice, closure-reference, and evaluation-purity audit aligned with `.agents/rules/nix-and-hermetic-builds.md`.

## Ground Rules

- **Quote-First Derivation Proof:** Cite exact `file:line` attributes for every fetcher/lock hash, `src` filter, build input list, output closure guard, and overlay binding.
- **Evaluation & Sandbox Hermeticity:** Neither evaluation nor build actions may depend on ambient `$HOME`, network, wall-clock time, host CPU, or Import-From-Derivation (IFD).
- **Minimal Input & Output Closures:** Unfiltered whole-repo `src` invalidates caches on doc edits; leaked `-dev`/compiler references bloat runtime images.

## Steps

1. **Locked Hashes & Impure Builtin Ban:** Quote every external input and fetcher. Reject placeholder hashes (`lib.fakeHash`), floating URLs, `$HOME`/network reads, `builtins.currentTime`, `builtins.currentSystem`, and non-`SOURCE_DATE_EPOCH` timestamps.
2. **`strictDeps = true` Cross-Compilation Splice:** Verify derivations set `strictDeps = true`, placing build-machine compilers/codegens in `nativeBuildInputs` (`depsBuildBuild` where needed) and host-linked libraries in `buildInputs` (or Bazel `exec` vs `target` transitions).
3. **Runtime Closure & Reference Hygiene:** Confirm split outputs (`outputs = [ "out" "dev" ]`) and `disallowedReferences` / `disallowedRequisites` prevent compilers, `-dev` headers, or raw `src` trees from leaking into runtime closures.
4. **Zero IFD & Narrow `lib.fileset.toSource`:** Reject IFD (reading `.drv` build outputs during Nix evaluation) and whole-tree `src = self;` or `src = ./.;` inputs—scope `src` via `lib.fileset.toSource` (`lib.fileset.unions [...]`).
5. **Lazy `final: prev:` Overlays, `passthru.tests` & Gates:** In `final: prev:` overlays, read overridden attributes from `prev` (preventing infinite recursion) and cross-package dependencies from `final`; wire `passthru.tests` into `checks`, run `nix flake check --no-write-lock-file` and `nixfmt --check .`, and report `PASS` or `BLOCKED` with quoted `file:line` evidence.
