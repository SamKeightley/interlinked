---
description: Nix and hermetic-build standards covering locked inputs, pure derivations, native versus target build inputs, SOURCE_DATE_EPOCH, and CI/dev-shell parity.
---

# Nix & Hermetic Build Standards

- **Locked inputs:** Pin every flake or module input with a content hash. Reject floating tarballs and placeholder hashes.
- **Pure derivations:** Builds must not read ambient `$HOME`, network, or wall-clock time. Use `SOURCE_DATE_EPOCH` for timestamps.
- **Native vs target inputs & `strictDeps = true`:** Set `strictDeps = true` on `stdenv.mkDerivation` packages so build-machine compilers and code generators (`nativeBuildInputs`, `depsBuildBuild`) never leak onto the host/target link line (`buildInputs`), verified under `pkgsCross` cross-compilation.
- **Closure bloat guards (`disallowedReferences`):** Split runtime and header outputs (`outputs = [ "out" "dev" ]`) and declare `disallowedReferences` / `disallowedRequisites` so compilers, `-dev` inputs, and raw source trees never leak into runtime closures.
- **Zero Import-From-Derivation (IFD) & narrow `lib.fileset.toSource`:** Forbid IFD (reading build outputs during Nix evaluation) and never pass whole-repo `src = self;` or `src = ./.;`—filter `src` precisely via `lib.fileset.toSource` so doc or CI edits never bust derivation caches.
- **Lazy `final: prev:` overlays & `passthru.tests`:** In overlays (`final: prev:`), read the attribute being modified from `prev` (avoiding infinite recursion) while pulling cross-package dependencies from `final`, and attach `passthru.tests` wired into `nix flake check`.
- **CI parity:** CI must run checks inside the same pinned hermetic environment used locally.
