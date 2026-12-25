---
description: Reusable library and SDK standards covering public-surface minimalism, SemVer and additive feature flags, MSRV/runtime matrices, C-ABI/SONAME stability, SPDX headers, and runnable doctests.
---

# Library & SDK Craftsmanship Standards

- **Public-surface minimalism & sealed extension points:** Keep items, struct fields, and modules private by default; expose only the narrowest cohesive API, use sealed traits, private constructors, or `#[non_exhaustive]` markers to preserve forward evolution, and never leak unstable third-party dependency types in public signatures unless intentionally re-exported.
- **Strict SemVer & additive feature flags:** Gate releases with automated API compatibility checks (`cargo-semver-checks`, API Extractor, `abidiff`, `apidiff`) so minor and patch releases never break downstream callers; keep optional feature flags strictly additive so enabling any feature combination never disables behavior or breaks compilation.
- **Explicit MSRV / runtime support matrix:** Document and verify the exact Minimum Supported Rust/Python/Node/JVM/compiler version and target platform matrix in CI; treat bumping MSRV or dropping a runtime target as a deliberate, policy-governed release note item.
- **C-ABI & SONAME stability (where exported):** Pin exported C-ABI layouts, calling conventions, default hidden symbol visibility (`-fvisibility=hidden`), and shared-library `SONAME`/symbol versions; never reorder or resize exported ABI structs without bumping the ABI major version.
- **SPDX license hygiene & runnable docs:** Include accurate SPDX license identifiers/headers on published artifacts, keep transitive dependency weight minimal, and compile and execute every README quickstart and API doc example in CI via doctests.
