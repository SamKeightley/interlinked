---
description: Nix and hermetic-build standards covering locked inputs, pure derivations, native versus target build inputs, SOURCE_DATE_EPOCH, and CI/dev-shell parity.
---

# Nix & Hermetic Build Standards

- **Locked inputs:** Pin every flake or module input with a content hash. Reject floating tarballs and placeholder hashes.
- **Pure derivations:** Builds must not read ambient `$HOME`, network, or wall-clock time. Use `SOURCE_DATE_EPOCH` for timestamps.
- **Native vs target inputs:** Compilers and generators that run on the build machine belong in native build inputs. Libraries linked into the artifact belong in target build inputs.
- **CI parity:** CI must run checks inside the same pinned hermetic environment used locally.
