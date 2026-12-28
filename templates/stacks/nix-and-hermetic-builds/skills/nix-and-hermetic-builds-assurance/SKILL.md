---
name: nix-and-hermetic-builds-assurance
description: Checks flake locks, derivation purity, and native vs target inputs. Use when editing Nix or Bazel hermetic builds. Skip app-only source edits.
---

# Nix and Hermetic Build Assurance

Verify a hermetic build change stays locked, pure, and CI-identical.

## Steps

1. Confirm every input is locked with a content hash and no placeholder remains.
2. Confirm derivations do not read network, `$HOME`, or wall-clock time.
3. Confirm native build inputs and target build inputs are separated for cross builds.
4. Confirm CI invokes the same pinned environment as local checks. Report `PASS` or `BLOCKED`.
