---
name: stacked-change-and-monorepo
description: Use when diffs exceed 250 net LOC, span three or more modules, or alter shared workspace dependencies. Skip when landing small single-module fixes.
---

# Stacked Changes and Monorepo Hygiene

Decompose cross-module changes along Call-DAG cut-vertices into prefix-compilable `<=250` LOC slices while preserving monorepo Single-Version Policy.

## Ground Rules

- **Strict `<=250` Net Non-Mechanical LOC per Slice:** Isolate mechanical codemods/renames from semantic logic edits so reviewers inspect one morphism at a time (`interlinked pr-check --target . --max-loc 250`).
- **Prefix-Compilable DAG Law:** Every prefix (`C1`, `C1+C2`, `C1+C2+C3`, `C1..C4`) must compile and pass tests independently to preserve `git bisect` and speculative merge trains.
- **Single-Version Policy (SVP):** Pin dependencies once at the workspace root (`workspace = true` / `workspace:*`); never introduce duplicate semver versions in member packages.

## 4-Slice Cut-Vertex Decomposition

| Slice | Morphism Contract (`<=250` LOC Each) |
| - | - |
| **`[1/4 seam]`** | Introduce additive trait, adapter, or nullable schema seam with zero behavior change. |
| **`[2/4 dual-verify]`** | Land new implementation behind seam plus differential `f_old(x)==f_new(x)` parity tests. |
| **`[3/4 cutover]`** | Switch callers or default feature flag to the new path; verify reverse consumers. |
| **`[4/4 gc]`** | Delete dead legacy code, temporary compatibility shims, and retired flags. |

## Verification Steps

1. Condense cyclic symbol edits into one Strongly Connected Component slice and order slices bottom-up (callees/types before callers).
2. Run `interlinked impact --target . --files <csv>` and execute affected downstream consumer tests at every slice boundary before stacking the next slice.
