---
name: challenge-and-frame
description: Use when framing ambiguous, architectural, or greenfield tasks before editing code. Skip when fixing isolated bugs or running local mechanical edits.
---

# Challenge and Frame

Audit premises, irreversible boundaries, and security posture before writing production schemas, routes, or multi-module code.

## Ground Rules

- **Premise Before Mechanism:** Defeat XY-problem drift by verifying the unsolved pain before implementing a requested workaround.
- **Tombstone Check:** Inspect `docs/decisions/TOMBSTONES.md` and `AGENTS.md` landmines first so previously falsified designs are never repeated.
- **Bounded Assumptions:** Cap unverified load-bearing `[ASSUMPTION]` items at `<= 3` and list explicit non-goals upfront.

## Steps

1. **XY-Premise & Smallest Journey Audit:**
   - State one line: `Target Actor | Unsolved Pain | Smallest Verifiable Journey`.
   - If a 10-line index, config, or existing primitive solves the pain without new architecture, propose that path first.
2. **Type-1 vs. Type-2 Door Classification (Bezos):**
   - **Type-1 One-Way Doors** (public wire codecs, DB schemas, auth models, workspace dependencies): pause and present a 3-option trade-off table (`Option | Win | Cost / Failure Mode`) before committing code.
   - **Type-2 Two-Way Doors** (internal helpers, local data structures): pick the simplest clean default, tag `[ASSUMPTION]`, and proceed without stalling.
3. **Mandatory 4-Cell Anti-Vibe-Coding Matrix (Required Before Schema or Route Writes):**

| Cell | Mandatory Pre-Code Declaration |
| - | - |
| **PII / Data Class** | Classify payload (`Public`, `Internal`, `Confidential PII`, `Regulated Secret`) and log-redaction rule. |
| **Residency** | Pin storage, backup, cache, and inference region boundaries (`Sovereign Fence` vs. `Global`). |
| **Tenant-RLS** | Enforce deny-by-default Row-Level Security and bind queries/caches to verified principal `tenant_id`. |
| **Store / IP Gate** | Verify SPDX clean-room license parity and App/Web Store permission or dynamic-code constraints. |

4. **Exit Gate:** Lock one testable vertical walking-skeleton acceptance contract before transitioning into implementation.
