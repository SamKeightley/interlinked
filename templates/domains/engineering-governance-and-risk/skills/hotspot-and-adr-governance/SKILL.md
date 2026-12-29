---
name: hotspot-and-adr-governance
description: Use when adding workspace dependencies, changing public schemas, triaging debt hotspots, or writing ADRs. Skip when fixing isolated local unit bugs.
---

# Hotspot Economics, ADR Falsification, and Risk Governance

Concentrate engineering effort on high-interest churn hotspots while governing irreversible dependency/schema changes with falsifiable ADRs.

## Ground Rules

- **Hotspot Interest Law:** Technical debt accrues interest strictly at `Churn_90d * (1 + 1.5 * BugfixCommits) * ln(1 + BranchTokens)`. Prioritize top-decile hotspots and leave zero-churn ugly legacy modules untouched.
- **ADR on Dependency or Schema Expansion:** Adding a workspace dependency, public wire/DB schema, or new persistence boundary requires a concise ADR in `docs/decisions/` listing rejected `std`/in-tree alternatives and a quantitative **Falsification Trigger** (`revisit when X exceeds Y`).
- **Zero Orphan `TODO` Debt:** Tactical compromises must register `Debt Principal`, ongoing `Interest Risk`, and a concrete `Retire-When Trigger` in `docs/assurance-ledger.md`.

## Governance Workflow

1. **Pre-Change Audit:** Check `interlinked doctor --target .` and `docs/decisions/TOMBSTONES.md` before proposing structural or dependency additions.
2. **Batch & Coupling Ratchet:** Keep slices `<= 250-400` net LOC (`interlinked pr-check --target . --max-loc 400`) and ensure hotspot complexity trends monotonically downward on touched hotspots.
3. **COE Gate Graduation:** After any escaped defect or revert, convert the root cause into a zero-token `fitness.json` rule, compile gate, or regression test rather than adding ambient prose warnings.
