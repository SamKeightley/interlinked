---
name: bundle-budget
description: Measures JS and CSS bundles against route budgets, splitting, and unused client code. Applies when changing frontend deps or routes. Skip server-only Node work.
---

# Measure Frontend Bundle Budgets

Prove a TypeScript/Node frontend change stays inside route and asset budgets.

Read [references/budget-checklist.md](references/budget-checklist.md) for the measurement checklist.

## Ground Rules

- **Measure the production build:** Dev bundles are not evidence.
- **Budgets are per route:** A small main chunk with a huge lazy route still fails.
- Pair with `web-implement` when headers, caching, or rendering mode also change.

## Steps

1. **Record the baseline:** Production-build the current mainline (or last green) and note entry, route, and shared chunk sizes (raw and compressed).
2. **Build the change:** Same command, same env. Diff chunk names, sizes, and newly pulled dependencies.
3. **Check splitting:** Route-level splits exist. Static/content routes do not download unused client JS. Shared vendor chunks are intentional.
4. **Gate the budget:** Compare against the repo's documented ceilings (or the previous baseline if none exist). Flag new large dependencies, duplicate copies of the same library, and uncompressed assets served as the only option.
5. **Report:** Command, Before vs After sizes, budget ceilings, and `PASS` or `BLOCKED`.
