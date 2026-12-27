# Bundle Budget Checklist

Use with `bundle-budget`.

## Build

- [ ] Measurement uses the production build (`pnpm build` or the repo equivalent).
- [ ] Lockfile and package manager match the repo; no mixed `npm`/`pnpm`/`yarn` installs.
- [ ] Source maps are generated for analysis but not required in the public budget unless the repo ships them.

## Sizes

- [ ] Entry JS and CSS sizes are recorded raw and compressed (Brotli or gzip).
- [ ] Each changed route's lazy chunks are recorded the same way.
- [ ] Shared/vendor chunks are listed; unexpected growth is explained.
- [ ] Before vs After deltas are in the report.

## Splitting and waste

- [ ] Routes split at the router boundary.
- [ ] Static or content pages do not download unused client JS.
- [ ] The same library is not bundled twice (duplicate React, duplicate date libs).
- [ ] New dependencies are justified against the budget; prefer platform APIs.
- [ ] Dead client code from removed routes is gone from the production graph.

## Assets

- [ ] Fonts are subsetted; unused weights are not shipped.
- [ ] Images on the critical path have modern formats and explicit dimensions.
- [ ] Hashed static assets can be cached immutably; the budget does not hide a cache-bust of the whole app on every deploy unless intended.

## Gate

- [ ] Documented ceilings exist, or the previous baseline is the temporary ceiling.
- [ ] Any ceiling breach is `BLOCKED` unless the user approved a new budget.
