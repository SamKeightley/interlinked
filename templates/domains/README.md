# Domain Packs (Opt-In Capability Overlays)

Domain packs add specialized engineering standards and on-demand skills for orthogonal engineering traits **without bloating root `AGENTS.md`**. Install only the packs matching your repository's real traits—either during initial bootstrap or incrementally on Day N via `BOOTSTRAP.md` (**Add Pack Mode**).

## Included Domain Packs (14 Packs)

### Application, Web & Delivery Engineering

| Pack ID | Engineering Trait / Domain | Contents | Manifest |
| :--- | :--- | :--- | :--- |
| `testing-architecture` | Spec-First TDD & Mutation Hardening | Rule + `mutation-tdd` skill | [`testing-architecture/pack.json`](./testing-architecture/pack.json) |
| `architecture-health` | Structural Health, Modularization & Pattern Selection | Rule + `architecture-review`, `design-and-modularize` | [`architecture-health/pack.json`](./architecture-health/pack.json) |
| `ui-engineering` | UI/UX, HCI, Tokens & WCAG 2.2 AA | Rule + `ui-audit` skill | [`ui-engineering/pack.json`](./ui-engineering/pack.json) |
| `web-engineering` | Web Platform, Security Headers, Caching & SEO | Rule + `web-audit` skill | [`web-engineering/pack.json`](./web-engineering/pack.json) |
| `api-design` | API, Protocol & CLI Contract Design | Rule | [`api-design/pack.json`](./api-design/pack.json) |
| `legacy-migration` | Legacy Codebase & Git History Migration | Rule + `legacy-modernize` skill | [`legacy-migration/pack.json`](./legacy-migration/pack.json) |
| `data-migrations` | Zero-Downtime DB & Data Contracts | Rule | [`data-migrations/pack.json`](./data-migrations/pack.json) |
| `observability` | Logging, Tracing & Day-2 Operability | Rule | [`observability/pack.json`](./observability/pack.json) |
| `devops-release` | Containers, CI Supply Chain & Releases | Rule | [`devops-release/pack.json`](./devops-release/pack.json) |

### High-Assurance Systems & Foundations

| Pack ID | Engineering Trait / Domain | Contents | Manifest |
| :--- | :--- | :--- | :--- |
| `crypto-and-protocols` | Cryptography, Wire Protocols & Deterministic State | Rule + `protocol-audit` skill | [`crypto-and-protocols/pack.json`](./crypto-and-protocols/pack.json) |
| `systems-and-hardware` | Real-Time Loops, GPU, Audio DSP, Embedded, Drivers & FFI | Rule + `realtime-budget-audit` skill | [`systems-and-hardware/pack.json`](./systems-and-hardware/pack.json) |
| `parsers-compilers-and-provers` | Parsers, Codecs, DSLs, Analyzers, Compilers & Provers | Rule + `translator-verify` skill | [`parsers-compilers-and-provers/pack.json`](./parsers-compilers-and-provers/pack.json) |
| `concurrency-and-resilience` | Concurrency, Backpressure & Crash-Safe Persistence | Rule | [`concurrency-and-resilience/pack.json`](./concurrency-and-resilience/pack.json) |
| `networking-and-transport` | Networking, P2P, DoS Defense & Seeded DST | Rule + `network-audit` skill | [`networking-and-transport/pack.json`](./networking-and-transport/pack.json) |

## How to Register a New Domain Pack

1. Create `templates/domains/<pack-id>/` with `pack.json`, `rules/<pack-id>.md`, and optional `skills/<skill-name>/SKILL.md`.
2. Include `indexEntries` in `pack.json` (using paths relative to `.agents/INDEX.md`, e.g., `./rules/<id>.md` and `./skills/<name>/SKILL.md`) so installation registers cleanly without inflating root `AGENTS.md`.
3. Register the pack in the root [`manifest.json`](../../manifest.json) under `"domains"`.
