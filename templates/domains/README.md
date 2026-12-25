# Domain Packs (Opt-In Capability Overlays)

Domain packs add specialized engineering standards and on-demand skills for specific domains **without bloating root `AGENTS.md`**. Install only the packs your repository actually needs—either during initial bootstrap or incrementally on Day N via `BOOTSTRAP.md` (**Add Pack Mode**).

## Included Domain Packs

| Pack ID | Domain | Contents | Manifest |
| :--- | :--- | :--- | :--- |
| `testing-architecture` | Spec-First TDD & Mutation Hardening | Rule + `mutation-tdd` skill | [`testing-architecture/pack.json`](./testing-architecture/pack.json) |
| `architecture-health` | Structural Health & Day-1 Ratchet | Rule + `architecture-review` skill | [`architecture-health/pack.json`](./architecture-health/pack.json) |
| `ui-engineering` | UI/UX, HCI, Tokens & WCAG 2.2 AA | Rule + `ui-audit` skill | [`ui-engineering/pack.json`](./ui-engineering/pack.json) |
| `data-migrations` | Zero-Downtime DB & Data Contracts | Rule | [`data-migrations/pack.json`](./data-migrations/pack.json) |
| `observability` | Logging, Tracing & Day-2 Operability | Rule | [`observability/pack.json`](./observability/pack.json) |
| `devops-release` | Containers, CI Supply Chain & Releases | Rule | [`devops-release/pack.json`](./devops-release/pack.json) |

## How to Register a New Domain Pack

1. Create `templates/domains/<pack-id>/` with `pack.json`, `rules/<pack-id>.md`, and optional `skills/<skill-name>/SKILL.md`.
2. Include `indexEntries` in `pack.json` so installation appends links to `.agents/INDEX.md` (never inflating root `AGENTS.md`).
3. Register the pack in the root [`manifest.json`](../../manifest.json) under `"domains"`.
