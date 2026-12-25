# Stack Packs (Modular Overlays)

Stack packs extend the stack-agnostic core with language-, framework-, or platform-specific rules, skills, and detection hints (for example: `typescript-node`, `python`, `cloudflare-workers`, `go`).

## How a Pack Is Structured

Create a directory under `templates/stacks/<pack-id>/` following [`_example-pack/`](./_example-pack/pack.json):

```text
templates/stacks/<pack-id>/
├── pack.json                  # Pack metadata, detection hints, and file mappings
├── rules/
│   └── <pack-id>.md           # Concise stack-specific conventions (no generic filler)
└── skills/                    # Optional stack-specific workflows
    └── <skill-name>/SKILL.md
```

## How to Register a New Pack

1. Create `templates/stacks/<pack-id>/` with `pack.json` and its rule/skill files.
2. Add an entry to the `"packs"` array in the root [`manifest.json`](../../manifest.json):

```json
{
  "id": "typescript-node",
  "name": "TypeScript / Node",
  "manifest": "templates/stacks/typescript-node/pack.json",
  "detectFiles": ["package.json", "tsconfig.json"]
}
```

3. Keep pack rules focused strictly on **stack-specific** pitfalls, tooling conventions, and verification steps—never repeat rules that already live in `templates/core/.agents/rules/`.
