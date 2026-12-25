# Stack Packs (Modular Overlays)

Stack packs extend the stack-agnostic core with language-, framework-, or platform-specific deterministic assurance gates, kill-lists, and fuzz/PBT standards.

## Included Packs

| Pack ID | Language / Stack | Auto-Detect Markers | Manifest |
| :--- | :--- | :--- | :--- |
| `rust` | Rust | `Cargo.toml` | [`rust/pack.json`](./rust/pack.json) |
| `typescript-node` | TypeScript / Node | `tsconfig.json`, `package.json` | [`typescript-node/pack.json`](./typescript-node/pack.json) |
| `python` | Python | `pyproject.toml`, `requirements.txt` | [`python/pack.json`](./python/pack.json) |
| `go` | Go | `go.mod` | [`go/pack.json`](./go/pack.json) |
| `c-cpp` | C / C++ | `CMakeLists.txt`, `meson.build`, `compile_commands.json` | [`c-cpp/pack.json`](./c-cpp/pack.json) |

## How a Pack Is Structured

Create a directory under `templates/stacks/<pack-id>/` following [`_example-pack/`](./_example-pack/pack.json):

```text
templates/stacks/<pack-id>/
├── pack.json                  # Pack metadata, detection hints, commands, & file mappings
├── rules/
│   └── <pack-id>.md           # Concise stack-specific assurance standards (no generic filler)
└── skills/                    # Optional stack-specific workflows
    └── <skill-name>/SKILL.md
```

## How to Register a New Pack

1. Create `templates/stacks/<pack-id>/` with `pack.json` and its rule/skill files.
2. Add an entry to the `"packs"` array in the root [`manifest.json`](../../manifest.json):

```json
{
  "id": "my-stack",
  "name": "My Stack",
  "manifest": "templates/stacks/my-stack/pack.json",
  "detectFiles": ["my-stack.config.json"]
}
```

3. Keep pack rules focused strictly on **stack-specific** deterministic gates, language footguns, and verification tools—never repeat universal rules from `templates/core/.agents/rules/`.
