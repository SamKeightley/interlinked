# Stack Packs (Modular Overlays)

Stack packs extend the stack-agnostic core with language-, framework-, or platform-specific deterministic assurance gates, kill-lists, and fuzz/PBT standards.

## Included Packs (17 Packs)

| Pack ID | Language / Compute Stack | Auto-Detect Markers | Manifest |
| :--- | :--- | :--- | :--- |
| `rust` | Rust | `Cargo.toml` | [`rust/pack.json`](./rust/pack.json) (`unsafe-review`) |
| `typescript-node` | TypeScript / Node | `tsconfig.json`, `package.json` | [`typescript-node/pack.json`](./typescript-node/pack.json) (`bundle-budget`) |
| `python` | Python | `pyproject.toml`, `requirements.txt` | [`python/pack.json`](./python/pack.json) |
| `go` | Go | `go.mod` | [`go/pack.json`](./go/pack.json) |
| `c-cpp` | C / C++ | `CMakeLists.txt`, `meson.build`, `compile_commands.json` | [`c-cpp/pack.json`](./c-cpp/pack.json) |
| `gpu-shaders` | GPU Shaders (WGSL / Slang / HLSL / CUDA / GLSL) | `*.wgsl`, `*.slang`, `*.hlsl`, `*.cu`, `*.glsl` | [`gpu-shaders/pack.json`](./gpu-shaders/pack.json) (`shader-validate`) |
| `zig` | Zig | `build.zig`, `build.zig.zon` | [`zig/pack.json`](./zig/pack.json) |
| `csharp-dotnet` | C# / .NET | `*.csproj`, `*.sln`, `*.slnx`, `Directory.Build.props` | [`csharp-dotnet/pack.json`](./csharp-dotnet/pack.json) |
| `java-kotlin-jvm` | Java / Kotlin (JVM) | `pom.xml`, `build.gradle`, `build.gradle.kts`, `settings.gradle.kts` | [`java-kotlin-jvm/pack.json`](./java-kotlin-jvm/pack.json) |
| `sql` | SQL (PostgreSQL / SQLite) | `*.sql`, `sqlc.yaml`, `sqitch.plan`, `flyway.conf`, `alembic.ini` | [`sql/pack.json`](./sql/pack.json) |
| `shell-and-automation` | Shell, PowerShell, Make/Just & GitHub Actions | `Makefile`, `justfile`, `*.sh`, `*.ps1`, `.github/workflows/*.yml` | [`shell-and-automation/pack.json`](./shell-and-automation/pack.json) |
| `swift-apple` | Swift / Apple Platforms | `Package.swift`, `*.xcodeproj`, `*.xcworkspace` | [`swift-apple/pack.json`](./swift-apple/pack.json) |
| `dart-flutter` | Dart / Flutter | `pubspec.yaml` | [`dart-flutter/pack.json`](./dart-flutter/pack.json) |
| `elixir-beam` | Elixir / BEAM (OTP) | `mix.exs` | [`elixir-beam/pack.json`](./elixir-beam/pack.json) |

| `wasm-wasi` | WebAssembly / WASI | `*.wit`, Wasm targets | [`wasm-wasi/pack.json`](./wasm-wasi/pack.json) (`wasm-wasi-assurance`) |

| `nix-and-hermetic-builds` | Nix / Bazel hermetic builds | `flake.nix`, `MODULE.bazel` | [`nix-and-hermetic-builds/pack.json`](./nix-and-hermetic-builds/pack.json) (`nix-and-hermetic-builds-assurance`) |

| `functional-typed` | OCaml / Haskell / Gleam / F# / Scala | `dune-project`, `*.cabal`, `gleam.toml` | [`functional-typed/pack.json`](./functional-typed/pack.json) (`functional-typed-assurance`) |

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

3. Keep pack rules focused strictly on **stack-specific** deterministic gates, language footguns, and verification tools—never repeat universal rules from `templates/core/.agents/rules/`. Validate Ring 1 & Ring 2 packs against [`pack.schema.json`](../../pack.schema.json) via `python interlinked.py validate-pack --pack templates/stacks/<pack-id>/pack.json`.
