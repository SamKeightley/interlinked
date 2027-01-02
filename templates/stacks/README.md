# Stack Packs (Modular Overlays)

Stack packs extend the stack-agnostic core with language-, framework-, or platform-specific deterministic assurance gates, kill-lists, and fuzz/PBT standards.

## Included Packs (19 Packs)

| Pack ID | Language / Compute Stack | Auto-Detect Markers | Manifest | Passive Rule | Active Skill(s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `rust` | Rust | `Cargo.toml` | [`rust/pack.json`](./rust/pack.json) | [`rules/rust.md`](./rust/rules/rust.md) | [`skills/unsafe-review/SKILL.md`](./rust/skills/unsafe-review/SKILL.md) |
| `blood` | Blood | `package.blood`, `workspace.blood`, `blood-lint.json`, `*.blood` | [`blood/pack.json`](./blood/pack.json) | [`rules/blood.md`](./blood/rules/blood.md) | [`skills/blood-assurance/SKILL.md`](./blood/skills/blood-assurance/SKILL.md) |
| `typescript-node` | TypeScript / Node | `tsconfig.json`, `package.json` | [`typescript-node/pack.json`](./typescript-node/pack.json) | [`rules/typescript-node.md`](./typescript-node/rules/typescript-node.md) | [`skills/node-runtime-and-type-audit/SKILL.md`](./typescript-node/skills/node-runtime-and-type-audit/SKILL.md), [`skills/bundle-budget/SKILL.md`](./typescript-node/skills/bundle-budget/SKILL.md) |
| `python` | Python | `pyproject.toml`, `requirements.txt` | [`python/pack.json`](./python/pack.json) | [`rules/python.md`](./python/rules/python.md) | [`skills/python-boundary-and-type-audit/SKILL.md`](./python/skills/python-boundary-and-type-audit/SKILL.md) |
| `go` | Go | `go.mod` | [`go/pack.json`](./go/pack.json) | [`rules/go.md`](./go/rules/go.md) | [`skills/go-race-and-leak-audit/SKILL.md`](./go/skills/go-race-and-leak-audit/SKILL.md) |
| `c-cpp` | C / C++ | `CMakeLists.txt`, `meson.build`, `compile_commands.json` | [`c-cpp/pack.json`](./c-cpp/pack.json) | [`rules/c-cpp.md`](./c-cpp/rules/c-cpp.md) | [`skills/c-cpp-memory-and-abi-audit/SKILL.md`](./c-cpp/skills/c-cpp-memory-and-abi-audit/SKILL.md) |
| `gpu-shaders` | GPU Shaders (WGSL / Slang / HLSL / CUDA / GLSL / Metal) | `*.wgsl`, `*.slang`, `*.hlsl`, `*.cu`, `*.glsl`, `*.metal` | [`gpu-shaders/pack.json`](./gpu-shaders/pack.json) | [`rules/gpu-shaders.md`](./gpu-shaders/rules/gpu-shaders.md) | [`skills/shader-validate/SKILL.md`](./gpu-shaders/skills/shader-validate/SKILL.md) |
| `zig` | Zig | `build.zig`, `build.zig.zon` | [`zig/pack.json`](./zig/pack.json) | [`rules/zig.md`](./zig/rules/zig.md) | [`skills/zig-alloc-and-abi-audit/SKILL.md`](./zig/skills/zig-alloc-and-abi-audit/SKILL.md) |
| `csharp-dotnet` | C# / .NET | `*.csproj`, `*.sln`, `*.slnx`, `Directory.Build.props` | [`csharp-dotnet/pack.json`](./csharp-dotnet/pack.json) | [`rules/csharp-dotnet.md`](./csharp-dotnet/rules/csharp-dotnet.md) | [`skills/dotnet-async-and-platform-audit/SKILL.md`](./csharp-dotnet/skills/dotnet-async-and-platform-audit/SKILL.md) |
| `java-kotlin-jvm` | Java / Kotlin (JVM) | `pom.xml`, `build.gradle`, `build.gradle.kts`, `settings.gradle.kts` | [`java-kotlin-jvm/pack.json`](./java-kotlin-jvm/pack.json) | [`rules/java-kotlin-jvm.md`](./java-kotlin-jvm/rules/java-kotlin-jvm.md) | [`skills/jvm-concurrency-and-null-audit/SKILL.md`](./java-kotlin-jvm/skills/jvm-concurrency-and-null-audit/SKILL.md) |
| `sql` | SQL (PostgreSQL / SQLite) | `*.sql`, `sqlc.yaml`, `sqitch.plan`, `flyway.conf`, `alembic.ini` | [`sql/pack.json`](./sql/pack.json) | [`rules/sql.md`](./sql/rules/sql.md) | [`skills/sql-plan-and-lock-audit/SKILL.md`](./sql/skills/sql-plan-and-lock-audit/SKILL.md) |
| `shell-and-automation` | Shell, PowerShell, Make/Just & GitHub Actions | `Makefile`, `justfile`, `*.sh`, `*.ps1`, `.github/workflows/*.yml` | [`shell-and-automation/pack.json`](./shell-and-automation/pack.json) | [`rules/shell-and-automation.md`](./shell-and-automation/rules/shell-and-automation.md) | [`skills/shell-and-ci-audit/SKILL.md`](./shell-and-automation/skills/shell-and-ci-audit/SKILL.md) |
| `swift-apple` | Swift / Apple Platforms | `Package.swift`, `*.xcodeproj`, `*.xcworkspace` | [`swift-apple/pack.json`](./swift-apple/pack.json) | [`rules/swift-apple.md`](./swift-apple/rules/swift-apple.md) | [`skills/swift-concurrency-and-arc-audit/SKILL.md`](./swift-apple/skills/swift-concurrency-and-arc-audit/SKILL.md) |
| `dart-flutter` | Dart / Flutter | `pubspec.yaml` | [`dart-flutter/pack.json`](./dart-flutter/pack.json) | [`rules/dart-flutter.md`](./dart-flutter/rules/dart-flutter.md) | [`skills/flutter-frame-and-lifecycle-audit/SKILL.md`](./dart-flutter/skills/flutter-frame-and-lifecycle-audit/SKILL.md) |
| `elixir-beam` | Elixir / BEAM (OTP) | `mix.exs` | [`elixir-beam/pack.json`](./elixir-beam/pack.json) | [`rules/elixir-beam.md`](./elixir-beam/rules/elixir-beam.md) | [`skills/otp-supervision-and-mailbox-audit/SKILL.md`](./elixir-beam/skills/otp-supervision-and-mailbox-audit/SKILL.md) |
| `wasm-wasi` | WebAssembly / WASI | `*.wit`, Wasm targets | [`wasm-wasi/pack.json`](./wasm-wasi/pack.json) | [`rules/wasm-wasi.md`](./wasm-wasi/rules/wasm-wasi.md) | [`skills/wasm-wasi-assurance/SKILL.md`](./wasm-wasi/skills/wasm-wasi-assurance/SKILL.md) |
| `nix-and-hermetic-builds` | Nix / Bazel hermetic builds | `flake.nix`, `MODULE.bazel` | [`nix-and-hermetic-builds/pack.json`](./nix-and-hermetic-builds/pack.json) | [`rules/nix-and-hermetic-builds.md`](./nix-and-hermetic-builds/rules/nix-and-hermetic-builds.md) | [`skills/hermetic-build-audit/SKILL.md`](./nix-and-hermetic-builds/skills/hermetic-build-audit/SKILL.md), [`skills/nix-and-hermetic-builds-assurance/SKILL.md`](./nix-and-hermetic-builds/skills/nix-and-hermetic-builds-assurance/SKILL.md) |
| `functional-typed` | OCaml / Haskell / Gleam / F# / Scala | `dune-project`, `*.cabal`, `gleam.toml` | [`functional-typed/pack.json`](./functional-typed/pack.json) | [`rules/functional-typed.md`](./functional-typed/rules/functional-typed.md) | [`skills/functional-typed-assurance/SKILL.md`](./functional-typed/skills/functional-typed-assurance/SKILL.md) |
| `react-native-modern` | React Native / Expo (JSI, Fabric, Hermes) | `metro.config.js`, `react-native.config.js`, `app.config.ts` | [`react-native-modern/pack.json`](./react-native-modern/pack.json) | — | [`skills/react-native-jsi-fabric/SKILL.md`](./react-native-modern/skills/react-native-jsi-fabric/SKILL.md) |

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

3. Keep pack rules focused strictly on **stack-specific** deterministic gates, language footguns, and verification tools—never repeat universal rules from `templates/core/.agents/rules/`. Validate Ring 1 & Ring 2 packs against [`pack.schema.json`](../../pack.schema.json) via `interlinked validate-pack --pack templates/stacks/<pack-id>/pack.json`.
