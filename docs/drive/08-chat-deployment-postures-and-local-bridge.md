# Notebook Conversations 2 & 8 — Deployment Postures, Concentric Packaging & Local-Bridge MCP Portal

- **Source Conversation 2:** [Interlinked Deployment Architecture](https://gemini.google.com/app/51816a1a3d09924e) (1 Turn, 2026-12-29)
- **Source Conversation 8:** [Inaccessible Chat Link — Local-Bridge Cloud-to-Machine MCP Portal](https://gemini.google.com/app/55feeb4b01bbbce7) (4 Turns, 2026-12-27)
- **Notebook Container:** `Interlinked` Gemini Notebook (`d83b5169-3432-441a-9ca9-4373f2383068`)
- **Primary Repository:** [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked)
- **Companion Workspace Specifications:** [00-workspace-overview-and-roadmap.md](./00-workspace-overview-and-roadmap.md) | [01-interlinked-v22-architecture.md](./01-interlinked-v22-architecture.md) | [01-git-native-shared-cortex-architecture.md](./01-git-native-shared-cortex-architecture.md) | [06-site-implementation-plan.md](./06-site-implementation-plan.md) | [07-chat-sovereign-forge-and-agent-workflows.md](./07-chat-sovereign-forge-and-agent-workflows.md) | [09-chat-specializations-and-stria-mesh-deep-dives.md](./09-chat-specializations-and-stria-mesh-deep-dives.md)

---

# Part I — Notebook Conversation 2: `Interlinked Deployment Architecture`

## 1. Architectural Thesis: "One Static Binary, Concentric Opt-In Rings"

`Interlinked` has evolved from a static `AGENTS.md` prompt template into a full-stack cybernetic engineering runtime combining a zero-dependency pure-Rust hook and OS-sandbox engine, a 26-family Latent Primitives (`templates/primitives.json`) and 12-pillar Specializations (`templates/specializations.json`) quotient compiler, an invisible `$GIT_COMMON_DIR/interlinked/cortex.bin` Repo Cortex, the `Stria` concrete-syntax layer VCS, `interlinked lsp`, `interlinked acp-proxy`, a `127.0.0.1` visual cockpit (`interlinked ui`), and an optional local SLM coordinator sidecar (`interlinked-brain`).

Funneling every user through `cargo install` or enforcing strict `AwaitingRed` / `strict-no-net` typestate locks on Day 1 creates severe adoption friction. Conversation 2 establishes a three-part deployment architecture:
1. **Three Concentric Artifact Rings (`Ring A`, `Ring B`, `Ring C`)** keeping core hook cold-start latency sub-millisecond (`< 1 ms`) with zero external runtime dependencies while isolating heavy neural weights cleanly opt-in.
2. **Four Progressive Repository Postures (`stealth`, `guided`, `team`, `foundry`)** matching Git visibility and gate strictness to project maturity.
3. **"Compile Once, Wrap Everywhere" Multi-Channel Distribution** publishing zero-logic native binary wrappers into all six ecosystems developers and CI runners already inhabit.

### 1.1 Concentric Artifact Rings (`Ring A` / `Ring B` / `Ring C`)

| Concentric Ring | Artifact Name & Target Footprint | Compiled Crates & Embedded Assets | Runtime / OS Dependencies | Cold-Start & Execution Budget | Primary Deployment Targets |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ring A: Core Static Native Binary** | `interlinked` (`interlinked.exe` on Windows)<br>**`~3–8 MB`** (symbol-stripped, fat LTO) | `interlinked-{core,policy,jit,gates,sandbox,mcp,cortex,cli}`, `stria-*`, `interlinked lsp`, `interlinked acp-proxy`, `127.0.0.1` `ui` server, plus `primitives.json` & `specializations.json` embedded at compile time via `include_bytes!`. | **Zero** (no Python, no Node.js, no libc version fragility on musl/static MSVC, no external asset folders). | **`< 1 ms`** cold-start hook execution; `< 300 us` DFA AST hazard scan; `< 15 ms` 90-day Git hotspot scan. | Local developer workstations (Windows, macOS, Linux), self-hosted CI runners, and 9 local agent harnesses. |
| **Ring B: Portable WASI Micro-Core** | `interlinked-wasi.wasm`<br>**`~200–400 KB`** (`~180 KB` stripped pure-logic build) | Pure-compute `#![forbid(unsafe_code)]` crates compiled to **`wasm32-wasip1`**: `interlinked-core`, `interlinked-policy`, `interlinked-jit`, `interlinked-gates` (plus quotient/bandit evaluators). | Any WASI Preview 1 compliant runtime (`wasmtime`, browser WASI shim, edge worker, or container plugin). | Sub-millisecond deterministic evaluation; 100% sandboxed memory-safe execution. | Browser-based cloud IDEs (`vscode.dev`, Codespaces web), locked-down corporate VDI containers blocking native binaries, and exotic CPU architectures. |
| **Ring C: On-Demand Neural Sidecar** | `interlinked-brain` + quantized model weights<br>**`~0.5–2 GB`** (100% opt-in pull) | Quantized `0.6B–3B` local SLM weights (GGUF / ONNX) + Null-Space Projected LoRA adapters stored under `~/.interlinked/models/`, fetched **only** on explicit `interlinked brain enable`. | Local IPC socket (Unix domain socket / Windows Named Pipe) invoked through `CoordinatorProvider` trait. | Asynchronous outer-loop execution; **never** blocks `PreToolUse` / `PostToolUse` synchronous hook budgets. | Power-user multi-agent swarm orchestration (`orchestrate plan`), zero-API-cost background `distill`, and airgapped enterprise environments. |

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ RING C (Opt-In ~0.5–2 GB): `interlinked-brain` (~/.interlinked/models/)     │
│ Quantized 0.6B–3B Local Coordinator SLM + Null-Space LoRA over IPC Socket   │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │ RING A (Default ~3–8 MB): Single Static Pure-Rust Native Executable   │  │
│  │ CLI + 9-Runtime Hooks + OS Sandbox HAL + 32-Worker Streamable MCP +   │  │
│  │ `lsp` + `acp-proxy` + `ui` + `Stria` + `cortex.bin` + `include_bytes!`│  │
│  │  ┌─────────────────────────────────────────────────────────────────┐  │  │
│  │  │ RING B (~180–400 KB): `wasm32-wasip1` Deterministic Micro-Core  │  │  │
│  │  │ Pure-Compute `core` + `policy` + `jit` + `gates` + `quotient`   │  │  │
│  │  └─────────────────────────────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. The Four Progressive `--posture` Adoption Modes

Installing the binary onto `PATH` is decoupled from repository intrusion. `interlinked init --posture <tier>` (paired with a live posture graduation toggle inside `interlinked ui`) lets users adopt Interlinked along a smooth 4-stage spectrum without Day-1 friction:

### 2.1 Detailed Specification of Each Posture

1. **`--posture stealth` (Personal, Unilateral & Zero Working-Tree Diff):**
   - **Zero Tracked Files:** Writes zero tracked files into the repository working tree (`git status` and `git diff` remain 100% clean).
   - **Invisible Local Routing:** Registers local runtime hooks via `.git/info/exclude` and persists all configuration, session typestate, and memory inside `$GIT_COMMON_DIR/interlinked/`.
   - **Instant Historical Warm-Start:** Executes `interlinked cortex replay` across existing `git log` history in seconds on initialization, hydrating `$GIT_COMMON_DIR/interlinked/cortex.bin` (`ILCX`) with SZZ bugfix/revert attributions, forgotten co-change connascence edges, and hotspot scores strictly for the solo contributor.
   - **Target Scenario:** Contributing to external open-source repositories or legacy corporate monorepos that have not adopted Interlinked.

2. **`--posture guided` (Default Solo Developer & Product Builder Mode):**
   - **Minimal Tracked Footprint:** Commits only the `< 100`-line Hub-and-Spoke `AGENTS.md` (52-line canonical template), `.agents/INDEX.md`, and single-source `.agents/interlinked.toml`.
   - **Educational & Preventive Guardrails:** Activates `interlinked lsp` inline teaching hover cards (`Causal Why` + `Anti-Dogma Boundaries` from `specializations.json`), auto-detects stack packs (e.g., `react-native-modern`, `game-engineering`, real-time audio/haptic gates), and runs the plain-English `challenge-and-frame` 4-cell Anti-Vibe-Coding check (PII residency, deny-by-default RLS/Authz, store/platform compliance, rollback kill-switch).
   - **Adaptive Session Typestates:** Runs `SessionTypestate` in `adaptive` mode so exploratory UI prototyping and `Diverge -> Converge` creative ideation remain unblocked while high-blast-radius edits (auth, billing ledgers, schema migrations, RLS policies) trigger Top-2 JIT hazard micro-cards and compile/test verification.

3. **`--posture team` (Shared Swarm Cortex & CI Count/Budget Verification):**
   - **Zero-Server Git-Native Swarm Memory:** Configures hidden Git notes refspecs (`+refs/notes/interlinked/peers/*:refs/notes/interlinked/remotes/*`) in `.git/config`. Human teammates, local parallel `git worktree`s, and ephemeral cloud PR agents automatically merge commutative **`i128` fixed-point `(Delta_A, Delta_b)` LinUCB bandit priors**, co-change twin edges, OR-Set dead-end `ShadowCapsule` tombstones, and soft symbol leases conflict-free on standard `git fetch` / `git pull` / `git push` with zero working-tree noise.
   - **Deterministic PR Verification:** Enforces `interlinked validate-kit`, `interlinked verify`, `interlinked guard`, and `interlinked sync --check` in CI (`validate.yml`).

4. **`--posture foundry` (High-Assurance Systems, Multi-Agent Orchestration & Regulated Enterprise):**
   - **Strict Curry-Howard Typestate Locks:** Enforces `tdd-strict` (`Framing -> AwaitingRed -> AwaitingGreen -> MutationVerify -> Verified`) and `RefactorPure` observational bisimulation locks using SHA-256 / 64-bit FNV-1a test-assertion line pinning (blocking agents from mutating `src/**` during `AwaitingRed` or tampering with `tests/**` assertions during `AwaitingGreen` / `RefactorPure`).
   - **Mandatory Cross-OS Kernel Sandboxing:** Enforces `strict-no-net` (`NetworkMode::None` or explicit `NetworkMode::LoopbackOnly` for localhost test harnesses) across Linux (`unshare(CLONE_NEWUSER | CLONE_NEWNET)` + cBPF `seccomp-bpf` blocking `AF_INET*`, `AF_PACKET`, `AF_VSOCK`, `io_uring`, and `clone3` + Landlock ABI v4), Windows (`ZeroNetAppContainer` SID FFI with `NUL` and `.cmd` batch handling + Job Objects), and macOS (`sandbox-exec` Seatbelt + PGID), fronted by the zero-shell POSIX AST `command_guard` (blocking `git -c core.sshCommand`, `--upload-pack`, `ext::`, and `CVE-2026-49959`).
   - **Algebraic Multi-Agent Sharding & Governance:** Gates `interlinked orchestrate` under Gunther's Universal Scalability Law (`beta <= 0.22` partition conductance gate, auto-downshifting to `ChineseWallPair` at `beta > 0.15` or `SingleAgent` at `beta > 0.22`), requires `stria unbraid` 4-slice topological PR stacks (`> 250` non-mechanical LOC across `>= 3` modules), emits CycloneDX cryptographic bills of materials (`interlinked cbom`), enforces SPDX/IP chain-of-title and Non-Human Identity (NHI) rotation rules, and compiles private organization `--overlay` packs via `interlinked quotient --ingest`.

### 2.2 Complete 4-Posture Capability & Enforcement Matrix

| Architectural Dimension | `--posture stealth` | `--posture guided` (Default) | `--posture team` | `--posture foundry` |
| :--- | :--- | :--- | :--- | :--- |
| **Git Working-Tree Diff** | **Zero** (`.git/info/exclude` only) | `< 100`-line `AGENTS.md` + `.agents/interlinked.toml` | Tracked `.agents/` + hidden `refs/notes/interlinked/peers/*` | Frozen signed `.agents/interlinked.toml` + org `--overlay` packs |
| **Repo Cortex Storage** | Local `$GIT_COMMON_DIR/interlinked/cortex.bin` | Local `cortex.bin` + tracked `.agents/INDEX.md` | Local `cortex.bin` + **Git Notes OR-Set & `i128` Bandit Sync** | Shared `cortex.bin` + signed tamper-evident `.receipt.json` |
| **Historical Bootstrap** | `interlinked cortex replay` (`git log`) | `cortex replay` + stack auto-detection | Hydrated from `refs/notes/interlinked/*` on clone/CI boot | Hydrated + witness-failure eval ratchet (`validate-pack --empirical`) |
| **Session Typestate Mode** | Advisory / Observation only | **`adaptive`** (fast UI/explore; guarded auth/DB/RLS) | `adaptive` or per-directory `tdd-strict` | **Mandatory `tdd-strict` + `RefactorPure` test-hash locks** |
| **OS Sandbox & Shell Guard** | POSIX AST `command_guard` + secret `guard` | OS process group / Job Object + `command_guard` | Scoped FS write leases + `LoopbackOnly` test runner confinement | **Mandatory cross-OS `strict-no-net` kernel isolation** |
| **JIT Micro-Cards (`PreToolUse`)** | Top-2 cap, `<= 45` tok, 8-turn cooldown | Top-2 cap + 4-cell Anti-Vibe-Coding frame check | Swarm-trained LinUCB Top-2 selection across peers | Swarm LinUCB + Horizon-1/2 PQC, taint & 6-axis `SectionScrutiny` |
| **VCS & PR Slicing** | Standard Git / read-only `interlinked hotspots` | Standard Git or symbiotic `.git/stria/` | Stacked-PR size advisories + `validate-kit` CI gate | **Mandatory `stria unbraid` 4-slice stacks & USL `beta <= 0.22` gate** |

---

## 3. Persona-Matched Deployment Matrix (7 Engineering Archetypes)

| User Persona | Frictionless Install Entry Point | Primary Interaction Surface | Default Posture & Active Capabilities |
| :--- | :--- | :--- | :--- |
| **1. Non-Technical Builders & Indie Founders** | 1-sentence paste prompt in Claude Code / Cursor (`BOOTSTRAP.md`) or 1-click IDE extension install button. | Conversational agent multiple-choice framing cards + `127.0.0.1` browser `interlinked ui` dashboard. | **`guided`**: Auto-runs plain-English `challenge-and-frame` (Authz, deny-by-default RLS, PII residency, App Store compliance) and HCI/UI psychophysics primitives without exposing CLI flags or TOML. |
| **2. Polyglot App, Web, Mobile & Game/Audio Devs** | `npx interlinked init`, `uvx interlinked init`, `brew install`, or `winget install` (zero Rust toolchain required). | Machine-wide runtime hooks (`interlinked setup-global`) + Top-2 semantic JIT hazard micro-cards. | **`guided`**: Auto-detects stack packs (`react-native-modern` JSI/Fabric, `game-engineering`, `ITU-R BS.1770-5` zero-alloc audio callbacks, `<= 20 ms` LRA haptics) under `adaptive` typestates. |
| **3. IDE-First Visual Drivers & Learning Engineers** | Thin VS Code Marketplace, OpenVSX (Cursor, Windsurf), Zed, or JetBrains extension auto-fetching the verified binary. | `interlinked lsp` inline hover rationales, 90-day hotspot gutter heatmaps, forgotten co-change twin diagnostics, & `acp-proxy`. | **`guided` / `team`**: Teaches `Causal Why` + `Anti-Dogma Boundaries` from `specializations.json` and surfaces symbol `ShadowCapsule` tombstones inline on hover in `< 1 ms`. |
| **4. Stealth Devs in Unadopted OSS or Legacy Corporate Repos** | Single static binary on `PATH` + `interlinked init --posture stealth`. | `.git/info/exclude` local hooks + read-only `interlinked mcp` (Ochiai fault localization & hotspots) + terminal `interlinked tui`. | **`stealth`**: Zero tracked working-tree diff; pre-trains `$GIT_COMMON_DIR/interlinked/cortex.bin` locally via `interlinked cortex replay` over `git log`. |
| **5. Terminal Delegators & Multi-Agent Swarm Architects** | `cargo binstall interlinked`, Homebrew, or Nix Flake + `interlinked brain enable`. | CLI (`interlinked orchestrate`, `stria unbraid`), parallel multi-worktree symbol leases, & local `interlinked-brain` SLM sidecar. | **`foundry`**: Enforces `tdd-strict` / `RefactorPure` test-assertion locks, Gunther USL `beta <= 0.22` conductance sharding, and `Stria` concrete-syntax layers. |
| **6. Cloud Agents & Ephemeral CI/CD Runners** *(Copilot Cloud, Codex Cloud, GitHub Actions)* | Composite GitHub Action (`interlinked-action`) + `.github/workflows/copilot-setup-steps.yml` + OCI Devcontainer Feature. | Headless `validate-kit`, `sync --check`, pre-hydrated `cortex.bin`, & Linux `seccomp-bpf` + `unshare` sandbox. | **`team` / `foundry`**: Fetches `refs/notes/interlinked/*` on container boot so ephemeral cloud sandboxes inherit full historical Repo Cortex memory immediately. |
| **7. Regulated Enterprise & Airgapped Security Teams** | Offline signed `.msi`, `.deb`, `.rpm`, or static tarball verified via `gh attestation verify` / Cosign. | Frozen organization `.agents/interlinked.toml` + private Ring-2 `--overlay` packs compiled via `interlinked quotient --ingest`. | **`foundry`**: Enforces cross-OS `strict-no-net`, CycloneDX `cbom`, SPDX/IP chain-of-title, NHI secret lifecycle governance, and signed `.receipt.json` audit trails. |

---

## 4. "Compile Once, Wrap Everywhere": The 6 Zero-Friction Distribution Channels

Retiring Python from the `Interlinked` runtime eliminated split-brain logic drift, while tagged `.github/workflows/release.yml` builds preserve universal ecosystem reach by compiling and signing the static Rust Ring-A binary once per target triple (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, plus Ring-B `wasm32-wasip1`) and publishing zero-logic native shims across six automated channels:

### 4.1 Channel-by-Channel Packaging Mechanics

1. **Channel 1 — Node / JavaScript Ecosystem Binary Shims (`npx interlinked` / `npx @interlinked/cli`):**
   - Publishes a 30-line zero-dependency root npm launcher package (`interlinked` / `@interlinked/cli`) declaring OS/CPU native binary subpackages via `optionalDependencies`:
     - `@interlinked/win32-x64-msvc`, `@interlinked/win32-arm64-msvc`
     - `@interlinked/darwin-arm64`, `@interlinked/darwin-x64`
     - `@interlinked/linux-x64-gnu` / `musl`, `@interlinked/linux-arm64-gnu` / `musl`
   - npm/pnpm/bun downloads *only* the host machine's native `~3–8 MB` Rust binary and `execve`s / spawns it directly with zero Node runtime overhead during hook execution.

2. **Channel 2 — Python Ecosystem Platform Binary Wheels (`uvx interlinked` / `pipx run interlinked`):**
   - Packages the pre-compiled static Rust binary inside platform-tagged PEP 427 binary wheels (`win_amd64`, `win_arm64`, `macosx_11_0_arm64`, `manylinux_2_17_x86_64`, `musllinux_1_2_x86_64`) with `console_scripts` pointing straight to the native binary (`maturin` `bindings = "bin"` pattern), published passwordlessly from GitHub Actions via **PyPI OIDC Trusted Publishing**.

3. **Channel 3 — OS, Systems & Declarative Package Managers:**
   - Automated release-workflow manifest PRs update:
     - **Windows:** **WinGet** (`microsoft/winget-pkgs` via `komac` / `winget-releaser`) and **Scoop** bucket JSON manifest.
     - **macOS / Linux:** **Homebrew Tap** (`brew install samkeightley/tap/interlinked`).
     - **Rust & Reproducible Toolchains:** **`cargo-binstall`** (`[package.metadata.binstall]` URL + SHA-256 template in root `Cargo.toml` so `cargo binstall interlinked` skips compilation), **Mise** (`mise use -g interlinked`), and a root **`flake.nix`** (`nix run github:SamKeightley/interlinked`).

4. **Channel 4 — Thin `~200`-Line Editor Extensions (VS Code Marketplace, OpenVSX, Zed & JetBrains):**
   - Ships an ultra-thin extension wrapper (covering VS Code, Cursor, Windsurf, VSCodium, Zed, and JetBrains IDEs) containing **zero duplicated TypeScript policy logic**.
   - On activation, the extension checks local binary version + SHA-256 against the pinned release manifest, downloads the static binary if missing, spawns `interlinked lsp` (surfacing inline `specializations.json` teaching hovers, `ShadowCapsule` tombstones, hotspot gutter heatmaps, and forgotten co-change twin diagnostics), registers `interlinked mcp`, and wraps external ACP agents via `interlinked acp-proxy`.

5. **Channel 5 — One-Time Machine-Wide Harness Wiring (`interlinked setup-global`):**
   - Pairs a checksum-verifying POSIX `sh` / Windows PowerShell bootstrapper with `interlinked setup-global`.
   - Scans the developer's home directory once for all installed agent runtimes (`antigravity`, `claude`, `cursor`, `opencode`, `gemini`, `codex`, `copilot`, `windsurf`, and global `git` hooks) and wires user-level global `PreToolUse`, `PostToolUse`, and `Stop` hooks pointing to the static binary—giving every newly cloned repository instant `--posture stealth` protection (`command_guard`, secret `guard`, and DFA hazard scanning) before `interlinked init` is ever invoked.

6. **Channel 6 — Cloud Agent Sandboxes, Containers & SLSA Level 3 Supply-Chain Attestations:**
   - **Composite GitHub Action (`interlinked-action`) & `copilot-setup-steps.yml`:** Installs the binary in `< 2 s`, fetches `+refs/notes/interlinked/*:refs/notes/interlinked/*`, hydrates `$GIT_COMMON_DIR/interlinked/cortex.bin`, and runs `interlinked validate-kit` / `sync --check`.
   - **OCI Devcontainer Feature:** `ghcr.io/samkeightley/devcontainer-features/interlinked:1`.
   - **Cryptographic Provenance:** Every release asset emits `SHA256SUMS`, keyless Sigstore **Cosign** OIDC signatures, and **SLSA Build Level 3 / GitHub Artifact Attestations** verifiable offline or via `gh attestation verify interlinked.exe --repo SamKeightley/interlinked`.

---

# Part II — Notebook Conversation 8: `Local-Bridge Cloud-to-Machine MCP Portal`

## 5. Context, Diagnostic Origin & Control-Plane Topology

Conversation 8 (`https://gemini.google.com/app/55feeb4b01bbbce7`, 4 Turns) designs the bridge connecting cloud web and mobile AI portals (**Gemini Web at `gemini.google.com` and the Gemini Mobile App** via `@` Custom App connectors) directly to local uncommitted Windows/macOS/Linux workspaces with zero router port-forwarding and zero third-party identity SaaS dependencies.

### 5.1 Diagnostic Origin (Turns 1–2) & Control-Plane Trade-Off Matrix (Turn 3)

- **Turn 1–2 Isolation Constraints:** Cloud web chat sandboxes cannot render client-hydrated `share.gemini.google/*` links directly and cannot inspect local hard drives, uncommitted working trees, or unpushed branches via remote `GitHub MCP` connectors alone.
- **Turn 3 Control-Direction Selection:**

| Integration Architecture | Transport & Direction of Control | Optimal Use Case | Structural Trade-Off |
| :--- | :--- | :--- | :--- |
| **1. Local Streamable HTTP MCP + Named Cloudflare Tunnel** *(Selected Portal Architecture)* | Gemini Web / Mobile invokes `https://pc.yourdomain.com/mcp` -> Cloudflare Edge -> outbound `cloudflared` daemon -> `http://127.0.0.1:8787/mcp`. | Native `@` tool calls directly inside `gemini.google.com` desktop web chat and the Gemini mobile app using existing subscription history. | Requires a permanent Named Tunnel hostname (or `--quick` ephemeral URL for testing) + an embedded OAuth 2.0 gate. |
| **2. Local CLI / IDE + `stdio` MCP** | Local harness (`Gemini CLI`, `Antigravity`, `Claude Code`, `Cursor`) spawns binary directly over `stdin`/`stdout`. | Terminal-first or IDE-first local engineering with zero network socket exposure. | Strictly local to that workstation; inaccessible from Gemini Web or mobile devices. |
| **3. Custom Local Daemon + Direct Gemini REST / Live API** | Local Rust/Python daemon initiates outbound HTTPS/WebSocket calls to the Gemini API. | Autonomous background watchers, CI bots, or custom desktop UIs (`il-broker`). | Separate from `gemini.google.com` web chat threads and native `@` connector UI permissions. |

### 5.2 Two Critical Failure Modes in Cloud-to-Local MCP Connectors

1. **Failure Mode 1 — Quick Tunnel Ephemeral URL Churn:**
   - Standard Cloudflare Quick Tunnels (`https://<random>.trycloudflare.com`) mint a brand-new hostname every time `cloudflared` restarts or the machine reboots, breaking the registered Custom App URL inside Gemini settings.
   - *Resolution:* Bind a free **Named Cloudflare Tunnel** to any user-owned Cloudflare DNS zone (`https://pc.yourdomain.com/mcp`) for permanent reboot-proof persistence, while retaining `--quick` strictly as a zero-account instant test flag.
2. **Failure Mode 2 — Mandatory OAuth 2.0 Account Linking & Public Tunnel RCE Exposure:**
   - Gemini Custom Apps mandate a standards-compliant OAuth 2.0 Authorization Code flow (and exposing an unauthenticated filesystem/command MCP endpoint on any public tunnel hostname would create an immediate Remote Code Execution vulnerability).
   - *Resolution:* Embed a self-contained, `~60–120`-line **single-user PIN-gated OAuth 2.0 Authorization Server** (`/.well-known/oauth-authorization-server`, `/authorize`, `/token`) inside the exact same Rust `.exe`, paired with **Pin-on-First-Success** callback URI locking so no external Auth0/Okta server and no manual two-pass Redirect URI editing is ever required.

---

## 6. Self-Bootstrapping Single-Binary Specification (`local-bridge`)

Turn 4 packs `cloudflared` lifecycle management, DNS provisioning, CSPRNG OAuth vault generation, Pin-on-First-Success OAuth 2.0 serving, canonicalized root-jailed sandboxing, and `readOnlyHint` / `destructiveHint` Streamable HTTP MCP tools into **one self-bootstrapping Rust binary (`local-bridge.exe`)**.

### 6.1 Crate Dependencies & 2026 Streamable HTTP MCP Transport Invariants

Legacy MCP `HTTP+SSE` dual-endpoint transport is deprecated under the 2026 MCP specification. `local-bridge` mounts `rmcp`'s unified **Streamable HTTP** transport at `/mcp` bound **strictly to `127.0.0.1:8787`** (never `0.0.0.0`, and requiring `rmcp >= 1.4.0` / `3.6+` to enforce `Host`/`Origin` DNS-rebinding defenses):

```toml
[package]
name = "local-bridge"
version = "0.1.0"
edition = "2024"

[dependencies]
axum = "0.8"
rmcp = { version = "3.6", features = ["server", "macros", "transport-streamable-http-server"] }
serde = { version = "1.0", features = ["derive"] }
schemars = "1.0"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "process", "fs"] }
```

### 6.2 Four-Module Internal Architecture (`src/{bootstrap,oauth,sandbox,tools}.rs`)

```text
  [ Gemini Web / Mobile `@` Connector ]
                   │ HTTPS (OAuth 2.0 Bearer + MCP Streamable HTTP)
                   ▼
     [ Cloudflare Edge: pc.yourdomain.com ]
                   │ Outbound QUIC Tunnel (Zero inbound firewall ports)
                   ▼
     [ Local `cloudflared` Service ] ──▶ http://127.0.0.1:8787 (Loopback Only)
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                       `local-bridge.exe` (Rust / Axum)                  │
  │  1. `bootstrap.rs` : Auto-fetches `cloudflared`, runs login/create/dns, │
  │                      mints OAuth vault (`%APPDATA%\local-bridge\`).     │
  │  2. `oauth.rs`     : `/.well-known/*`, PIN-gated `/authorize` with      │
  │                      Pin-on-First-Success URI lock, `/token`, Bearer MW.│
  │  3. `sandbox.rs`   : `std::fs::canonicalize` prefix jail (`D:\-dev`).   │
  │  4. `tools.rs`     : Streamable HTTP `/mcp` split by `readOnlyHint`     │
  │                      ("Always allow") vs `destructiveHint` ("Always ask").│
  └─────────────────────────────────────────────────────────────────────────┘
```

---

### 6.3 Module 1: `src/bootstrap.rs` — Zero-Config `local-bridge init` Pipeline

Running `local-bridge init` (or `local-bridge init --quick` when testing without a domain) automates the entire setup sequence and outputs a ready-to-paste summary card:

1. **Automated `cloudflared` Acquisition:** Checks `PATH` and `%LOCALAPPDATA%\local-bridge\bin\cloudflared.exe` (or `$XDG_DATA_HOME/local-bridge/bin/cloudflared`); if absent, downloads the official release binary over HTTPS and verifies its SHA-256 digest before execution.
2. **Browser Zone Authorization:** Spawns `cloudflared tunnel login`, opening the user's default browser for one-click Cloudflare zone authorization and storing the resulting origin certificate (`%USERPROFILE%\.cloudflared\cert.pem`).
3. **Programmatic Named Tunnel & DNS `CNAME` Provisioning:** Prompts once for the desired subdomain (e.g., `pc.yourdomain.com`) and Allowed Workspace Root (e.g., `D:\-dev`), then executes:
   ```powershell
   cloudflared tunnel create local-mcp
   cloudflared tunnel route dns local-mcp pc.yourdomain.com
   ```
   and writes `%USERPROFILE%\.cloudflared\config.yml` locked strictly to loopback `127.0.0.1:8787` with a hard `404` catch-all ingress rule:
   ```yaml
   tunnel: local-mcp
   credentials-file: C:\Users\<USER>\.cloudflared\<TUNNEL_UUID>.json
   ingress:
     - hostname: pc.yourdomain.com
       service: http://127.0.0.1:8787
     - service: http_status:404
   ```
4. **CSPRNG OAuth Vault Generation (`%APPDATA%\local-bridge\config.toml`):** Mints a random `client_id` (e.g., `bridge_9f3a8c21e4b07d12`), a 256-bit `client_secret` (`<GENERATED_256BIT_OAUTH_CLIENT_SECRET>`), a 256-bit Bearer token signing/storage secret, and a human-readable 6-digit Local Approval PIN (e.g., `849-201`), sealing them in `%APPDATA%\local-bridge\config.toml` (with restrictive user-only ACLs / Windows DPAPI).
5. **Daemon Startup Registration & Copy-Paste Summary Card:** Registers both `cloudflared` (`cloudflared service install` or user login task) and `local-bridge serve` to start automatically on Windows login, verifies `https://pc.yourdomain.com/.well-known/oauth-authorization-server` health, and renders the copy-paste card (in terminal and on an ephemeral localhost copy-button page):

```text
================================================================
 GEMINI CUSTOM APP READY — PASTE THESE INTO GEMINI SETTINGS
================================================================
 1. Name:            My Windows Machine
 2. MCP Server URL:  https://pc.yourdomain.com/mcp
 3. Client ID:       bridge_9f3a8c21e4b07d12
 4. Client Secret:   <GENERATED_256BIT_OAUTH_CLIENT_SECRET>

 Local Approval PIN (for browser popup): 849-201
 Allowed Workspace Root:                 D:\-dev
 Redirect URI Mode:                      Pin-on-First-Success (Armed)
================================================================
```

---

### 6.4 Module 2: `src/oauth.rs` — Single-User OAuth 2.0 Gate & Pin-on-First-Success State Machine

Standard OAuth 2.0 setups force users to open Google's Custom App dialog, copy a dynamically generated per-connector `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<id>` string, edit their local server config file, restart the daemon, and return to the browser. `oauth.rs` eliminates that round-trip via a formal **Pin-on-First-Success** state machine while preserving strict redirect-URI hijacking immunity.

#### HTTP Endpoints Mounted on the `axum` Router

| Route | Method | Protocol Contract & Security Validation |
| :--- | :--- | :--- |
| **`/.well-known/oauth-authorization-server`** | `GET` | Returns RFC 8414 JSON discovery document advertising `issuer`, `authorization_endpoint` (`https://pc.yourdomain.com/authorize`), `token_endpoint` (`https://pc.yourdomain.com/token`), `response_types_supported: ["code"]`, `grant_types_supported: ["authorization_code"]`, and `code_challenge_methods_supported: ["S256"]`. |
| **`/authorize`** | `GET` / `POST` | Validates `client_id` (constant-time byte comparison), evaluates `redirect_uri` against the **Pin-on-First-Success** state machine below, renders minimal self-contained HTML prompting for the 6-digit **Local Approval PIN** (rate-limited with exponential backoff lockout after 5 failed attempts), and on valid PIN approval issues a 60-second single-use CSPRNG authorization `code` (bound to PKCE `code_challenge` when supplied) via `302 Found` redirect to `redirect_uri?code=...&state=...`. |
| **`/token`** | `POST` | Constant-time verification of `client_id`, `client_secret`, single-use unexpired `code` (atomically consumed on first call), PKCE `code_verifier` (if bound), and exact `redirect_uri` match; issues a 256-bit high-entropy Bearer access token. |
| **`/mcp`** | `POST` / `GET` / `DELETE` | Wrapped in an `axum` `Authorization` middleware layer: every request lacking a constant-time-verified `Authorization: Bearer <ISSUED_256BIT_TOKEN>` header is rejected immediately with `401 Unauthorized` and `WWW-Authenticate: Bearer` before reaching `rmcp`. |

#### Formal `RedirectUriLock` State Machine (`%APPDATA%\local-bridge\config.toml`)

```rust
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RedirectUriPolicy {
    /// Initial state after `local-bridge init`: accepts ONLY Google's exact Custom MCP
    /// origin prefix AND locks permanently on the first PIN-authenticated handshake.
    ArmedFirstLink,
    /// Permanent locked state: rejects every `redirect_uri` except this exact string.
    Pinned { exact_uri: String, pinned_at_unix_s: u64 },
}
```

1. **Guard Condition in `ArmedFirstLink`:**
   - `client_id == config.client_id` (constant-time)
   - `redirect_uri.starts_with("https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-")` with strict URL parsing (`scheme == "https"`, `host == Some("oauth-redirect.googleusercontent.com")`, zero `@` authority tricks, zero `..` path segments, zero fragment).
   - User submits valid 6-digit `Local Approval PIN` on `POST /authorize`.
2. **Atomic Pin Transition (`ArmedFirstLink -> Pinned`):**
   - Before redirecting with `code`, the server atomically fsync-rewrites `config.toml` setting `RedirectUriPolicy::Pinned { exact_uri: redirect_uri.clone(), pinned_at_unix_s: now }` and burns/rotates the one-time approval PIN.
3. **Invariant in `Pinned`:**
   - Every subsequent `/authorize` and `/token` call enforces `redirect_uri == exact_uri` byte-for-byte, rejecting any other callback URI permanently (`400 Bad Request`) unless the local machine owner explicitly runs `local-bridge reset-oauth` from a local terminal.

---

### 6.5 Module 3: `src/sandbox.rs` — Canonicalized Root-Jailed Filesystem & Process Boundary

Rather than exposing an unrestricted `cmd.exe` / `powershell.exe` shell over the tunnel, `sandbox.rs` enforces deterministic capability confinement on every tool argument:

1. **Canonicalized Prefix Jail (Defeating `..`, Symlinks, and NTFS Junctions):**
   - At daemon boot, each configured root (e.g., `D:\-dev`) is canonicalized once via `root_canon = std::fs::canonicalize(&configured_root)?`.
   - For existing target paths: `cand_canon = std::fs::canonicalize(&requested_path)?`.
   - For non-existent file creation (`write_file`): walks upward to the deepest existing ancestor directory, canonicalizes that ancestor, verifies zero intermediate symlink/reparse components, and appends the validated relative filename segments (rejecting `.` / `..` / NUL / Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
   - **Hard Invariant:** `if !cand_canon.starts_with(&root_canon) { return Err(SandboxError::PathEscapeRejected); }` (with consistent Windows verbatim `\\?\` prefix normalization).
2. **Secret-File Denylist & Restricted Command Execution:**
   - Blocks read/write access to credential stores even inside or adjacent to workspaces (`.env*`, `*.pem`, `*.key`, `.git-credentials`, `%APPDATA%\local-bridge\config.toml`).
   - `run_allowed_command` never invokes `sh -c` or `cmd /C` on raw interpolated strings; it spawns explicit allowlisted binaries (`cargo`, `git`, `rg`, `rustc`, `npm`, `pytest`) via `tokio::process::Command` with `current_dir(&cand_canon)`, bounded wall-clock timeout, output byte caps, and Windows Job Object kill-on-close confinement.

---

### 6.6 Module 4: `src/tools.rs` — `readOnlyHint` vs. `destructiveHint` Permission Partitioning

By default, Gemini Web & Mobile set every tool on a newly linked Custom App to **"Always ask"**. Annotating MCP tool schemas accurately with MCP 2026 `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) enables a high-velocity, human-gated split inside **Gemini -> Settings -> Connected Apps -> Custom App Permissions**:

| MCP Tool Name | Partition | MCP `ToolAnnotations` Flags | Recommended Gemini UI Permission | Capability Scope & Safety Constraint |
| :--- | :--- | :--- | :--- | :--- |
| **`list_dir`** | Read-Only | `readOnlyHint: true`, `destructiveHint: false` | **Always allow** | Lists entries inside canonicalized root jail with depth & entry-count caps. |
| **`read_file`** | Read-Only | `readOnlyHint: true`, `destructiveHint: false` | **Always allow** | Reads line-ranged UTF-8 slices inside root jail; blocks denylisted secret filenames. |
| **`search_code`** (`search_files`) | Read-Only | `readOnlyHint: true`, `destructiveHint: false` | **Always allow** | Bounded regex/literal search across non-ignored workspace files (`<= 200` matches). |
| **`git_status`** | Read-Only | `readOnlyHint: true`, `destructiveHint: false` | **Always allow** | Runs read-only `git status --porcelain=v2 --branch` inside jailed repo. |
| **`git_diff`** | Read-Only | `readOnlyHint: true`, `destructiveHint: false` | **Always allow** | Returns bounded working-tree or staged diff without mutating index or refs. |
| **`cargo_check`** | Read-Only | `readOnlyHint: true`, `destructiveHint: false` | **Always allow** | Runs non-mutating compiler diagnostics (`cargo check --message-format=short`) and returns deduplicated error spans. |
| **`write_file`** | Mutating | `readOnlyHint: false`, `destructiveHint: true` | **Always ask** *(1-click approval)* | Atomic temp-file + rename write inside canonicalized root jail; displays target path & content in Gemini UI prior to execution. |
| **`apply_patch`** | Mutating | `readOnlyHint: false`, `destructiveHint: true` | **Always ask** *(1-click approval)* | Surgical span/search-replace edit inside root jail; fails closed on context mismatch. |
| **`run_allowed_command`** | Execution | `readOnlyHint: false`, `destructiveHint: true` | **Always ask** *(1-click approval)* | Zero-shell `Command::new(prog).args(...)` against binary allowlist inside root jail with timeout & Job Object confinement. |

> **Gemini Web Operational Requirement:** *Gemini Apps Activity* history must be enabled on the Google account for Custom MCP `@` connectors to execute tool calls inside `gemini.google.com` and the Gemini mobile app.

---

## 7. Synthesis: Folding `local-bridge` Directly into `Interlinked` (`interlinked mcp --bridge`)

Conversations 1, 2, and 8 converge cleanly into a single unified capability inside the Ring-A `interlinked` binary:

1. **`interlinked` Already Ships the Streamable HTTP MCP Core (`v21.1+`):** `crates/interlinked-mcp` already implements a pure-Rust 32-worker Streamable HTTP & `stdio` MCP server alongside `interlinked-sandbox` (Windows Job Objects + `ZeroNetAppContainer`, Unix PGID + `seccomp-bpf`) and `interlinked-policy` (zero-shell POSIX AST `command_guard` + secret `guard`).
2. **`interlinked mcp --bridge` (or `interlinked portal init`):** Adding `local-bridge`'s `cloudflared` Named/Quick Tunnel bootstrapper (`bootstrap.rs`) and single-user Pin-on-First-Success OAuth 2.0 middleware (`oauth.rs`) directly in front of `interlinked-mcp` upgrades remote web/mobile chat sessions from raw file browsing to **full Sovereign Forge Architect sessions**:
   - Read-only `"Always allow"` tools expose `get_shard`, `query_symbol_contract`, `interlinked_hotspots`, and Ochiai fault localization (~80–300 tokens per call instead of 15,000-token raw file dumps).
   - Mutating `"Always ask"` tools route `submit_ast_patch` through `il-gate` graduated `.ast` checks, `SessionTypestate` (`AwaitingRed` / `RefactorPure`), and `Stria` isolated Striation layers—so patches authored from a phone or web browser in Gemini Mobile/Web cannot break `main` or bypass mechanical invariants.
