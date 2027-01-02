# Agent Bootstrap Protocol

You are bootstrapping or expanding a **target repository** using templates from `interlinked`. Follow the applicable mode below. Do **not** edit files inside the `interlinked` repository itself.

---

## Quick Mode Check

- **Option 0 — Pure-Rust Native Binary (`interlinked` / `il` — Recommended):**
  1. Install the zero-dependency 22-crate `interlinked` binary (and shorthand alias `il`) to `~/.interlinked/bin/interlinked` using the SHA-256-verified installer (`curl -fsSL -o install.sh https://raw.githubusercontent.com/stkeights/interlinked/main/scripts/install.sh && sh install.sh && rm -f install.sh` on Linux/macOS, or `Invoke-WebRequest -Uri https://raw.githubusercontent.com/stkeights/interlinked/main/scripts/install.ps1 -OutFile install.ps1; .\install.ps1; Remove-Item install.ps1` on Windows), or build from a local checkout via `cargo install --path crates/interlinked-cli` (pass `--features mia-gui` to include the zero-dependency `mia-gpu` / `mia-ui` / `mia-gui` native workstation shell).
  2. Wire global hooks once across supported runtimes with `interlinked setup-global`, inspect the target repo with `interlinked inspect --target <target-repo> --json`, then bootstrap the hub + catalog layout (`40` core items incl. `6` universal rules & `24` lifecycle skills, `10` shims, `19` stacks, `44` domains, `23` presets, plus `templates/primitives.json` `v1.4` and `templates/specializations.json` `v1.2`) with `interlinked init --target <target-repo> --compile-gates` or `interlinked apply --target <target-repo>`.
  3. Keep unmodified catalog files current with `interlinked upgrade --target <target-repo>`, install per-repo lifecycle hooks with `interlinked install-hooks --target <target-repo> --agent agents`, and measure always-on context rent with `interlinked budget --target <target-repo>`. Fall back to Pure-Agent Markdown assembly (Phase 4 Fallback Path) only when no native binary can run on the host.
- **Mode 1 — Full Bootstrap:** Target repo does not yet have `AGENTS.md` + `.agents/` installed → follow Phases 1–5 below.
- **Mode 2 — Incremental "Add Pack" (Day-N Expansion):** Target repo is *already* bootstrapped and the user wants to add stack packs (`templates/stacks/` — 19 stacks), domain packs (`templates/domains/` — 44 domains), or a named preset (`23` presets) from `manifest.json` →
  1. Read `manifest.json` (`packs`, `domains`, `presets`) and each requested pack's `pack.json`.
  2. Present a compact `CREATE / MERGE / SKIP` plan and ask: *"Reply `yes` to apply, or list any overrides."*
  3. Run `interlinked apply --target . --packs <csv> --domains <csv>` (or `--preset <id>`), or copy the pack's `files` into `.agents/rules/` and `.agents/skills/` manually without overwriting custom rules and append `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—never inflate root `AGENTS.md`.
  4. Verify links, budget, and zero broken paths via `interlinked verify --target .` and `interlinked doctor --target .`, then hand off.
- **Mode 3 — Non-Destructive Upgrade (`interlinked upgrade`):** Target repo already has `.agents/interlinked.lock.json` and the user wants to pull newer `interlinked` rules/skills without overwriting custom `AGENTS.md`, `docs/`, or locally edited rules →
  1. Upgrade the `interlinked` binary (via `scripts/install.sh`, `scripts/install.ps1`, or `cargo install`) or sync a local checkout into `~/.interlinked/registry/` via `interlinked sync --from <kit-dir>`.
  2. Preview with `interlinked upgrade --target . --dry-run`, confirm with the user, then run `interlinked upgrade --target .`.
  3. Unmodified spoke files update cleanly; locally customized spoke files are reported as `SKIP (customized)`; `.agents/INDEX.md` and `.agents/interlinked.lock.json` refresh automatically, followed by `interlinked verify --target .`.
- **Mode 4 — Stealth / External-Repo Mode (`--stealth` via `.git/info/exclude`):** Working on an external OSS or enterprise repository where agent files cannot be committed → run `interlinked init --target <target-repo> --stealth` or `interlinked apply --target <target-repo> --stealth` (or list all installed paths in `.git/info/exclude` without modifying `.gitignore`), keeping `git status` 100% clean.
- **Read-Only Local & Remote MCP & Bridge Mode (`interlinked mcp`, `interlinked mcp --http` & `interlinked bridge`):** On read-only repositories or remote cloud agents (including **Google Gemini Custom MCP Connectors**), start the stdio MCP server (`interlinked mcp --target <repo>`), the Streamable HTTP MCP server (`interlinked mcp --http 127.0.0.1:8787 --auth-token <secret>` / `INTERLINKED_MCP_TOKEN`, fronted by HTTPS via Cloud Run, Cloudflare Tunnel, or Caddy), or `interlinked bridge`. Exposes 14 read-only tools (browsing all `19` stacks, `44` domains, and `23` presets, plus stateless diff and skill auditing), `interlinked://*` catalog/theory resources, and `interlinked_*` workflow prompts without mutating repository source.
- **Day-2 Native CLI & Headless Protocol Spine (`interlinked` / `il` on `PATH`):** The unified 22-crate engine (`interlinked-*`, `drongo-*`, `mia-gpu`, `mia-ui`, and optional `--features mia-gui` `mia-gui`) remains on `PATH` with zero vendored script bloat inside target repositories: `doctor` (0–100 Harness Health Score), `verify` (budget, placeholders, links, and `.agents/fitness.json` rules), `quotient` (`primitives.json` `v1.4` & `specializations.json` `v1.2` BPE token-ROI audit & external skill ingestion), `drongo` (symbiotic `SymbolId` CST, DAW Layer, `unbraid`, & Mesh VCS), `lsp` (stdio JSON-RPC 2.0 Horizon-1/2 security & CST Language Server), `acp-proxy` (sandboxed Agent Client Protocol wrapper), `bridge` (compute broker & MCP bridge), `scan-skills` (supply-chain & prompt-injection scanner), `compile-gates` (repo-confined deterministic gates), `exec` (OS sandbox HAL execution), `map` (PageRank + Tarjan SCC + treewidth), `impact` (dependents + affected tests), `matrix` (IPOG $t$-way covering arrays), `tasks` (PID-leased task queue), `autonomy` (`L0`–`L4` policy + `simulate`), `install-hooks` / `setup-global`, `receipt`, `distill`, `eval`, `validate-kit`, `validate-pack`, and `schema`.

---

## Phase 1: Fetch Catalog & Personal Defaults

1. **Install `interlinked` or acquire catalog cleanly into OS temp:**
   - **With `interlinked` installed on `PATH`:** All Ring 0 (`40` core items) and Ring 1 (`10` shims, `19` stacks, `44` domains, `23` presets) templates, `templates/primitives.json` (`v1.4`), `templates/specializations.json` (`v1.2`), and `manifest.json` are compiled directly into the `interlinked` binary (and overrideable via `~/.interlinked/registry/` after `interlinked sync`), so no temporary clone is required!
   - **Pure-Agent Markdown Fallback (no binary available):** If running in a restricted environment where no native binary can execute, shallow-clone `interlinked` **once over HTTPS** into an explicit OS temp directory (`$TMPDIR/interlinked` on POSIX, `$env:TEMP\interlinked` on Windows—never inside the target repo):
     `git clone --depth 1 https://github.com/stkeights/interlinked.git <os-tmp>/interlinked`
     *(If using a private fork, pass GitHub CLI credentials via `git -c "credential.helper=!gh auth git-credential" clone --depth 1 <url> <os-tmp>/interlinked`. Delete `<os-tmp>/interlinked` during Phase 5.)*
2. Read `manifest.json` (`core`, `shims`, `packs`, `domains`, `presets`, `placeholders`)—either via `interlinked mcp` (`interlinked://manifest`) or directly from disk.
3. Check for reusable personal defaults (if accessible) in `~/.interlinked.json` (see `defaults.example.json` for schema). If present, apply those preferences automatically without re-asking.
4. Do not crawl unrelated boilerplate files before inspecting the target repo.

---

## Phase 2: Inspect the Target Repository

Before asking the user anything, inspect the **target repository** (read-only) to infer as much as possible. **Fast Path:** Run `interlinked inspect --target <target-repo> --json` when `interlinked` is on `PATH` to detect stacks, domains, recommended preset, and workspace signals in milliseconds—then refine the 3 judgment fields (`PROJECT_SUMMARY`, `CANONICAL_EXAMPLE_ROWS`, `KNOWN_LANDMINES`):

1. **Fast, bounded discovery (scale & topology):** List **depth-1 root entries** and read `.gitignore` (or use `git ls-files`) *before* any recursive inspection—never run unfiltered recursive directory scans over `target/`, `node_modules/`, `.git/`, `dist/`, `build/`, or large data/corpus folders *(note: in Windows PowerShell 5.1, `Get-ChildItem -Recurse -Exclude ...` does not prune excluded directories)*. Classify as **Greenfield**, **Standard Existing**, **Large Brownfield / Monorepo** (>50 source files or multi-package workspace), or **Multi-Repo Umbrella Workspace** (no root `.git`, containing independent child Git repos).
2. **Stack, workspace & policy signals:** Inspect manifests and configs (`Cargo.toml` including `[workspace]`, `package.json`, `pnpm-workspace.yaml`, `nx.json`, `turbo.json`, `pyproject.toml`, `go.mod`, `go.work`, `CMakeLists.txt`, `Makefile`, `justfile`, CI workflows, `.gitattributes`, `.editorconfig`, pinned toolchain files). Note any **Zero-Dependency / Clean-Room**, `#![forbid(unsafe_code)]`, or **cross-repo local-patch vs. pinned-rev** mechanics so they are captured explicitly in `AGENTS.md`.
3. **Host-verified executable commands (critical):** Extract exact install, dev, **single-test**, **affected/package test**, full test, lint/format, typecheck, and build commands—including exact package manager and runner flags. Keep commands portable for the developer's shell (avoid bash-only `&&` chains when targeting Windows PowerShell 5.1).
4. **Canonical example files & Legacy Quarantine:** In existing codebases, identify 1–3 exemplary files (for `AGENTS.md` Canonical Examples) and any obvious deprecated/legacy formats to list in **Legacy Quarantine**.
5. **Brownfield / Monorepo Signals (skip if greenfield):**
   - Identify up to 3 high-complexity subsystems that benefit from tiny sharded local `AGENTS.md` files (10–25 lines).
   - Spot generated, vendored, or large static-data/vector directories (e.g., `target/`, `dist/`, `generated/`, large binary assets/corpora/vectors) for `.cursorignore`.
6. **Existing files, generated primers & `.gitignore`:** Check which destination paths from `manifest.json` already exist (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.agents/`, `.cursor/`, `.github/copilot-instructions.md`, `docs/architecture.md`, `docs/assurance-ledger.md`, etc.) and whether `.agents/handoff.md` and `.agents/.receipt.json` are ignored in `.gitignore`. Also detect (a) **CI-generated agent docs** (e.g., `AGENTS.*.md` verified byte-for-byte in CI—preserve as `SKIP` and cross-link), and (b) **separate `.github/.git` org repos** inside multi-repo parent directories.

---

## Phase 3: Pre-Selected Setup Card & Zero-Typing Multiple-Choice Confirm (Recognition over Recall)

**Do NOT interrogate the user with multi-part questionnaires or free-text prompts when structured UI choices exist.** Instead, make the single best opinionated selection using Phase 2 facts + any loaded `~/.interlinked.json` defaults + any preset named by the user:

1. **Auto-select defaults:**
   - **Preset / Packs:** Pick the matching language `packs` and best-fitting `presets` entry (or orthogonal `domains` by repo trait: crypto/wire → `crypto-and-protocols`; sockets/P2P → `networking-and-transport`; consensus/CRDTs → `distributed-consensus-and-state`; authz/tenancy → `security-threat-modeling`; real-time/GPU/DSP/FFI → `systems-and-hardware`; parsers/codecs/compilers/provers → `parsers-compilers-and-provers`; concurrency/WAL → `concurrency-and-resilience`; web/UI/API/data/ops/legacy accordingly). Even when the user names a preset, note 1–2 extra detected orthogonal domains inline as optional add-ons if strongly indicated by the repo.
   - **Shims, Hooks & Multi-Agent Surface:** Keep agent files in one place: root `AGENTS.md` plus `.agents/` (`INDEX.md`, rules, skills, hooks, policy, and optional `.agents/agents/` / `.agents/commands/`). Default `init` writes no vendor shims. Use `shims` from `~/.interlinked.json` or `--shims` only when a host cannot read `AGENTS.md`. Keep `multiAgentDefault: false` and native lifecycle hooks (`interlinked install-hooks --target . --agent agents`). **Guardrail:** If the target root has no `.git` and `.github/.git` is a separate org repository, default `.github/copilot-instructions.md` and `.github/pull_request_template.md` to `SKIP` (flagging inline) so you never dirty an unrelated org repo.
   - **Git / PR & Extras:** Pre-select PR-first + zero AI attribution trailers (flagging any conflicting repo file like `CONTRIBUTING.md` inline as `[Default: zero AI trailers — override if desired]`), preserve CI-generated primers (e.g., `AGENTS.*.md`) as `SKIP` + cross-linked, and pre-select sharded `AGENTS.md` and `.cursorignore` on large brownfield repos.
2. **Present ONE compact Setup Card (5–7 bullets) + Grouped Plan (`<= 8` rows):**
   - **Detected:** Scale, stack, key invariants (e.g., clean-room / `#![no_std]`), & extracted commands summary.
   - **Pre-Selected Setup:** Multi-Agent (`OFF` unless opted in) · Shims & Lifecycle Hooks · Language Packs · Domain Packs (or Preset) · Autonomy & Sandbox Level · Sharded `AGENTS.md` / `.cursorignore` / Legacy Quarantine.
   - **Grouped File Plan:** Concise `CREATE / MERGE / REPLACE / SKIP` table (grouping `.agents/rules/` and `.agents/skills/` cleanly).
   - **Only ask a direct question** if the repo is completely empty (1-line project summary) or if a genuine contradiction exists—always showing your pre-selected default.
3. **Zero-Typing Clickable Multiple-Choice Confirm:**
   - **When your host provides a native multiple-choice UI tool** (such as Antigravity `ask_question`, Claude Code `AskUserQuestion`, or IDE choice pills), present the Setup Card followed immediately by a **1-click multiple-choice prompt** instead of asking the user to type text:
     1. `(Recommended) Apply detected setup (Multi-Agent OFF)`
     2. `Apply in Stealth Mode (local .git/info/exclude, zero git diff)`
     3. `Customize packs, autonomy level, or shims`
   - **Plain-text terminal fallback:** Fall back to the 1-word prompt *only* in plain-text terminals without choice UI tools:
     > **Reply `yes` to apply this exact setup, or list any overrides (e.g., `stealth`, `skip copilot`, `add networking-and-transport`, `no sharded AGENTS`).**
4. **Express Mode (opt-in):** If the user explicitly asked for *"express mode / apply automatically"* (or set `autoApplyIfNoOverwrite: true` in `~/.interlinked.json`) **AND** zero existing files require `REPLACE` or `MERGE`, proceed directly to Phase 4 without pausing. Never silently overwrite existing files.

---

## Phase 4: Install & Tailor (Deterministic Native Fast Path Preferred)

Once approved, write the planned files into the **target repository**:

- **Preferred Native Fast Path (`interlinked` binary on `PATH` — cuts ~85–90% of token burn & latency):**
  1. Run `interlinked init --target <target-repo> --packs <csv> --domains <csv> --compile-gates` (or `interlinked apply --target <target-repo> --preset <id> --packs <csv> --domains <csv>`; add `--force` only if the user explicitly approved replacing an existing `AGENTS.md`, or `--stealth` for Mode 4). This deterministically installs all core/pack/shim files from the embedded catalog, writes `.agents/interlinked.toml` and `.agents/interlinked.lock.json` with exact LF endings, compiles deterministic gates, registers `.agents/INDEX.md`, and updates `.gitignore` (or `.git/info/exclude` in stealth mode).
  2. Populate the verified commands, canonical examples, legacy quarantine, and known landmines in root `AGENTS.md` (applying the **Non-Discoverable Filter** below) and prune any irrelevant rows.
  3. Optionally install per-repo lifecycle hooks via `interlinked install-hooks --target <target-repo> --agent agents`, and add any approved sharded local `AGENTS.md` files (10–25 lines) and `.cursorignore`.
- **Fallback Pure-Agent Markdown Path (when no native binary can run on the host):** Follow steps 1–8 below manually from the cloned `templates/` tree:

1. **Apply the Non-Discoverable Filter:** Every line in root and sharded `AGENTS.md` files must pass this test: *Could an agent infer this in 2 seconds from manifests or listing directories?* If yes, leave it out. Never write generic coding sermons, style rules already enforced by linters, exhaustive file trees, or volatile counts (file counts, LOC totals, or mutable module line ranges—which cause constant churn).
2. **Copy & render core files** from `templates/core/` to their `target` paths in `manifest.json` (including `.agents/INDEX.md`).
3. **Copy selected shims** from `templates/shims/` to their `target` paths (pointer files as-is—never OS symlinks, which break on Windows without symlink privileges).
4. **Apply selected stack & domain packs:**
   - Read each selected pack's `pack.json` from `manifest.json` (`packs` and `domains`).
   - Copy its `files` into `.agents/rules/` and `.agents/skills/`.
   - Append each pack's `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—never bloat root `AGENTS.md` with pack lists.
   - Use language pack `recommendedCommands` as fallback patterns if the target repo does not yet define a single-test, affected-test, or lint/security command.
5. **Shard complex subdirectories (large repos / monorepos):** If approved, create minimal local `AGENTS.md` files (10–25 lines) inside high-complexity subsystems/packages for local-only commands, invariants, and landmines.
6. **Replace all `{{PLACEHOLDERS}}` & sync footer links:**
   - Fill every placeholder with verified facts from the target repo or user overrides.
   - For greenfield repos where commands or canonical examples do not exist yet, replace placeholders with crisp inline notes such as `TBD — populate after first module/test is added` rather than leaving raw `{{...}}` tokens behind.
   - Prune irrelevant rows/lines (e.g., omit `Affected / Package Test` on tiny single-package repos, omit `Typecheck` if no typechecker exists, remove `Legacy Quarantine` on greenfield repos), and update or omit `AGENTS.md` footer links if `.github/pull_request_template.md` or `docs/` was skipped or uses different filename casing (e.g., `PULL_REQUEST_TEMPLATE.md`).
7. **Line-ending & `.gitignore` hygiene:** Match the target repository's `.gitattributes` / `.editorconfig` / formatter line endings (especially `LF` on Windows), and ensure `.agents/handoff.md` and `.agents/.receipt.json` are listed in `.gitignore` (or `.git/info/exclude` in stealth mode).
8. **Preserve existing content on `MERGE`:** Keep all user-authored project rules, commands, and docs intact; avoid duplicating instructions already present.

---

## Phase 5: Verify & Hand Off

Before finishing, run these checks on the **target repository** (run `interlinked doctor --target <target-repo>`, `interlinked verify --target <target-repo>`, `interlinked budget --target <target-repo>`, and `interlinked scan-skills --target <target-repo>/.agents` when `interlinked` is on `PATH`, or verify manually; use `interlinked impact`, `interlinked map`, and `interlinked drongo` during Tier 2/3 planning and `interlinked validate-pack` + `interlinked quotient` when authoring Ring 2 custom packs):

1. **Zero leftover placeholders:** Search created/updated files for `\{\{[A-Z0-9_]+\}\}` *(strict uppercase token regex avoids false positives on language template syntax like Go `{{.ImportPath}}`)* and resolve any remaining tokens.
2. **Valid internal links, `INDEX.md`, & line endings:** Confirm every relative path in `AGENTS.md`, sharded `AGENTS.md` files, `.agents/INDEX.md`, `docs/`, `.agents/rules/`, and `.agents/skills/` resolves on disk (with exact filename casing), every installed pack is listed in `.agents/INDEX.md`, and created files honor the repo's line-ending policy (`LF` vs `CRLF`).
3. **Strict token budget check:** Confirm root `AGENTS.md` is **under 100 lines** (ideally ~50–65 lines), contains no generic filler, and that no shim duplicates rules from `AGENTS.md`.
4. **Non-regression & cleanup:** Confirm no application source files were accidentally altered (e.g., check `git status` if Git is initialized), and delete any temporary `interlinked` clone created in Phase 1.

Finish with a short summary:
- Files created, merged, or skipped (including any stack/domain packs and sharded `AGENTS.md` files).
- Recommended **Day-1 Quality Ratchet** checks (`interlinked verify --target .`, `interlinked doctor --target .`) to wire into CI if missing.
- Suggested next step: recommend committing the verified bootstrap cleanly on its own commit/branch (and using `session-handoff` before chaining heavy multi-agent audits or Tier 3 remediation so context stays lean), then starting work or running `convergent-audit`, `architecture-review`, `mutation-tdd`, or domain audits.
