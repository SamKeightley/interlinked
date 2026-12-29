# <img src="../assets/interlinked-logo.jpg" width="32" height="32" align="top" alt="interlinked logo" /> Engineering Wiki — `interlinked`

> *Within cells interlinked* — the 12 First-Principles Laws, empirical research, and operational playbooks behind `interlinked` (`v21.3.0`).

![Hub-and-Spoke Agent Context Architecture](./assets/hub-and-spoke-architecture.svg)

## Reading Map (Diátaxis-Aligned)

Choose the page that matches your immediate question:

| Page | Focus & Core Theories | Primary Audience |
| :--- | :--- | :--- |
| **[00. The 12 First-Principles Laws](./00-first-principles-laws.md)** | Shannon Rate-Distortion, Ashby Requisite Variety, Curry-Howard/Typestate, Rice's Theorem, Metamorphic Oracles, Lehman Entropy, Kalman Loops, Gunther USL, Little's Law, Promise Theory, Parnas Volatility, & Bayesian Bisection. | Engineers & architects |
| **[01. Context Engineering & Hub-and-Spoke](./01-context-engineering-and-hub-and-spoke.md)** | ETH Zurich `AGENTS.md` findings, context rot, Non-Discoverable Filter, `.agents/INDEX.md`, Rule Graduation, & session handoffs. | Anyone configuring AI agents |
| **[02. Dual-Sympathy Code & Architecture](./02-dual-sympathy-and-software-architecture.md)** | The 7 Laws of Agent-Legible Code, Ousterhout Deep Modules, Parnas/Connascence file splitting, Pattern Selection Matrix, Build-vs-Buy, & Day-1 Ratchets. | Architects & lead engineers |
| **[03. Convergent Assurance, Testing & Orchestration](./03-convergent-assurance-and-testing.md)** | Killing the Infinite Audit Paradox, OWASP ASVS 5.0 / NIST SSDF, Mutation TDD, Scale-Invariant Agent Orchestration, & 4 Frontier Patterns. | Security, QA & multi-agent workflows |
| **[04. Systems, Networking & Mechanical Sympathy](./04-systems-networking-and-mechanical-sympathy.md)** | Cryptography & Sans-I/O determinism, rock-solid networking & Seeded DST, 64-byte cache/SIMD/arena Mechanical Sympathy, concurrency, & fail-closed compilers/provers. | Systems, infra, engine & language engineers |
| **[05. Web, UI/UX & Documentation Craft](./05-web-ui-and-documentation-craft.md)** | Progressive enhancement, CSP/HSTS/caching/SEO, 3-tier tokens, WCAG 2.2 AA, Diátaxis, cognitive psychology, Tufte charts, & same-PR doc parity. | Web, frontend, desktop & tech writers |
| **[06. Git/PR Hygiene & Legacy Migration](./06-git-pr-hygiene-and-legacy-migration.md)** | Trunk-based worktrees, atomic Conventional Commits, zero AI `Co-Authored-By:` policy, Risk-Stratified Git History Matrix, & Churn × Complexity legacy modernization. | Maintainers & brownfield teams |

## Related Reference Docs

- **[Project README](../README.md)** — Quickstart prompts, prerequisites, expected output, 22-crate zero-dependency engine overview, and full pack catalog.
- **[Official Master Specification (`docs/SPECIFICATION.md`)](../docs/SPECIFICATION.md)** & **[Architecture Overview (`docs/architecture.md`)](../docs/architecture.md)** — 22-crate zero-dependency Rust 2024 workspace (`interlinked-*`, `drongo-*`, `mia-gpu`, `mia-ui`, and optional `--features mia-gui` Blender-inspired workstation shell `mia-gui`), 3-crate OS/GPU HAL quarantine (`19/22` `#![forbid(unsafe_code)]`), and headless protocol spine (`quotient`, `drongo`, `lsp`, `acp-proxy`, `bridge`).
- **[Bootstrap Protocol (`BOOTSTRAP.md`)](../BOOTSTRAP.md)** — Native binary setup (Option 0), Full bootstrap (Mode 1), Day-N Add Pack (Mode 2), Non-Destructive Upgrade (Mode 3), Stealth Mode via `.git/info/exclude` (Mode 4), & stdio / Streamable HTTP MCP (`interlinked mcp`, `interlinked mcp --http`, & `interlinked bridge`) via the 22-crate pure-Rust [`Cargo.toml`](../Cargo.toml) workspace.
- **[Frontier CS & Systems Engineering Theories (`docs/frontier-theories.md`)](../docs/frontier-theories.md)** — $\mathsf{TC}^0$ barrier, Shannon DPI, Correlated Condorcet collapse, Anti-Goodhart covering arrays, Incorrectness Logic, Epistemic Reflexion, perceptual UI physics, CBF/Simplex runtime assurance, LKMM/Arm weak-memory & RCU, IR `poison`/provenance & `psABI` lowering, second-class views/effects/proof codegen, sacred `uapi`/ABI permanence, & Epistemic Contrast / Instrumental AI Testimony.
- **[Machine-Readable Catalog (`manifest.json`)](../manifest.json)** — Authoritative index of all **40 core items** (`6` universal rules, `24` core lifecycle skills), **10 shims**, **19 stacks**, **44 domains**, **23 presets**, **[Latent Primitives DAG `v1.4` (`templates/primitives.json`)](../templates/primitives.json)**, **[Composite Specializations `v1.2` (`templates/specializations.json`)](../templates/specializations.json)**, [`pack.schema.json`](../pack.schema.json), and [`defaults.example.json`](../defaults.example.json).
- **[Empirical Evaluation Harness (`evals/`)](../evals/README.md)** — Reproducible 3-arm A/B/C benchmark comparing bare repos, auto `/init`, and `interlinked`.
- **[Language & Compute Packs](../templates/stacks/README.md)** · **[Domain Packs](../templates/domains/README.md)** — How to author and register new modular packs.
