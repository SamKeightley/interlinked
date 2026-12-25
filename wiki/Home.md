# <img src="../assets/interlinked-logo.jpg" width="32" height="32" align="top" alt="interlinked logo" /> Engineering Wiki — `interlinked`

> *Within cells interlinked* — the theoretical foundations, empirical research, and operational playbooks behind `interlinked` (`v12.0.0`).

![Hub-and-Spoke Agent Context Architecture](./assets/hub-and-spoke-architecture.svg)

## Reading Map (Diátaxis-Aligned)

Choose the page that matches your immediate question:

| Page | Focus & Core Theories | Primary Audience |
| :--- | :--- | :--- |
| **[01. Context Engineering & Hub-and-Spoke](./01-context-engineering-and-hub-and-spoke.md)** | ETH Zurich `AGENTS.md` findings, context rot, Non-Discoverable Filter, `.agents/INDEX.md`, Rule Graduation, & session handoffs. | Anyone configuring AI agents |
| **[02. Dual-Sympathy Code & Architecture](./02-dual-sympathy-and-software-architecture.md)** | The 7 Laws of Agent-Legible Code, Ousterhout Deep Modules, Parnas/Connascence file splitting, Pattern Selection Matrix, Build-vs-Buy, & Day-1 Ratchets. | Architects & lead engineers |
| **[03. Convergent Assurance, Testing & Orchestration](./03-convergent-assurance-and-testing.md)** | Killing the Infinite Audit Paradox, OWASP ASVS 5.0 / NIST SSDF, Mutation TDD, Scale-Invariant Agent Orchestration, & 4 Frontier Patterns. | Security, QA & multi-agent workflows |
| **[04. Systems, Networking & Mechanical Sympathy](./04-systems-networking-and-mechanical-sympathy.md)** | Cryptography & Sans-I/O determinism, rock-solid networking & Seeded DST, 64-byte cache/SIMD/arena Mechanical Sympathy, concurrency, & fail-closed compilers/provers. | Systems, infra, engine & language engineers |
| **[05. Web, UI/UX & Documentation Craft](./05-web-ui-and-documentation-craft.md)** | Progressive enhancement, CSP/HSTS/caching/SEO, 3-tier tokens, WCAG 2.2 AA, Diátaxis, cognitive psychology, Tufte charts, & same-PR doc parity. | Web, frontend, desktop & tech writers |
| **[06. Git/PR Hygiene & Legacy Migration](./06-git-pr-hygiene-and-legacy-migration.md)** | Trunk-based worktrees, atomic Conventional Commits, zero AI `Co-Authored-By:` policy, Risk-Stratified Git History Matrix, & Churn × Complexity legacy modernization. | Maintainers & brownfield teams |

## Related Reference Docs

- **[Project README](../README.md)** — Quickstart prompts, prerequisites, expected output, and pack catalog.
- **[Bootstrap Protocol (`BOOTSTRAP.md`)](../BOOTSTRAP.md)** — Full bootstrap (Mode 1), Day-N incremental pack install (Mode 2), and non-destructive upgrade (Mode 3) via [`interlinked.py`](../interlinked.py).
- **[Machine-Readable Catalog (`manifest.json`)](../manifest.json)** — Authoritative index of all 26 core items, 7 shims, 10 language/compute packs, 18 domain packs, 9 presets, and [`defaults.example.json`](../defaults.example.json).
- **[Empirical Evaluation Harness (`evals/`)](../evals/README.md)** — Reproducible 3-arm A/B/C benchmark comparing bare repos, auto `/init`, and `interlinked`.
- **[Language & Compute Packs](../templates/stacks/README.md)** · **[Domain Packs](../templates/domains/README.md)** — How to author and register new modular packs.
