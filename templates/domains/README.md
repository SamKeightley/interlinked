# Domain Packs (Opt-In Capability Overlays)

Domain packs add specialized engineering standards and on-demand skills for orthogonal engineering traits **without bloating root `AGENTS.md`**. Install only the packs matching your repository's real traits—either during initial bootstrap or incrementally on Day N via `BOOTSTRAP.md` (**Add Pack Mode**).

## Included Domain Packs (44 Packs)

### Application, Web, Mobile, AI & Delivery Engineering

| Pack ID | Engineering Trait / Domain | Contents | Manifest |
| :--- | :--- | :--- | :--- |
| `testing-architecture` | Spec-First TDD & Mutation Hardening | Rule + `mutation-tdd` skill | [`testing-architecture/pack.json`](./testing-architecture/pack.json) |
| `architecture-health` | Structural Health, Modularization & Pattern Selection | Rule + `architecture-review`, `design-and-modularize` | [`architecture-health/pack.json`](./architecture-health/pack.json) |
| `domain-driven-design` | Strategic & Tactical DDD | Rule + `domain-model` skill | [`domain-driven-design/pack.json`](./domain-driven-design/pack.json) |
| `ui-engineering` | UI/UX, HCI, Tokens & WCAG 2.2 AA | Rule + `ui-audit`, `ui-implement` | [`ui-engineering/pack.json`](./ui-engineering/pack.json) |
| `web-engineering` | Web Platform, Security Headers, Caching & SEO | Rule + `web-audit`, `web-implement` | [`web-engineering/pack.json`](./web-engineering/pack.json) |
| `mobile-and-client` | Mobile, Desktop & Offline-First Client Engineering | Rule + `client-implement` skill | [`mobile-and-client/pack.json`](./mobile-and-client/pack.json) |
| `document-typography-and-layout` | Typography, Rich-Text Layout, PDF/Fonts & Office Documents | Rule + `document-and-layout-audit` skill | [`document-typography-and-layout/pack.json`](./document-typography-and-layout/pack.json) |
| `api-design` | API, Protocol & CLI Contract Design | Rule + `contract-and-compat` skill | [`api-design/pack.json`](./api-design/pack.json) |
| `library-and-sdk-craft` | Public Library, Crate, Package & SDK Craft | Rule + `sdk-compat` skill | [`library-and-sdk-craft/pack.json`](./library-and-sdk-craft/pack.json) |
| `ai-and-agent-systems` | Local AI, Inference Evals & Agentic MCP Tooling | Rule + `eval-and-tool-audit`, `distill-skill` | [`ai-and-agent-systems/pack.json`](./ai-and-agent-systems/pack.json) |
| `legacy-migration` | Legacy Codebase & Git History Migration | Rule + `legacy-modernize`, `codemod-migrate` | [`legacy-migration/pack.json`](./legacy-migration/pack.json) |
| `data-migrations` | Zero-Downtime DB & Data Contracts | Rule + `migration-plan` skill | [`data-migrations/pack.json`](./data-migrations/pack.json) |
| `data-and-storage` | Storage Engines, Isolation & Query Plans | Rule + `storage-and-query-audit` skill | [`data-and-storage/pack.json`](./data-and-storage/pack.json) |
| `data-pipelines-and-analytics` | Data Pipelines, Streaming ETL & Columnar Analytics | Rule + `pipeline-audit` skill | [`data-pipelines-and-analytics/pack.json`](./data-pipelines-and-analytics/pack.json) |
| `observability` | Logging, Tracing, Metrics, SLOs & Incident Forensics | Rule + `operability-and-slo`, `incident-and-forensics` | [`observability/pack.json`](./observability/pack.json) |
| `devops-release` | Containers, Hermetic Builds, SLSA & Releases | Rule + `cicd-and-build-hardening`, `release-and-supply-chain`, `dependency-upgrade` | [`devops-release/pack.json`](./devops-release/pack.json) |
| `cloud-iac-and-finops` | Cloud IaC, Kubernetes & FinOps | Rule + `iac-and-finops-audit` skill | [`cloud-iac-and-finops/pack.json`](./cloud-iac-and-finops/pack.json) |
| `privacy-and-compliance` | Privacy, PII Minimization, Erasure & Audit Trails | Rule + `privacy-audit` skill | [`privacy-and-compliance/pack.json`](./privacy-and-compliance/pack.json) |
| `saas-integrations-and-nhi` | Single-Writer SaaS Sync & Non-Human Identity | Skill: `webhook-sync-and-authority` | [`saas-integrations-and-nhi/pack.json`](./saas-integrations-and-nhi/pack.json) |
| `product-metrics-and-ai-evals` | Semantic KPIs, Cohort Conservation & AI Eval Funnels | Skill: `semantic-kpi-and-eval-funnel` | [`product-metrics-and-ai-evals/pack.json`](./product-metrics-and-ai-evals/pack.json) |
| `browser-extensions-and-sandboxes` | Manifest V3 WebExtensions & Cross-World Sandboxes | Skill: `mv3-ephemeral-and-ipc-security` | [`browser-extensions-and-sandboxes/pack.json`](./browser-extensions-and-sandboxes/pack.json) |
| `security-threat-modeling` | STRIDE Threat Modeling & Multi-Tenant Isolation | Skill: `stride-trust-boundaries` | [`security-threat-modeling/pack.json`](./security-threat-modeling/pack.json) |
| `engineering-governance-and-risk` | Hotspot Economics, ADR Falsification & Governance | Skill: `hotspot-and-adr-governance` | [`engineering-governance-and-risk/pack.json`](./engineering-governance-and-risk/pack.json) |

### High-Assurance Systems, Embedded, Numerical & Formal Foundations

| Pack ID | Engineering Trait / Domain | Contents | Manifest |
| :--- | :--- | :--- | :--- |
| `crypto-and-protocols` | Cryptography, Wire Protocols & Deterministic State | Rule + `protocol-audit` skill | [`crypto-and-protocols/pack.json`](./crypto-and-protocols/pack.json) |
| `systems-and-hardware` | Real-Time Loops, GPU, Audio DSP, Embedded, Drivers & FFI | Rule + `realtime-budget-audit` skill | [`systems-and-hardware/pack.json`](./systems-and-hardware/pack.json) |
| `embedded-and-bare-metal` | Embedded Firmware, ISRs, MMIO & WCET | Rule + `firmware-audit` skill | [`embedded-and-bare-metal/pack.json`](./embedded-and-bare-metal/pack.json) |
| `numerical-and-dsp` | IEEE 754, FTZ/DAZ, Conditioning, Fixed-Point & DSP Stability | Rule + `numerical-audit` skill | [`numerical-and-dsp/pack.json`](./numerical-and-dsp/pack.json) |
| `units-and-spatial` | Dimensional Units, Coordinate Frames & Spatial Geometry | Rule + `spatial-audit` skill | [`units-and-spatial/pack.json`](./units-and-spatial/pack.json) |
| `cad-geometry-and-procedural` | Parametric CAD, B-Rep/NURBS, Vector Booleans & Procedural Assets | Rule + `geometry-and-cad-audit` skill | [`cad-geometry-and-procedural/pack.json`](./cad-geometry-and-procedural/pack.json) |
| `parsers-compilers-and-provers` | Parsers, Binary Formats, Codecs, Compilers & Provers | Rule + `translator-verify` skill | [`parsers-compilers-and-provers/pack.json`](./parsers-compilers-and-provers/pack.json) |
| `formal-methods` | Hoare DbC, Bounded Model Checking & Protocol Specs | Rule + `model-check` skill | [`formal-methods/pack.json`](./formal-methods/pack.json) |
| `concurrency-and-resilience` | Concurrency, Memory Ordering, Backpressure, CRDTs & Crash Safety | Rule + `concurrency-audit` skill | [`concurrency-and-resilience/pack.json`](./concurrency-and-resilience/pack.json) |
| `networking-and-transport` | Networking, P2P, DoS Defense, Rolling Wire & Seeded DST | Rule + `network-audit` skill | [`networking-and-transport/pack.json`](./networking-and-transport/pack.json) |
| `game-engineering` | Game Loop, Simulation, Assets & Replay | Rule + `game-loop` skill | [`game-engineering/pack.json`](./game-engineering/pack.json) |
| `graphics-rendering` | Frame Graphs, Color, Culling, BSDF White Furnace & GPU Capture | Rule + `frame-audit` skill | [`graphics-rendering/pack.json`](./graphics-rendering/pack.json) |
| `media-audio-video` | Audio/Video Engines, NLE Timelines & Procedural Media | Rule + `media-pipeline-audit` skill | [`media-audio-video/pack.json`](./media-audio-video/pack.json) |
| `i18n-time-and-text` | Unicode, Time Domains & Exact Money | Rule + `unicode-and-locale-safety`, `temporal-and-monetary-exactness` | [`i18n-time-and-text/pack.json`](./i18n-time-and-text/pack.json) |
| `scientific-and-research` | Computational Science, Statistical Rigor, GUM Metrology & Figures | Rule + `scientific-rigor-audit` skill | [`scientific-and-research/pack.json`](./scientific-and-research/pack.json) |
| `control-and-robotics` | Control Barrier Functions, Simplex Runtime Assurance & Robotics | Rule + `control-safety-audit` skill | [`control-and-robotics/pack.json`](./control-and-robotics/pack.json) |
| `kernel-and-driver-engineering` | OS Kernels, Drivers, eBPF, DMA, LKMM/RCU & Arm Barriers | Rule + `kernel-and-driver-audit` skill | [`kernel-and-driver-engineering/pack.json`](./kernel-and-driver-engineering/pack.json) |
| `virtualization-and-sandboxing` | Hypervisors, VirtIO, MicroVMs & OS Sandboxing | Rule + `sandbox-and-vmm-audit` skill | [`virtualization-and-sandboxing/pack.json`](./virtualization-and-sandboxing/pack.json) |
| `compiler-and-toolchain-internals` | Compiler IR/Poison/Provenance, Target C-ABI, Inline `asm` & Linker/CFI | Rule + `compiler-and-abi-audit` skill | [`compiler-and-toolchain-internals/pack.json`](./compiler-and-toolchain-internals/pack.json) |
| `distributed-consensus-and-state` | Distributed Consensus, CALM & Causal State | Skill: `consensus-and-consistency` | [`distributed-consensus-and-state/pack.json`](./distributed-consensus-and-state/pack.json) |
| `algorithms-and-capacity-modeling` | Algorithms, Queue Physics & Capacity Modeling | Skill: `complexity-and-queue-sizing` | [`algorithms-and-capacity-modeling/pack.json`](./algorithms-and-capacity-modeling/pack.json) |

## How to Register a New Domain Pack

1. Create `templates/domains/<pack-id>/` with `pack.json`, `rules/<pack-id>.md`, and optional `skills/<skill-name>/SKILL.md`.
2. Include `indexEntries` in `pack.json` (using paths relative to `.agents/INDEX.md`, e.g., `./rules/<id>.md` and `./skills/<name>/SKILL.md`) so installation registers cleanly without inflating root `AGENTS.md`.
3. Register the pack in the root [`manifest.json`](../../manifest.json) under `"domains"`, and validate it against [`pack.schema.json`](../../pack.schema.json) via `interlinked validate-pack --pack templates/domains/<pack-id>/pack.json`.
