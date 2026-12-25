---
description: Professional technical documentation standards combining Diataxis structure, Google Developer Style Guide tone, cognitive ergonomics, and same-PR code-to-docs feature parity.
---

# Documentation & Parity Standards

- **Same-PR Code-to-Docs Parity (mandatory):** Any change to public APIs, CLI flags, config keys, env vars, schemas, or user-visible behavior is incomplete until matching docs are updated in the **same PR**. Delete obsolete docs in the same commit when removing features—outdated docs are worse than missing docs.
- **Diátaxis lane separation:** Never mix learning, doing, lookup, and theory on one page. Keep **Tutorials** (guided learning to one guaranteed outcome), **How-To Guides** (task recipes), **Reference** (accurate lookup dictionary), and **Explanation** (architecture/trade-offs) distinct.
- **Voice & tone (Google Style Guide):** Write peer-to-peer, polite, warm-neutral, and direct using second-person (*"you"*), active voice, present tense, and imperative steps (*"Run `X`"*). Never use condescension/friction words (*"simply"*, *"just"*, *"obviously"*, *"easily"*).
- **Cognitive ergonomics (F-pattern & Dual Coding):** Front-load key terms on the left of headings, bullets, and tables; cap paragraphs at **2–4 lines**; use the **Inverted Pyramid** (working command/answer first, edge cases below); pair complex flows with crisp Mermaid diagrams or tables (never decorative clutter).
- **Eliminate the Curse of Knowledge:** State explicit **Prerequisites**, **Expected Output** (*"Verify: running `Y` prints `Z`"*), and **"When NOT to Use"** boundaries. Index verbatim error strings in troubleshooting tables.
- **Executable & generated truth:** Prefer auto-generated reference docs (OpenAPI, Rustdoc, TypeDoc, `--help`) and runnable doctests over hand-copied snippets so CI catches doc drift automatically.
