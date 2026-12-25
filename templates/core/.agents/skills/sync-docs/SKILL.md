---
name: sync-docs
description: >-
  Use this skill before opening a PR or after changing public APIs, CLI flags,
  configuration, env vars, or user-visible behavior—as well as when writing new
  guides or READMEs—to guarantee code-to-docs parity, Diataxis clarity, and
  high-scannability formatting.
---

# Sync & Author Documentation

Keep documentation strictly synchronized with live code and effortless for both humans and coding agents to scan.

## Steps

1. **Detect Public Surface Changes:**
   - Inspect `git diff --stat` and `git diff` (or the target module) for any change to public APIs/endpoints, CLI commands/flags, config schemas, `.env.example`, exported types, error messages, or user-visible workflows.
2. **Map Affected Docs & Diátaxis Lanes:**
   - Identify every affected doc (`README.md`, Reference, How-To, Tutorial, `docs/architecture.md`, `AGENTS.md`).
   - Confirm each doc stays in one **Diátaxis** lane (do not inject architecture essays into Quickstarts or step-by-step commands into Explanations).
   - If a feature or flag was removed, **delete** its corresponding documentation rather than leaving stale notes.
3. **Author / Update With Cognitive Ergonomics:**
   - **Generate first:** Run existing doc generators (OpenAPI, Rustdoc, TypeDoc, CLI help generators) before editing prose by hand.
   - **Tone:** Peer-to-peer, polite, warm-neutral, active voice, present tense; zero friction words (*"simply"*, *"just"*, *"obviously"*, *"easily"*).
   - **Scannability:** Front-load keywords on the left (F-pattern), cap paragraphs at 2–4 lines, put the working command or answer first (Inverted Pyramid), and add a Mermaid diagram or compact table when explaining multi-step flows or trade-offs (Dual Coding).
   - **Reassurance:** Include **Prerequisites**, a **Verify / Expected Output** step after every procedure, **"When NOT to Use"** boundaries where helpful, and verbatim error messages in troubleshooting tables.
4. **Verify Parity Mechanically:**
   - Run available doctests (`cargo test --doc`, `pytest --doctest-modules`, Go `Example*`, or snippet tests) and doc linters (`markdownlint`, `Vale`).
   - Confirm every relative link, file path, CLI flag, config key, and command in modified Markdown exists and matches the codebase verbatim.
5. **Commit Alongside Code:**
   - Include the doc updates in the same PR (as a clean `docs:` commit or paired with the atomic feature commit) and mark **Code-to-Docs Parity** verified in the PR description.
