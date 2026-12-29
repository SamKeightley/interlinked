---
name: domain-model
description: Models ubiquitous glossaries, bounded contexts, aggregates, ACLs, and typestates. Use before complex domain splits. Skip single-context CRUD edits.
---

# Domain Modeling Workflow (Strategic & Tactical DDD)

Design clean domain boundaries, transactional invariants, and type-safe APIs before writing implementation code for complex greenfield or modular-monolith systems.

## Skip
Skip when the change is localized CRUD inside one existing Bounded Context and adds no new invariants, homonyms, or cross-context integration.

## Ground Rules

- **Domain Precision Over Generic Abstractions:** Reject vague technical buckets (`Manager`, `Utils`, `Common`) and unqualified nouns (`Status`, `Item`, `Data`) whenever qualified domain terms (`Order Status`, `Billing Period`) and invariants exist.
- **Implementation-Free Definitions & Lazy Glossary Files:** Define terms strictly in business/invariant prose (zero SQL table names, HTTP verbs, or ORM types) with inline **bolded** cross-referenced terms. Maintain a single `GLOSSARY.md` until `>= 2` Bounded Contexts hold divergent meanings for a term, only then creating `GLOSSARY-MAP.md`.
- **Minimal Aggregates First:** Keep Aggregates as small as true synchronous invariants allow; prefer eventual consistency via Domain Events over multi-Aggregate transactions.

## Steps

1. **Capture Ubiquitous Language & Subdomains:**
   - Extract core domain nouns, commands, invariants, and lifecycle events into a concise glossary; classify subdomains as **Core**, **Supporting**, or **Generic**.
   - Write implementation-free entries in `GLOSSARY.md` (zero leaked SQL/HTTP/ORM details), **bold** inline references to sibling glossary terms, and qualify every generic noun (`Order Status`, `Billing Period`—never bare `Status`/`Item`/`Data`).
   - Treat homonyms (one term meaning different things to different teams, e.g., `Account` in Billing vs. Auth) as hard signals of distinct Bounded Contexts; introduce `GLOSSARY-MAP.md` lazily only once `>= 2` Bounded Contexts diverge.
   - **Confront live codebase symbols:** Audit actual exported types, functions, and enum variants (`interlinked map` / symbol search) against `GLOSSARY.md` and schedule explicit renames or ACL translations for every drifted or technical-bucket identifier.
2. **Map Bounded Contexts & Anti-Corruption Layers (ACL):**
   - Assign explicit code module and data-store ownership per Bounded Context (zero shared mutable database tables across contexts).
   - Document inter-context integration styles (Published Language, Customer-Supplier, Conformist, or ACL) and define translator adapters isolating internal domain types from external schemas.
3. **Define Aggregates, Value Objects & Typestate/Capability APIs:**
   - Group only co-varying synchronous invariants into each Aggregate Root; reference external Aggregates strictly by typed IDs.
   - Extract immutable self-validating Value Objects and encode multi-step domain lifecycles as Typestate or Capability-gated transitions so invalid state transitions fail at compile time.
4. **Specify Domain Events & Failure Compensation:**
   - Define immutable past-tense Domain Events (`<Subject><PastVerb>`) with versioned payloads for cross-Aggregate/cross-context workflows, plus explicit compensating actions for partial failures.
5. **Scenario Walkthrough & Handoff:**
   - Trace 2–3 critical end-to-end business flows against the model to verify single-Aggregate transactions, zero leaked foreign models, implementation-free `GLOSSARY.md` definitions, and 1:1 live-symbol parity; record the approved model in `docs/architecture.md` (or a dedicated domain spec) before coding.
