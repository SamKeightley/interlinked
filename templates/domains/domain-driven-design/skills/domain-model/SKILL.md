---
name: domain-model
description: >-
  Guides Strategic and Tactical Domain-Driven Design modeling to establish
  Ubiquitous Language, Bounded Context boundaries, Context Maps, Aggregates,
  Anti-Corruption Layers, and Typestate/Capability APIs. Use before complex
  greenfield builds, domain splits, or modular-monolith designs.
---

# Domain Modeling Workflow (Strategic & Tactical DDD)

Design clean domain boundaries, transactional invariants, and type-safe APIs before writing implementation code for complex greenfield or modular-monolith systems.

## Ground Rules

- **Domain Precision Over Generic Abstractions:** Reject vague technical buckets (`Manager`, `Utils`, `Common`) whenever distinct domain nouns, verbs, and invariants exist.
- **Minimal Aggregates First:** Keep Aggregates as small as true synchronous invariants allow; prefer eventual consistency via Domain Events over multi-Aggregate transactions.

## Steps

1. **Capture Ubiquitous Language & Subdomains:**
   - Extract core domain nouns, commands, invariants, and lifecycle events into a concise glossary; classify subdomains as **Core**, **Supporting**, or **Generic**.
   - Treat homonyms (one term meaning different things to different teams, e.g., `Account` in Billing vs. Auth) as hard signals of distinct Bounded Contexts.
2. **Map Bounded Contexts & Anti-Corruption Layers (ACL):**
   - Assign explicit code module and data-store ownership per Bounded Context (zero shared mutable database tables across contexts).
   - Document inter-context integration styles (Published Language, Customer-Supplier, Conformist, or ACL) and define translator adapters isolating internal domain types from external schemas.
3. **Define Aggregates, Value Objects & Typestate/Capability APIs:**
   - Group only co-varying synchronous invariants into each Aggregate Root; reference external Aggregates strictly by typed IDs.
   - Extract immutable self-validating Value Objects and encode multi-step domain lifecycles as Typestate or Capability-gated transitions so invalid state transitions fail at compile time.
4. **Specify Domain Events & Failure Compensation:**
   - Define immutable past-tense Domain Events (`<Subject><PastVerb>`) with versioned payloads for cross-Aggregate/cross-context workflows, plus explicit compensating actions for partial failures.
5. **Scenario Walkthrough & Handoff:**
   - Trace 2–3 critical end-to-end business flows against the model to verify single-Aggregate transactions, zero leaked foreign models, and 1:1 identifier parity; record the approved model in `docs/architecture.md` (or a dedicated domain spec) before coding.
