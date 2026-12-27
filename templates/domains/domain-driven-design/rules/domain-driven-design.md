---
description: Strategic and Tactical Domain-Driven Design standards covering Ubiquitous Language parity, Bounded Context isolation with Anti-Corruption Layers, Aggregate consistency boundaries, Value Objects, and Domain Events.
---

# Domain-Driven Design Standards

- **Skip:** Localized CRUD edits inside one existing Bounded Context that add no new invariants, homonyms, or cross-context integration. Still keep identifier language consistent with the glossary.
- **Ubiquitous Language 1:1 code parity:** Maintain a concise glossary per Bounded Context and match code identifiers (types, methods, events, errors) verbatim to business terminology—replace generic technical nouns (`Manager`, `Data`, `Helper`, `Processor`) with precise domain concepts.
- **Bounded Context isolation & Anti-Corruption Layers (ACL):** Partition complex domains into explicit Bounded Contexts documented in a Context Map; integrate across contexts solely through versioned contracts/events translated via an ACL—never share mutable database tables or internal entity models across context boundaries.
- **Aggregate consistency boundaries:** Group only entities that must uphold an immediate transactional invariant inside one Aggregate; mutate at most **one Aggregate per transaction**, route every mutation through the Aggregate Root, and reference external Aggregates strictly by typed ID rather than object references.
- **Value Objects & explicit Domain Events:** Model identity-less concepts as immutable, self-validating Value Objects (`Money`, `DateRange`, `Sku`); publish meaningful domain transitions as immutable past-tense Domain Events (`OrderConfirmed`, `InvoiceSettled`) driving eventual consistency across Aggregates and contexts.
- **Structured modeling before complex builds:** For greenfield domains or modular-monolith boundaries, run `domain-model` to establish Ubiquitous Language, Context Maps, Aggregates, ACLs, and Typestate/Capability APIs before implementing code.
