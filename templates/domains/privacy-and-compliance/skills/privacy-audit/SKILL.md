---
name: privacy-audit
description: Audits PII minimization, erasure, and tamper-evident trails. Use when handling personal data or ledgers. Skip public-only datasets.
---

# Privacy & Compliance Audit

Apply `.agents/rules/privacy-and-compliance.md`. Trace personal data from ingest to delete, and prove erasure plus an audit trail.

## Skip
Skip datasets that are public-only with no PII, PHI, PCI, consent, residency, or ledger movement.

## Steps
1. **Classify & minimize:** Tag each field (Public / Internal / Confidential / PII-PHI-PCI). Collect only fields required for a declared purpose. Attach a TTL and a purge job.
2. **Locate copies:** Search logs, analytics, events, caches, and backups for raw identifiers. Move mutable PII to an erasable store keyed by a pseudonymous subject ID, or encrypt under a per-subject DEK.
3. **Erasure:** Execute a subject-erasure drill. Confirm rows, indexes, derived copies, and DEKs are gone or crypto-shredded. Immutable logs must not retain recoverable PII.
4. **Consent & residency:** Enforce opt-out and region routing at ingest, storage, and export—not by downstream convention.
5. **Ledgers & trails:** If money, credit, or inventory moves, assert double-entry `sum(debits) == sum(credits)` in integer minor units and corrections only via reversing entries. Log privileged read/write, export, permission change, and erasure with actor, subject, action, timestamp, and reason—never raw secrets—on a hash-chained or WORM trail.

## Verdict
Issue **`PASS — Privacy, Erasure & Audit Trail Verified`** with the classification table and erasure evidence. Otherwise **`BLOCKED`** with the leaked field or missing trail.
