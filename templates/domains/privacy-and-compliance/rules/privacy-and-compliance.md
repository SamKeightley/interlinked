---
description: Data privacy, regulatory compliance, and accounting integrity standards covering PII minimization and TTLs, GDPR/CCPA erasure and crypto-shredding, double-entry ledger invariants, and tamper-evident audit trails.
---

# Privacy, Compliance & Ledger Integrity Standards

- **Data/PII classification & ingestion minimization:** Tag every schema field with its sensitivity tier (Public, Internal, Confidential, PII/PHI/PCI) in machine-readable metadata, collect only fields strictly required for a declared purpose, and attach explicit retention TTLs backed by automated purge jobs.
- **GDPR/CCPA erasure & crypto-shredding:** Isolate mutable PII in indexed, erasable stores keyed by pseudonymous subject IDs—never scatter raw emails, names, IPs, or personal identifiers into immutable event logs, analytics streams, or long-term backups unless encrypted under per-subject/per-tenant DEKs that can be crypto-shredded on erasure.
- **Consent, residency & purpose enforcement:** Enforce regional data-residency routing and user consent/opt-out flags mechanically at ingestion, storage, and export boundaries rather than relying on manual downstream filtering.
- **Double-entry conservation invariants on financial ledgers:** Record financial, credit, and inventory movements as immutable append-only double-entry postings in integer minor units where every transaction sums strictly to zero (`sum(debits) == sum(credits)`); forbid in-place balance edits or silent value creation/destruction and correct errors solely via explicit reversing entries.
- **Tamper-evident append-only audit trails:** Log every privileged read/write, permission change, bulk export, and subject erasure into an append-only, integrity-protected (hash-chained or WORM-backed) audit trail recording actor, subject, action, timestamp, and reason without capturing raw secrets.
