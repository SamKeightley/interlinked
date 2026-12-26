---
description: Safe database migration and data contract standards enforcing Expand-and-Contract zero-downtime schema changes, byte-immutable checksum-verified migration history, lock safety, and additive API evolution.
---

# Data Migrations & Contract Evolution Standards

- **Expand-and-Contract for zero downtime:** Never rename, drop, or narrow a column/table in a single deploy while running instances still read/write it. Use 3 steps across releases: **(1) Expand** (add nullable/defaulted column or new table + dual-write), **(2) Backfill & switch readers**, **(3) Contract** (drop legacy column/code in a follow-up deploy).
- **Byte-immutable committed migrations:** Never edit, reformat, or alter comments in already-committed SQL or schema migration files—migration ledgers and cutover checks validate byte-exact checksums (`guard --staged` blocks in-place edits); ship corrections strictly as new forward migrations.
- **Avoid table-locking DDL on live tables:** Prefer concurrent/online index creation (e.g., `CREATE INDEX CONCURRENTLY`), batched backfills with throttling, and explicit lock/statement timeouts rather than full-table rewrites.
- **Reversible & idempotent verification:** Provide an explicit rollback strategy (or forward-fix plan) for every Tier 3 schema change, and test migrations against a realistic seeded snapshot (up → verify → down/rollback where supported).
- **Additive-first API & wire contracts:** Treat serialized JSON/Protobuf/event schemas as public contracts—add optional fields with safe defaults; never change field types or remove fields without versioning or deprecation windows.
