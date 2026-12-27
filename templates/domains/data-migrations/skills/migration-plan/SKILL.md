---
name: migration-plan
description: Plans idempotent expand/contract schema changes. Use when adding or altering migrations. Skip docs-only or comment edits.
---

# Migration Plan

Apply `.agents/rules/data-migrations.md`. Produce a deploy-ordered plan before writing DDL. Pair with `storage-and-query-audit` for isolation and query plans.

## Skip
Skip documentation-only edits and changes that do not touch schema, backfill, or persisted contracts. Never edit a committed migration to "fix" history.

## Steps
1. **Classify the change:** Additive nullable/defaulted column or new table vs rename, drop, narrow, or type change. Live readers/writers force Expand-and-Contract.
2. **Phase the deploys:** **Expand** (add new shape + dual-write) → **Backfill & switch readers** → **Contract** (drop legacy column/code in a later deploy). One deploy must not remove a shape still in use.
3. **Make steps idempotent:** Re-running `up` must be safe (`IF NOT EXISTS`, batched backfill with a progress cursor, deterministic `MERGE`). Record a rollback or forward-fix for every Tier 3 change.
4. **Protect the live table:** Prefer concurrent/online index builds, throttled batches, and lock/statement timeouts. Forbid full-table rewrites on hot tables.
5. **Verify on a snapshot:** Run up → verify → down/rollback where supported against a realistic seeded snapshot. Ship checksum-stable new files only; corrections are new forward migrations.

## Verdict
Issue **`PASS — Migration Plan Safe`** with phase list, idempotency proof, and snapshot result. Otherwise **`BLOCKED`** with the unsafe single-deploy cutover.
