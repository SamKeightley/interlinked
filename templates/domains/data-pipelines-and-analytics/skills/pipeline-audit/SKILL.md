---
name: pipeline-audit
description: Audits idempotent consumers, replay, and late data. Use when changing batch or streaming pipelines. Skip one-off notebooks.
---

# Pipeline Audit

Apply `.agents/rules/data-pipelines-and-analytics.md`. Prove retries, replays, and late events cannot duplicate or silently drop facts.

## Skip
Skip one-off notebooks and ad-hoc queries that do not write a published table, topic, or mart.

## Steps
1. **Partition & retry:** Scope each transform and backfill to an explicit time/key partition. Use atomic partition overwrite or deterministic `MERGE` so a retry writes the same rows.
2. **Idempotent consumers:** Downstream readers must tolerate at-least-once delivery. Dedupe on a stable event/business key; never assume exactly-once transport.
3. **Replay:** Re-run a historical partition and a failed job. Assert identical published output and zero duplicate keys. Keep the replay input pinned (snapshot, offset, or file list).
4. **Event time & late data:** Window by event time, not processing time. Set a watermark lateness bound and a deterministic late policy (dead-letter, amendment table, or bounded lookback).
5. **Publish gate:** Write to staging, run `not_null` / uniqueness / referential / row-count / freshness checks, then atomic promote (Write-Audit-Publish). Halt on failure. Require partition filters on large scans.

## Verdict
Issue **`PASS — Pipeline Replay & Late-Data Verified`** with partition, replay, and late-policy evidence. Otherwise **`BLOCKED`** with the duplicate or drop path.
