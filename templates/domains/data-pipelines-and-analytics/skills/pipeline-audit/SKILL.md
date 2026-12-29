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
6. **Snapshot/split manifests & `L0-L4` corpus hygiene:** Verify dataset reads pin immutable commit/snapshot digests with per-shard `SHA-256` and explicit `data_files` per split (blocking floating `HEAD` globs over live-compacting archives, implicit `"train"` collapse, and `<tier>/*` dual-view duplication via view-above-tier `splits/<tier>/` layout). Confirm large-scale corpora preserve non-destructive `L0 -> L4` score/domain/digest columns, strip per-host sub-document boilerplate, and enforce `(language_iso639_3, unicode_script)` concordance (`U+FFFD < 0.001`).
7. **Byte-bounded Parquet layout, multimodal pointers & $O(1)$ stream resume:** Inspect Parquet footers for `64-256 MB` uncompressed row groups, `write_page_index=True`, and `dictionary_page_offset is None` on binary columns; verify `> 1-2 MB` media/3D/episode blobs are externalized into `256 MB-1 GB` WebDataset TAR / Lance shards via `(shard_uri, offset, length, sha256)` pointers with `<= 5,000` files/dir; confirm wideband speech shards pass STFT high-band energy checks and `channels == 2` duplex separation; and verify distributed streaming loaders seed two-level shuffling by `(run_seed, epoch, virtual_stream_id)` with exact $O(1)$ `(shard_id, row_group_id, row_offset)` cursor resume across `num_workers` changes.

## Verdict
Issue **`PASS — Pipeline Replay & Late-Data Verified`** with partition, replay, and late-policy evidence. Otherwise **`BLOCKED`** with the duplicate or drop path.
