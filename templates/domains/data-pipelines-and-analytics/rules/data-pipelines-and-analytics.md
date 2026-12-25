---
description: Data pipeline and analytics engineering standards covering idempotent partition backfills, event-time watermarks, Write-Audit-Publish staging gates, columnar schema contracts, and scan cost bounds.
---

# Data Pipelines & Analytics Standards

- **Idempotent partition-scoped ETL/ELT:** Scope every batch transform and backfill to an explicit time/key partition using atomic partition overwrite or deterministic `MERGE` so retries and historical re-runs produce identical results with zero duplicate rows.
- **Event-time watermarks & late-arriving data:** Partition and window metrics by *event time* rather than ingestion/processing time; define explicit watermark lateness bounds and a deterministic policy (dead-letter side output, amendment table, or bounded lookback window) for late records.
- **Write-Audit-Publish (WAP) staging gates:** Write pipeline outputs to an isolated staging table, branch, or snapshot first, execute automated data-quality assertions before atomic promotion/swap, and halt promotion on failure so downstream consumers never read partial or corrupt loads.
- **Strict columnar schema contracts & assertions:** Enforce additive-only schema evolution on Arrow, Parquet, Iceberg, and warehouse tables (forbid silent type widening, column drops, or semantic repurposing); gate published models with automated `not_null`, uniqueness, referential-integrity, row-count anomaly, and freshness SLA checks.
- **Lineage & partition-pruning cost bounds:** Maintain machine-readable DAG/model lineage from raw ingestion through analytics marts; require partition/clustering filter predicates on large scans, cap warehouse query bytes billed, and compact small Parquet/Iceberg files to avoid metadata amplification.
