---
name: webhook-sync-and-authority
description: Use when integrating webhooks, OAuth clients, bidirectional SaaS syncs, or service tokens. Skip when building airgapped offline modules with no I/O.
---

# Single-Writer SaaS Sync and Non-Human Identity Governance

Eliminate bidirectional webhook echo storms, replay double-writes, and over-privileged service credentials across external SaaS boundaries.

## Ground Rules

- **Single-Writer Field Authority Matrix:** Before coding multi-system sync (Stripe, CRM, ERP, Auth), assign **exactly one** canonical Source-of-Truth owner per entity/field; non-owners consume projections read-only.
- **Causal Lineage & Replay Dedup:** Stamp outbound sync mutations with `origin_event_id` so returning webhook echoes short-circuit in `O(1)`. Verify raw-body HMAC signatures in constant time with a `<= 300s` timestamp window and atomic `(event_id, payload_hash)` deduplication.
- **Least-Privilege NHI Lifecycle:** Scope every Non-Human Identity (service account, webhook secret, OAuth app, MCP connector) to minimal per-integration capabilities with explicit TTL/rotation dual-key overlap and volume circuit breakers.

## Verification Steps

1. **Outbound Retry Hygiene:** Pair idempotent outbound API writes with client-generated `Idempotency-Key` headers, full-jitter backoff, and dead-letter quarantine on permanent `4xx` errors.
2. **3x Replay & Echo Convergence Test:** Assert in automated tests that delivering the same signed webhook 3 times—plus its round-trip outbound echo—commits at most `1` state mutation and emits `0` secondary outbound webhooks.
