---
name: client-implement
description: Implements process-death restore, offline outbox, and client updates. Use when changing mobile or desktop clients. Skip server-only code.
---

# Client Implement

Apply `.agents/rules/mobile-and-client.md`. This skill is the implementation procedure for mobile, desktop, and rich clients.

## Skip
Skip server-only services, static sites, and pure visual token work (`ui-audit`).

## Steps
1. **Map process lifetime:** List kill, crash, background eviction, sleep/hibernate, and updater-restart paths. Persist navigation plus unsaved drafts; add a cold-start restore test.
2. **Local source of truth:** Drive UI from durable local storage. Record each mutation in a durable outbox with a client-generated idempotency key before any network send.
3. **Reconnect & conflict:** On reconnect, replay the outbox idempotently and apply the documented merge (CRDT, version vector, or server-authoritative). Surface unresolved conflicts instead of last-write-wins by accident.
4. **Frame & energy budget:** Keep disk I/O, heavy parse, and locks off the UI thread. Stay within 16.6ms (60Hz) / 8.3ms (120Hz). Coalesce background work; avoid unbounded wake locks and polling.
5. **Secrets & updates:** Store tokens only in the OS credential store. After staged or forced updates, restore process state and honor the version-check / force-upgrade hook for retired protocols.

## Verdict
Issue **`PASS — Client Lifetime & Offline Path Verified`** when restore, outbox replay, frame budget, and update restart hold. Otherwise **`BLOCKED`** with the failing path.
