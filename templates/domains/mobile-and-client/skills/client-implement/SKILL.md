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
4. **Frame, UI-thread & energy budget:** Keep disk I/O, heavy parse, and locks off the UI thread. Stay within 16.6ms (60Hz) / 8.3ms (120Hz, enabling `CADisableMinimumFrameDurationOnPhone` on ProMotion iOS). Bind gesture/scroll transforms on the native UI thread with **zero per-frame JS/main-isolate bridge `setState` traffic**, forbid mount/entering animations on recycled `FlatList`/`FlashList`/`LazyColumn`/`UICollectionView` cells, drive keyboard avoidance frame-synchronously on the UI thread, `prepare()` haptics ahead of threshold to fire on the exact causal contact frame, coalesce background work without unbounded wake locks/polling, and step down rate/FX/prefetch under thermal throttling, Low Power Mode, or metered cellular links.
5. **Secrets, nullable wire DTOs & updates:** Store tokens only in the OS credential store. Decode external payloads through nullable wire-DTO structs into validated non-null domain models (zero force-unwraps on raw JSON fields). After staged or forced updates, restore process state and honor the version-check / force-upgrade hook for retired protocols.
6. **Touch targets, Dynamic Type & hybrid WebView hygiene:** Enforce `>= 44x44pt` (iOS) / `>= 48x48dp` (Android) hit targets, intrinsic/`onLayout` wrapping under max Dynamic Type / font scaling with zero fixed-height text clipping, `env(safe-area-inset-*)` edge padding, and weak-proxy `WKScriptMessageHandler` registration with offscreen/background WebView pause and deterministic teardown.
7. **Release-build physical device verification:** Verify cold-kill restore, scroll/gesture 60/120Hz frame pacing, and memory/thermal behavior on a **Release/AOT build running on minimum-spec physical hardware** (never rely on Debug/JIT or simulator benchmarks).

## Verdict
Issue **`PASS — Client Lifetime & Offline Path Verified`** when restore, outbox replay, frame budget, and update restart hold. Otherwise **`BLOCKED`** with the failing path.
