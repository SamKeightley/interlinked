---
description: Mobile and rich client engineering standards covering OS process-death restoration, offline-first persistence and sync, battery/network/frame-drop budgets, OS keystore security, and multi-year client compatibility.
---

# Mobile & Client Standards

- **OS process-death & background state restoration:** Never assume in-memory singletons, caches, or view models survive OS background eviction; persist minimal navigation and unsaved draft state via platform state-restoration hooks or local storage and test cold-restart recovery explicitly.
- **Offline-first persistence & idempotent sync:** Drive UI from local durable storage (SQLite/Room/CoreData) as the source of truth, record mutations in a durable outbox with client-generated idempotency keys, and implement explicit deterministic conflict resolution (CRDT, version vectors, or server-authoritative merge) on reconnect.
- **Battery, network, wake-lock & 60/120Hz frame budgets:** Keep disk I/O, heavy deserialization, and synchronous locks off the main/UI thread to stay within 16.6ms (60Hz) / 8.3ms (120Hz) frame budgets; coalesce background transfers via OS job schedulers, avoid unbounded wake locks or polling loops, and respect metered and low-power modes.
- **OS Keychain / Keystore credential protection:** Store refresh tokens, local encryption keys, and sensitive credentials exclusively in hardware-backed OS Keychain/Keystore with appropriate unlock/biometric classes—never in `UserDefaults`, `SharedPreferences`, plaintext files, or unencrypted cloud backups.
- **Multi-year old-client compatibility & force-upgrade hooks:** Assume older client binaries stay in the wild for years; keep backend contracts strictly additive, parse unknown fields/enum variants defensively on the client, and ship a lightweight version-check and graceful force-upgrade hook for retired protocol versions.
