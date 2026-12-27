---
description: Mobile, desktop, and rich-client engineering standards covering process lifetime and state restoration, offline-first persistence and sync, frame/battery/network budgets, credential-store security, and multi-year client updates.
---

# Mobile, Desktop & Rich Client Standards

- **Process lifetime & state restoration:** Never assume in-memory singletons, caches, or view models survive OS background eviction, desktop crash/kill, sleep/hibernate, or updater restart; persist minimal navigation and unsaved draft state via platform restoration hooks or local storage and test cold-restart recovery explicitly.
- **Offline-first persistence & idempotent sync:** Drive UI from local durable storage (SQLite/Room/CoreData or a desktop embedded store) as the source of truth, record mutations in a durable outbox with client-generated idempotency keys, and implement explicit deterministic conflict resolution (CRDT, version vectors, or server-authoritative merge) on reconnect.
- **Battery, network, wake-lock & 60/120Hz frame budgets:** Keep disk I/O, heavy deserialization, and synchronous locks off the main/UI thread to stay within 16.6ms (60Hz) / 8.3ms (120Hz) frame budgets; coalesce background transfers via OS job schedulers, avoid unbounded wake locks or polling loops, and respect metered and low-power modes.
- **OS credential-store protection:** Store refresh tokens, local encryption keys, and sensitive credentials exclusively in hardware-backed OS Keychain/Keystore or the desktop credential vault with appropriate unlock/biometric classes—never in `UserDefaults`, `SharedPreferences`, plaintext files, registry blobs, or unencrypted cloud backups.
- **Multi-year client compatibility, updates & force-upgrade hooks:** Assume older client binaries stay in the wild for years; keep backend contracts strictly additive, parse unknown fields/enum variants defensively on the client, restore process state after staged or forced updates, and ship a lightweight version-check and graceful force-upgrade hook for retired protocol versions.
