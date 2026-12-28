---
description: WebAssembly and WASI standards covering checked guest pointers, fuel or epoch interruption, linear-memory ceilings, least-privilege WASI worlds, and additive WIT evolution.
---

# WebAssembly & WASI Assurance Standards

- **Checked guest pointers:** Treat every guest `(ptr, len)` as untrusted. Use checked arithmetic against current linear-memory size and copy before holding host references across re-entrant guest calls.
- **Bounded execution:** Configure fuel or epoch interruption and a linear-memory page ceiling on every untrusted guest store.
- **Least-privilege worlds:** Start from an empty WASI context. Preopen only the directories the guest needs, read-only unless a write is required.
- **WIT evolution:** Evolve worlds additively. Reject silent breaks to imported or exported function signatures.
