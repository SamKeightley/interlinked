---
name: wasm-wasi-assurance
description: "Validates guest pointers, fuel/epoch budgets, and least-privilege WASI worlds. Use when changing Wasm hosts or WIT. Skip host-only app code."
---

# WebAssembly and WASI Assurance

Run a Quote-First guest-memory, execution-budget, capability, and WIT-compatibility audit aligned with `.agents/rules/wasm-wasi.md`.

## Ground Rules

- **Quote-First Boundary Proof:** Cite exact `file:line` sites for every `(ptr, len)` host crossing, `Store` configuration, `WasiCtxBuilder` grant, and `.wit` signature diff.
- **Guest Memory Is Adversarial & Relocatable:** `memory.grow` and re-entrant guest calls invalidate borrowed host slices into linear memory.

## Steps

1. **Checked Guest Pointers & Re-Entrancy:** List every guest `(ptr, len)` crossing. Confirm checked `ptr.checked_add(len)` bounds against live linear-memory byte length (`data()`), zero `data_unchecked`, and eager host copy before any re-entrant guest call.
2. **Fuel, Epoch & Memory Ceilings:** Confirm every untrusted `Store` configures fuel or epoch interruption plus a `ResourceLimiter` page/table ceiling.
3. **Least-Privilege WASI Worlds:** Confirm `WasiCtxBuilder` starts empty (zero `inherit_network`, `inherit_env`, or ambient `/` preopens) and mounts only explicit read-only or narrowly scoped directories.
4. **Additive WIT & Gates:** Diff `.wit` worlds for additive evolution and run `wasm-tools validate` plus host integration tests. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
