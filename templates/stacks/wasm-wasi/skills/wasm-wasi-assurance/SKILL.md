---
name: wasm-wasi-assurance
description: Validates guest pointers, fuel/epoch budgets, and least-privilege WASI worlds. Use when changing Wasm hosts or WIT. Skip host-only app code.
---

# WebAssembly and WASI Assurance

Verify a Wasm host or component change against memory, budget, and capability bounds.

## Steps

1. List every guest pointer/length crossing. Confirm checked bounds against current memory size before host slice construction.
2. Confirm each untrusted store has fuel or epoch interruption and a memory page ceiling.
3. Confirm the WASI context grants no ambient filesystem or network capability beyond the declared preopens.
4. Diff WIT worlds for additive evolution. Report `PASS` or `BLOCKED` with the failing bound.
