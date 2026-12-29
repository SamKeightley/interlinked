---
name: blood-assurance
description: Builds, migrates, and audits Blood code across views, capability layers, refinements, and derives. Use in Blood repos. Skip non-Blood projects.
---

# Blood Engineering & Assurance Workflow

Author, migrate, and audit Blood packages (`*.blood`, `package.blood`, `workspace.blood`) aligned with `.agents/rules/blood.md` and Blood's self-hosting compiler semantics.

Load only the reference file matching your active slice:
- **Syntax, types, 16 ownership/view rules & linear handles:** [references/syntax-types-and-ownership.md](references/syntax-types-and-ownership.md)
- **Services/layers, capability grants, refinements, `std.Tape`, `pkg/verify`, `@derive` & concurrency:** [references/effects-verification-and-derives.md](references/effects-verification-and-derives.md)
- **18 CLI verbs, `package.blood` schema, `std`/`pkg` catalog, performance traps & diagnostic decoder:** [references/toolchain-packages-and-diagnostics.md](references/toolchain-packages-and-diagnostics.md)

## Ground Rules

- **Immediate Post-Edit Testing ("Never Break Userspace"):** Test **immediately** after every code edit before making subsequent changes—run `blood test <modified_file.blood>` (exercising both unit tests and 1-hop reverse callers) plus CLI/HTTP/JSON/FFI contract checks so downstream consumers and user-facing surfaces never regress.
- **Respect Pre-Alpha & Security Boundaries:** Blood has zero pre-1.0 compiler backward-compatibility shims and **unaudited cryptography/TLS** (`std.crypto`, `pkg/tls`, `pkg/jwt`, `pkg/bls`, `pkg/kzg`, `pkg/secp256k1`). Block production crypto/TLS usage unless terminated externally or bound to audited FFI (`tls.openssl`).
- **Query the Store Before Guessing APIs:** Run `blood map --sig '<ns>.*'`, `blood show --sig <sym>`, `blood show --expanded <Type>`, or `blood guide <topic>` to inspect exact signatures and `@derive` expansions in milliseconds instead of guessing Rust-like APIs.
- **No `blood fmt`:** Do not invoke `blood fmt` (unimplemented). Keep 1 statement per line, `//` or `///` comments only, explicit `pub`/`priv` visibility, leading-dot `.Variant` constructors, and colon attribute args (`@std.Json(rename: "id")`).

## Workflow

1. **Manifest & Capability Audit (`package.blood` / `workspace.blood`):**
   - Confirm `namespace <pkg_or_subns>` matches the package ownership hierarchy and every item has explicit `pub` or `priv` visibility (no `import`/`use` statements).
   - Pin explicit `caps: [...]` (`[]` for pure libraries) and `test_caps: [...]` on every workspace member; audit root `grants: [Grant { via: [...], caps: [...] }]`, `allow_ffi: true`, and `ffi.symbols` for least authority.
2. **Ownership, Views & Trap-Safe Boundaries:**
   - Check every `mut` call site (`f(mut place)` on lvalue places only; hoist `let tmp = g(mut p)` out of non-arg-0 positions), annotate borrowed string slices (`let s: view str = buf[a..b]`), and replace silent-cloning `.get()` calls with `.get_view()`.
   - Replace trap-prone `+ - * / []` and `Map` on untrusted inputs with `checked_*`, `Refined.check(v)`, `Bytes.to_str()?`, and `std.SecureMap` / `std.BTreeMap` so malformed requests cannot exit `101` and skip `defer`.
   - Verify all `linear` handles (`Fd`, `Shared`, `Task`, `Mutex`, `Channel`) are consumed on every path and generic containers/helpers relax `<T: ?Discard>` where needed.
3. **Effects, Structured Concurrency & Proof-Guided Hot Paths:**
   - Thread host dependencies through `needs { ... } fails { ... }` (return type first) and wire `provide { ... }` only at `main` or `test` roots.
   - Confine concurrency to lexical `all`, `race`, `race_ok`, `scope`, or `std.tasks.par_*` blocks with `Shareable`/`Portable`-clean captures.
   - Structure SIMD/parser hot loops (`while pos + 32 <= data.len()`) so `compiler/prove/` elides bounds/overflow checks with zero `unsafe`, and check hot loops via `blood profile --prove <entry>`.
4. **Multi-Tier Verification (`Single -> Affected -> Full`):**
   - Unit & layer tests: wire `std.sys.MemFs` / `Clock.Fixed` (avoid `str.clear()` in pure tests so pure verdict caching holds).
   - Property & chaos tests: parameterize `(seed: u64, mut random: std.Tape)` (`@derive(std.Draw)`) and exercise storage/network code against `std.sim.SimFs` power-loss cuts and `std.sim.NetEnv` partitions (`Tasks.Deterministic`).
   - State-machine proofs: run `verify.spec<Model, State, Action>` (`try_explore`, `try_liveness`, `linearizable`, `verify.breaks`) and require `verify.Proof.Proved` (never conflating `.Bounded` or `.Sampled` with `.Proved`).
   - Run `blood test`, `blood check`, and `blood lint` (plus `blood test --engine native --asan` when FFI/concurrency changed) and report exact pass/fail output.
