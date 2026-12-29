# Blood Effects, Refinements, Verification, `@derive` & Concurrency Reference

Use with `blood-assurance`.

## 1. Capability Services, Layers & Typed Failures

### Mandatory Signature Order
Return type **always** precedes `needs`, `fails`, `requires`, and `ensures`:
```blood
pub fn write_snapshot(path: str, payload: [u8]) -> u64
    needs { std.sys.Fs, std.sys.Clock }
    fails { std.sys.IoError }
    requires !path.is_empty()
{
    let ts = std.sys.Clock.now()
    std.sys.Fs.write_atomic(path, payload)?
    ts
}
```

### `service`, `layer`, `bundle` & `provide`
- Define interfaces with `pub service Store default Store.Live { fn get(k: str) -> str fails { StoreErr } }`.
- Implement with `pub layer Store.Mem: Store { ... }` (stateful layers may declare constructor params `(cap: u64)` taking `view`/`move` only, `let` bindings, and LIFO `defer` teardowns; middleware layers `layer S.Wrap: S needs { S } { ...; .. }` forward unoverridden ops via `..`).
- Wire with `provide { std.sys.MemFs, std.sys.Clock.Fixed } { ... }`:
  - Distinct services sort topologically and tear down LIFO; same-service wrappers stack left-to-right (`provide { S.Live, S.Auth, S.Log }` places `S.Log` innermost).
  - **Authority roots:** Only root `pub fn main()` (auto-wired to `.Live` host defaults) and `test` blocks can wire host services from scratch; helper functions cannot fabricate `provide { std.sys.Host }` without declaring matching `needs`.

### `fails`, `?`, `??`, `try`, `catch`, `defer` & `errdefer`
- `fails { E1, E2 }` forms an order-independent structural union of `Discard` types. Raise via `fail TooLarge { n }` or leading-dot `fail .NotFound`.
- `?` propagates `fails` rows, `Result<T, E>` (either returning `.Err(e)` or raising `e` into `fails { E }`), and `Option<T>`.
- `expr ?? fallback` catches *all* failures in `expr`'s failure set (or `.None`).
- `try expr` reifies a single failure `E` into `Result<T, E>`. `try { ... } catch { ... }` must exhaustively match every failure type or end with `_ => ?` (re-propagate) or an explicit recovery value (never `_ => ()` silent swallows).
- `defer` runs LIFO on structured scope exits; `errdefer` runs only on `fail`/`?` exits and cannot itself fail. Neither runs on process-aborting runtime traps (`101`).

## 2. Refinement Types & Proof-Guided Zero-Unsafe Codegen

- **Refinement types (`where`):**
  ```blood
  type Month = u8 where self >= 1 && self <= 12
  ```
  Predicates in `where`, `requires`, and `ensures` must be **total** (`totality_violation` on recursion, mutation, `needs`, `fails`, closures, or unbounded `while`/`loop`; bounded `for` is allowed). Literals and dominating guards prove refinements statically (`Month` rejects `13` at compile time); untrusted runtime inputs validate via **`Month.check(n) -> Option<Month>`** (`Month(n)` traps on violation). `@derive(std.Json)` / `cli.Command` / `http.Api` automatically enforce refined field rules via `std.meta.Field.refined`.
- **Zero-unsafe SIMD & BIR proof certificates (`compiler/prove/` + `std.simd`):**
  Blood has no user `unsafe` keyword. `compiler/prove/` runs an abstract interpreter over SSA intervals/differences (`CAP_LIMIT < 2^48`) and re-verifies BIR proof certificates fail-closed before LLVM `-O3`:
  ```blood
  pub fn has_byte(data: [u8], b: u8) -> bool {
      let needle = std.simd.u8x32.splat(b)
      let pos: u64 = 0
      while pos + 32 <= data.len() {
          let block = std.simd.u8x32.load(data, pos) // Bounds & pos+=32 overflow elided!
          if (block == needle).any() { return true }
          pos += 32
      }
      data[pos..].any { byte => byte == b }
  }
  ```
  *Prover idioms:* Pass `(bytes, at, end)` with `at <= end && end <= bytes.len()` (not `(at, rem)`), guard `at <= len` *before* `len - at`, use `std.simd.u8x32.load_tail(bytes, at, pad)` for sub-vector tails, and verify elision counts with `blood profile --prove <entry>`.

## 3. Property Shrinking (`std.Tape`), Model Checking (`pkg/verify`) & `std.sim`

- **Unit tests & pure verdict caching:** `@tag("fast") @timeout(ms: 500) test "..." { ... }`. Pure tests (`needs {}`) cache pass verdicts across the workspace cone (avoid `str.clear()` in pure code because `std.rt.str_clear` marks callers `HostEffectful`; use `let s = ""` or `Bytes.clear()`).
- **Deterministic choice-tape shrinking (`std.Tape` + `@derive(std.Draw)`):**
  ```blood
  test "vault invariant" (seed: u64, mut random: std.Tape) {
      let v = Vault { balance: 0, locked: false }
      for _ in 0..random.pick(10) {
          let before = v
          apply(mut v, random.draw<Action>())
          if before.locked { assert v.balance >= before.balance }
      }
  }
  ```
  Choice `0` on `std.Tape` is always the simplest value *and* the healthy non-faulting path in `std.sim`. Failures shrink collection spans and scalar draws in ShortLex order and emit a self-contained replay witness **`bt1_...`** (`blood test --replay bt1_...` or `--trace bt1_...`).
- **Exhaustive & temporal model checking (`pkg/verify`, `blood pkg add verify --test`):**
  Implement pure zero-alloc `verify.Model<State, Action>` (`init`, `actions`, `step`, `check`) and bind `let spec = verify.spec<M, S, A>(model)`.
  - Drivers: `try_explore(.{ name: "...", deadlock: true })` (+ `spec.fold()` symmetry reduction), `try_liveness` (Tarjan-SCC fair lassos), `conform` / `refine` against a real `Sut`, `try_linearizable` (Wing-Gong), and `verify.breaks(mutant, ...)` fail-first spec mutation checks.
  - **Strict `verify.Proof` lattice:** Assert `report.verdict is verify.Proof.Proved { .. }`—never treat `.Bounded` (state/depth cap hit) or `.Sampled` as `.Proved`!
- **Crash & partition simulation (`std.sim`):**
  - `std.sim.SimFs` / `SimDisk`: Models volatile `live` page cache vs durable `disk` + `SimOp.CutCrash { seed }` power-loss cuts catching torn writes and unfsynced renames.
  - `std.sim.NetEnv` (`SimClock` + `SimNet` + `SimPoll`) + `std.tasks.Tasks.Deterministic`: Virtual-time zero-syscall TCP/UDP reactor injecting `std.Tape`-driven partial writes, resets, latency, and partitions.

## 4. Capability-Sandboxed `@derive` Metaprogramming (`std.meta`)

- Blood has no C preprocessor or arbitrary token-stream proc-macros. `@derive(...)` calls a pure Blood function `fn(std.meta.Schema) -> std.meta.DerivePlan fails { std.meta.Refused }` (`needs {}` mandatory!) inside the BIR VM under `@budget(max_steps: ...)` caps (default 50M steps / 1M allocs) and unforgeable `Schema.defs` / `uses: [...]` handles.
- Inspect any generated code via **`blood show --expanded <TypeOrService>`**.
- **Core derives:** `Copy`, `Eq`, `Ord`, `Hash`, `Show`, `Default`, `std.Draw`, `bind.Pack`, `std.meta.derive_dispatch` (vtable-free closed-enum trait dispatch), `std.Json` (`@std.Json(rename: "...", omit_empty: true, deny_unknown_fields: true, tag: "kind")`), `cli.Command` / `cli.Value` (`OsPath`-safe CLI + shell completions), `std.SoA` (`Type.SoA` columnar storage + `View`/`Ref`/`Iter`), `http.Api` (emits typed routes, OpenAPI contract, percent-safe URL builder, `App` layer, and loopback-testable `Client`), `sql.{Row,Table,Params}`, and `abi.{C,Metal}`.

## 5. Lexical Structured Concurrency (`std.tasks` & `std.sync`)

- Requires `needs { std.tasks.Tasks }`, wired via `provide { std.tasks.PoolTasks }` (or `Tasks.Deterministic` in VM tests; single-threaded on `wasm32`).
- **Combinators (zero detached tasks):**
  - `all { a(), b() }`: Concurrent tuple; first failure cancels siblings, awaits all sibling `defer`s, and propagates error.
  - `race { a(), b() }`: First completion (value *or* error) wins and cancels losers.
  - `race_ok { fetch(.East)?, fetch(.Eu)? }`: Hedged first-`Ok` wins; early failures keep siblings running; if all fail, raises the **first error in source order**.
  - `scope(max_concurrency = N) { let t = fork { ... }; t.join()? }` and `std.tasks.with_timeout(dur) { ... }`.
  - Data-parallel: `par_map`, `par_for`, `par_map_dynamic`, and lock-free `par_for_chunks_mut(mut slice, chunk, f)`.
- **Capture & `linear` sync rules:** `fork` borrows `Shareable` bindings and copies `Copy` values; moving non-`Copy` / `linear` outer bindings directly into `fork` fails `worker_violation` (call `let h = shared.share()` *inside* `fork`, or pass over `Channel<T>`). Concurrent services must be `shareable service`. `Mutex<T>`, `Shared<T>`, `Channel<T>`, and `Task<T, E>` are `linear` and must be explicitly consumed (`into_inner`, `release*`, `close_drain`, `join`/`cancel`). Note: scope cancellation is suppressed inside `defer`/`errdefer` so cleanup I/O completes cleanly.
