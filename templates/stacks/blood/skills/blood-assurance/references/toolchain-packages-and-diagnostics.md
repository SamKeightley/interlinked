# Blood Toolchain, `package.blood`, Ecosystem & Diagnostic Decoder

Use with `blood-assurance`.

## 1. `package.blood` & `workspace.blood` Manifest Schema

```blood
// workspace.blood (multi-package root)
Workspace {
    toolchain: "0.0.25"
    members: ["app", "pkg/*"]
    default: ["app"]
    grants: [
        Grant { via: ["http", "tls"], caps: [.Fs] }
        Grant { via: ["http", "tls.io"], caps: [.Fs, .Net] }
    ]
}

// package.blood
Package {
    name: "app"
    version: "0.1.0"
    entry: "app.main"
    caps: [.Fs, .Stdio, .Env, .Clock]   // Omit = unrestricted! Set `[]` on pure library members!
    test_caps: [.Fs, .Net]              // Extra host caps granted only to test batches
    deps: [
        Dep { name: "regex", source: .Blood }
        Dep { name: "local_mod", source: .Path { path: "../local_mod" } }
        Dep { name: "http", source: .Blood, caps: [.Clock, .Fs, .Net, .Random] }
        Dep { name: "ui", source: .Blood, allow_ffi: true, allow_callbacks: ["blood_ui_live_relayout_cb"] }
    ]
    test_deps: [
        Dep { name: "verify", source: .Blood }
    ]
    ffi: Ffi {                          // Required for local `extern service`, `@export`, `@c_fn`, or `std.os.Libc`
        symbols: ["sqlite3_*"]
        common: Link { libs: ["sqlite3"] }
        macos: Link { ld_flags: ["-Wl,-rpath,@loader_path/lib"] } // Relative rpaths without @loader_path/@rpath are refused!
    }
}
```
- **`std.Unsafe` quarantine:** Downloaded packages can **never** `provide { std.Unsafe }`, even with `allow_ffi: true`. Only `std`, `compiler`, and local workspace packages declaring `ffi: Ffi { ... }` can wire `std.Unsafe`.
- **Clean pure-Blood CLI rules:** `std.os.args()[0]` is the **first user argument** (`argv[1]`), *not* the executable path (`std.sys.Process.self_path()`). Return `u8` from `pub fn main() -> u8` and write via `std.sys.Stdio` rather than pulling in `std.os.Libc` (`ffi: Ffi {}`) for `std.os.exit` / `std.os.print`.

## 2. Complete 18-Verb CLI Quick Reference

| Command | Key Flags & Operational Semantics |
| :--- | :--- |
| `blood test` | `[TARGET...] -k SUBSTR [--exact] [--tag A,B] [--skip-tag T] [-x] [--failed] [--last] [--update] [--engine vm\|native] [--dev\|--release] [--asan\|--tsan\|--ubsan\|--guard] [--seed N] [--fuzz N\|Ns] [--replay bt1_...] [--trace TEST\|TOKEN]`. Exits `2` if `0` tests match. |
| `blood check` | `[PATH\|SYM...] [--offline] [--frozen] [--json]`. Incremental signature-hash (`FactsSig`) verifier across whole packages (checks untested `main()`). |
| `blood lint` | `[--fix [--dry-run]] [--dead [--entry SYM]...] [--json]`. Semantic/ownership/lexicon & dead-code checks (`blood-lint.json` unknown keys exit `2`). |
| `blood build` | `[ENTRY] [-o OUT] [--dev \| --release (default -O3)] [--opt 0\|1\|2\|3\|s\|z] [--lto off\|thin\|full] [--pgo ...] [--emit exe\|dylib\|cdylib\|staticlib\|ir] [--emit-header H] [--rt-prefix P] [--symbols] [--asan\|--tsan\|--ubsan] [--target TRIPLE]`. |
| `blood run` | `[--dev (default) \| --release] [--symbols] [--target TRIPLE] [ENTRY \| FILE.blood] [-- ARGS...]`. (Rejects `--json`.) |
| `blood profile` | `[ENTRY] [--prove] [--alloc] [--heap-live] [--asm] [--diff-asm] [--mca] [--lines] [--against CMD] [--save TAG] [--compare TAG]`. `--prove` audits remaining BIR checks; `--compare` exits `2` on instruction/alloc/copy regressions. |
| `blood bench` | `[-k SUBSTR] [--samples N] [--hw] [--save TAG] [--compare TAG]`. Runs pure `pub fn bench_*(mut b: std.perf.Bencher) -> u64`. |
| `blood show` | `[--sig [--docs] \| --docs \| --callers \| --expanded] SYM...`. Inspects store signatures, reverse callers, or `@derive` expansions. |
| `blood map` | `[GLOB...] [--sig] [--deps] [--outline] [--hotspots] [--smells] [--kind fn\|type\|trait\|impl\|test]`. Fast symbol/dependency index across `std`, workspace, and deps. |
| `blood guide` | `[std\|language\|ownership\|effects\|bytes\|packages\|concurrency\|testing\|ui\|perf\|ffi\|style\|naming\|traps\|upgrading]`. Offline reference manuals. |
| `blood rewrite` | `(--to VER [--from VER] \| --pass NAME \| RULES.blood) [--apply] [--allow-dirty]`. AST/type codemod engine (POSIX only; passes: `namespace-semicolon`, `explicit-visibility`, `bare-match-variant`, `leading-dot`, `callable-type`, `attribute-syntax`; **never run reserved `flip-visibility`**). |
| `blood pkg` | `add\|remove\|update\|lock\|fetch\|why\|info\|search` (`--test`, `--caps`, `--allow-ffi`, `--allow-callback`). Prints exact missing `Grant` lines instead of silently widening permissions. |
| `blood new` / `load` / `cache` / `toolchain` / `update` / `lsp` | `new [--lib\|--workspace]`, `load [--stage-only] DIR`, `cache prune [--max-gb N]`, `toolchain install\|list\|default\|use`, `update [--check]`, `lsp [--stdio]`. (**No `blood fmt` verb exists.**) |

- **CI & Worktree Cache Note:** Blood stores build/query caches out-of-tree under `$BLOOD_CACHE_DIR` (`~/.cache/blood/v1/`), *not* `<repo>/.blood/`. Cache `$BLOOD_CACHE_DIR` in CI, pass `--frozen` (`--locked` + `--offline` with cache enabled; `--read-only-store` for immutable stores), and enforce LF line endings (`* text=auto eol=lf`) on Windows checkouts.

## 3. First-Party Standard Library (`std.*`) & Companion Packages (`pkg/*`)

- **Core `std.*`:** `std.text`, `std.bytes` (`Bytes`, `Reader`, `Span`), `std.{Vec,VecDeque,NonEmptyVec,Map,Set,OrderedMap,SecureMap,BTreeMap,SlotMap}`, `std.json` (`Json`, `Pull`, `Doc`, `Cursor`, `Writer`), `std.compress` (`deflate`, `gzip`, `zstd`), `cli`, `bind.Pack`, `std.simd`, `std.tasks`, `std.sync`, `std.sys` (`Fs`, `Net`, `Unix`, `Poll`, `Uring`, `Dns`, `Process`, `Stdio`, `Env`, `Clock`, `Signals`, `Tty`, `Random`, `TlsRoots`, `Host`), `std.os` (`Fd`, `DirFd`, `Libc`), `std.ffi`, `std.meta`, `std.tape`, `std.sim`, `std.perf`, `std.path` (`OsPath`), `std.{url,uuid,Redacted,Log}`.
- **First-party `pkg/*` (`source: .Blood`):** `ui` (native Metal/Vulkan-wgpu/D3D12 + Canvas2D/WebGL2 Elm-style `State`/`Msg`/`ui.Cmds<Msg>`), `tui`, `vt`, `http` (`http.h3`, `@derive(http.Api)`, Linux `io_uring`), `grpc`, `jsonrpc`, `mcp`, `html` (`html.Html` + `html.Buffer` WHATWG-validated XSS-safe builder; `raw_trusted` for trusted markup), `bsqlite` (pure-Blood SQLite3 + WAL, hardlink-sidecar hardened), `pg`, `sql`, `kv`, `redis`, `arrow`, `parquet`, `gguf`, `regex`, `toml`, `yaml`, `csv`, `md`, `xml`, `cbor`, `msgpack`, `proto`, `image`, `audio`, `gpu`, `shader`, `abi`, `binfmt`, `git`, `verify`, `lua`, `otel`, `metrics`, `tls/openssl`.

## 4. Compiler Diagnostic Decoder

| Diagnostic Code | Cause | Exact Fix |
| :--- | :--- | :--- |
| `old_syntax` | `let mut x`, `x as u64`, `copy struct`, or `@budget(max_steps = 1)` | Write `let x`, `x.to_u64()`, `@derive(Copy) struct`, `@budget(max_steps: 1)`. |
| `unbound_name` (`Some`/`None`/`Ok`/`Err`) | Bare enum variant in expression | Prefix with leading dot (`.Some(x)`, `.None`) or type (`Option.Some(x)`). |
| `untyped_literal` | Unconstrained literal (`'a'.to_u64()`) | Bind typed slot (`let c: u8 = 'a'`) or add type suffix (`97u64`). |
| `convention_mismatch` | Missing call-site `mut`/`move`, or storing `view` into owning container | Add `f(mut x)` / `f(move x)`, or call `.to_owned()` / `.clone()`. |
| `invalid_inout_argument` | Non-place expression passed as `mut` (`f(mut g()?)` or `str` slice) | Bind place first: `let x = g()?; f(mut x)`. |
| `live_view` / `aliased_call_arguments` / `call_aliases` | Mutating lender while view is live, or non-arg-0 `f(p, g(mut p))` | Finish reading view first, or hoist `let y = g(mut p); f(p, y)`. |
| `view_escapes` / `region_escape_*` | Returning local view or escaping `Arena` slice from `provide` | Return owned `.to_owned()` / `Vec<T>`, or borrow from caller param (`-> view T`). |
| `mut_place_empty` | Moved field from `mut` param left unrefilled on `?` or `return` path | Reassign field before every exit or use `std.mem.replace`. |
| `aliased_loop_source` | Mutated `xs` inside `for x in mut xs` or iterated `xs` inside `defer` | Index via `for i in 0..xs.len()` or `while (try xs.pop()).ok() is .Some(x)`. |
| `linear_not_consumed` / `type_argument` | Unconsumed `linear` handle, or passed linear type to implicit `T: Discard` | Consume via terminal `move` op (`close`/`release`/`join`) and relax `<T: ?Discard>`. |
| `privacy_violation` / `sealed_field_*` | Constructed/mutated `linear` type or `priv`-field struct outside home `(pkg, ns)` | Use or expose a `pub` constructor/accessor in the declaring namespace. |
| `derive_attr` / `unsupported_type` | `@derive(Clone)`, manual `impl std.Clone`/`Portable`, or `dyn Trait` | Delete manual marker impl/derive; replace `dyn Trait` with enum/generics/`service`. |
| `service_wiring` / `missing_provider` | Helper called `needs` fn without declaring `needs`, or non-root wired `Host` | Propagate `needs { S }` on helpers; wire `provide { ... }` in `main` or `test`. |
| `worker_violation` | Moved non-`Copy`/linear outer binding into `fork`, or non-`shareable service` | Borrow `Shareable` binding, call `shared.share()` inside `fork`, or mark `shareable service`. |
| `[lower] unsupported construct: callee_facts` | Downstream cascade from an earlier error in a called function | Ignore `callee_facts` and fix the first upstream diagnostic reported by `blood check`. |
