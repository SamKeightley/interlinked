# Blood Syntax, Type System & Zero-Lifetime Ownership Reference

Use with `blood-assurance`.

## 1. Lexical, Namespace & Primitive Rules

- **Line comments only:** Use `//` and `///` doc comments. `/* ... */` block comments fail with `syntax_error`. Semicolons are optional (canonical style omits trailing `;`, including on `namespace`).
- **Zero-import `namespace` model:** No `import` or `use` keyword exists. Every `.blood` file declares `namespace pkg.sub` at the top and references cross-namespace definitions by dotted path (`std.sys.Fs.read_text`, `http.Client.execute`—never `::`). `@prelude` items (`Vec`, `Box`, `Option`, `Result`, `Map`, `Set`, `Ordering`, `NotFound`, `Eq`, `Ord`, `Hash`, `Show`, `Default`, `Copy`, `Clone`, `Discard`, `Storable`, `Portable`, `Shareable`, `Shared`, `Mutex`, `Atomic`, `Arena`, `dbg`) resolve bare. Each qualified symbol `ns.item` may be declared at most once per package (`duplicate_definition`).
- **Exact numeric primitives (no `usize` / `isize`):**
  - Signed/unsigned: `u8`, `u16`, `u32`, `u64`, `i8`, `i16`, `i32`, `i64`. All lengths, indices, capacities, and pointer addresses use **`u64`** (use `std.ffi.CSize` only at C ABI `size_t` boundaries).
  - Floats: `f16`, `f32`, `f64` (never implicitly FMA-contracted; call `std.f32.fma` / `std.f64.fma` or `std.simd.*.fma` explicitly when single-rounding FMA is desired).
  - Contextual literals: Integer, float, and ASCII char literals (`'a'`, `'\n'`, code points `<= 127`; **no `b'a'` syntax**) infer their type from target slot or peer operand (`untyped_literal` if unconstrained, e.g., `'a'.to_u64()` -> bind `let c: u8 = 'a'` or suffix `97u64`).
- **Explicit conversions (no `as` casts):**
  - Int-to-int `.to_u64()`, `.to_i32()`, `.to_u8()`: bit-preserving/low-bits on narrowing, sign/zero-extending on widening (never traps).
  - Float-to-int `.to_i64()`, `.to_u32()`, `.to_i32_sat()`: saturating truncation toward zero (`NaN -> 0`, `+/-Inf` clamped; never traps).
- **Checked arithmetic in `--dev` AND `--release`:**
  - `+`, `-`, `*`, unary `-`, `/`, `%`, `<<`, `>>` (`rhs >= width`) trap with exit `101` on overflow/div-by-zero/OOB shift in all build profiles.
  - Fallible: `a.checked_add(b)?` (`fails { std.Overflow }`), `a.checked_div(b)?` (`fails { std.DivByZero, std.Overflow }`).
  - Wrapping: `a.wrapping_add(b)`, `x.rotate_left(n)`, or per-function `@overflow(wrap)` (`/ 0` and `MIN / -1` still trap).
  - Binary operators require identical types except unsigned comparisons (`== != < <= > >=`) and unsigned-LHS shifts (`<< >>`), which zero-extend narrower unsigned operands.

## 2. Strings, Bytes, Structs, Enums & Control Flow

- **`str` (24B value, 23B inline SSO) & `b"..."` (`[u8; N]`):**
  - No `+` string concatenation; use `s.push("more")`, `std.text.push_u64(mut s, n)`, or interpolation `"hi $name (${user.age + 1})"` (escape `$` as `$$`, raw strings `r#"..."#`, multiline `"""..."""`).
  - **Borrow annotation rule:** Always write `let part: view str = s[a..b]` to take a zero-alloc view; unannotated `let part = s[a..b]` allocates an owned `str` when `> 23` bytes! Slicing mid-codepoint traps (`utf8_boundary`).
  - `b"BLD2"` has fixed array type `[u8; 4]` (usable in `const` and auto-borrowing to `[u8]`).
  - `[T; N]`, `str`, `Vec<T>`, and `std.bytes.Bytes` auto-borrow directly to `[T]` / `[u8]` read parameters.
- **Structs, companions & trailing struct sugar:**
  - Companion methods take the type as first parameter: `pub fn Line.total(l: Line) -> u64`.
  - Anonymous target-typed struct literal: `.{ name: "airlock", deadlock: true }`. Trailing keyword sugar `explore("run", deadlock: true)` desugars to `explore("run", .{ deadlock: true })` when the final parameter is a struct.
  - Structs cannot recurse inline (`Vec<Self>`, `Box<Self>`, or `u32` arena indices break cycles); enums *can* recurse directly (uniquely owned headerless cells with stackless `.clone()`).
- **Enums, leading-dot `.Variant` & Rule P':**
  - Bare variant names (`Some(x)`, `None`) fail with `unbound_name` in expressions; always write `.Some(x)`, `.None`, `.Ok(x)`, `.Err(e)` or `Option.Some(x)`.
  - **Rule P':** Any 1-field named variant (`Tick { seq: u64 }`, `Option.Some { value }`) accepts positional construction and matching (`.Tick(1)`, `.Some(v)`).
  - **`is` & `let ... else`:** `if x is .Some(v) && v > 0 { ... }`, `while next() is .Some(v) { ... }`, `let .Some(v) = x else { return }`. Parenthesize `(a ?? .None) is .Some(_)` (`is` binds tighter than `??`) and parenthesize trailing brace closures inside control headers (`if (xs.any { b => b == 0 }) { ... }`).
  - **Braced constant pattern trap:** `{ CONST }` binds a fresh variable named `CONST`; write `{ field: CONST }` to match a constant, `..` for skipped struct fields, and `_` for skipped tuple positions (`Pt(a, _)`). Match pattern guards (`pat if cond => ...`) must be pure and read-only.
- **Stateful `loop` (no guaranteed TCE):**
  ```blood
  let sum = loop (i: u64 = 0, acc: u64 = 0) {
      if i > n { break acc }
      continue(i + 1, acc + i)
  }
  ```

## 3. Visibility, Traits & Structural Markers

- **Explicit visibility & sealing:** Always write `pub` or `priv`. Free `priv fn` is visible across files in the same `(package, namespace)`; associated `priv fn Type.helper()` is **strictly file-local**. Any `priv` struct field seals literal construction, `..update`, destructuring, and `mut` field borrows to `(package, namespace)`. **`linear struct` / `linear enum`** are sealed whole (even with `pub` fields) to `(package, namespace, trusted_realm)`.
- **Traits:** Strict coherence (`orphan_impl`, `overlapping_impl`), **no blanket impls** (`impl<T> Trait for T` is rejected; use `fn Trait.helper<T: Trait>(x: T)` or default methods), and **no `dyn Trait` trait objects** (use closed enums + `@derive` / `std.meta.derive_dispatch`, generics, or `service`/`layer`).
- **Compiler-owned structural markers (never `@derive(Clone)` or manually `impl`):**
  - `std.Clone` (`.clone()` built-in), `std.Copy` (opt-in via `@derive(Copy)` on `<= 64`B plain-value types), `std.Storable`, `std.Portable`, `std.Shareable`.
  - **`std.Discard`:** Implicit bound on every generic `<T>` in `fn`/`impl`/`trait` (but *not* on `struct`/`enum` type headers). Relax with **`<T: ?Discard>`** whenever a generic accepts `linear` handles (`std.os.Fd`, `Shared<T>`, `Task<T, E>`, `Mutex<T>`, `Channel<T>`). Error types in `fails { E }` must implement `Discard`.

## 4. Zero-Lifetime Ownership & View Rules (`compiler/own/`)

Blood enforces single-writer XOR multi-reader safety without `'a` lifetime annotations via interprocedural origin & field-mutation summaries (`FactsSig`):

1. **Locals & 3 parameter modes:** `let x = 1` is mutable until borrowed (`let mut` is `old_syntax`). Parameters are `x: T` (read borrow), `mut x: T` (in-out exclusive borrow; caller writes `f(mut place)` except on dot-call receivers `v.push(1)`), or `move x: T` (ownership transfer; caller writes `f(move x)`).
2. **Place-only `mut` arguments:** `f(mut g()?)` or `f(mut if c { a } else { b })` fails with `invalid_inout_argument`. Bind temporaries to a `let` local first.
3. **Last-use NLL loans & owner drop:** A `view T` / `[T]` locks its lender only until the view's last read. Owners also free immediately after their **last Blood use**—when passing a buffer pointer to C FFI that outlives the last Blood read, keep it alive with `defer keep(buf)`.
4. **Field-granular interprocedural `mut`:** Holding `let name: view str = user.name` still permits mutating `user.score` directly *and* calling `bump_score(mut user)` if `bump_score`'s summary only mutates `score`!
5. **Temporary `mut` field holes:** Moving a field out of `mut p: Pair` is legal if reassigned along *every* exit path (including `?` and `return`); any uncovered exit fails `mut_place_empty`. Moving `move v[i]` is `move_from_index` (use `v.swap_remove(i)?`, `std.Vec.take(mut v, i)?`, or `std.mem.replace(mut v[i], move x)`).
6. **Return origin ceilings (`from { ... }`):** `fn longer(x: str, y: str) -> view str` automatically ties the returned view to `{ x, y }`. Narrow explicitly with `-> view str from { x }` (`from {}` = static/no borrow). Escaping a local's view fails `view_escapes`; escaping an `Arena` slice out of `provide { std.mem.Arena }` fails `region_escape_*`.
7. **Left-to-right evaluation & Deferred Arg-0 `mut` (Rule 7):**
   - When arg 0 is a direct stable place (local, `mut` param, or fixed field chain—*not* `xs[i]`), its `mut` lock is acquired *after* args `1..N` evaluate, so `v.push(v.len())` is valid.
   - Non-arg-0 `mut` args lock eagerly: **`f(p, g(mut p))` fails (`live_view` / `aliased_call_arguments`)**. Hoist `let tmp = g(mut p); f(p, tmp)`.
8. **Loop & closure rules:** Mutating `xs` inside `for x in mut xs` (or iterating `for x in xs` inside `defer` while the function mutates `xs`) fails `aliased_loop_source`—use `for i in 0..xs.len()`. Capturing closures `{ x => x + k }` are second-class call arguments only; non-capturing `fn(T) -> R` pointers are storable but pure (`needs {}`, `fails {}`).
