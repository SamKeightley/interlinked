# Target C-ABI Matrix, Inline `asm` Traps & Compiler Verification Playbook

Use with `compiler-and-abi-audit`.

## 1. Cross-Architecture C `psABI` Lowering Matrix

| ABI Dimension | System V AMD64 (`x86_64` POSIX) | AAPCS64 (`aarch64` Linux / Darwin / Win) | Windows x64 (`x86_64-pc-windows-msvc`) |
| :--- | :--- | :--- | :--- |
| **Arg Registers** | 6 GPR (`rdi,rsi,rdx,rcx,r8,r9`), 8 XMM (`xmm0..7`) | 8 GPR (`x0..x7`), 8 SIMD (`v0..v7`), **`x8` indirect `sret`** | 4 positional slots (`rcx/xmm0..r9/xmm3`) + 32B shadow |
| **Small Structs** | Coerced per 64b eightbyte (`<= 16B`): `{float,int} -> i64` in `%rdi`; `{float,float} -> <2 x float>` in `%xmm0`. All-or-nothing reg fit. | Non-HFA `<= 16B` coerced to `i64` / `[2 x i64]` / `i128` in `x0..x7` (never split across `x7` + stack). | **Only exact 1, 2, 4, or 8B** coerced to GPR! **3, 5, 6, 7, 12, 16B structs & `__int128` pass by pointer!** |
| **Large Structs** | `> 16B` or unaligned: param `ptr byval(%T) align N`; return `ptr sret(%T)` in `%rdi`. | `> 16B` non-HFA: caller copies to temp & passes **pointer in 1 GPR**; return uses **`ptr sret(%T)` in `x8`** (plain `ptr` puts it in `x0` and breaks ABI!). | Not in `{1,2,4,8}`B: caller copies to 16B-aligned slot & passes pointer; return uses `ptr sret(%T)` in `rcx`. |
| **HFA / HVA & SIMD** | Named `__m256`/`__m512` in `ymm`/`zmm` **only** if `-mavx*` matches caller/callee. | **HFA/HVA:** 1–4 identical FP or 64b/128b vector fields (`<= 64B`) pass in `v0..v7` (disabled on WinArm64 varargs). Callees preserve **low 64b (`d8..d15`) only** unless `STO_AARCH64_VARIANT_PCS`. | Standard CC has **no HFA** (`__m128` by pointer); `__vectorcall` enables HFA/HVA in `xmm0..5`/`ymm0..5`. |
| **Narrow Ints** | `i1`/`i8`/`i16` require `signext`/`zeroext`. *(RV64 requires `signext` even on unsigned `uint32_t`!)* | Unspecified upper `wN` bits on Linux/Win, **except Darwin `arm64`**, which packs stack slots and **mandates `signext`/`zeroext`**! | Only `_Bool` (`i1`) gets `zeroext`; `i8`/`i16` upper bits undefined. |
| **Empty `struct {}`** | `0B` in GNU C (`Ignore`); `1B` in C++ (`NO_CLASS -> Ignore`, 0 regs). | Ignored in C and Darwin C++; **Linux AAPCS64 C++** `sizeof == 1` **consumes a GPR/slot**! | C++ `sizeof == 1` coerced to `i8`, **consuming a positional slot**! |
| **Varargs `va_list`** | `24B` `struct __va_list_tag[1]` (decays to `ptr` in params). | Linux: `32B` struct by value. **Darwin & WinArm64:** `8B` `char *`! | `8B` `char *`; FP args in slots 0–3 duplicated in **both `xmmN` and GPR**! |

## 2. Six Classic Extended Inline `asm` Miscompilation Classes

1. **Missing `"memory"` clobber:** `volatile` MMIO or `asm volatile("sfence")` without `"memory"` (or `"+m"(buf)`) lets GCC/LLVM sink preceding non-volatile RAM stores *past* the fence/doorbell!
2. **Missing `volatile` on output-bearing `asm`:** `asm("rdtsc" : "=a"(lo), "=d"(hi))` without `volatile` is treated as a pure function of its inputs—`CSE`/`LICM` folds two reads to `0` elapsed cycles or `DCE` deletes it.
3. **Missing `"=&r"` earlyclobber:** Writing an output register before reading the final untied input register fails when `LRA`/RegAlloc assigns both to the same register on the input's last use. Mark early-written outputs `"=&r"` / `"+&r"`.
4. **Red-zone corruption (`[rsp-128, rsp)` / `[sp-imm]`):** `push`/`call` inside SysV x86-64 user `asm` clobbers compiler locals in the 128B red zone; kernels/ISRs must compile with `-mno-red-zone`; Linux `aarch64` has **0B red zone** (any `[sp, #-8]` write without decrementing 16B-aligned `sp` is corrupted by POSIX signals!).
5. **Missing `"cc"` flag clobber:** x86 implicitly clobbers `"cc"`, hiding missing `"cc"` bugs that miscompile branches when ported to **AArch64 / ARM / RISC-V / PowerPC**.
6. **`register const` & call-clobbered hard-reg locals:** `register const long x0 asm("x0") = 1;` constant-folds out of `x0`, and evaluating `register long x1 asm("x1") = foo();` clobbers `x0` during `foo()`. Drop `const` and stage all expressions into plain temporaries *before* assigning register locals.

## 3. Deterministic Verification, Sanitizer & UB-Free Reduction Commands

```bash
# 1. Alive2 SMT translation validation (proves poison/undef/memory refinement soundness)
alive-tv src.ll tgt.ll --smt-to=60000

# 2. Verify zero -g debug-info codegen drift & bisect exact miscompiling LLVM pass
opt -passes="debugify,instcombine,check-debugify" -disable-output pass_test.ll
clang -O3 -mllvm -opt-bisect-limit=64 repro.c -o repro

# 3. Inspect ground-truth Clang psABI IR coercions across target triples
clang --target=x86_64-unknown-linux-gnu -O1 -S -emit-llvm ffi_sig.c -o -
clang --target=aarch64-apple-darwin     -O1 -S -emit-llvm ffi_sig.c -o -
clang --target=x86_64-pc-windows-msvc   -O1 -S -emit-llvm ffi_sig.c -o -

# 4. Differential Sanitizer Oracle (UBSan fatal + TySan strict-aliasing at -O1 + GCC -fanalyzer)
clang -O0 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all repro.c -o ubsan_bin
clang -O1 -g -fsanitize=type -fno-sanitize-recover=all repro.c -o tysan_bin
gcc   -O2 -Wall -Wextra -Wstrict-aliasing=2 -fanalyzer -D_FORTIFY_SOURCE=3 -ftrivial-auto-var-init=pattern repro.c -o gcc_bin

# 5. Binary section-GC retention, Arm64 BTI note integrity & DWARF .eh_frame CFI verification
llvm-readelf -S -n binary.elf | grep -E "SHF_GNU_RETAIN| R |AArch64 feature"
llvm-dwarfdump --verify --eh-frame binary.elf
```

- **UB-Gated `cvise` / `creduce` Law:** Every reducer interestingness script **must** require `clang -O0 -Wall -Wextra -Werror=uninitialized -Werror=return-type -fsanitize=address,undefined -fno-sanitize-recover=all` **and** `clang -O1 -fsanitize=type -fno-sanitize-recover=all` to exit `0` before comparing `-O3` output—otherwise reducers synthesize 4-line UB programs instead of minimizing the compiler bug.
