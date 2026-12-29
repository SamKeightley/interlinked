---
name: compiler-and-abi-audit
description: Audits compiler IR passes, poison/provenance, target C-ABI lowering, inline asm, LTO sections, and CFI unwinds. Use on toolchains or FFI. Skip pure UI.
---

# Compiler, IR, ABI Lowering & Binary Toolchain Audit

Verify IR transform soundness, pointer provenance, cross-architecture C-ABI lowering, inline `asm` constraints, JIT I/D-cache maintenance, LTO/linker section retention, and `.eh_frame` CFI unwind integrity against `.agents/rules/compiler-and-toolchain-internals.md`.

Read [references/abi-ir-and-toolchain-matrix.md](references/abi-ir-and-toolchain-matrix.md) for the cross-OS `psABI` coercion table, the 6 inline-`asm` bug patterns, sanitizer flags (`TySan`/`MSan`/`UBSan`), and `Alive2` / UB-free `cvise` commands.

## Skip
Skip high-level UI, CRUD, or scripting changes that do not touch compiler/IR passes, code generators, JITs, FFI/ABI boundaries, inline assembly, custom linker scripts/sections, or `-O3` miscompile triage.

## Ground Rules
- **Immediate Post-Edit Testing ("Never Break Userspace"):** Immediately build and execute affected pass tests, end-to-end compiled binary tests, and cross-caller ABI/FFI tests after **every** edit before making another change—ensuring linked userspace binaries, calling conventions, symbol visibilities, and runtime unwinds never regress.

## Audit Steps

1. **IR Refinement, `poison`/`freeze` & Provenance Soundness:**
   - Check every new fold, canonicalization, or lowering rule for poison escalation: no `select -> and/or` or loop unswitching without `freeze`, no retained `nsw`/`nuw`/`exact`/`inbounds`/`disjoint` flags on rewritten ops without proof, no `mustprogress`/`willreturn` on languages with defined infinite loops, and `m_OneUse()` guards on multi-instruction expansions.
   - Verify raw/union memory copies preserve pointer provenance (`@llvm.memcpy` or `bN` byte types, `ptrtoaddr`/`getelementptr i8` over `ptrtoint`/`inttoptr`, `bit_cast`/`memcpy` over TBAA-violating pointer casts).
   - Check pass-framework invariants: entry-block `alloca`s placed before calls, MLIR `adaptor.getOperands()` + `allowPatternRollback = false`, or GCC unshared `copy_rtx()` + single unified `*mov<mode>` for LRA.
2. **Target `psABI` & Cross-Language FFI Lowering:**
   - Confirm frontends and FFI wrappers lower C structs/scalars via target `ABIInfo` rules across `SysV AMD64`, `AAPCS64` (`x8` `sret(%T)`, HFA/HVA, `-ffixed-x18`, 16B `SP` alignment, zero Linux red-zone, `d8..d15` low-64b save), `Win64` (`{1,2,4,8}`B-only GPR coercion), Darwin arm64 packed `signext`/`zeroext`, and RV64 `uint32_t` `signext`.
   - Reject by-value FFI passing of C++ types with non-trivial copy constructors or destructors (`RecordArgABI` hidden pointer mismatch) and aggregate LLVM `va_arg` instructions.
3. **Inline `asm`, JIT Coherency, Linker Retention & CFI Unwinds:**
   - Audit every `asm` statement against all 6 failure classes (`"memory"`, `volatile`, `"=&r"` earlyclobber, red-zone/`-mno-red-zone`, `"cc"` clobber, and staged non-`const` hard-register vars).
   - On Arm64 JITs/loaders, verify dynamic `CTR_EL0` line-size queries and the full `DC CVAU -> DSB ISH -> IC IVAU -> DSB ISH -> ISB` sequence (plus remote-core `ISB`/`membarrier`).
   - Check custom sections for `used` + **`retain` (`SHF_GNU_RETAIN`)** + `KEEP()`, mixed-LTO classes for `[[clang::lto_visibility_public]]`, Arm64 ELFs for `-Wl,-z,force-bti` (`readelf -n`), `.S`/`asm` stack edits for `.cfi_*` directives, and `-g` vs. `-g0` codegen invariance.
4. **Execute Deterministic Verification Gates:**
   - Run translation validation (`alive-tv`), `-g` invariance (`opt -passes="debugify,<pass>,check-debugify"`), target IR ABI dumps (`clang --target=<triple> -O1 -S -emit-llvm`), binary checks (`llvm-readelf -S -n`, `llvm-dwarfdump --verify --eh-frame`), and multi-sanitizer differential runs (`ASan+UBSan` `-fno-sanitize-recover=all`, `-O1 -fsanitize=type`, `MSan`, GCC `-fanalyzer`).

## Verdict
Issue **`PASS — IR, ABI & Toolchain Invariants Verified`** citing exact triples, tools, and witnesses run, or **`BLOCKED`** citing the unsound rewrite, ABI mismatch, `asm` clobber bug, or stripped section (`file:line`).
