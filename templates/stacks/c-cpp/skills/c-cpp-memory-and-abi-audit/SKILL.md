---
name: c-cpp-memory-and-abi-audit
description: "Audits C/C++ lifetime ownership, ASan/UBSan/TSan safety, strict aliasing, and ABI/DWARF stability. Use on C or C++ diffs. Skip pure build comments."
---

# Audit C/C++ Memory, UB, and ABI Stability

Run a Quote-First ownership, sanitizer, and binary-compatibility audit aligned with `.agents/rules/c-cpp.md`.

## Ground Rules

- **Quote-First Reachability:** Cite exact `file:line` sites for every ownership transfer, pointer cast, FFI struct, and atomic/lock boundary in the diff.
- **Fatal Sanitizers Only:** UBSan/ASan/TySan runs without `-fno-sanitize-recover=all` do not count as passing gates.
- **Sacred Binary & Debug Contracts:** Never silently break shared-library SONAME/uapi layout or strip/corrupt DWARF CFI unwind tables.

## Steps

1. **Ownership & Lifetime Audit:** Quote every allocation, view, and thread spawn. Require RAII (`std::unique_ptr`, `std::span`, `std::expected`, `std::jthread` with `std::stop_token`); reject bare owning `new`/`delete`, dangling `string_view`/`span` returns, and unbounded `gets`/`strcpy`/`strcat`/`sprintf`.
2. **UB, Strict Aliasing & Arithmetic Bounds:** Check signed overflow, shift-by-width, dereference-before-NULL checks, and `size * count` allocation wrap. Require `std::bit_cast` or `memcpy` for bit reinterpretation (never `*reinterpret_cast` TBAA punning) and forbid passing non-trivial C++ dtor/copy types by value across `extern "C"` FFI.
3. **ABI, uapi & DWARF Preservation:** On exported headers, syscalls, or shared objects, verify `static_assert(sizeof/offsetof)` parity, `abidiff` symbol/SONAME compatibility against baseline, and `llvm-dwarfdump --verify` DWARF line/CFI preservation across compiler or linker transformations.
4. **Thread, Weak-Memory & Signal Safety:** Verify lock ordering, `aarch64` weak-memory acquire/release atomics, async-signal-safe signal/ISR handlers, and zero `-ffast-math`/`-Ofast` flags on shared libraries.
5. **Mechanical Gates & Verdict:** Run `-Wall -Wextra -Werror`, `clang-tidy`, ASan+UBSan, `-O1 -fsanitize=type` (TySan), and TSan on affected targets. Report `PASS` or `BLOCKED` with quoted `file:line` evidence and command outputs.
