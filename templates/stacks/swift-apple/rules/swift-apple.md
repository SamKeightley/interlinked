---
description: High-assurance Swift and Apple platform standards covering Swift 6 strict concurrency, warnings-as-errors, SwiftLint/swift-format, TSan/ASan sanitizers, zero force-unwraps, ARC safety, and Keychain/atomic file I/O.
---

# Swift & Apple Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Compiler & Strict Concurrency:** Run `swift build -Xswiftc -warnings-as-errors` with Swift 6 language mode (or `-Xswiftc -strict-concurrency=complete` on Swift 5.x).
- **Lint & Format:** Run `swiftlint lint --strict` and `swift format lint --recursive Sources Tests` (or `swift-format lint`).
- **Tests & Sanitizers:** Iterate with `swift test --filter <Test>`, then run `swift test` plus Thread/Address Sanitizers (`swift test --sanitize=thread` and `swift test --sanitize=address`) on concurrent or C-interop targets.

## Swift Kill-List (Forbid in Production Paths)
- **Zero force-unwraps & traps:** Never use `!` force-unwrapping, `try!`, `as!`, `fatalError()` (outside unreachable protocol requirements), or unchecked array indexing on runtime/untrusted data; use `guard let`, typed `throws`, and bounds-checked helpers.
- **Strict `Sendable` & actor isolation:** Enforce compiler-checked `Sendable` conformance and actor isolation across concurrency boundaries; never slap `@unchecked Sendable` on mutable reference types without an explicit lock (`OSAllocatedUnfairLock`/`Mutex`) and documented invariant proof.
- **ARC retain-cycle prevention:** Capture `[weak self]` (or value captures) in escaping closures, `Task` loops, delegates (`weak var`), and Combine/Notification observers; verify teardown deallocation in tests.
- **Secrets & storage hygiene:** Never store tokens, keys, or credentials in `UserDefaults`, plists, or unencrypted files—use Keychain Services (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or stricter) and redact secrets from `os.Logger`.
- **Safe file & URL I/O:** Build filesystem paths via `URL` APIs (never string concatenation), validate untrusted paths stay within their container root, and persist critical data with `.atomic` writes (`Data.write(to:options:.atomic)` or `FileManager.replaceItemAt`).

## Verification, Fitness Functions & Efficiency
- **Architectural Fitness Functions:** Enforce module boundaries via SwiftPM target dependencies in `Package.swift`, enable strict concurrency and upcoming Swift 6 features per target, and ban force-unwraps via SwiftLint rules (`force_unwrapping`, `force_try`, `force_cast`).
- **Concurrency & UI Verification:** Test `async`/actor flows with Swift Testing (`@Test`, `#expect`) or `XCTest` expectations under `--sanitize=thread`; keep `@MainActor` free of synchronous disk, network, or heavy CPU work.
- **Measure before optimizing:** Profile with Instruments (Time Profiler, Allocations, Leaks) before dropping into `UnsafePointer`/`UnsafeBufferPointer` or manual CoW tuning.
