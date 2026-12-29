---
name: swift-concurrency-and-arc-audit
description: "Audits Swift 6 actor isolation, Sendable safety, structured task cancellation, and ARC cycle leaks. Use on Swift/Apple diffs. Skip storyboard assets."
---

# Audit Swift 6 Concurrency, Lifetime Ownership, and ARC Safety

Run a Quote-First actor-isolation, borrowed-memory, retain-cycle, and Apple platform distribution audit aligned with `.agents/rules/swift-apple.md`.

## Ground Rules

- **Quote-First Evidence:** Cite exact `file:line` sites for every `actor`/`@MainActor` boundary, `await` suspension point, closure capture, unsafe/span buffer, and entitlement change.
- **Actor Re-Entrancy Is Real:** Actor state can mutate across every `await`; invariants verified before `await` must be re-checked after resumption.
- **Zero Force-Traps or Leaked Graphs:** Production paths pass `-warnings-as-errors` in Swift 6 mode with zero force-unwraps and zero `leaks` retain cycles.

## Steps

1. **Actor Isolation, `Sendable` & Cancellation:** Quote every `@MainActor`, `actor`, `@concurrent`, and `Task` boundary. Re-validate mutable actor invariants after `await`, propagate `Task.checkCancellation()` / `withTaskCancellationHandler`, keep synchronous I/O off `@MainActor`, and reject `@unchecked Sendable` lacking `Mutex`/`OSAllocatedUnfairLock` proof.
2. **Zero-Copy Ownership & Trap-Free Decoding:** Prefer Swift 6.2 `Span`, `InlineArray`, and `~Copyable` types over raw pointers; ensure `withUnsafeBytes` pointers never escape closure scope, and reject `!`, `try!`, `as!`, or unguarded array subscripts on runtime inputs.
3. **ARC Teardown & `leaks` Memgraph Proof:** Verify escaping closures, long-lived `Task`/`for await` loops, delegates, and Combine/Notification tokens capture `[weak self]` and cancel deterministically on teardown, verified via `leaks --atExit` or `leaks --traceTree` on `.memgraph` captures.
4. **Signing, Entitlements & Privacy Parity:** Confirm secrets live in Keychain (never `UserDefaults` or unredacted `os.Logger`), critical persistence uses `.atomic`, `PrivacyInfo.xcprivacy` matches required-reason APIs, and bundles pass `codesign --verify --deep --strict` + `spctl --assess -vv`.
5. **Mechanical Gates & Verdict:** Run `swift build -Xswiftc -warnings-as-errors`, `swiftlint lint --strict`, and `swift test --sanitize=thread`. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
