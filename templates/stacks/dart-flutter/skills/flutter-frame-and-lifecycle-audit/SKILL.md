---
name: flutter-frame-and-lifecycle-audit
description: "Audits Dart strict typing, thin CLI exit seams, dispose lifecycle symmetry, and 120Hz rebuild bounds. Use on Dart or Flutter diffs. Skip l10n strings."
---

# Audit Dart Strict Typing, Lifecycle Disposal, and 120Hz Frame Bounds

Run a Quote-First boundary, CLI-seam, widget-lifecycle, and 120Hz frame-budget audit aligned with `.agents/rules/dart-flutter.md`.

## Ground Rules

- **Quote-First Evidence:** Cite exact `file:line` locations for every dynamic decode, `dart:io` process call, stateful controller/subscription, `await` gap, and `build()` method.
- **Library Code Never Terminates the VM:** Calling `exit()` inside `lib/**` kills in-process `dart test` / `flutter test` runners mid-suite.
- **8.3ms Frame Ceiling (120Hz):** Keep the root UI isolate free of heavy synchronous parsing, broad rebuild blasts, and undisposed ticker/stream leaks.

## Steps

1. **Strict Analyzer & Boundary Decoding:** Quote JSON, storage, and platform-channel boundaries. Enforce `strict-casts`, `strict-inference`, and `strict-raw-types` with exhaustive pattern matching; reject `!` null assertions and unguarded `as` downcasts.
2. **Thin `bin/` vs Exit-Free `lib/` Seam:** Verify `dart:io` `exit(code)` is confined strictly to thin `bin/*.dart` wrappers while `lib/**` returns integer exit codes or typed error results testable in-process.
3. **`dispose()` Symmetry & `context.mounted`:** Pair every `Controller`, `FocusNode`, `Timer`, `StreamController`, and `StreamSubscription` 1:1 with `dispose()`/`cancel()` in `dispose()`, and guard every post-`await` `BuildContext` or `setState` call with `if (!context.mounted) return;`.
4. **120Hz Rebuild & Isolate Offload:** Confirm `Widget.build()` is pure and side-effect-free, immutable subtrees use `const`, state listeners scope rebuilds via `select()`/`ValueListenableBuilder`, animations isolate layers with `RepaintBoundary`, unbounded lists use `.builder` slivers, and heavy JSON/crypto work runs in `Isolate.run`.
5. **Mechanical Gates & Verdict:** Run `dart analyze --fatal-infos`, `dart format --output=none --set-exit-if-changed .`, and `flutter test` / `dart test`. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
