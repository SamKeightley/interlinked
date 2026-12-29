---
description: High-assurance Dart and Flutter standards covering dart/flutter analyze, dart format, sound null safety, state/UI isolation, strict resource disposal, frame-budget offload, virtualization, and golden/semantics tests.
---

# Dart & Flutter Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Static Analysis:** Run `dart analyze --fatal-infos` (or `flutter analyze` in Flutter projects) with strict `analysis_options.yaml` (`strict-casts`, `strict-inference`, `strict-raw-types`).
- **Formatting:** Run `dart format --output=none --set-exit-if-changed .` before every commit.
- **Tests:** Run targeted unit/widget tests (`flutter test <test_file.dart>` / `dart test <test_file.dart>`) during iteration, then the full `flutter test` (or `dart test`) suite.

## Dart & Flutter Kill-List
- **Sound null safety (no `!` bangs):** Forbid the `!` null-assertion operator and unguarded `as` downcasts in production paths; use pattern matching, null-aware operators (`?.`, `??`), and local promotion under `strict-casts: true`, `strict-inference: true`, and `strict-raw-types: true`.
- **Exit-free `lib/` seam:** Never call `dart:io` `exit(...)` inside `lib/**` (doing so terminates in-process `dart test` / `flutter test` runners mid-suite); return integer exit codes or typed results from `lib/` and restrict `exit(code)` strictly to thin `bin/*.dart` CLI wrappers.
- **Pure `Widget.build()` & state isolation:** Never trigger side effects (network calls, database writes, controller creation, or heavy computation) inside `Widget.build()`; isolate business logic and state in dedicated controllers/notifiers/repositories.
- **Strict resource disposal:** Every `StreamSubscription`, `AnimationController`, `TextEditingController`, `ScrollController`, `FocusNode`, and `Timer` created in a `State` or controller MUST be canceled/disposed in `dispose()`; guard post-`await` `BuildContext` usage with `context.mounted`.
- **UI isolate frame budget (16ms / 8ms):** Never run heavy JSON parsing, crypto, image decoding, or large synchronous loops on the root UI isolate; offload compute work via `Isolate.run` (or Flutter's `compute`).
- **Render efficiency:** Prefer `const` constructors and widgets where inputs are immutable, and always use lazy builders (`ListView.builder`, `SliverList.builder`) rather than eager `Column`/non-builder `ListView` for unbounded collections.

## Verification, Fitness Functions & Efficiency
- **Architectural Fitness Functions:** Enforce lints (`cancel_subscriptions`, `close_sinks`, `use_build_context_synchronously`, `prefer_const_constructors`) in `analysis_options.yaml` and verify package boundaries via `dart pub deps`.
- **Golden & Accessibility Semantics Tests:** Cover reusable UI components with widget tests, deterministic golden tests (`matchesGoldenFile`), and accessibility checks (`meetsGuideline(textContrastGuideline)` / `Semantics` assertions).
- **Measure before optimizing:** Profile frame build/raster times and memory leaks in Flutter DevTools (Performance & Memory views) in `--profile` mode before micro-optimizing widget trees.
