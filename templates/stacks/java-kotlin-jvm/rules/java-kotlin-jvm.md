---
description: High-assurance Java and Kotlin (JVM) standards covering Error Prone, NullAway, SpotBugs, Detekt/Ktlint, null-safety, Virtual Thread pinning avoidance, ArchUnit, JMH, and PITest.
---

# Java / Kotlin (JVM) Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Build & Static Analysis:** Run `./gradlew check` or `./mvnw verify` with `-Werror`, **Error Prone + NullAway** (and/or SpotBugs) for Java, and **Detekt + Ktlint** (`allWarningsAsErrors = true`) for Kotlin.
- **Supply Chain:** Run OWASP Dependency-Check (`dependencyCheckAnalyze` / `dependency-check:check`) and lock/verify dependency checksums to block vulnerable transitive JARs.
- **Scoped Verification:** Iterate with single tests (`./gradlew test --tests "<Class.method>"` or `./mvnw test -Dtest=<Class#method>`) and affected module checks (`./gradlew :<module>:check`) before full repo runs.

## JVM Kill-List (Forbid in Production Paths)
- **Null-safety violations:** Enforce JSpecify/`@NullMarked` + NullAway in Java and non-null types in Kotlin; forbid `!!` in Kotlin production code and unchecked `Optional.get()` in Java (use `orElseThrow`, `?.`, or boundary validation).
- **Resource leaks:** Always manage `AutoCloseable`/`Closeable` streams, JDBC connections, and HTTP responses via Java `try-with-resources` or Kotlin `.use { ... }`; never rely on finalizers or manual `close()` outside `finally`.
- **Virtual Thread pinning & unstructured concurrency:** Never hold `synchronized` monitors across blocking I/O on Virtual Threads—replace with `ReentrantLock`; use structured concurrency or Kotlin `coroutineScope` instead of fire-and-forget threads or `GlobalScope`.
- **Mutable shared carriers:** Prefer immutable Java `record`s, Kotlin `data class`es with `val`, and unmodifiable collections (`List.copyOf`) across module boundaries; never expose internal mutable collections or arrays.
- **Injection & unsafe deserialization:** Use parameterized `PreparedStatement` or bound JPA/jOOQ parameters (never string-concatenate SQL/JPQL), and forbid raw `ObjectInputStream` deserialization on untrusted bytes.

## Verification, Fitness Functions & Efficiency
- **Architectural Fitness Functions:** Enforce package layering, acyclic dependencies, and framework isolation automatically via **ArchUnit** tests in CI.
- **Mutation Testing:** Run **PITest** (`pitest`) on security-critical and domain-core packages to confirm assertions kill real logic faults rather than chasing line coverage.
- **Statistical Benchmarking:** Never judge JVM speed with naive `System.nanoTime()` loops (JIT warmup/DCE skew); use **JMH** (`@Benchmark` + `Blackhole`) for microbenchmarks and JFR/async-profiler for production profiling.
