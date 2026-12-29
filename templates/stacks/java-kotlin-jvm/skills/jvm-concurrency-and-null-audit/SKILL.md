---
name: jvm-concurrency-and-null-audit
description: "Audits JVM virtual-thread pinning, structured concurrency, nullability contracts, and resource closure. Use on Java or Kotlin diffs. Skip Gradle docs."
---

# Audit JVM Concurrency, Nullability, and Resource Closure

Run a Quote-First virtual-thread/coroutine, null-contract, and resource-lifecycle audit aligned with `.agents/rules/java-kotlin-jvm.md`.

## Ground Rules

- **Quote-First Evidence:** Cite exact `file:line` sites for every lock/monitor, executor/coroutine scope, `AutoCloseable`, and Java-Kotlin nullability crossing.
- **Zero Carrier Pinning:** Blocking I/O inside `synchronized` monitors pins JVM Virtual Threads to carrier OS threads and collapses throughput.
- **Static Null Proofs:** Enforce `@NullMarked` + NullAway in Java and non-null boundary narrowing on Java platform types (`T!`) in Kotlin.

## Steps

1. **Virtual-Thread Pinning & Structured Concurrency:** Quote every `synchronized` monitor, thread spawn, and coroutine builder. Replace `synchronized` guarding blocking socket/JDBC/file I/O with `ReentrantLock`, isolate blocking calls on `Dispatchers.IO`, scope tasks with `StructuredTaskScope` or `coroutineScope` (never `GlobalScope` or `Thread.stop`), and rethrow `CancellationException` / restore `Thread.currentThread().interrupt()`.
2. **Deterministic Resource Closure:** Confirm every `AutoCloseable`/`Closeable` (JDBC `Connection`/`PreparedStatement`/`ResultSet`, HTTP bodies, and `Files.lines`/`Files.walk` `Stream`s) is enclosed in Java `try-with-resources` or Kotlin `.use { ... }`.
3. **Nullability & Injection Boundaries:** Reject Kotlin `!!`, unguarded Java `Optional.get()`, `ObjectInputStream` on untrusted bytes, and string-concatenated SQL/JPQL; require `@NullMarked` annotations and explicit boundary validation.
4. **Immutable Carriers & Value Contracts:** Verify `equals`/`hashCode` consistency, `List.copyOf` / immutable collection copies across module seams, and zero raw mutable `byte[]`/arrays exposed inside `record`s or `data class`es without value-equality overrides.
5. **Mechanical Gates & Verdict:** Run `./gradlew check` or `./mvnw verify` with `-Werror`, Error Prone/NullAway, and Detekt/Ktlint. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
