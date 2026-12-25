---
description: Universal concurrency, distributed-systems, and crash-recovery standards enforcing lock-ordering hierarchies, bounded queues and backpressure, crash-safe atomic persistence, fault isolation, and deterministic concurrency testing.
---

# Concurrency, Resilience & Crash-Safety Standards

- **Single-Writer Principle & false-sharing prevention:** Prefer single-writer ownership and **thread-local accumulation + final merge** over contended shared state (obeying Amdahl's Law). Never place independently mutated concurrent variables on the same 64-byte cache line—pad contended atomics/counters (`align(64)` / `CachePadded`) and chunk parallel array slices on cache-line boundaries. Remember that an uncontended scoped mutex often outperforms heavily contended lock-free CAS spin loops; benchmark NUMA/SMT effects on compute-heavy workloads.
- **Explicit lock ordering & minimal critical sections:** Document and strictly enforce a single lock-acquisition hierarchy whenever multiple locks exist (prevents deadlocks). Never hold a synchronous lock across network/disk I/O, callbacks, or `.await` boundaries.
- **Bounded queues & explicit backpressure:** Never create unbounded channels, task queues, thread/worker pools, or in-memory retry buffers. Set explicit capacity caps and define deterministic backpressure behavior (block with timeout, shed load, or reject with retryable error) to prevent OOM cascades.
- **Crash-safe atomic persistence:** Never overwrite critical state files in place. Persist atomically via **`write temp file → fsync file → atomic rename → fsync parent directory`** (or checksummed append-only WAL with torn-tail recovery), and test recovery after simulated mid-write crashes.
- **Fault isolation & idempotent recovery:** Attach explicit timeouts and cancellation propagation to every outbound call and background worker; isolate failing dependencies with bulkheads, circuit breakers, and jittered exponential backoff; make retries and recovery paths idempotent.
- **Verify concurrency deterministically:** Never rely on manual "worked on my machine" timing. Test concurrent invariants under race detectors and deterministic schedulers (Rust Loom/Miri, Go `-race`, C/C++ TSan, chaos/fault-injection harnesses) with zero `sleep()` synchronization.
