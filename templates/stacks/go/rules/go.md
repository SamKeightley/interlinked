---
description: High-assurance Go standards covering go vet, staticcheck, -race testing, govulncheck, goroutine/timeout/error safety, and native Go fuzzing.
---

# Go Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Static Analysis:** `go vet ./...` and `staticcheck ./...` (or `golangci-lint run`).
- **Concurrency & Tests:** Always include `-race`: `go test -race -v -run <TestName> ./<pkg>` for fast iteration, then `go test -race ./...`.
- **Supply Chain:** `govulncheck ./...` (reachability-aware vulnerability check).

## Go Kill-List
- **Zero ignored errors:** Never discard returned `error` values silently (including `Close()` on writable files/responses); wrap with context (`fmt.Errorf("...: %w", err)`).
- **Mandatory timeouts & context propagation:** Never use `http.DefaultClient` or `http.ListenAndServe` without explicit timeouts (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) and `context.Context` deadlines.
- **Goroutine & channel lifecycle safety:** Every spawned goroutine must have a clear exit path tied to `ctx.Done()`, `errgroup.WithContext`, or a closed channel (verified via `uber-go/goleak` where applicable) to prevent goroutine leaks. Enforce sender-closes-channel ownership (receivers never close shared channels), always `defer ticker.Stop()` / `timer.Stop()`, and guard all shared map/struct/slice mutations with synchronization (verified under `-race`).
- **Bounded readers & resource cleanup:** Wrap untrusted HTTP/network bodies with `io.LimitReader` / `http.MaxBytesReader`. Never place `defer` inside unbounded loops.
- **Injection & template safety:** Use `html/template` (never `text/template`) for HTML output, parameterized SQL queries, `filepath.Clean` + root containment checks (`filepath.Rel` / `os.Root` in Go 1.24+) for untrusted paths, and `crypto/rand` (never `math/rand`) for security tokens.

## Verification, Fitness Functions & Efficiency
- **Architectural Fitness Functions:** Enforce encapsulation with Go's compiler-checked `internal/` packages and forbid illegal cross-layer imports via `depguard` in `golangci-lint`; map package dependencies via `go list -deps`.
- **Native Fuzzing:** Add `FuzzXxx(f *testing.F)` targets (`go test -fuzz=...`) for every custom parser, decoder, or protocol handler.
- **Measure before optimizing:** Use `go test -bench=. -benchmem` (writing Go 1.24+ `for b.Loop()` loops so setup/teardown is auto-excluded and dead-code elimination cannot elide the target) and `pprof` before optimizing allocations; fix contention, unbounded slice growth, and N+1 network/DB calls first.
