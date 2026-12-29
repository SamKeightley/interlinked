---
name: go-race-and-leak-audit
description: "Audits Go context cancellation, goroutine lifecycles, race-detector safety, and bounded HTTP clients. Use on Go diffs. Skip generated protobufs."
---

# Audit Go Concurrency, Leak Freedom, and Bounded I/O

Run a Quote-First goroutine-lifecycle, data-race, and I/O-bound audit aligned with `.agents/rules/go.md`.

## Ground Rules

- **Quote-First Concurrency Proof:** Cite exact `file:line` sites for every `go` statement, channel send/close, timer/ticker, shared slice/map, and HTTP/DB boundary.
- **`-race` Is Non-Negotiable:** Unit and integration verification on concurrent packages requires `go test -race`.
- **Every Goroutine Owns an Exit Proof:** Never spawn a goroutine without proving how it terminates when its caller cancels or fails.

## Steps

1. **Context & Goroutine Lifecycle:** Quote every `go` spawn, channel, and timer. Require `context.Context` propagation, `errgroup.WithContext` bounded lifecycles, sender-closes-channel discipline (receivers never close shared channels), and `defer ticker.Stop()` / `timer.Stop()`.
2. **Race-Free Memory & Slice Capacity:** Verify shared maps and struct fields have mutex/atomic synchronization, sub-slices crossing goroutines use 3-index `s[:n:n]` or `slices.Clone` to prevent backing-array overwrite races, and `make([]T, 0, n)` caps untrusted capacities.
3. **Bounded HTTP Clients & Readers:** Reject `http.DefaultClient` and timeout-free `http.ListenAndServe`; require custom `http.Client`/`http.Server` timeouts (`ReadHeaderTimeout`, `Timeout`), `io.LimitReader`/`http.MaxBytesReader` on untrusted bodies, and `defer resp.Body.Close()` outside unbounded loops.
4. **Wrapped Errors & Benchmark Loops:** Confirm zero ignored `error` returns (including writable `Close()`), `fmt.Errorf("...: %w", err)` wrapping for `errors.Is`/`errors.As`, and Go 1.24+ `for b.Loop()` in benchmarks.
5. **Mechanical Gates & Verdict:** Run `go vet ./...`, `staticcheck ./...`, `govulncheck ./...`, and `go test -race` (with `goleak` verification where configured). Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
