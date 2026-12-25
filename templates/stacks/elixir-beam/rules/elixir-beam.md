---
description: High-assurance Elixir and BEAM/OTP standards covering mix test/format/credo/dialyzer/sobelow gates, atom exhaustion prevention, OTP supervision, bounded mailboxes, Ecto safety, and StreamData PBT.
---

# Elixir & BEAM Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Tests & Formatting:** Run `mix test <file>:<line>` or `mix test --stale` during iteration, `mix test` for full verification, and `mix format --check-formatted`.
- **Static Analysis & Types:** Run `mix credo --strict` and `mix dialyzer` (with explicit `@spec` annotations on public module boundaries).
- **Security & Supply Chain:** Run `mix deps.audit` (hex vulnerabilities) and `mix sobelow` on Phoenix/web applications.

## Elixir & BEAM Kill-List
- **Prevent atom table exhaustion:** Atoms are never garbage-collected—NEVER call `String.to_atom/1` or dynamic `:"..."` interpolation on untrusted/external input; use `String.to_existing_atom/1`, explicit allowlist pattern matching, or string-keyed maps.
- **Explicit OTP supervision (no bare `spawn`):** Never spawn unsupervised processes (`spawn`/`spawn_link`) for production work; run stateful workers under a `Supervisor`/`DynamicSupervisor` or `Task.Supervisor` with explicit restart strategies (`:one_for_one`, `:rest_for_one`) and shutdown budgets.
- **Bounded mailboxes & backpressure:** Never flood a `GenServer` with unbounded `cast` messages or leave `GenServer.call/3` without explicit timeouts; apply backpressure via `GenStage`/`Broadway`, bounded pools, or synchronous call limits.
- **Ecto & boundary validation:** Validate and cast all external payloads through explicit `Ecto.Changeset` schemas (`cast/3` allowlists, never raw param maps), use parameterized Ecto queries (never string-interpolated `fragment`/SQL), and avoid `:erlang.binary_to_term/1` without `[:safe]`.
- **Crash-only clarity & no silent swallows:** Let unexpected failures crash to the supervisor rather than catching broad `rescue _` blocks, while modeling expected domain failures as `{:ok, value} | {:error, reason}` tuples.

## Verification, Fitness Functions & Efficiency
- **Architectural Fitness Functions:** Enforce compile-time dependency hygiene via `mix xref graph --fail-above` (avoid transitive compile-time cycles) and enforce boundary rules with `Boundary` or Credo checks.
- **Property-Based Testing:** Use `StreamData` (`ExUnitProperties`) to test parsers, state machines, serialization round-trips, and Ecto changeset invariants across generated inputs.
- **Measure before optimizing:** Profile with `:observer`, `Benchee`, and `:recon` (message queue lengths, binary memory, scheduler utilization) before tuning ETS tables, NIFs, or process topologies.
