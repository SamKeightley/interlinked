---
name: otp-supervision-and-mailbox-audit
description: "Audits OTP supervision trees, bounded GenServer mailboxes, atom-table safety, and let-it-crash recovery. Use on Elixir/BEAM diffs. Skip mix formatting."
---

# Audit OTP Supervision, Bounded Mailboxes, and BEAM Safety

Run a Quote-First supervision-topology, mailbox-backpressure, atom-safety, and Ecto-boundary audit aligned with `.agents/rules/elixir-beam.md`.

## Ground Rules

- **Quote-First Topology Proof:** Cite exact `file:line` sites for every `Supervisor` child spec, `GenServer` callback, process spawn, atom/term decode, and `Repo.transaction` boundary.
- **Supervisors Own Lifecycles:** Bare `spawn`/`spawn_link` and blanket `rescue _` blocks hide faults and leak orphaned state.
- **Atoms Are Forever & Mailboxes Are RAM:** Unbounded dynamic atoms crash the BEAM VM; unbounded `cast` queues trigger OOM kills.

## Steps

1. **Supervision Tree & Fault Isolation:** Quote every worker and supervisor spec. Verify explicit restart strategies (`:one_for_one`, `:rest_for_one`), bounded `max_restarts`/`max_seconds`, `Task.Supervisor` / `DynamicSupervisor` for transient work, zero bare `spawn`/`spawn_link`, and `{:ok, val} | {:error, reason}` tuples only for expected domain errors.
2. **Non-Blocking `init/1` & Mailbox Backpressure:** Confirm `GenServer.init/1` offloads slow I/O to `{:continue, tag}` / `handle_continue/2`, `GenServer.call/3` specifies explicit timeouts, and external I/O or burst workloads use pools/`GenStage`/`Broadway` rather than serializing through a singleton `GenServer` or unbounded `cast` queue.
3. **Atom-Table & Term Decoding Safety:** Reject `String.to_atom/1`, dynamic `:"#{...}"` interpolation, and `:erlang.binary_to_term/1` without `[:safe]` on external inputs; require string keys, `Ecto.Changeset.cast/3` allowlists, or `String.to_existing_atom/1` after target modules load.
4. **Ecto Preload & Transactional Side Effects:** Verify parameterized queries, explicit `preload` eliminating N+1 queries, and zero irreversible external HTTP/email side effects executed inside open `Repo.transaction` / `Ecto.Multi` blocks before commit.
5. **Mechanical Gates & Verdict:** Run `mix format --check-formatted`, `mix credo --strict`, `mix dialyzer`, `mix deps.audit`, and `mix test`. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
