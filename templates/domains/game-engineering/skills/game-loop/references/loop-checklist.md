# Game Loop Checklist

Use with `game-loop`. Each item is a pass/fail check.

## Fixed timestep (Fiedler)

- [ ] Sim `dt` is a named constant, independent of measured frame time.
- [ ] Accumulator adds clamped frame time; leftover time carries to the next frame.
- [ ] Catch-up steps per frame are capped; excess time is dropped or slowed, never unbounded.
- [ ] Present interpolates between previous and current sim states using `alpha = accumulator / dt`.
- [ ] Spiral-of-death test: inject a long hitch and confirm the sim does not freeze the process.

## Pools and handles (Nystrom Object Pool)

- [ ] Entities, projectiles, particles, and deferred commands come from preallocated pools.
- [ ] Handles are generational or otherwise ABA-safe after recycle.
- [ ] Hot tick, spawn, and query paths report zero steady-state heap allocations.
- [ ] Pool exhaustion is an explicit error or a documented steal/fail policy, never a silent grow in the hot path.

## Spatial partition (Nystrom)

- [ ] Broad-phase uses a grid, BVH, sweep-and-prune, or equivalent.
- [ ] Pairwise all-vs-all scans are absent from gameplay queries at target entity counts.
- [ ] Partition updates run after movement and before queries in the same tick.
- [ ] Query results are stable enough for deterministic sim (sorted or otherwise ordered).

## Input and commands (Nystrom Command / Event Queue)

- [ ] Devices are sampled once per sim tick into a command buffer.
- [ ] Gameplay never reads live device state mid-tick.
- [ ] Remapping, deadzones, and rebinding live outside gameplay logic.
- [ ] The same command stream can drive live play and replay.

## Determinism, saves, replays

- [ ] Sim tick forbids wall-clock, unseeded RNG, and unsorted hash iteration.
- [ ] Two runs with the same seed and input log produce the same state hash.
- [ ] Save files carry a schema version; unknown versions reject or migrate explicitly.
- [ ] Replay starts from seed or snapshot plus remaining inputs.
- [ ] Presentation, audio, and interpolation stay outside the hashed sim state.

## Asset cooking

- [ ] Runtime loads cooked, versioned, content-hashed blobs.
- [ ] Authoring formats are not parsed on the gameplay hot path.
- [ ] Cook pipeline stamps platform, version, and hash; stale blobs fail the load or recook.

## Frame budget

- [ ] Sim plus present stay within the target frame time on the min-spec device or a documented proxy.
- [ ] Load, hitch, and first-spawn paths are measured separately from steady-state frames.
