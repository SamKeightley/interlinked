---
description: Game-loop invariants covering fixed timestep simulation, variable presentation, pooled entities, spatial queries, deterministic replay, asset cooking, and sampled input.
---

# Game Engineering Standards

- **Fixed update, variable present:** Advance simulation on a fixed timestep independent of display rate. Accumulate leftover time, cap catch-up steps per frame, and interpolate presentation from the last two sim states. Never bind physics or gameplay ticks to the render-frame `deltaTime`.
- **Zero steady-state heap traffic in the loop:** Preallocate entity, projectile, particle, and command pools. Recycle generational handles. Never allocate per spawn, per query, or per frame in the hot path.
- **Spatial partition for queries:** Route neighbor, collision, and visibility queries through a grid, BVH, or equivalent. Never scan every entity for pairwise checks as counts grow.
- **Deterministic simulation:** Same seed plus same input stream must yield the same sim state. Forbid unsorted hash iteration, wall-clock reads, and unseeded RNG inside the sim tick. Keep presentation, audio, and interpolation outside the deterministic core.
- **Input as a sampled command stream:** Sample devices once per sim tick into a timestamped command buffer. Gameplay reads the buffer, never live device state mid-tick. Replays consume the same stream.
- **Cooked assets, versioned saves:** Ship cooked, hashed, platform-ready blobs. Persist sim snapshots plus input logs with an explicit schema version; reject or migrate unknown versions. Replay from seed plus inputs, never from wall-clock timing.
- **Measured frame budget:** Keep sim plus present inside the target frame time. Catch-up spirals, load hitches, and alloc/GC spikes are blockers.
