---
name: game-loop
description: Implements fixed-timestep loops, pools, spatial queries, and replayable sim. Applies when changing update, input, or saves. Skip shader-only or UI-only work.
---

# Implement a Game Loop

Build or change simulation, input, pooling, spatial queries, saves, or replays without coupling gameplay to display rate.

Read [references/loop-checklist.md](references/loop-checklist.md) for the full invariant checklist.

## Ground Rules

- **Sim is authoritative:** Presentation interpolates; it never writes sim state.
- **Measure, then tune:** Frame time, alloc counts, and replay hashes beat intuition.
- Pair with `frame-audit` when the change also touches draw, present, or GPU resources.

## Steps

1. **Split sim and present:** Identify the fixed tick (`dt`), accumulator, max catch-up steps, and interpolation alpha. Confirm render, audio, and UI read snapshots rather than mutating the live sim.
2. **Sample input once per tick:** Write a timestamped command buffer. Gameplay, AI, and networking consume that buffer. Map devices through remapping tables, not raw key codes in gameplay.
3. **Pool hot allocations:** Spawn and despawn through preallocated pools and generational handles. Confirm the tick path has zero steady-state heap traffic.
4. **Partition spatial queries:** Broad-phase collision, neighbor, and visibility queries go through the grid/BVH. Record query counts against entity counts.
5. **Keep the sim deterministic:** Pin seed, RNG, and iteration order. Run the same input log twice and compare state hashes. Saves store schema version + snapshot + remaining inputs.
6. **Cook assets the runtime loads:** Runtime loads cooked blobs. Authoring formats stay in the cook pipeline with content hashes and version stamps.
7. **Verify:** Replay hash match, catch-up cap under hitch, frame time within budget, and a load of the previous save version (or an explicit reject). Report `PASS` or `BLOCKED` with the commands and hashes.
