---
name: media-pipeline-audit
description: "Audits realtime audio DAGs, rational clocks, GOP seeking, color/alpha compositing, and loudness. Use on audio, video, or NLE diffs. Skip static UI."
---

# Audio/Video Engine, NLE Timeline & Procedural Media Audit

Verify procedural frame determinism, exact rational media clocks, realtime audio thread lock-freedom and PDC, GOP/VFR/muxing resilience, premultiplied linear compositing, `.otio` stem conservation, and EBU R128 loudness against `.agents/rules/media-audio-video.md`.

## Skip
Skip static UI, CRUD, or metadata-only changes that do not touch audio DSP/callbacks, video codecs/muxers, timeline/clock math, compositing shaders, captions, or procedural frame rendering.

## Ground Rules
- **Quote-First Evidence:** Cite exact `file:line` call paths and measured probe outputs (`ffprobe`, EBU R128 integrated/true-peak values, stem-sum residual, out-of-order frame hashes) for every finding or sign-off.
- **Zero-Findings Permission:** When determinism, rational clocks, RT lock-freedom/PDC, GOP/progressive muxing, linear premultiplied compositing, stem conservation, and loudness all hold, issue `PASS` without padding.

## Audit Steps

1. **Procedural Determinism & Hero-Frame Layout:**
   - Flag any wall-clock read (`Date.now`, `performance.now`), `requestAnimationFrame` accumulator, CSS time transition, unseeded PRNG, or unawaited font/decode asset load inside frame renderers ($S_f = f(\text{frame}, \text{fps}, \text{props})$).
   - Confirm hero-frame peak-copy flex/grid layout is validated before entrance transforms, zoom uses exponential $z_0(z_1/z_0)^{u(t)}$, and shutter sub-sampling integrates in linear light.
2. **Rational Media Clocks & 5-Stage Timeline Mapping:**
   - Block `f64` second accumulators for playheads, trims, or sample offsets; require integer `Flicks` ($1/705{,}600{,}000\text{ s}$) or `Rational64` $\times$ PPQ tempo-map integration and explicit SMPTE drop-frame (`;`) vs. non-drop (`:`) separation across all 5 timeline clock stages.
3. **Realtime Audio Callback Safety & Topological PDC:**
   - Trace every callee reachable from the audio callback: block heap alloc/free, mutexes, syscalls/logging, panics, missing `FTZ`/`DAZ`, or unsmoothed parameter/edit jumps (require SPSC/RCU graph swaps, intra-block event splitting, and `1-5 ms` equal-power fades).
   - Verify parallel/sidechain DAG merges apply topological PDC delay lines $d_i = \max_j L_j - L_i$.
4. **Codec GOP Seeking, Crash-Safe Muxing & Premultiplied Linear Pipeline:**
   - Confirm seeks decode forward from preceding IDR keyframes (`PTS != DTS`) with bounded surface caches, VFR inputs normalize to CFR before NLE cuts, and recordings target progressive `fMP4` (`moof+mdat`) or `RF64/BWF`.
   - Verify compositing/blurs run in scene-referred linear premultiplied alpha with `growBounds` padding, tetrahedral `.cube` LUT -> OCIO/ICC view transforms, explicit `yuva444p10le`/`yuva420p` color tags, `.otio` `48 kHz` `pcm_f32le` stem conservation ($\sum \text{stems} == \text{master}$), two-pass EBU R128 (`<= -1.0 dBTP`), and RTL-joining/CJK-safe `[startMs, endMs]` captions.
5. **Run Deterministic Gates:**
   - Execute RTSan / allocation-hook callback tests, out-of-order frame hash parity (`frame 0, 120, 60` bit-equality), `ffprobe` stream/color/VFR/atom inspection, stem-sum null-test (`max |sum - master| <= 1e-6`), `ffmpeg -af ebur128=peak=true` loudness verification, and contact-sheet + OCR visual checks.

## Verdict
Issue **`PASS — Media Pipeline Invariants Verified`** with Quote-First gate evidence, or **`BLOCKED`** citing the exact nondeterminism, clock drift, RT violation, GOP/mux hazard, color/alpha fringe, or loudness breach (`file:line`).
