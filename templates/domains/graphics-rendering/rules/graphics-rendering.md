---
description: Renderer invariants covering frame graphs, resource lifetimes, color management, radiometric BSDF furnace and MIS invariants, culling and LOD, SoA batches, arithmetic intensity, and GPU capture evidence.
---

# Graphics & Rendering Standards

- **Frame graph with explicit lifetimes:** Declare passes, resources, and producer/consumer edges. Transient targets live only across the passes that use them. Insert barriers at handoff; never rely on implicit submission order.
- **Color management:** Light, blend, and filter in linear working space. Decode textures on read and encode on present. Keep HDR intermediates until tonemap. Never blend or mip in gamma space.
- **Radiometric BSDF & Monte Carlo invariants:** Every PBR BSDF and importance-sampled lighting kernel must pass automated **White Furnace** ($\int_\Omega f_r(\omega_i,\omega_o)(\omega_i\cdot\mathbf{n})\,d\omega_i = 1.0 \pm 10^{-3}$ at unit albedo across roughness $\alpha \in [0, 1]$, strictly `<= 1.0`, with multi-scatter GGX energy compensation), **Helmholtz Reciprocity**, and **PDF Normalization / Veach MIS** support-coverage tests ($f_r > 0 \implies p > 0$, leaving zero unbounded `1/p` firefly holes).
- **Cull and LOD before shading:** Frustum, occlusion, and distance LOD run before expensive shading. Draw lists are compacted SoA batches, not pointer-chasing object graphs.
- **Data-oriented batches (Acton):** Hot renderer data is SoA or tightly packed streams. Existence-based processing walks live instances; avoid virtual dispatch and per-object heap nodes in the submit path.
- **Roofline honesty:** Classify each pass as bandwidth-bound or compute-bound from bytes moved vs FLOPs. Do not micro-optimize arithmetic on a bandwidth-bound pass; cut traffic, overdraw, and redundant targets first.
- **GPU capture is the oracle:** Frame-time, overdraw, and barrier claims cite a GPU capture (RenderDoc, PIX, Nsight, Metal, or equivalent). Shader compile and validation gates live in the `gpu-shaders` pack; this rule does not replace them.
- **Resource lifetime and aliasing:** Track create, use, alias, and destroy. Never sample a target still bound as a color/depth attachment. Recycle transient heaps; never allocate GPU memory per frame in steady state.
