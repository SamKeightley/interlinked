# Frame Audit Checklist

Use with `frame-audit`. Shader compile and validation gates belong to `shader-validate` in the `gpu-shaders` pack.

## Frame graph and lifetimes

- [ ] Every pass names its inputs, outputs, and queue.
- [ ] Transient resources are created for a declared lifetime and recycled.
- [ ] Aliased resources never overlap in time.
- [ ] Barriers or equivalent sync sit on every producer/consumer edge, including async compute.
- [ ] No pass samples a texture still bound as a color or depth attachment.
- [ ] TBDR transient MSAA, depth, and stencil targets use `.memoryless` / lazily allocated storage with `dontCare` store actions.
- [ ] Present waits on the last writer of the swapchain image.

## Resource lifetimes, DPR, VRAM, and idle loop

- [ ] Steady-state frames allocate no GPU buffers, images, or descriptor heaps.
- [ ] Upload heaps and staging buffers have a documented recycle point.
- [ ] Destroyed resources are not referenced by in-flight frames (fence or frame-index retirement).
- [ ] HiDPI `devicePixelRatio` is applied at most once across renderer and post-processing composer (zero double-scaled $r^4 = 16\times$ render targets at `DPR=2`).
- [ ] GPU memory budget accounts for decoded VRAM footprint + `1.33x` mip chain + transient attachments (not compressed file size).
- [ ] Render loop drops to `0` rendered frames when scene state is idle, `document.hidden`, or scrolled offscreen.

## Color management

- [ ] Lighting, blending, and filtering run in linear space.
- [ ] Color textures decode sRGB (or the documented transfer) on read.
- [ ] Swapchain encode happens at present, after tonemap.
- [ ] HDR intermediates stay linear until tonemap.
- [ ] Single linear HDR composite passes through one view tonemap followed by post-tonemap triangular-PDF or IGN dithering (preventing 8-bit sky/gradient banding).
- [ ] Shader power calls clamp non-positive bases (`pow(max(x, 1e-6), y)`) so `NaN`/`Inf` never contaminate bloom or TAA.
- [ ] Mip generation for color uses a linear filter path.

## Materials, procedural anti-aliasing, and physical camera

- [ ] Conductors (`metalness = 1.0`, zero diffuse albedo, measured linear RGB $F_0$, structured emitter-card PMREM reflections) and dielectrics (`metalness = 0.0`, $F_0 \approx 0.02\text{–}0.08$) stay cleanly separated outside sub-texel mask borders.
- [ ] BSDFs pass White Furnace conservation ($\le 1.0$, $1.0 \pm 10^{-3}$ at unit albedo), Helmholtz reciprocity, and Veach MIS support coverage.
- [ ] Procedural shaders and SDFs attenuate high frequencies via `fwidth` / screen-footprint integration and pass a `0.5px`/frame sub-pixel camera-pan shimmer audit.
- [ ] Thin-lens projection holds sensor-gate FOV consistency, and Depth-of-Field uses a $+Z_{\text{cam}}$-consistent signed Circle of Confusion ($\text{CoC}$) without sharp foreground halo bleeding.

## Culling, LOD, and submit

- [ ] Frustum cull runs before shading.
- [ ] Occlusion or equivalent is used where overdraw is material.
- [ ] LOD or impostor selection runs before expensive materials.
- [ ] Draw lists are compacted; culled instances are not submitted.
- [ ] Hot instance data is SoA or a packed stream, not a pointer-chasing object graph.

## Roofline and capture

- [ ] A GPU capture exists for the changed path (RenderDoc, PIX, Nsight, Metal, or equivalent).
- [ ] CPU submit time and GPU frame time are recorded Before vs After.
- [ ] The hot pass is classified bandwidth-bound or compute-bound from bytes vs FLOPs.
- [ ] Bandwidth-bound passes cut traffic, overdraw, or redundant targets before arithmetic tweaks.
- [ ] Per-layer beauty-pass ablation verifies every active lighting and post-FX pass earns its GPU millisecond cost.
- [ ] Validation-layer errors are zero; shader static validation is delegated to `shader-validate`.
