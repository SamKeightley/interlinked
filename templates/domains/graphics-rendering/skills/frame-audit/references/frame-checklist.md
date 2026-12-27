# Frame Audit Checklist

Use with `frame-audit`. Shader compile and validation gates belong to `shader-validate` in the `gpu-shaders` pack.

## Frame graph and lifetimes

- [ ] Every pass names its inputs, outputs, and queue.
- [ ] Transient resources are created for a declared lifetime and recycled.
- [ ] Aliased resources never overlap in time.
- [ ] Barriers or equivalent sync sit on every producer/consumer edge, including async compute.
- [ ] No pass samples a texture still bound as a color or depth attachment.
- [ ] Present waits on the last writer of the swapchain image.

## Resource lifetimes

- [ ] Steady-state frames allocate no GPU buffers, images, or descriptor heaps.
- [ ] Upload heaps and staging buffers have a documented recycle point.
- [ ] Destroyed resources are not referenced by in-flight frames (fence or frame-index retirement).

## Color management

- [ ] Lighting, blending, and filtering run in linear space.
- [ ] Color textures decode sRGB (or the documented transfer) on read.
- [ ] Swapchain encode happens at present, after tonemap.
- [ ] HDR intermediates stay linear until tonemap.
- [ ] Mip generation for color uses a linear filter path.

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
- [ ] Validation-layer errors are zero; shader static validation is delegated to `shader-validate`.
