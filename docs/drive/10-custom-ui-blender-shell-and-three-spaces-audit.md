# Custom Pure-Rust `mia-gpu` / `mia-ui` / `mia-gui` Stack, Blender Shell & Clean-Room Three-Spaces Synthesis

**Scope & Provenance:** Complete five-part first-principles architectural synthesis for Interlinked's native desktop workstation (**Sovereign Forge**, `--features mia-gui`): (1) zero-dependency pure-Rust graphics & UI engine (**`mia-gpu`** and **`mia-ui`**) synthesized from our Dekker `miagui` (`vellum`) predecessor and `Monorok RHI` vs. `gpui`, `egui`/`epaint`, and `wgpu`; (2) **`mia-gui`** Blender-inspired non-overlapping planar-mesh GUI workstation shell & 7 shared Common Base primitives (~85% cross-Space runtime reuse); (3) clean-room `SpaceEditor` text, CRDT, multi-buffer, 6-stage display lens, and `drongo-syntax` CST engine; (4) clean-room `SpaceVcs` 2M-commit pure-Rust Git + Drongo post-Jujutsu repository engine; and (5) `SpaceAgent` cybernetic harness synthesized from an empirical source audit of MIT-licensed `vakandi/opencode-rust` elevated onto Common Base & Drongo.  
**Companion Specifications:** [`01-interlinked-v22-architecture.md`](./01-interlinked-v22-architecture.md), [`03-stria-vcs-specification.md`](./03-stria-vcs-specification.md), [`06-site-implementation-plan.md`](./06-site-implementation-plan.md), [`07-chat-sovereign-forge-and-agent-workflows.md`](./07-chat-sovereign-forge-and-agent-workflows.md), [`08-chat-deployment-postures-and-local-bridge.md`](./08-chat-deployment-postures-and-local-bridge.md), and [`09-chat-specializations-and-stria-mesh-deep-dives.md`](./09-chat-specializations-and-stria-mesh-deep-dives.md).

> **Clean-Room & Licensing Boundary:** Zero source code, struct layouts, or identifier hierarchies are copied or translated from copyleft repositories (`GitComet` AGPL-3.0, `Zed` editor crates GPL-3.0, or Blender GPL C/C++). All architectures combine first-party `miagui` and `Monorok` designs, permissive algebraic concepts (`gpui_sum_tree` Apache-2.0 counted B+ monoid trees, `opencode-rust` MIT session/provider protocols), and uncopyrightable computer-science algorithms (Clay water-filling, Flutter relayout boundaries, Evan Wallace `erf` shadows, Slug analytic quadratic winding, RGA/Fugue CRDTs, Myers/Histogram LCS, Murmur3 Bloom filters, and Curry-Howard session typestates).

---

## Part 1 — Custom Pure-Rust Zero-Dep Graphics & UI Engine (`mia-gpu` + `mia-ui` vs. `gpui` / `egui` / `wgpu`)

### 1.1 Five-Way Comparative Matrix & Seven Eliminated GUI Failure Modes

Carrying forward the **MIA** (*Memory-Invariant Analytic*) lineage from Dekker's `miagui` (`vellum`, auditing 16 industrial GUI engines) alongside `Monorok`'s 29-crate `std`-only RHI (`1,803.5 KiB` full 3D/2D release binary) and contrasting them against `gpui`, `egui` + `epaint`, and `wgpu` establishes our canonical graphics, UI, and GUI crate stack (**`mia-gpu`** + **`mia-ui`** + **`mia-gui`**):

| Architectural Dimension | `miagui` (`vellum`, Dekker) | `Monorok RHI` + UI | `gpui` (Apache-2.0) | `egui` + `epaint` | `wgpu` Ecosystem | **Interlinked Target (`mia-gpu` + `mia-ui` + `mia-gui`)** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **External Crates (`crates.io`)** | `0` (Dekker native) | **`0` (`std`-only)** | `~120+` workspace crates | `~35–60+` (+ backend) | `~250+` transitive (`naga`, `ash`, etc.) | **`0` (`100%` Pure Rust `std`-only)** |
| **`unsafe` TCB Footprint** | `0` in core (`Forbid Ffi`) | **4 thin `L2` HAL crates** (`forbid` in 25/29) | Spread across platform, arena & renderers | Low in core, heavy in transitive HALs | Massive transitive FFI/validation tree | **`#![forbid(unsafe_code)]` in `mia-ui`, `mia-gui` & `mia_gpu::rhi`; isolated `LoadLibraryW`/`dlopen` `mia_gpu::hal`** |
| **Memory & Node Storage** | Guard-paged static SoA (`~2.75 MiB` / `8,192` nodes) | `MultiFrameArena` + `FixedPool` + `Handle<T>` | Chunked `Arena` + `Arc`/`Box<dyn>` + `Taffy` | Per-frame `Vec<Vertex>`/`Vec<u32>` + `IdTypeMap` | `Arc`-tracked registries & epoch locks | **Pre-reserved `UiSoaSlabs` (`~3.15 MiB` / `8,192` nodes) + 2-frame `MultiFrameArena` (`0` steady-state `alloc`)** |
| **Authoring Ergonomics** | Retained `SignalCell` + FNV-1a keyed builder | Borrow-free 4-layer `ImmediateUi` | Entity-retained + 3-phase `Element` (`ArenaBox<dyn>`) | Single-pass immediate `if ui.button().clicked()` | Low-level bind-group / pass API | **Immediate declarative builder (`ui.row`, `ui.button().clicked()`) reconciled via FNV `PathHash` onto retained SoA** |
| **Idle CPU / GPU Cost** | **`0.0%` CPU / `0.0%` GPU** | Game loop (`16x16` tile early-exit) | Near-`0%` reactive, rebuilds dirty views | Near-`0%` reactive, full pass on hover | N/A | **`0.0%` CPU / `0.0%` GPU** (`DirtyMask == 0` skips layout, paint & swapchain submit; FNV-1a `FrameFingerprint`) |
| **Layout Solver & Complexity** | **Iterative 6-pass `O(N)`** (Clay water-fill + boundaries) | Single-pass dock/cursor | `Taffy` CSS Flexbox/Grid + virtual measure `Box<dyn FnMut>` | Single-pass cursor + **`request_discard` 2-pass retry** | N/A | **Iterative 6-pass `O(N)` SoA solver** (`< 0.25 ms` / `8,192` nodes; Clay water-fill + Grid + Flutter boundaries, `0` lag) |
| **Clean-Subtree Skipping** | **`O(1)`** (`REQ_*`/`NEEDS_*` + boundary halt) | Layer-level | View-level (`LayoutCache`) | None (re-runs closures every active frame) | N/A | **`O(1)`** (`REQ_*`/`NEEDS_*` bitmask + `RelayoutBoundaryIdx` halt + `ui.memo_view` epoch skip) |
| **HiDPI Pixel Snapping** | **Independent edge rounding** (`round(x*s)`), `0` seam drift | Physical px | Pre/post Taffy rounding | `GuiRounding` per tessellated vertex | N/A | **Independent absolute edge snapping** + `DWMWA_EXTENDED_FRAME_BOUNDS` / `wp_fractional_scale_v1` / Retina scale |
| **Rects / Borders / Shadows** | **Analytic GPU SDF** (`80 B` quad, `48 B` `erf` shadow) | `16x16` LDS compute UI + MSDF | Analytic SDF instancing (`9` separate PSOs, D3D11) | **CPU triangle + feathering mesh (`2–5 KiB`/card)** | Agnostic | **Single `80-Byte` `UberPrimitiveInstance` SDF + `erf` Gaussian Shadow + Linear Gradients (`0` VBOs, `2` AOT PSOs)** |
| **Arbitrary 2D Vector Paths** | Analytic SDF primitives | MSDF / compute | **Slug-style `PathCurve` / `PathTile` GPU winding** | CPU polygon fan tessellation | External (`vello`/`lyon`) | **Slug-style CPU-binned $xy$-monotone quadratic `PathTile` (`16x16 px`) + analytic GPU fractional winding** |
| **Batching & Overdraw** | Coalesced batches + per-instance `clip_rect` | **`16x16` tile bitmask (~85% empty skip)** | **8-lane R-tree `BoundsTree` + Front-to-Back Early-Z** | **Breaks draw call on every scissor / texture** | Per-draw validation lock tax | **8-lane SoA `BoundsTree` Z-coalescing + Front-to-Back Opaque Early-Z + bindless textures + analytic rounded `clip_px`** |
| **Typography & Subpixel AA** | UTF-8 runs + shelf atlas + `5x7` fallback + OS shaper | UAX #9 BiDi + `DynamicMsdfFontAtlas` | **Native `DirectWrite`/`CoreText` + 4x Dual-Source** | `ab_glyph` grayscale, gamma-space blended | N/A | **`DirectWrite`/`CoreText`/Linux HAL + pure-Rust TTF quadratic outline & UAX #9 fallback + 4x Dual-Source ClearType** |
| **Shader Strategy & Present** | **AOT shaders + `DamageRects[64]`** | **AOT DXIL/SPIR-V/MSL + `.mrkpso` cache** | AOT shaders (`9` PSOs), full-window clear | Runtime WGSL -> `naga`, full redraw | Runtime `naga`, full `Surface::present` | **100% AOT embedded DXIL/SPIR-V/Metallib + `.miapso` PCI cache + `DamageRects[64]` (`Present1` / `VK_KHR_incremental_present`)** |
| **Deterministic CI & A11y** | **Tier-C CPU strip rasterizer** + `A11yDirtyBatch` | Math verifiers, Win32 input | Stub test platform; `AccessKit` crate | `wgpu` test filter; `AccessKit` crate | Requires Lavapipe / WARP | **Bit-exact pure-Rust SIMD Tier-C CPU strip rasterizer + zero-dep `UIAutomation` / `NSAccessibility` / `AT-SPI2` D-Bus wire** |
| **Release Binary Overhead** | `< 200 KiB` | **`1.80 MiB` (all 29 crates)** | `15–35+ MiB` | `8–18+ MiB` | `6–12+ MiB` alone | **`< 1.2 MiB` combined `mia-gpu` + `mia-ui` + `mia-gui` engine** |

This architecture eliminates **seven universal GUI failure modes**:
1. **Heap pointer-chasing widget trees** (`Box<dyn Widget>`, `ArenaBox<dyn ElementObject>`, `Arc<[ElementId]>`) causing L1/L2 cache misses and per-frame allocator churn.
2. **The Immediate-Ergonomics vs. Retained-Efficiency dichotomy** (sacrificing `0.0%` idle sleep and persistent screen-reader/scroll identities just to avoid retained callback spaghetti).
3. **1-frame immediate layout jitter (`egui`'s `Context::request_discard` re-running all app UI closures twice in one frame for grids/popups) vs. $O(N^2)$ CSS Flex/Grid intrinsic measurement cascades**.
4. **CPU triangle/feather tessellation bloat (`2–5 KiB` vertex/index buffers per rounded card — a `25x–60x` PCIe penalty vs. one `80 B` SDF instance) & runtime `naga`/JIT shader compilation stutter**.
5. **OS compositor geometry lies** (Windows 11's invisible 7 px DWM resize border solved via `DWMWA_EXTENDED_FRAME_BOUNDS`, Wayland fractional scaling via `wp_fractional_scale_v1` + `wp_viewporter`, and macOS live-resize edge wobble solved via `CAMetalLayer.presentsWithTransaction = YES`).
6. **Bolted-on Focus, IME, and Accessibility** (unanchored CJK candidate windows covering typed text, broken modal focus traps, and `accesskit`/`zbus` crate bloat).
7. **Flaky GPU-driver-dependent screenshot CI** (solved by evaluating the exact same analytic SDF/winding display list on a deterministic pure-Rust CPU strip rasterizer).

### 1.2 Pre-Reserved `~3.15 MiB` `UiSoaSlabs`, `NodeId(NonZeroU32)`, Split `DirtyMask` & `0.0%` Idle (`mia-ui`)

All retained widget state lives in `64-byte`-aligned Structure-of-Arrays slabs inside `crates/mia-ui` (`#![forbid(unsafe_code)]`), paired with a 2-frame `MultiFrameArena` for transient UTF-8 formatting and `PathCurve` scratch. Lowest-free-slot bitmap allocation (`FixedPool`) packs active widgets tightly at the start of L2 cache:

```rust
/// 32-bit generational NodeId: bits [19:0] = slot `0..1_048_575`; bits [31:20] = gen `1..=4095` (wraps `4095 -> 1`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct NodeId(core::num::NonZeroU32);

/// Split 16-bit dirty mask: local `REQ_*` bits [0..5] (STYLE=1, LAYOUT=2, COMPOSE=4, PAINT=8, A11Y=16, ANIM=32);
/// bubbled subtree summary `NEEDS_*` bits [8..13] (256..=8192); root-visible `NEEDS_BOUNDARY_LAYOUT` bit [14] (16384).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct DirtyMask(pub u16);

pub struct UiSoaSlabs {
    // Hot topology & O(1) clean-subtree skip columns (~192 KiB @ 8,192 nodes; 4 nodes per 64B cache line)
    pub generations: Vec<u16>,          // Non-zero 12-bit generation (0 = niche sentinel)
    pub dirty: Vec<DirtyMask>,          // Split REQ_* / NEEDS_* mask
    pub tree_links: Vec<TreeLinks>,     // parent, first_child, last_child, next_sibling, relayout_boundary
    pub interaction: Vec<u16>,          // HOVER | ACTIVE | FOCUSED | DISABLED | SENSE_CLICK | SENSE_DRAG

    // Layout columns — touched ONLY when NEEDS_LAYOUT != 0 (~960 KiB)
    pub box_spec: Vec<BoxSpec>,         // Axis{H,V,Stack,Grid}, Sizing{Fixed,Fit,Grow,Percent}, min/max, pad, gap
    pub scroll: Vec<[f64; 2]>,          // f64 scroll offsets (prevents f32 2^24 = 16.7M px quantization > 600k rows!)
    pub logical_rect: Vec<[f32; 4]>,    // Unsnapped [x, y, w, h]
    pub physical_rect: Vec<[i32; 4]>,   // Edge-snapped device pixels [px0, py0, px1 - px0, py1 - py0]

    // Visual, payload, signal, reconciler, focus & accessibility slabs (~2.00 MiB combined -> ~3.15 MiB total)
    pub visual: Vec<VisualStyle>,       // Premultiplied linear RGBA, radii[4], borders[4], shadow_blur, opacity
    pub payload: Vec<NodePayload>,      // Empty | TextRun(u32) | VectorPath(u32) | Image(TexId) | CustomCanvas(u32)
    pub signals: SignalSlab,            // 4,096 64-bit value cells + 16,384 intrusive subscriber edges -> (NodeId, DirtyMask)
    pub key_table: ReconcileTable,      // Open-addressed (parent_slot: u32, fnv_path_hash: u64) -> slot: u32
    pub focus: FocusGraphSlab,          // 2,048 focus nodes (ScopeRememberedIdx, IsModalTrap, 2D spatial) + 4-tier shortcuts
    pub a11y: A11ySlab,                 // 8,192 semantic roles/states, 1,024-slot A11yDirtyBatch, 128-slot A11yActionQueue
}
```

- **`O(1)` Upward Short-Circuit & Relayout-Boundary Halting:** When a `SignalCell` mutates, its intrusive subscriber edges mark target slots with exact local bits (e.g., hover sets `REQ_PAINT` only; scroll wheel sets `REQ_COMPOSE | REQ_PAINT` without touching layout). Upward bubbling along `parent` **terminates immediately in `O(1)`** when an ancestor already carries the matching `NEEDS_*` bits, and **halts `NEEDS_LAYOUT` at `relayout_boundary`** (converting upward propagation to `NEEDS_BOUNDARY_LAYOUT`). Mutating 1 leaf in a 4,096-node tree touches ~13 integers.
- **True `0.0%` Idle CPU/GPU:** When `dirty[root].0 == 0`, the OS event loop sleeps indefinitely with `0` layout passes, `0` display-list builds, and `0` GPU swapchain submissions. On spurious wakeups, a streaming FNV-1a `FrameFingerprint` suppresses identical frames before command encoding.

| SoA Slab Region (`8,192` Pre-Reserved Nodes) | Hot Columns & Architectural Role | Static Footprint |
| :--- | :--- | :--- |
| `box_spec` + `logical_rect` + `physical_rect` + `scroll` | `Axis`, `Sizing{Fixed,Fit,Grow,Percent}`, `min/max`, `pad`, `gap`, `[f64; 2]` scroll, snapped `[i32; 4]` bounds | `~960 KiB` |
| `generations` + `dirty` + `tree_links` + `interaction` | 12-bit gen, split `REQ_*/NEEDS_*` `DirtyMask(u16)`, parent/child/sibling/`relayout_boundary`, hover/focus bits | `~192 KiB` |
| `signals` + `key_table` | `4,096` 64-bit `SignalCell`s, `16,384` intrusive `(NodeId, DirtyMask)` edges, open-addressed FNV-1a reconciler | `~128 KiB` |
| `focus` + `shortcuts` | `2,048` focus scopes (`ScopeRememberedIdx`, `IsModalTrap`, 2D spatial bounds) + `512` 4-tier specificity chords | `~64 KiB` |
| `text_runs` + `wrapped_lines` + `atlas_meta` | UTF-8 arena slices, cached `(MeasuredW, MeasuredH)`, word-wrap spans, `2048x2048` Skyline/Guillotine LRU metadata | `~384 KiB` |
| `a11y` (`nodes` + `dirty_batch` + `action_queue`) | Dormant-first semantic roles/states, `1,024`-slot incremental delta batcher, `128`-slot inbound assistive ring | `~256 KiB` |
| `visual` + `payload` + `draw_cmds` + `damage_rects` | Premultiplied linear styles, `16,384` flat display commands, FNV-1a `FrameFingerprint`, `DamageRects[64]` | `~1,166 KiB` |
| **Pre-Reserved Desktop Total** | **Zero steady-state `Box` / `Arc` / `Vec` heap allocations per frame** | **`~3.15 MiB`** |

### 1.3 FNV `PathHash` Reconciler & Iterative 6-Pass `O(N)` Layout Solver

1. **Declarative Immediate Builder onto Retained SoA:** Scopes fold `(parent_hash ^ FNV_PRIME) * local_key` (supporting `Label##Suffix` and `Dynamic###StableId`) to look up or allocate persistent `NodeId`s in `ReconcileTable` in `O(1)`. Diffing `BoxSpec` sets `REQ_LAYOUT`; diffing `VisualStyle` sets `REQ_PAINT`; identical props set `0` bits. `ui.memo_view(view_id, deps_epoch, |ui| ...)` skips clean sub-view closures entirely in `O(1)` while retaining all child `NodeId`s, scroll offsets, and `A11y` IDs:
   ```rust
   ui.panel(id!("commit_inspector"), Style::card().pad(12.0).gap(8.0), |ui| {
       ui.row(Style::fill_x().align_center(), |ui| {
           ui.label_bound(branch_name_signal, TextStyle::MONO_BOLD); // Subscribes SignalId -> (NodeId, REQ_PAINT)
           ui.spacer(); // Sizing::Grow(1.0) — exact right-alignment on Frame 1 with zero request_discard retry!
           if ui.button("Stage Hunk").shortcut(Mod::CTRL, Key::S).clicked() {
               stage_selected_hunk();
           }
       });
       ui.virtual_table(id!("diff_lines"), total_lines, 20.0, |ui, vis_range| {
           for row in vis_range { render_diff_row(ui, row); }
       });
   });
   ```
2. **Six-Pass Non-Recursive `O(N)` Layout (`< 0.25 ms` for `8,192` Nodes, `O(1)` Stack):**
   - **Pass 1 (`BuildTopologicalOrder`):** Iterative DFS pre-order array over dirty/boundary subtrees (forward = top-down; reverse = bottom-up).
   - **Pass 2 (`PassFitX`, Bottom-Up):** Accumulates unwrapped intrinsic text widths, child `Fit` widths, horizontal padding, and `(child_count - 1) * gap`.
   - **Pass 3 (`PassDistributeX`, Top-Down):** Resolves `Percent` widths, distributes positive slack across `Grow` children via **Clay iterative water-filling** (`WaterFillGrow`: raises `smallest` toward `second_smallest` clamping at `max_w`), and resolves overflow via symmetric `WaterFillShrink` (`largest -> second_largest` down to `min_w`, unless clipped).
   - **Pass 4 (`PassFitY`, Bottom-Up):** Word-wraps `TextRun`s against finalized `LogicalW` and bubbles wrapped `Fit` heights upward.
   - **Pass 5 (`PassDistributeY`, Top-Down):** Resolves vertical `Percent`, water-filling `Grow`/`Shrink`, and uniform `Grid` row heights.
   - **Pass 6 (`Position + RelayoutBoundary + EdgeSnap`):** Marks Flutter's 4-condition `relayout_boundary` (`IsRoot || IsTight || SizedByParent || !ParentUsesSize`) and snaps device pixels by **independent absolute edges** rather than rounding widths:
     $$\text{px}_0 = \lfloor x \cdot s + 0.5 \rfloor, \quad \text{px}_1 = \lfloor (x + w) \cdot s + 0.5 \rfloor, \quad w_{\text{phys}} = \text{px}_1 - \text{px}_0$$
     eliminating 1 px seam gaps and cumulative fractional-DPI (`125%`, `150%`, `175%`) drift while clamping borders to $\max(1, \lfloor t \cdot s + 0.5 \rfloor)$.

### 1.4 Zero-Crate `LoadLibraryW` / `dlopen` `mia-gpu` (`rhi` + `hal`)

Following `Monorok`'s Kahn-DAG safety boundary, `L1` (`mia_gpu::rhi`) and `L3` (`crates/mia-ui` + `crates/mia-gui`) enforce `#[forbid(unsafe_code)]`; `unsafe` is strictly quarantined to `L2` `mia_gpu::hal` inside `crates/mia-gpu` (`#![deny(unsafe_op_in_unsafe_fn)]`) using runtime dynamic loading with **zero `*-sys` crates**:

```text
L3  crates/mia-ui            #![forbid(unsafe_code)]            SoA retained tree, FNV reconciler, 6-pass layout,
                                                                8-lane BoundsTree, pure-Rust TTF, VirtualTrack, Tier-C CPU rasterizer
L2  crates/mia-gpu (hal)     #![deny(unsafe_op_in_unsafe_fn)]   ONLY graphics module permitted `unsafe` (LoadLibraryW / dlopen):
      ├── gpu/{dx12, vk13, metal3}                              COM vtables, Vulkan 1.3 fn tables, objc_msgSend trampolines
      ├── window/{win32, wayland, x11, cocoa}                   Per-Monitor-V2 DPI, fractional scale, raw HID, clipboard
      ├── text/{dwrite, coretext, linux_fonts}                  Native complex-script shaping & ClearType gamma/contrast
      └── a11y_ime/{uia_imm32, nsaccess_ime, atspi_wayland}     Dormant-first screen-reader deltas & physical-caret IME
L1  crates/mia-gpu (rhi)     #[forbid(unsafe_code)]             RhiBackend trait, Handle<T>, 2x4 MiB UploadRing,
                                                                80B UberPrimitiveInstance ABI, AOT blobs, .miapso cache
```
- **GPU RHI (`dx12`, `vk13`, `metal3`):**
  - *Windows DX12:* Links only `kernel32`/`user32`/`gdi32`; `LoadLibraryW` loads `dxgi.dll`, `d3d12.dll`, `dcomp.dll`, `dwmapi.dll`, invoking frozen Microsoft COM vtable slots via `#[repr(C)] struct ComPtr<I>(NonNull<*const *const c_void>, PhantomData<I>)` (`CreateCommandQueue` = 8, `CreateFence` = 36, `CreateSwapChainForHwnd` = 15), `DXGI_SWAP_EFFECT_FLIP_DISCARD` + VRR `ALLOW_TEARING`, and `DeviceBreadcrumbLog`.
  - *Linux Vulkan 1.3:* `dlopen("libvulkan.so.1")` -> `vkGetInstanceProcAddr` populates `VkEntryFns`/`VkInstanceFns`/`VkDeviceFns` for timeline `VkSemaphore`, dynamic rendering (`vkCmdBeginRendering`), `VK_EXT_descriptor_indexing`, and `VK_KHR_incremental_present`.
  - *macOS Metal 3:* `dlopen`s `libobjc.A.dylib`, `Metal.framework`, and `QuartzCore.framework`, casting `objc_msgSend` to typed `extern "C"` trampolines (`MTLCreateSystemDefaultDevice`, `newSharedEvent`, Argument Buffers, `CAMetalLayer`).
  - *Upload & Bindless Ring:* Two persistent CPU-mapped upload slabs (`FRAMES_IN_FLIGHT = 2`, `2 x 4 MiB`) synchronized by a 64-bit timeline fence, plus one **global bindless descriptor heap** (`ResourceDescriptorHeap[tex_id]` / VK `binding_array` / Metal Argument Buffer) so texture switches never break instanced draws.
- **Windowing, 2-Tier Typography, Dormant-First A11y & Physical-Caret IME:**
  - *Windowing:* Win32 Per-Monitor-V2 DPI (`SetProcessDpiAwarenessContext(-4)`), `WM_INPUT`, `DWMWA_EXTENDED_FRAME_BOUNDS`; Linux direct Wayland `AF_UNIX` wire protocol (or `dlopen("libwayland-client.so.0")` with `xdg_wm_base`, `wp_fractional_scale_v1`, `zwp_text_input_v3`) + `libX11.so.6` fallback; macOS `AppKit` Cocoa trampolines.
  - *2-Tier Font Engine:* Tier 1 binds native `dwrite.dll` (`IDWriteFactory5` OpenType GSUB/GPOS, BiDi, `IDWriteRenderingParams1`, `DWRITE_TEXTURE_CLEARTYPE_3x1`, `TranslateColorGlyphRun`), `CoreText.framework`, or Linux `libfontconfig.so.1`/font-dir `mmap`. Tier 2 provides a `#![forbid(unsafe_code)]` ~1,200-LoC pure-Rust `.ttf`/`.otf` parser (`cmap` 4/12, `glyf`/`CFF` monotone quadratics, `kern`/`GPOS`/`GSUB`, `COLR`v0/`CPAL`, UAX #9 BiDi) rasterizing `3x` oversampled 5-tap FIR ClearType masks into a **Skyline/Guillotine frame-LRU `2048x2048` atlas** + `5x7` panic-proof bitmap fallback.
  - *A11y & IME:* `A11ySlab` stays `0`-cost dormant until OS query (`WM_GETOBJECT` / `accessibilityChildren` / `org.a11y.Status.IsEnabled`), then flushes `A11yDirtyBatch` deltas and routes `A11yActionQueue` commands via raw `UIAutomationCore.dll` COM vtables, dynamic `NSAccessibilityElement` proxies, or a ~600-LoC pure-Rust little-endian **D-Bus wire framer directly over the `AT-SPI2` `AF_UNIX` socket** (zero `accesskit` or `zbus`). Physical wrapped caret bounds anchor `imm32.dll` (`CFS_EXCLUDE`), `NSTextInputClient`, and `zwp_text_input_v3`/`XIM`.

### 1.5 Single `80-Byte` `UberPrimitiveInstance`, 2 AOT PSOs & Tier-C CPU Strip Rasterizer

Instead of `gpui`'s 9 PSOs or `egui`'s per-scissor `draw_indexed` fragmentation, the entire UI renders through **one `80-byte` (`5 x 16 B`) `UberPrimitiveInstance`** (`SV_VertexID`/`vertex_index` `0..5` register quad synthesis, zero VBOs) and **at most 2 offline-AOT-compiled PSOs** (embedded DXIL, SPIR-V, Metallib + `.miapso` PCI-vendor/device/driver disk cache, `0` runtime shader compiler):

```rust
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct UberPrimitiveInstance {
    pub bounds_px: [f32; 4],      // [x, y, w, h] snapped physical pixels (expanded by AA / 3*sigma shadow halo)
    pub clip_px: [f32; 4],        // [cx, cy, cw, ch] analytic rounded physical clip (zero hardware scissor breaks!)
    pub param_a: [f32; 4],        // Quad: radii[4] | Shadow: [r, sigma, spread, 0] | Glyph: [u0,v0,u1,v1] | Slug: [tu,tv,ofs,cnt]
    pub param_b: [f32; 4],        // Quad: borders[4] | Grad: [p0_xy, p1_xy] | Glyph: [gamma_idx, contrast, 0, 0]
    pub color_fill: u32,          // Premultiplied linear-decoded RGBA8
    pub color_alt: u32,           // Border RGBA8 or linear gradient stop RGBA8
    pub kind_tex_flags: u32,      // [3:0]=PrimKind, [19:4]=bindless_tex_id, [31:20]=clip_radius_q8_4
    pub z_order: u32,             // Monotonic depth key from 8-lane SIMD SoA BoundsTree
}
```

- **8-Lane SIMD `BoundsTree` & PSO 1 (Front-to-Back Opaque Early-Z):** Non-overlapping primitives share identical `z_order` layers to coalesce across sibling subtrees; opaque panels draw front-to-back writing hardware depth so occluded background pixels run **zero fragment shader threads**.
- **PSO 2 (Back-to-Front Premultiplied Dual-Source Uber-Pass):** Combines (1) analytic quadrant-selected 4-corner rounded-rect SDF + concentric borders + linear-light gradients + rounded `clip_px` mask; (2) closed-form Evan Wallace 1D `erf` $\times$ 6-tap midpoint Gaussian drop shadows; (3) **Slug-style `PathTile` vector graphics** (CPU-monotonized quadratic `PathCurve`s binned into `16x16 px` adaptive cells with precomputed leftward integer winding `backdrop`, adjacent solid/empty cell merging, and exact per-pixel analytical ray-curve fractional winding in the shader without MSAA); and (4) **`4x` X-phase Subpixel ClearType + Mono + Color Emoji** inside the *same* batch via hardware **Dual-Source Blending** (`ONE` / `ONE_MINUS_SRC1_COLOR`, emitting `vec4(alpha)` for standard primitives and `vec4(cov_rgb, max_cov)` for ClearType glyphs).
- **`DamageRects[64]` Partial Present & `< 0.45 ms` Active Frame:** Coalesces dirty regions via LVGL zero-waste union ($\text{area}(A \cup B) \le \text{area}(A) + \text{area}(B)$) + Slint min-area-growth overflow merging + 4-strip subtraction, feeding `IDXGISwapChain1::Present1` (`pDirtyRects` + 2-frame buffer-age union) and `VK_KHR_incremental_present` (`>95%` fill-rate cut on caret blink/hover; `~0.42 ms` total CPU+GPU active frame = `< 5.1%` of `8.33 ms` 120 Hz budget).
- **Bit-Exact Tier-C Pure-Rust SIMD Strip Rasterizer:** Evaluates the identical SDF, quadratic winding, and glyph equations strictly inside `DamageRects` on CPU (skipping `sqrt` across solid interior horizontal spans) for 100% deterministic SHA-256/FNV-1a golden-frame CI and headless/GPU-reset safe mode.

---

## Part 2 — `mia-gui` Blender GUI Philosophy & 7 Shared Common Base Primitives

### 2.1 Three Iron Paradigms & Six-Layer Containment Hierarchy (`crates/mia-gui`)

To prevent bolting together three redundant apps, `crates/mia-gui` enforces Blender's three iron GUI paradigms — **Non-Overlapping** (space-filling planar mesh), **Non-Modal** (`Select -> Operate` with transient `F9` Redo HUDs instead of blocking dialogs), and **Non-Blocking** (`wmJob` workers over `O(1)` immutable snapshots) — across six decoupled tiers:

```mermaid
flowchart TD
    GHOST["1. OS Display & GPU HAL (mia-gpu::hal & mia-gpu::rhi)\nNative Window, Raw HID, Physical-Caret IME, Swapchain + DamageRects[64]"]
    WM["2. WindowManager (mia-gui::wm: WmWindowManager -> Vec<WmWindow>)\n5-Tier Event Router, Modal Stack, 64-Bit Notifier Bus, Chord KeyMaps, wmJob Pool"]
    WS["3. WorkSpace & Screen (WorkSpace -> bScreen + Pinned TopBar & StatusBar)\n2D Planar Mesh (ScrVert / ScrEdge / ScrArea) + Ctrl+Space Maximized Override"]
    AREA["4. Screen Area (ScrArea + 8 Corner/Edge ActionZones)\nShared-Vertex Snapped Rect + spacedata MRU Stack of Dormant SpaceInstances"]
    SPACE["5. Polymorphic SpaceType (SpaceEditor | SpaceVcs | SpaceAgent | SpaceTerminal | SpaceCommandCentre)\nView-Local Config Only — Zero Cross-Space Dependencies inside mia-gui"]
    REG["6. Area Region (ARegion + f64 View2D + mia-ui RegionUiSlab + GizmoMap)\nONLY Unit That Draws Pixels: Header | ToolHeader | Nav(T) | Main | Inspector(N) | Footer | Hud(F9)"]
    DNA["0. Data Core (DNA Immutable Snapshots + RNA Typed Introspection — mia-gui::rna)\nDrongoStore (CAS/CST/Buffers) | SimplexCortex (Symbol/Proof Graph) | SessionGraph (Agent Turn DAG)"]

    GHOST --> WM --> WS --> AREA --> SPACE --> REG
    REG -->|"Read-Only &DataCoreSnapshot"| DNA
    DNA -->|"64-Bit Scoped Notifier"| REG
    WM -->|"Operator::execute(&mut DataCoreTx)"| DNA
```

### 2.2 2D Planar `ScrVert` / `ScrEdge` / `ScrArea` Mesh & `< 40 us` `spacedata` MRU Hot-Swap

Unlike rigid binary split trees — where two visually adjacent panes born in cousin subtrees cannot join along their shared border, and 4-way `+` intersections cannot slide smoothly in 2D without tree rotations — `bScreen` is a **2D axis-aligned planar rectangular mesh**:

```rust
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct VertId(pub u16);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct EdgeId(pub u16);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AreaId(pub u16);

pub struct ScrVert {
    pub norm_x: f64, pub norm_y: f64, // Normalized [0.0, 1.0] inside non-global client canvas
    pub px_x: i32,   pub px_y: i32,   // Computed ONCE per vertex: round(norm * canvas_px) -> 0-seam tiling!
    pub flags: u8,                    // BORDER_LEFT | BORDER_RIGHT | BORDER_TOP | BORDER_BOTTOM
}

pub struct ScrEdge { pub v1: VertId, pub v2: VertId, pub is_boundary: bool }

pub struct ScrArea {
    pub id: AreaId,
    pub v_bl: VertId, pub v_tl: VertId, pub v_tr: VertId, pub v_br: VertId,
    pub rect_px: [i32; 4],
    pub spaces: Vec<Box<dyn SpaceInstance>>, // spaces[0] active; spaces[1..] dormant MRU cache!
    pub regions: Vec<ARegion>,               // Realized 7 canonical ARegion slots
    pub action_zones: [ActionZone; 8],       // 4 corner 10x10 dp split/join triangles + 4 edge zones
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SpaceKind {
    SpaceEditor        = 0, // Shift+F5: Common Base ProjectionBuffer code & @cone editor
    SpaceVcs           = 1, // Shift+F6: Pure-Rust Git + Drongo DAG, DAW Layers & Superposition diffs
    SpaceAgent         = 2, // Shift+F7: Cybernetic Two-Pass Architect, Swimlanes & MultiBuffer transcript
    SpaceTerminal      = 3, // Shift+F8: GPU-virtualized ConPTY/openpty VT500 ring-grid & task runner
    SpaceCommandCentre = 4, // Shift+F9: Reserved final-phase Project Command Centre extension seam
}
```

- **Planar Mesh Operations:** Because adjacent `ScrArea`s reference the **exact same `VertId`s**, snapping `px_x`/`px_y` once per `ScrVert` guarantees `left.right == right.left` to the physical pixel. Dragging any `ScrEdge` or 4-way `+` `ScrVert` slides the entire maximal collinear edge chain across the screen; inward corner `ActionZone` drag splits perpendicular edges and clones view state via `duplicate_view_state()` (`< 20 us`, with `Ctrl` fractional/collinear `+-8 px` snap); outward corner drag across *any* shared full-span `ScrEdge` joins the tiles (auto-subdividing a wider target first if needed) followed by a linear degree-2 collinear weld pass. `Ctrl+Space` (`Maximized`) and `Ctrl+Alt+Space` (`DistractionFree`) set a window-level viewport override without mutating the `bScreen` mesh (`O(1)` restore), flanked by pinned global `TopBar` (`WorkSpace` tabs) and `StatusBar` (live modal operator key-hint strip).
- **`< 40 us` `SpaceType` Hot-Swap & Zero-Refactor `SpaceCommandCentre` Seam:** Switching `ScrArea::switch_space(target)` snapshots active `ARegion` `View2D`/splitter states into `spaces[0]`, rotates a matching dormant `SpaceInstance` from `spaces[1..]` to `spaces[0]` (`0` heap allocations on cache hit, `~15–40 us` total), and rehydrates its saved `ARegion`s with zero scroll or selection loss. All `mia_gui::space_*` modules obey a strict **zero cross-Space dependency firewall**, communicating solely via `DataCoreTx`, `RnaPointer`, `NotifierMask`, and `Operator`. Reserving `SpaceKind::CommandCentre`, `NotifierMask::ND_COMMAND_CENTRE`, `RnaDomain::CommandCentre`, `SpacePlugin`, and `EvalContext::custom_entities: SmallVec<[RnaPointer; 4]>` lets the final-phase Project Command Centre plug in with zero `mia-gui` shell refactoring.

### 2.3 The 7 `ARegion` Slots, Data-First `DNA/RNA` & 5-Tier `Operator` Calculus

Only `ARegion`s draw pixels and hold `f64` `View2D` coordinate transforms:

| `RegionSlot` | Toggle / Dock | `SpaceEditor` | `SpaceVcs` | `SpaceAgent` | `SpaceCommandCentre` (Seam) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`Header`** | Top (`F5` flip) | `[Editor]` Buffer/`@cone` tabs, skin & split mode | `[VCS]` Repo mode pill, branch, `rewind --green` | `[Agent]` Session, Architect/Worker mode, `L0..L4` | `[Cmd]` Arch Graph / Swarm / Tasks / Gates |
| **`ToolHeader`** | Top (optional) | Regex & `drongo-syntax` structural CST search/replace | Revset/author/path filter & `AST \| Line \| Stream` | `@SymbolId`/`@file` pins, model & quota policy | Time-range brush & live Cortex query bar |
| **`Navigation` (`T`)** | Left (`T` key) | File tree, open buffers, CST symbol outline | DAW Layers `[M][S]`, branches, worktrees, mesh | Session branch tree & parallel Worker swimlanes | Epic/Milestone tree & crate/module hierarchy |
| **`Main`** | Center (`Grow`) | Virtualized `ProjectionBuffer` + `DisplayPipeline` | Dense-quad commit DAG / `unbraid` + `MultiBuffer` | `MultiBuffer` turn/diff stream + prompt composer | Interactive Cortex DAG / Kanban / Swarm timeline |
| **`Inspector` (`N`)** | Right (`N` key) | Cortex callers/callees, H2 proofs & buffer `RNA` | Commit details, PQ/SSH/GPG receipts, `SymbolId` tree | Pending tool `RNA` args, `WorkSpec`s, token/5h ledger | Selected node/agent `RNA` props & gate proofs |
| **`Footer`** | Bottom | `Ln:Col`, cursors, line ending, skin, Cortex health | `OpLog` undo scrubber + green `ShadowCapsule` ticks | Context gauge, tok/s, `head_green` tree status | Active/waiting swarm counts & CI budget pass rate |
| **`HudOverlay` (`F9`)** | Bottom-Left float | Adjust Last Refactor / Format `Operator` `RNA` props | Adjust Last Commit/Squash/Rebase `RNA` options | Inline `L2..L4` `AgentGrant` approval / arg editor | Adjust Last Swarm Dispatch batch parameters |

- **Data-First `DNA / RNA` & 64-Bit `Notifier` Bus (`0.0%` Idle):** Closing every `ScrArea` destroys zero domain state. `ARegion::draw()` takes `&DataCoreSnapshot` (strictly read-only `Arc` roots over `DrongoStore`, `SimplexCortex`, and `SessionGraph`). Compile-time `RnaStructDesc` / `RnaPropertyDesc` tables address every setting and entity via `RnaPointer` (`rna://buffer/42/tab_size`, `rna://agent/session_7/policy_ceiling`), auto-generating 2-column `N`-panel property sheets with math-enabled scrubbers and automatically emitting 64-bit scoped `Notifier { mask: NotifierMask, action, target: Option<EntityUid> }` events (`ND_BUFFER`, `ND_VCS`, `ND_AGENT`, `ND_CORTEX`, `ND_TERMINAL`, `ND_COMMAND_CENTRE`, `ND_WORKSPACE`). Regions viewing unrelated spaces or `EntityUid`s return `DirtyMask(0)` in `O(1)`.
- **5-Tier Context-Routed `Operator` Pipeline:** Every mutation implements `Operator { descriptor, rna_schema, poll, invoke, execute, modal }`. Events route strictly through: **(1)** active LIFO `modal_handlers` stack $\to$ **(2)** `ActionZones` & `GizmoMap` spatial hit targets $\to$ **(3)** focused widget / IME composition $\to$ **(4)** localized `ARegion` then `SpaceType` keymaps gated by `Operator::poll(&EvalContext)` $\to$ **(5)** `bScreen`/`WmWindow` global keymaps. Hotkeys, menus, `F3` search, headless CI, `F9` Redo HUD (popping 1 `DataCore` snapshot and re-running `execute` with tweaked `RnaPropBag`), and AI agent UI automation all share one codepath — returning `PollResult::Disabled(&'static str)` guard reasons when preconditions fail:

```rust
#[derive(Clone, Debug)]
pub enum PollResult {
    Ready,
    Disabled(&'static str), // Rendered in disabled menu tooltips AND returned to AI agents on guard failure!
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpStatus { Finished, Cancelled, RunningModal, PassThrough }

pub struct RnaStructDesc {
    pub identifier: &'static str,
    pub label: &'static str,
    pub properties: &'static [RnaPropertyDesc], // Each carries `emits_notifier: NotifierMask` + typed getter/setter
}

pub trait Operator: Send {
    fn descriptor(&self) -> &'static OperatorDescriptor; // e.g. "vcs.stage_hunk", flags: UNDO | REGISTER
    fn rna_schema(&self) -> &'static RnaStructDesc;
    fn poll(&self, ctx: &EvalContext) -> PollResult;     // < 1 us read-only eligibility check
    fn invoke(&mut self, ctx: &EvalContext, ev: &InputEvent, props: &mut RnaPropBag, tx: &mut DataCoreTx) -> OpStatus {
        let _ = ev;
        self.execute(ctx, props, tx)
    }
    fn execute(&mut self, ctx: &EvalContext, props: &RnaPropBag, tx: &mut DataCoreTx) -> OpStatus;
    fn modal(&mut self, ctx: &EvalContext, ev: &InputEvent, props: &mut RnaPropBag, tx: &mut DataCoreTx) -> OpStatus {
        let _ = (ctx, ev, props, tx);
        OpStatus::Cancelled
    }
}
```

### 2.4 Boiling the Three Core Apps Down into 7 Shared Common Base Primitives (~85% Reuse)

```mermaid
flowchart TD
    subgraph Spaces["Layer 3: Hot-Swappable GUI Space Modules in mia-gui (ZERO Cross-Space Dependencies!)"]
        SE["mia_gui::space_editor (SpaceEditor)"]
        SV["mia_gui::space_vcs (SpaceVcs)"]
        SA["mia_gui::space_agent (SpaceAgent)"]
        ST["mia_gui::space_terminal (SpaceTerminal)"]
        SC["mia_gui::space_command_centre (Final-Phase Seam)"]
    end
    subgraph Base["Layer 2: 7 Shared Common Base Primitives (~85% Cross-App Runtime)"]
        BR["interlinked-base::rope (P1: SumTree, TextCord, ProjectionBuffer, DisplayPipeline)"]
        BC["drongo-syntax + cortex (P2: Red/Green CST + Simplex Cortex Spans)"]
        BD["interlinked-base::diff (P4: Histogram/SymbolId Diff, Sub-Hunk PatchSet, CodeLensStrip)"]
        BF["interlinked-base::fuzzy (P5: Bit-Parallel Smith-Waterman Matcher & Universal Picker)"]
    end
    subgraph Shell["Layer 1: mia-gui Blender Shell, RNA Core & Zero-Dep mia-ui / mia-gpu Engine"]
        SWM["mia-gui::wm (WmWindow, bScreen Planar Mesh, SpaceType, Operator, wmJob)"]
        SUI["mia-ui + mia-gpu (P3 VirtualTrack/Lanes, P6 SoA SDF/GizmoMap, P7 RnaForm)"]
        SRNA["mia-gui::rna (DataCoreSnapshot/Tx, RnaPointer, 64-Bit NotifierMask)"]
    end
    SE & SV & SA & SC --> SWM & SUI & BR & BC & BD & BF
    ST --> SWM & SUI & BR & BF
    SWM & SUI --> SRNA
```

| Common Base Primitive | Crate / Module | Shared Mechanism Powering `SpaceEditor`, `SpaceVcs`, `SpaceAgent` & `SpaceCommandCentre` |
| :--- | :--- | :--- |
| **P1. `SumTree` + `TextCord` + `ProjectionBuffer`** | `interlinked-base` | Counted B+ monoid rope + multi-file anchor-bounded `ExcerptNode` projection: single files, `@cone` slices, multi-file search, unified/split VCS diffs, and streaming `SpaceAgent` prose/code/patch cards all render in one editable surface. |
| **P2. `drongo-syntax` CST & Cortex Highlighter** | `drongo-syntax` | Synchronous `< 1 ms` relative-length Red/Green CST reparse + async `ND_CORTEX` semantic overlay queried strictly on `[vis_byte_start..vis_byte_end]` in $O(\log N + K_{\text{vis}})$. |
| **P3. `f64` `VirtualTrack` & `LaneLayoutEngine`** | `mia-ui` | `O(1)` uniform (`2M` commits, `1M` diagnostics) + `O(log N)` scroll-pinned variable-height (`10k` polymorphic chat turns) `SumTree` tracks + `tzcnt`/frontier subway-lane DAG layout. |
| **P4. Histogram/`SymbolId` Diff & `PatchSet`** | `interlinked-base` | Histogram + intraline token diff + `SymbolId`/`BodyHash` structural move detection, in-memory sub-hunk line/symbol forward & reverse patch synthesis, and `CodeLensStrip` eyebrows. |
| **P5. `Operator` Registry & SIMD Fuzzy Picker** | `interlinked-base` + `mia-gui` | Bit-parallel Smith-Waterman affine-gap matcher (`100k` items `< 3 ms`) driving one universal popover for `F3` operators (with live `poll` reasons), `Ctrl+P` files, `@SymbolId`, and `/slash`. |
| **P6. SoA SDF Display List, `GizmoMap` & Damage** | `mia-ui` + `mia-gpu` | 4-layer Z-staged `UberPrimitiveInstance` emitter (`Underlay -> RegionPanel -> GizmoHud -> Popover`), interactive inline `[Stage]`/`[ASSUMPTION]` gizmo pills, and `DamageRects[64]`. |
| **P7. Declarative `RNA` Property & Gate Form** | `mia-ui` + `mia-gui` | Zero-glue 2-column property sheets over any `&RnaPointer`, buffer/commit inspectors, `F9` Redo HUDs, and schema-validated interactive `SpaceAgent` tool-argument editors. |

---

## Part 3 — Clean-Room `SpaceEditor` Synthesis (from `Zed` & `gpui_sum_tree` Concepts)

`SpaceEditor` enforces three invariants across its `L0..L7` DAG: **(1) Snapshot Immutability** (`O(1)` `Arc`-cloned `*Snapshot`s, zero UI/worker mutex contention); **(2) Coordinate Type-Safety** (11 distinct newtypes from `BytePos` and `Utf16Pos` through `SkinnedPoint`, `InlayPoint`, `FoldPoint`, `TabPoint`, `WrapPoint`, and `DisplayPoint`); and **(3) Lazy Pinning** (`20-byte` `CausalPin`s resolved in $O(\log N)$ with `0` eager offset array shifts):

```text
L7  Workspace Spaces           SpaceEditor │ SpaceVcs │ SpaceAgent │ SpaceTerminal
L6  Virtualized Surface        Viewport Virtualizer (O(V) rows), Multi-Cursor Algebra, ScrollPin, Sweep Underline
L5  DisplayPipeline (BiMeasure) 0:SkinLens -> 1:Inlay -> 2:Fold -> 3:TabStop -> 4:AsyncWrap -> 5:Block + CompanionBalancer
L4  ProjectionBuffer           Singleton Fast-Path │ Disjoint Excerpt SumTree │ DeletedBaseHunk Diff │ @cone Call-Cones
L3  Language & Protocol Spine  drongo-syntax Red/Green CST + TriviaSidecar │ Simplex Cortex H1/H2 │ UTF-16 LSP │ VT500 Grid
L2  CausalBuffer (Text CRDT)   live_cord + tombstone_cord │ Biased-Radix PositionId │ 20B CausalPin │ UndoCounterTree
L1  TextCord                   128-Byte UTF-8 TextChunk + 4x u128 POPCNT/TZCNT Bitplanes + Non-Commutative TextMeasure
L0  SumTree<T> (Apache-2.0)    Persistent CoW Counted B+ Tree (B=6, Fanout 6..=12), Homomorphic Product Dimensions
```

### 3.1 Counted B+ `SumTree` Monoid, `128-Byte` 4-Bitplane `TextChunk` & `TextMeasure`

1. **Persistent Counted B+ `SumTree<T>` (`B = 6`, Fanout `6..=12`):** `Arc<TreeNode<T>>` stores `child_summaries: [S; <=12]` contiguously inside `Internal` nodes (staying hot in 1–2 cache lines without chasing child `Arc` pointers). Any associative `Summary` monoid $(S, e_S, \oplus_{\text{cx}})$ supports homomorphic projections $\pi_D(a \oplus b) = \pi_D(a) + \pi_D(b)$; composing product dimensions `(D_in, D_out)` translates coordinates in **one single root-to-leaf descent** ($O(B \log_B N)$, `< 1 us`) with `Bias::{Left, Right}` boundary disambiguation, `O(1)` monotonic `FilterCursor` subtree pruning, and parallel bottom-up `from_par_iter` (`100 MB` loaded in `< 45 ms` across 8 cores).
2. **Bitmapped `128-Byte` UTF-8 `TextChunk` (`64 B` Bitplane Metadata):** Each leaf pairs `[64, 128]` UTF-8 bytes with four `u128` bitplanes:
   - `char_starts: u128` (`(b & 0xC0) != 0x80`),
   - `utf16_units: u128` $= \texttt{char\_starts} \mid (\texttt{four\_byte\_starts} \ll 1)$ where bit $i$ of `four_byte_starts` is `1` iff `bytes[i] >= 0xF0` (since byte $i+1$ is a UTF-8 continuation byte, bit $i+1$ in `char_starts` is always `0`, making prefix `POPCNT` exact for UTF-16 surrogate pairs!),
   - `newlines: u128` (`b == b'\n'`), and `tabs: u128` (`b == b'\t'`).
   - Intra-chunk byte $k \to$ UTF-16 takes **3 CPU instructions**: `(utf16_units & ((1u128 << k) - 1)).count_ones()`. Inverse UTF-16 $\to$ byte uses binary-rank popcount narrowing (`PDEP` + `TZCNT` on BMI2) in `O(1)`; chunk slicing recomputes all 4 bitplanes via `(plane & mask(b)) >> a` without scanning bytes.
3. **Non-Commutative `TextMeasure` Monoid:** Tracks `{ bytes, chars, utf16_len, eof_point, first_line_chars, trailing_line_chars, trailing_line_utf16, widest_row, widest_row_chars }`. Under associative composition $A \oplus B$, joining $J = A.\text{trailing\_line\_chars} + B.\text{first\_line\_chars}$ at row $A.\text{eof\_point.row}$ maintains exact document-wide `widest_row_chars` at the root in `O(1)` for instant horizontal scrollbar sizing on 1M-line files.

### 3.2 Split-Segment CRDT `CausalBuffer`, Biased-Radix `PositionId` & `UndoCounterTree`

- **Dual-Cord Storage & Synchronized `SumTree`s:** `CausalBufferSnapshot` separates `live_cord: TextCord` (*only* visible bytes — rendering, regex search, LSP sync, and lexing pay **zero tombstone skip cost**) from `tombstone_cord: TextCord` (retained for historical version slices and undo resurrection), indexed by `span_tree: SumTree<CausalSpan>` (ordered by `PositionId`) and `origin_index: SumTree<OriginSplit>` (`(LamportStamp, u32) -> PositionId`).
- **Biased-Radix `PositionId` (`SmallVec<[u64; 2]>`):** Between `left` and `right` at word $d$ ($\text{gap} = \text{right}[d] - \text{left}[d]$):
  - *Forward-typing bias:* $\text{step} = \text{gap} \gg 48$; if $\text{step} > 0$, emit $\text{left}[d] + \text{step}$ and stop (`65,536` steps at depth 1 and `65,536` per split at depth 2 keep **`100,000+` sequential keystrokes at depth `<= 2`**, `16 B` inline, `0` heap allocs).
  - *Backward-backspace bias:* If $1 < \text{gap} < 2^{48}$, emit $\text{right}[d] - 1$ rather than descending to $d + 1$ (keeping **`10,000+` consecutive backspaces at depth `<= 2`**).
  - Concurrent sibling insertions at the same boundary sort deterministically by `LamportStamp = (seq: u32, replica_id: u16)` for **Strong Eventual Consistency**, with out-of-order ops parked in a causal `VersionVector` `OperationQueue`.
- **`20-Byte` Lazy `CausalPin` & Commutative Parity Undo:**
  ```rust
  #[derive(Copy, Clone, PartialEq, Eq, Hash)]
  pub struct CausalPin {
      pub buffer_id: BufferId,       // NonZeroU64 (8 B)
      pub origin_seq: u32,           // Lamport sequence number (4 B)
      pub origin_offset: u32,        // Byte offset inside origin insertion (4 B)
      pub origin_replica: ReplicaId, // u16 (2 B)
      pub bias: Bias,                // u8 Left/Right + 1 B pad = 20 B total
  }
  ```
  `pin.to_point(&snapshot)` queries `origin_index` then `span_tree` in $O(\log F + \log C)$ (`< 2 us`; tombstoned pins collapse cleanly to their surviving deletion boundary). Undo is a first-class commutative CRDT op in `UndoCounterTree`: effective count $c = \max \{ r.\text{count} \mid r.\text{target} == \text{edit\_ts} \}$, with `is_undone` $\iff c \bmod 2 == 1$ (idempotent under concurrent peer/agent undo), paired with `300 ms` local keystroke transaction grouping and `O(1)` `buffer.branch()` speculative previews.

### 3.3 `ProjectionBuffer` (`MultiBuffer`), `diff_base_pin`, `@cone` & `CompositeTransaction`

`SpaceEditor` always runs over a `ProjectionBuffer` (`is_singleton = true` fast-path for 1 file; `SumTree<ExcerptNode>` across $M$ `CausalBuffer`s for multi-file views):
- **Zero-Mutation `DiffProjection` & `diff_base_pin`:** `SumTree<DiffSpan>` interleaves `LiveContent` with `DeletedBaseHunk` (`domain = 0` live bytes, `codomain = measure` sliced directly from `base_snapshot().live_cord`) and composes `HEAD -> Working` with `Index -> Working` to classify hunks in $O(\log H)$. `ProjectedPin::Slice { slot, buffer_pin, diff_base_pin: Option<CausalPin> }` uses `diff_base_pin` to disambiguate distinct rows inside a collapsed 20-line deleted hunk for selection, comments, or partial line restore.
- **`@cone` Call-Cone Virtual Buffers & Cross-File Atomic Undo:** Slicing a symbol's transitive callers/callees ordered by `ProjectionSlotKey::CallCone { depth, scc_id, symbol_id }` lets a developer place 40 multi-cursors across 12 files and edit simultaneously; `ProjectionBuffer::edit` skips read-only `DeletedBaseHunk`s and records a `CompositeTransaction { id, per_buffer_txns }` so one `Ctrl+Z` undoes all 12 underlying `CausalBuffer`s atomically.

### 3.4 Six-Stage `BiMeasure` `DisplayPipeline` & `CompanionBalancer`

Each stage $L_k$ maps $\mathcal{C}_{k-1} \leftrightarrow \mathcal{C}_k$ via a `SumTree<StageTransform>` summarized by `BiMeasure<InM, OutM> { domain, codomain }`, compressing arbitrarily large unchanged spans into a single `Isomorphic(measure)` leaf ($O(T_k)$ independent of file size $N$) and propagating sorted `EditPatch<C>` deltas in `< 150 us`:
0. **`SkinLensStage`:** Projects personal syntax skins & `TriviaSidecar` (comments, blank-line runs, 2- vs 4-space indent, K&R vs Allman braces) decoupled from semantic $\texttt{BodyHash}(T) = \text{BLAKE3}(\text{KindTags}(\mathcal{A}(T)) \parallel \text{CanonicalPayloads}(\mathcal{A}(T)))$, routing comment edits to `TriviaSidecar` with zero formatting-war VCS diffs.
1. **`InlayStage`:** Zero-domain virtual spans (`domain = 0`) for LSP type hints, Cortex proof badges, and AI ghost predictions.
2. **`FoldStage`:** Collapses `Range<ProjectedPin>` regions (`"..."` or `ChunkWidget`), auto-unfolding on intersecting edits.
3. **`TabStage`:** Stateless tab expansion ($c' = c + (W - (c \bmod W))$ for $c < 256$), widening row invalidation to the next `\t` via leaf `tabs: u128` `TZCNT` with zero extra `SumTree`.
4. **`WrapStage`:** Two-phase soft-wrap — `< 0.1 ms` synchronous `1:1` dirty-row interpolation on the UI thread, followed by async `100`-row background glyph-advance shaping composing `EditPatch<WrapRow>`.
5. **`BlockStage` + `CompanionBalancer`:** Injects integer-row UI blocks (`Above | Near | Below | Replace`: sticky file/`ShadowCapsule` headers, inline Cortex counterexamples, hunk toolbars). In split diffs, **`CompanionBalancer`** maintains a bijection `custom_block_id <-> balancing_spacer_id`, inserting hatched `SpacerBlock`s of height $|\Delta R_{\text{rhs}} - \Delta R_{\text{lhs}}|$ so unchanged code lines stay horizontally pixel-aligned across soft-wraps and asymmetric insertions.
- **Viewport Virtualization (`< 1.5 ms` for `V ~ 80` visible rows on 5M-line files):** Edit-immune `ScrollPin { top_pin: ProjectedPin, sub_offset: [f64; 2] }` keeps visible code pixel-stationary when agents insert 200 lines above the viewport; `SelectionSet` coalesces colliding multi-cursors in $O(C)$ and unifies rectangular block mode via `ColumnarProjector`; `ensure_minimum_contrast` splits shaped text runs over highlights; and a 1D sweep-line painter renders highest-severity wavy diagnostic underlines with zero double-wave mud.

### 3.5 `drongo-syntax` Red/Green CST, Horizon-1/2 Cortex, UTF-16 LSP & `FairMutex` VT500 Grid

- **Pure-Rust `drongo-syntax` Red/Green CST:** Eliminates C Tree-sitter's off-thread `free()` teardown storms, in-place `ts_tree_edit` offset mutation, and FFI overhead. Immutable arena-interned `GreenNode`s store **purely relative widths** (`text_len`, `utf16_len`, `line_delta`, `trivia_hash`, `body_hash: Blake3_128`) for $O(1)$ drop, $O(1)$ `BodyHash` equality, and `< 1 ms` $O(D \log N)$ rope-native spine reparsing; ephemeral Red `SyntaxCursor` computes absolute offsets on the fly, paired with `16 KiB`-chunked multi-language injection `SumTree<SyntaxLayer>` and flicker-free synchronous `EditPatch` token interpolation.
- **Horizon-1/2 Simplex Cortex & Causal UTF-16 LSP:** Horizon-1 updates `DiagnosticTree` synchronously (`< 16 ms`) on dirtied `BodyHash` items. Horizon-2 runs lock-free SMT/call-cone proofs over `O(1)` `ProjectSnapshot` cuts memoized by $\texttt{ProofCacheKey}(f) = \text{BLAKE3}(\texttt{BodyHash}(f) \parallel \bigoplus_{g \in \text{Callees}(f)} \texttt{SignatureHash}(g))$, reconciling diagnostic spans and LSP responses (`req_snapshot` at $V_{\text{req}} \to \text{Range<CausalPin>} \to V_{\text{now}}$ via `< 1 us` `POPCNT` UTF-16 translation, background `PendingSerialization`, and `$/cancelRequest`) with zero stale line-delta drift.
- **`SpaceTerminal` (`FairMutex` VT500 Ring-Grid):** Dedicated `ConPTY`/`openpty` (+ `ENOTTY` headless pipe fallback) I/O loop feeds a zero-alloc Paul Williams VT500 state machine and `10,000+`-row circular `TerminalGrid`. Under `500 MB/s` `stdout` floods, a `FairMutex` prevents UI starvation: render wakeups hold the lock `< 0.2 ms` to copy only the visible $R \times C$ `RenderableGridSnapshot` before GPU glyph batching.

```rust
/// Multi-buffer anchor disambiguating lines inside zero-domain DeletedBaseHunk projections.
pub enum ProjectedPin {
    Start,
    Slice { slot: SlotIndex, buffer_pin: CausalPin, diff_base_pin: Option<CausalPin> },
    End,
}

/// Universal monoidal span-transform summary enabling O(log T_k) bidirectional coordinate seek.
pub struct BiMeasure<InM, OutM> {
    pub domain: InM,    // Extent consumed in stage k-1 (0 for pure Inlay / DeletedBaseHunk insertions)
    pub codomain: OutM, // Extent emitted into stage k (0 for collapsed Fold spans)
}
```

| `SpaceEditor` Operation | Worst-Case / Amortized Complexity | Target Budget |
| :--- | :--- | :--- |
| Keystroke $\to$ CRDT `CausalBuffer` splice | $O(B \log_B C + B \log_B F)$ | `< 40 us` |
| Snapshot clone (`CausalBuffer` + `DisplayPipeline`) | $O(1)$ (`Arc` root pointer increments, `0` bytes allocated) | `< 50 ns` |
| Bidirectional UTF-8 $\leftrightarrow$ UTF-16 $\leftrightarrow$ `GridPoint` | $O(B \log_B C)$ single descent + $O(1)$ `u128` `POPCNT`/`TZCNT` | `< 1 us` |
| Lazy `20-Byte` `CausalPin` resolution | $O(B \log_B F + B \log_B C)$ (`0` eager diagnostic/anchor shifts) | `< 2 us` / pin |
| `DisplayPipeline` 6-stage incremental `EditPatch` `sync` | $O(K_{\text{edits}} \cdot \sum_{k=0}^5 \log_B T_k)$ (sync `1:1` wrap interp) | `< 150 us` |
| Viewport layout & GPU quad/glyph prep (`V` visible rows) | $O(\log_B N + V \cdot \overline{L}_{\text{line}})$, independent of file size $N$ | `< 1.5 ms` (`120–240 Hz`) |
| `drongo-syntax` incremental relative-width Green CST reparse | $O(K_{\text{edits}} \cdot \log N)$ spine rebuild + `BodyHash` interning | `< 1.0 ms` (H1 reflex) |
| Parallel `100 MB` file ingestion (`SumTree::from_par_iter`) | $O(N / P + \log_B N)$ across $P$ worker cores | `< 45 ms` (8 cores) |

---

## Part 4 — Clean-Room `SpaceVcs` Synthesis (from `GitComet` Concepts + `Drongo`)

### 4.1 Ambient-Free MVU Store, Resource Budgets & 4-Mode `WorkspaceOpener`

```mermaid
flowchart LR
    subgraph Host["SpaceVcs (Blender ScrArea Regions)"]
        UI["Header Mode Pill | T-Panel DAW Layers & Refs | Main Dense-Quad DAG + Common Base MultiBuffer | N-Panel PQ/SSH & SymbolId"]
    end
    subgraph Engine["Pure-Rust Unified Repository Engine (Zero libgit2 / Zero gix)"]
        Store["VcsStore (Ambient-Free MVU + Pre-Lock Facts + Priority Barrier Queue + Warm-3 Tab Budget)"]
        Graph["drongo-graph (SoA 16-Bit Fanout CSR DAG + OpLog + DAW Layer Algebra + unbraid SCC Splitter)"]
        CAS["drongo-cas (256-Bit BLAKE3 + SymbolId Merkle-AST + Zero-Marker Superposition Trees + ShadowCapsules)"]
        Git["drongo-git (OdbReader MIDX/IdxV2/Loose + Era-Rotated Pack mmap + Murmur3 Bloom + DIRC + GitCliSandbox)"]
        Mesh["drongo-mesh (QUIC + 1-RTT IBLT Gossip + Pre-Commit SymbolTouchSet Collision Radar)"]
    end
    UI --> Store --> Graph
    Graph --> CAS & Git & Mesh
    Git <-->|"Bijective mmap Blake3Id <-> GitOid"| CAS
```

`SpaceVcs` eliminates both `libgit2` (C FFI locks/CVEs) and `gix` (100+ sub-crates) across four pure-Rust crates (`drongo-cas`, `drongo-git`, `drongo-graph`, `drongo-mesh`) driven by an **ambient-free deterministic MVU reducer** (pre-lock fact preparation + pure `(State, Msg, PreparedFacts) -> (Arc<State>, Vec<Effect>)` transitions + priority barrier queue where interactive user messages bypass background completions up to causal mutation barriers + hierarchical atomic `CancellationToken`s). A 3-tier repository registry shares immutable DAG topologies across linked worktrees (Level 1 Weak), validates config/`includeIf.onbranch:` stamps in `~32 us` (Level 2 Weak), and enforces a **Warm-3 tab budget** (`1` active + `2` MRU warm tabs per window, raising soft `RLIMIT_NOFILE` toward `8,192` and dropping warm budget to `0` for `30 s` on `EMFILE`/`ENFILE`).

| `WorkspaceOpener` Mode | On-Disk Layout | Object & Ref Authority | Drongo Capabilities (`Layers`, `ShadowCapsule`, `Superposition`, `OpLog`, `unbraid`) |
| :--- | :--- | :--- | :--- |
| **1. Pure `.git`** | Standard `.git/` or linked worktree | `.git/objects` + `.git/refs` (SHA-1/256) | **100% active immediately** via `$XDG_CACHE_HOME/interlinked/drongo-sidecar/<common-dir-id>/` (`0` foreign files written inside `.git/`!). |
| **2. Symbiotic `.git/drongo`** | Colocated `.git/` + `.git/drongo/` | Native Git objects + `.git/drongo/cas` | Bijective `mmap` `Blake3Id <-> GitOid` bridge; unmaterialized Layer/Capsule trees rooted under hidden `refs/drongo/keep/*` (GC-safe). |
| **3. Bare `.git` / `.drongo`** | `core.bare = true` or bare `.drongo` | `WorkspaceMode::GraphOnly` | Full DAG, `SymbolId` AST diffs, ref/layer surgery, `unbraid`, remote/mesh sync + journaled atomic **Bare $\leftrightarrow$ Worktree conversion**. |
| **4. Standalone `.drongo`** | Pure `.drongo/` workspace | 256-bit BLAKE3 + FastCDC `drongo-cas` | Native Merkle-AST & Superposition trees, PQ signatures, QUIC/IBLT `drongo-mesh`, and on-demand Git pack v2 synthesis on push. |

### 4.2 Pure-Rust `OdbReader` (`drongo-git`), Rotating `.pack` `mmap`, Murmur3 Bloom & `GitCliSandbox`

1. **`OdbReader` & Era-Rotated `.pack` `mmap` (`< 900 MiB` RSS on 66 GB Repos):** Binary-searches `multi-pack-index` (`MIDX` v1: `PNAM`, `OIDF`, `OIDL`, `OOFF`, `LOFF`) in one $O(\log N)$ lookup with `.idx` v2 (`\xfftOc`) fallback, iterative `OFS_DELTA`/`REF_DELTA` arena reconstruction (8 MiB/worker base LRU), and loose RFC 1951 **header-only short-circuiting** (inflating `<kind> <size>\0` + `tree`/`parent`/`committer` without decompressing multi-KB commit bodies). To prevent `mmap` page-fault RSS blowup across 66 GB Chromium packs without `unsafe` `madvise`, range readers rotate and reopen `.pack` mappings every $B_{\text{rot}} = 64 + \lfloor \text{IdxBytes} / 1\text{ MiB} \rfloor$ 256-row blocks (capping peak RSS `< 900 MiB` vs. `1.91 GiB`, paired with a `32 MiB` process-wide decoded commit-block LRU).
2. **Murmur3 `BIDX`/`BDAT` Changed-Path Bloom `--follow` History:** Evaluates `commit-graph` 32-bit Murmur3 double-hashed Bloom filters (seeds `0x293ae76f` and `0x7e646e2c`, checking both signed and unsigned byte widening for v1 non-ASCII compatibility) across all path prefixes to prune `~95%+` of commits without tree inflation, plus memoized `(TreeOid -> Entry)` lookups and a `100 ms` interactive rename cursor — cutting Linux `kernel/sched/core.c` full history from `20 s -> 2.1 s` (first 200 rows: **`0.2 s`**).
3. **Refs, Read-Only Hardened `DIRC` Index & `GitCliSandbox`:** Lazy k-way merge over loose refs, stamp-checked `packed-refs`, and `reftable` (`REFT`) pre-filters hidden tool namespaces (`refs/drongo/*`, `refs/jj/*`, `refs/claude/*`, `refs/t3/*`, `refs/wip/*`, `refs/prefetch/*`, `refs/notes/*`, `refs/pull/*`) before seeding walks. `.git/index` (`DIRC` v2–v4) skips redundant full-body SHA verification on read, keying staged `HEAD^{tree} <-> Index` caches on `(head_oid, 20_or_32B_trailer, inode, ctime_nanos)` (plus `uncacheable_nonce` when `skipHash`/locked) with an in-memory clean-stat overlay so status never mutates disk. `GitCliSandbox` isolates user hooks, smart-transport push/fetch (paced `>= 2 s`/host via process-wide coordinator), LFS, GPG web-of-trust, and consent-gated `.gitattributes` filters inside Windows Job Objects / Unix Process Groups with a 300 s Trace2/LFS watchdog.

### 4.3 SoA 16-Bit Fanout CSR 2M-Commit Topology, `5-Byte/Col` Checkpoints & `0.84 ms` Quad Scroll

- **Compact SoA CSR Topology (`<= 60 MiB` for 1.92M Commits):** Retains only contiguous OIDs (`N * H` bytes), CSR parent ranks (`parent_offsets: [u32; N + 1]`, `parents: [u32; E]`), and `sorted_rows: [u32; N]` accelerated by a **16-bit big-endian prefix fanout** (`[u32; 65537]`).
  - *3 Cold-Build Fast Paths:* (a) Sequential multi-threaded `commit-graph` scan numbered in discovery order builds 1.92M Chromium commits in **`0.22 s`**; (b) when branch tip generation spread exceeds `4,096` commits and `1/8` of max generation, bypasses lazy in-degree pre-counting for a **`0.30 s`** direct header build; (c) without `commit-graph`, samples `2,048` leading `.pack` entries to parallel-inflate contiguous leading commit headers in **`1.48 s`** (vs. `7.3–9.3 s`).
  - *Incremental Tip Shift (`19–76 ms`):* Prepending `<= 20,000` monotonic commits shifts historical CSR row/edge ranks by `row_shift`/`edge_shift` in `O(N)` without full rebuild.
  - *DAG-Shape Stash Pruning & Sparse `hidden` Projection:* Detects stashes purely from parent topology (`[base, idx]` with `parents(idx) == [base]`, or 3-parent untracked variant) without inflating bodies (`72 ms -> 17 ms`), storing hidden rows in sorted `hidden: Arc<[u32]>`. Because $d(k) = \text{hidden}[k] - k$ is monotonically non-decreasing, mapping `visible -> raw` takes one $O(\log |\text{hidden}|)$ binary partition point.
- **Stable-Column Frontier, `5-Byte/Col` Checkpoints & `0.84 ms` GPU Painting:** Allocated lanes never shift diagonally (terminated lanes become reusable `HOLE`s via `BTreeSet::range(prefer..)`), and `plain_step` (`~85–95%` of commits) updates `lane.target` in place (`50–88 ms` for 1.92M rows). Every `1,024` rows, dense checkpoints store **`5 bytes/column`** (`u32` target + `u8` 7-bit palette | MSB local-unpublished dashed flag = `51.3 MiB` even on `2M rows x 5,261 lanes`, `1.13 ms p95` random seek). Straight lanes emit hardware **GPU SDF quads** (`0` tessellated paths), merge turns emit SDF cubic Béziers with `6 px` under-pass cutouts, and excess columns coalesce onto a right-edge overflow rail — sustaining **`0.84 ms p50` scroll frames** identically at `64` or `5,261` lanes.

### 4.4 Pure-Rust SSH/PQ Signatures & Unified `MultiBuffer` Drongo Fusion

- **Two-Stage Signature Pipeline:** Stage 1 (`4,096`-entry LRU) classifies raw headers into `Unsigned`, `SshEd25519`, `DrongoHybridPq`, `OpenPgp`, or `X509` in nanoseconds. Stage 2 verifies visible/selected `SSHSIG` armored signature blocks against `allowedSignersFile` and Drongo dual **`Ed25519 + ML-DSA-65` (FIPS 204)** signatures **in-process in pure Rust (`< 200 us`, zero subprocesses)**, while batching legacy GPG/X.509 (`<= 16` commits, `10 s` timeout, strict `0x1f`/`0x1e` delimiter field-count anti-forgery check, verifier paths resolved *only* from global/system config to prevent `.git/config` RCE).
- **Fusing Classic Git & Post-Jujutsu Drongo Inside Common Base `MultiBuffer`:**
  1. **Classic Staging + DAW Layer Mixer:** Models working edits as $K$ named parallel tracks $T_{\text{effective}} = T_0 \oplus \bigoplus_{i : \text{active}(S_i)} \Delta(S_i)$ with **Mute (`M`)** and **Solo (`S`)** (Track 0 = `.git/index`, Track 1 = Working Tree in pure Git). `[+ Stage]` or `[-> Track k]` synthesizes exact CRLF/rename/EOF-newline-preserving forward & reverse patches.
  2. **`SymbolId` AST Move Portals & `unbraid` PR Splitter:** Replaces `difftastic`'s 2M-vertex whole-file graph with $O(S)$ `SymbolId` `(Kind, SignatureHash)` matching + intra-body Histogram/tree-edit (`<= 2 ms`), rendering cross-file moves as clickable **Move Portals**. `unbraid` builds the induced `SymbolId` call/type dependency graph $G_\Delta$, condenses $\text{SCC}(G_\Delta)$, and partitions tangled changes into stacked, independently compilable PR branches.
  3. **Zero-Marker Compilable `TreeEntry::Superposition` Forks & `rewind --green` `ShadowCapsule`s:** Conflicts live algebraically in `drongo-cas` (`Superposition { bases, variants }`) while materializing valid, marker-free source files on disk (with KDiff3 `<= 2,000`-line / `>= 25%`-shared quadratic guard, contributor `B <-> C` alignment, and Pass-1/Pass-2 autosolve) so **live compiler/LSP diagnostics appear inline on every variant fork card** (`Alt+[` / `Alt+]`). Every green build/test writes a `128-byte` `ShadowCapsule` (`< 2 MiB` per 1,000 capsules); scrubbing footer ticks re-anchors `MultiBuffer` or restores green state in one keystroke, while `drongo-mesh` broadcasts QUIC/IBLT `SymbolTouchSet` beacons for pre-commit semantic collision warnings across Continuous `∞` Diff Streams (`VariableHeightList` + `FlowUniformList` + `20 px` $\sqrt{N}$ minimap).

$$\text{SymbolRecord} = (\text{SymbolId},\; \text{Kind},\; \text{QualifiedPathHash},\; \text{SignatureHash},\; \text{BodyAstHash},\; \text{ByteSpan},\; \text{CalleeRefs})$$

$$\text{TreeEntry} \in \Bigl\{\, \text{Clean}(\text{Mode}, \text{Blake3Id}),\;\; \text{Superposition}\bigl\{\, \text{bases}: \text{Vec}\langle\text{Blake3Id}\rangle,\; \text{variants}: \text{Vec}\langle(\text{BranchOrigin}, \text{Blake3Id})\rangle \,\bigr\} \Bigr\}$$

| `SpaceVcs` Subsystem | Strict Quantitative Budget | Clean-Room Mechanism |
| :--- | :--- | :--- |
| **2M-Commit Cold DAG Build** | `<= 250 ms` (`0.22 s` measured), `<= 60 MiB` RAM | Discovery-order `commit-graph` scan + SoA `u32` CSR + 16-bit `[u32; 65537]` prefix fanout |
| **Cold Pack Scan (No Graph)** | `<= 1.5 s` (`1.48 s` vs `7.3–9.3 s` serial) | `2,048`-entry leading `.pack` commit-run sampling + parallel header-only RFC 1951 inflate |
| **Incremental Tip Refresh** | `<= 50 ms` (`19–76 ms` for `<= 20k` commits) | Monotonic tip check + `O(N)` `row_shift`/`edge_shift` CSR rank prepend |
| **Lane Layout & GPU Scroll** | `0.84 ms p50` frame @ `5,261` lanes; `1.13 ms p95` seek | Stable-column `HOLE` reuse, `plain_step`, `5 B/col` 1,024-row checkpoints (`51.3 MiB`), GPU quads |
| **66 GB Packfile Scrub RSS** | `< 900 MiB` peak RSS (`891 MiB` vs `1.91 GiB`) | Era-rotated `.pack` `mmap` handles ($64 + \lfloor \text{IdxMiB} \rfloor$ blocks) + `32 MiB` commit-block LRU |
| **`--follow` Path/Symbol History** | `<= 100 ms` first page (`0.2 s` Linux `core.c`) | In-process Murmur3 `BIDX`/`BDAT` Bloom pruning (`~95%+`) + `100 ms` rename cursor cutoff |
| **`SymbolId` Structural AST Diff** | `<= 2 ms` typical (`<= 250 ms` hard 1 MB cap) | $O(S)$ `SymbolId` signature match + intra-body Histogram/tree-edit + Move Portals |
| **Commit/Capsule Signatures** | `< 0.2 ms` pure-Rust SSH & PQ; `16`-batch GPG | `4,096`-LRU format filter + pure-Rust `SSHSIG` & `Ed25519 + ML-DSA-65` + global-only GPG sandbox |

---

## Part 5 — `SpaceAgent` Synthesis (from `opencode-rust` MIT Audit + Interlinked Cybernetic Harness)

### 5.1 Collapsing 14/20 Standalone Crates & Monotonic `(TurnSeq, PartSeq)` `SpacePart` Lattice

Auditing `vakandi/opencode-rust` (20 crates, ~115–442 MiB RSS @ 100 sessions) shows that **14 of its 20 crates duplicate infrastructure already owned by Interlinked's Common Base and Drongo**:

| `opencode-rust` Layer (20 Crates) | Audited Crates | Disposition in Interlinked `SpaceAgent` |
| :--- | :--- | :--- |
| **Duplicate Workspace Infra (4)** | `opencode-grep`, `opencode-lsp`, `opencode-watcher`, `opencode-storage` | **100% Eliminated:** Bound directly to Common Base trigram search, version-gated LSP multiplexer, single VFS watcher, and append-only Drongo/WAL event log. |
| **Standalone UI / Loopback (3)** | `opencode-tui`, `opencode-server`, `opencode-cli` | **100% Replaced:** In-process GPU `ProjectionBuffer` inside any `ScrArea` (`0` localhost HTTP/SSE) + outbound E2EE `interlinked bridge` for remote `@` access. |
| **Split Base & Sidecar Host (6)** | `opencode-core`, `opencode-types`, `opencode-config`, `opencode-paths`, `opencode-util`, `opencode-plugin` | **Collapsed (6 -> 0):** Unified into `mia-gui::rna` & canonical `SpacePart` (`0` Node/Bun sidecars; in-process Rust traits + capability-sandboxed Wasm). |
| **String Tools & Wildcards (3)** | `opencode-tool`, `opencode-permission`, `opencode-mcp` | **Replaced / Hardened:** Text `read`/`edit`/`apply_patch` -> `DrongoAgentTool` (`SymbolId` CST ops); wildcard paths -> `L0..L4` `interlinked-policy` + `interlinked-sandbox` (`strict-no-net`) + NDJSON/HTTP MCP. |
| **Session & Agent Loop (3)** | `opencode-session`, `opencode-agent`, `opencode-command` | **Elevated into `mia-gui::space_agent`:** Upgraded to Two-Pass Architect (`<= 150`-tok `WorkSpec`) + Zero-History Scoped Workers + `< 1 us` `drongo rewind --green`. |
| **Streaming Providers (1)** | `opencode-provider` | **Elevated into `interlinked-broker`:** Shared byte-ring SSE framer, `[stable_header, dynamic_tail]` cache pinning, and proactive 5h rolling quota-header failover. |

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TurnSeq(pub u64); // Monotonic Lamport integers — eliminates UUID string chronology bugs!
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartSeq(pub u32);

/// Commutative idempotent tool lattice: ToolRank(Pending) < ToolRank(Running) < ToolRank(Completed | Failed).
pub enum ToolLifecycle {
    Pending   { raw_json: String },
    Running   { input: JsonVal, started_ms: i64 },
    Completed { input: JsonVal, output_seg: BufferSegmentId, drongo_delta: Option<(GreenSnapshotId, GreenSnapshotId)>,
                started_ms: i64, ended_ms: i64, compacted_ms: Option<i64> },
    Failed    { input: JsonVal, error: String, denied_by_policy: bool, started_ms: i64, ended_ms: i64 },
}

pub enum SpacePart {
    Prose            { seg: BufferSegmentId, synthetic: bool },
    Reasoning        { seg: BufferSegmentId, collapsed: bool, duration_ms: Option<u64> },
    SymbolAttachment { snapshot: GreenSnapshotId, symbol: SymbolId }, // Live zero-copy Drongo CST MultiBuffer slice!
    Assumption(AssumptionPill),
    WorkSpecBatch    { specs: Vec<WorkSpec>, dag_edges: Vec<(WorkSpecId, WorkSpecId)> },
    SwimlaneCard     { spec_id: WorkSpecId, lock: CurryHowardLock, overlay: GreenSnapshotId, policy: PolicyLevel },
    ToolCall         { call_id: String, tool_name: String, lifecycle: ToolLifecycle },
    SignedPatch      { base_green: GreenSnapshotId, new_green: GreenSnapshotId, symbols: Vec<SymbolId>, sig: PqPatchAttestation },
    StepMetrics      { green_id: GreenSnapshotId, model: String, tokens: StepTokenAccounting, cost_usd: f64, quota_5h_pct: Option<f32> },
    CompactionBoundary { summary_seg: BufferSegmentId, pre_compact_green: GreenSnapshotId },
}
```

- **Retained Protocol Gems:** Folding tool events by $\max(\text{ToolRank})$ makes UI updates commutative under out-of-order delivery; upward `AGENTS.md` walk deduplicates contextual instructions; `supports_media_in_tool_results` routes multimodal attachments per provider; `StepTokenAccounting` handles `>200K` tiers and deducts `cache_read + cache_write` on Anthropic/Bedrock; and **2-Tier Compaction** first runs backward tool-output pruning (protecting the last 2 user turns + `40,000` recent tool tokens, replacing older `>20,000`-token outputs with `"[Old tool result content cleared]"` to **preserve valid `tool_use`/`tool_result` skeletons** without 400 orphan errors) before falling back to a `0.0`-temp structured summary checkpoint (`CompactionBoundary`).

### 5.2 Shared Byte-Ring SSE Framer, Prompt-Cache Pinning & 13 Bug-Immunity Invariants

`interlinked-broker` shares one stateful **byte-ring SSE frame decoder** across all drivers (indexing streamed OpenAI tool-call argument chunks by `u32` slot, normalizing `reasoning_content`/`reasoning_text`/`reasoning` into explicit `ReasoningStart..End` brackets, and keying OpenAI Responses API reasoning by `output_index` rather than `item_id` so Copilot's per-chunk rotating encrypted IDs never drop traces). System prompts fold back into **`[stable_header, dynamic_tail]`** with `ephemeral` cache breakpoints pinned on the first 2 system blocks and final 2 conversation blocks, `different_model` history sanitization strips foreign cryptographic thinking signatures and normalizes tool IDs on model switch, and 13 compiled `ContextOverflow` patterns short-circuit retries straight into `Compact`.

Every empirical post-mortem and **7 newly uncovered latent source defects** in `opencode-rust` harden `SpaceAgent`:

| # | Audited `opencode-rust` Defect (Post-Mortem + Latent Source Bugs) | `SpaceAgent` Structural Immunity Invariant |
| :--- | :--- | :--- |
| **1** | **2,000 whole-session clones/sec** (`20 Hz` streaming snapshot channel) | Append directly to tail `TextCord`; broadcast typed `(TurnSeq, PartSeq, PartDelta)` offsets (`0` transcript clones). |
| **2** | **SQLite delete-reinsert `UNIQUE` storm** (`84%` timeouts / `20 s` global lock) | Append-only WAL event log of `(TurnSeq, PartSeq)` upserts & Drongo CAS pointers; never delete-and-reinsert history. |
| **3** | **4-way message schema drift & silent `?` batch drops** | Single canonical `SpacePart` AST in-process; boundary decoders fail-closed per item with explicit telemetry. |
| **4** | **Random UUID string `<` chronology coin-flip** (*still latent in `revert.rs:167`!*) | Ordering and revert truncation operate strictly on monotonic `(TurnSeq, PartSeq)` integers and `SumTree` positions. |
| **5** | **CLI / `prompt_async` dropped turns & prose+tool early loop exit** | All surfaces (GPU `ScrArea`, headless CLI, `interlinked bridge`) drive one `TurnActor`; any tool call forces follow-up drain. |
| **6** | **300 s Bun JSON-RPC plugin stall & `227 MiB` reparented orphans** | Zero Node/Bun sidecars; native Rust traits (+ Wasm sandbox) with `(ModelFamily, CapabilitySet)`-cached schemas. |
| **7** | **MCP stdio `Content-Length` bug & `#[serde(untagged)]` config drop** | Distinct types for MCP NDJSON vs. LSP `Content-Length` framers; strictly tagged configuration enums. |
| **8** | **TUI `15 Hz` HTTP refetch storm & `96-col` ratatui bubble overflow** | Direct in-process GPU `ProjectionBuffer` + `DisplayPipeline` inside any `ScrArea` (`0` HTTP loopback). |
| **9** | **LATENT SECURITY BUG (`external_directory.rs:77`):** `starts_with("../")` returns `true` (`../../../etc/passwd` bypass!) | Never check paths by string prefix; enforce kernel VFS capability descriptors (`openat2` `RESOLVE_BENEATH` / Landlock / Seatbelt / AppContainer). |
| **10** | **LATENT CORRUPTION BUG (`apply_patch.rs:707`):** Dead-code context ignored; blind line deletion at `old_start + offset` | Eliminate text line-offset patching; mutate via CAS-verified Drongo `(GreenSnapshotId, SymbolId, CstPatchOp)`. |
| **11** | **LATENT STREAMING BUG (`anthropic.rs:234`, `google.rs:260`):** Unbuffered TCP chunk split & block-0 premature `Done` | Single shared byte-ring SSE line accumulator emitting `VecDeque<StreamEvent>` across every provider driver. |
| **12** | **LATENT HANG BUG (`question.rs:146`):** Blocking `stdin.read_line()` on Tokio worker thread | Non-blocking `[ASSUMPTION]` pills in `MultiBuffer` with speculative Green-Tree execution & selective rewind. |
| **13** | **LATENT INFRA BUGS:** `.lines()` LSP reader, `200 ms` diagnostic sleep, 1-slot watcher overwrite, `git add -A` per step | Delete all 4 duplicate crates; bind to Common Base VFS/LSP version barriers & `< 1 us` `drongo rewind --green`. |

### 5.3 In-Process `SymbolId` CST Ops, Two-Pass Architect (`<= 150`-Tok `WorkSpec`) & `[ASSUMPTION]` Pills

1. **In-Process `DrongoAgentTool` + `< 1 us` `drongo rewind --green`:** Replaces full-file `ReadTool` and 9-stage fuzzy Levenshtein `CompositeReplacer` with `QuerySymbol` (cutting prompt tokens **`60–85%`** via exact CST/interface skeletons), `PatchSymbol { base_snapshot: GreenSnapshotId, target: SymbolId, op: CstPatchOp, new_source }` (splicing CoW `OverlayGreenTree`s in `O(depth)` `< 1 ms` with immediate overlay diagnostics and conflict-free intra-file parallel worker merges), and `SemanticGraph`. Every step captures a 32-byte BLAKE3 `GreenSnapshotId` in **`< 1 us`** for instant atomic `drongo.rewind_green(id)`.
2. **Two-Pass Architect $\to$ Zero-History Scoped Worker Swimlanes:**
   - *Pass 1 (`Diverge`, Policy `L0`):* Read-only Drongo graph probe mapping blast radius and emitting non-blocking **`AssumptionPill`** chips (`{ id, checkpoint_green, question_short, chosen_default, alternatives, dependent_specs }`). Execution proceeds immediately on `chosen_default`; clicking an alternative pill in `MultiBuffer` (or mobile `interlinked bridge`) selectively rewinds *only* `dependent_specs` back to `checkpoint_green` and re-dispatches those workers.
   - *Pass 2 (`Converge`):* Synthesizes a DAG of typed **`WorkSpec`** structs `{ spec_id, base_green, write_set: Vec<SymbolId>, read_set: Vec<SymbolId>, verify_tests: Vec<SymbolId>, policy_tier, contract, assumption_deps }` **hard-gated at `T_hat(spec) <= 150` BPE tokens**. Each `WorkSpec` spawns an isolated **Zero-History Scoped Worker** receiving *only* `[System Kernel + Hydrated Drongo CSTs + WorkSpec]` (`WORKER_MAX_STEPS = 16`, dual handshake + per-chunk `timeout_at` deadlines, and structural `(Tool, SymbolId, InputHash)` + `S_t == S_{t-2}` state-cycle doom-loop detection), returning only `(OverlayGreenSnapshotId, PqPatchAttestation, VerificationReceipt)`:

```rust
/// Enforced T_hat(spec) <= 150 BPE tokens by tokenizer gate prior to worker dispatch.
pub struct WorkSpec {
    pub spec_id: WorkSpecId,
    pub base_green: GreenSnapshotId,
    pub write_set: Vec<SymbolId>,          // ONLY symbols mutable by worker (enforced by Drongo + PQ AgentGrant)
    pub read_set: Vec<SymbolId>,           // Hydrated deterministically as Drongo CST interface skeletons
    pub verify_tests: Vec<SymbolId>,       // Propositions frozen read-only once Curry-Howard RedWitness is inhabited!
    pub policy_tier: PolicyLevel,          // e.g. PolicyLevel::L1 (strict-no-net hermetic test runner)
    pub contract: String,                  // Concise imperative post-condition predicate
    pub assumption_deps: Vec<AssumptionId>,// Selective `drongo rewind --green` dependency edges
}

/// Non-blocking clarification pill rendered inline in MultiBuffer & over `interlinked bridge`.
pub struct AssumptionPill {
    pub id: AssumptionId,
    pub checkpoint_green: GreenSnapshotId,
    pub question_short: String,            // e.g. "Token expiry TTL"
    pub chosen_default: String,            // e.g. "15m sliding window" (speculatively executed immediately)
    pub alternatives: Vec<String>,         // e.g. ["5m strict", "1h fixed", "Custom..."]
    pub state: AssumptionState,            // Speculative | ConfirmedByUser | Overridden(String)
    pub dependent_specs: Vec<WorkSpecId>,  // Only these swimlanes rewind & re-run if user clicks an alternative!
}

/// Canonical Drongo CST tools replacing text-based `read` / 9-stage fuzzy `edit` / blind-offset `apply_patch`.
pub enum DrongoAgentTool {
    QuerySymbol   { symbols: Vec<SymbolSelector>, projection: SymbolProjection }, // Cuts prompt tokens 60-85%
    PatchSymbol   { base_snapshot: GreenSnapshotId, target: SymbolId, op: CstPatchOp, new_source: String },
    SemanticGraph { target: SymbolId, direction: GraphDirection },                // Callers/Callees/Diagnostics
}
```

```mermaid
flowchart TB
    subgraph ScrArea["SpaceAgent ScrArea (Common Base ProjectionBuffer)"]
        MB["Virtualized MultiBuffer Transcript & Swimlanes (Folds, Tool Cards, [ASSUMPTION] Pills, Live Drongo AST Diffs)"]
        Comp["MultiBuffer Prompt Composer (@SymbolId, @file, @worker, /spec, Policy Ceiling L0..L4)"]
    end
    subgraph Harness["Cybernetic Two-Pass Swarm Engine (mia-gui::space_agent)"]
        Arch["Two-Pass Architect: Pass 1 Diverge (L0 Probe) -> Pass 2 Converge (<= 150-Tok WorkSpec + PQ AgentGrant)"]
        Pill["Non-Blocking [ASSUMPTION] Pill Broker (Speculative Execution + Selective dependent_specs Rewind)"]
        W1["Zero-History Scoped Worker #1 (OverlayGreenTree #1 + Curry-Howard Red/Green/RefactorPure Lock)"]
        W2["Zero-History Scoped Worker #2 (OverlayGreenTree #2 + Curry-Howard Red/Green/RefactorPure Lock)"]
    end
    subgraph Fabric["Safety, Quota & Remote Fabric"]
        Pol["interlinked-policy (L0..L4) + interlinked-sandbox (strict-no-net, RESOLVE_BENEATH VFS)"]
        Brk["interlinked-broker (Shared Byte-Ring SSE, [stable_header, dynamic_tail] Cache, 5h Quota-Header Failover)"]
        Brg["interlinked bridge (E2EE ML-KEM-768 + X25519 Sequence-Cursored Mobile/Web @ Control)"]
    end
    Comp --> Arch
    Arch -->|"<= 150-tok WorkSpec"| W1 & W2
    Arch -.-> Pill
    Pill -->|"Override -> drongo rewind --green"| W1
    W1 & W2 --> Pol --> MB
    Arch & W1 & W2 <--> Brk
    Brg <--> Arch & Pill & Pol
```

### 5.4 `L0..L4` Sandbox, Curry-Howard Proof Locks, PQ `AgentGrant`, `broker` & `bridge`

```mermaid
stateDiagram-v2
    [*] --> AwaitingRed : "Dispatch WorkSpec (base_green + PQ AgentGrant)"
    AwaitingRed --> AwaitingRed : "PatchSymbol ONLY on WorkSpec.verify_tests"
    AwaitingRed --> AwaitingGreen : "Hermetic L1 Runner yields RedWitness (expected assertion failure)"
    AwaitingGreen --> AwaitingGreen : "PatchSymbol ONLY on WorkSpec.write_set (verify_tests FROZEN read-only!)"
    AwaitingGreen --> RefactorPure : "Hermetic L1 Runner + Drongo Diagnostics yield GreenWitness (0 errors)"
    RefactorPure --> RefactorPure : "PatchSymbol on write_set preserving GreenWitness & public SignatureHash"
    RefactorPure --> [*] : "Verify write_set subset-of AgentGrant -> Emit PqPatchAttestation & Merge"
```

- **`L0..L4` `interlinked-policy` + `interlinked-sandbox` (`strict-no-net`):** `L0` = in-process read-only `GreenSnapshotId`; `L1` = `WorkSpec.write_set` overlay + hermetic test runner under kernel **`strict-no-net`** (network namespace / Windows `ZeroNetAppContainer` / Seatbelt + `RESOLVE_BENEATH` VFS handles); `L2` = worktree file creation/build scripts (`strict-no-net` + JobObject/cgroup caps); `L3` = local Git / arity-scoped local MCP / approved external fd; `L4` = allowlisted network egress / push requiring human WebAuthn/PQ signature.
- **Curry-Howard Proof-Carrying Locks & Hybrid PQ `AgentGrant`:** Freezing `WorkSpec.verify_tests` read-only upon entering `AwaitingGreen` makes test-deletion reward hacking impossible. Every dispatch or `L2..L4` approval mints a short-lived hybrid **`Ed25519 + ML-DSA-65` `AgentGrant`** over `(agent_id || H(WorkSpec) || write_set || policy_level || base_green || expires_at)`; `Drongo::commit_overlay` rejects any mutation outside `grant.write_set`.
- **`interlinked-broker` (5h Rolling Quota Failover) & `interlinked bridge` (E2EE Mobile/Web `@`):** `QuotaLedger` tracks `anthropic-ratelimit-unified-5h-*` / `x-ratelimit-*` headers, pinning active Architect turns while `window_5h_remaining > 5%` to keep `90%`-discount prompt caches warm, and proactively failing over Zero-History Workers (zero cache dependency!) across equivalent `(account, provider, model)` pools before `429` stalls. `interlinked bridge` provides an outbound E2EE (`ML-KEM-768 + X25519`) sequence-cursored stream for lag-free mobile/web `@architect`, `@worker-k`, `@SymbolId` fuzzy addressing, `[ASSUMPTION]` pill overrides, and signed `L3`/`L4` `AgentGrant` approvals.
