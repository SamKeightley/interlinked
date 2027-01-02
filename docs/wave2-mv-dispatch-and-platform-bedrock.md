# Wave-2 Platform Blueprint — `MV-Dispatch`, GPU-Optional Graphics, URSDP Live Sharing & Missing Pillars

> **Status:** Architectural Companion (`2027-01-02`) · **Master Specs:** [`docs/architecture-unification-blueprint.md`](./architecture-unification-blueprint.md) · [`docs/SPECIFICATION.md`](./SPECIFICATION.md) · [`docs/architecture.md`](./architecture.md)

## 1. Dual-Ring AGPL-3.0 License Architecture & Ring-1 Relicense Firewall

Both Ring 1 and Ring 2 ship under **`AGPL-3.0`**, while preserving the author's unilateral legal right to relicense **Ring 1 (Inside Ring)** in the future:

- **Ring-1 Strict Provenance Rule:** Ring 1 (`ring1/Cargo.toml` + `ring1/deny.toml`) accepts **only** author-owned code and strictly permissive (`MIT`, `Apache-2.0`, `BSD-2/3-Clause`, `ISC`, `Unicode-3.0`) crates. Zero third-party `AGPL-3.0`, `GPL-*`, `LGPL-*`, `MPL-2.0`, `EPL-2.0`, or `FSL-1.1` code may enter Ring 1. External PRs to Ring 1 require a relicensing CLA.
- **Ring-2 Copyleft Quarantine:** Third-party `AGPL-3.0` (`GitComet`, `AppFlowy`, `theorem-os-harness`), `GPL-3.0-or-later` §13 (`Zed` crates), `MPL-2.0` (`stylo`, `helix`/`nucleo`, `Symphonia`), and `LGPL-2.1` (`wry`/`gtk3`) code live strictly inside Ring 2 (`ring2/Cargo.toml`, `ring2/third_party/*/PROVENANCE.toml`).

## 2. `MV-Dispatch` — Non-OOP Rust Evolution of MVC

Synthesizes `rails/rails` (`MIT`), `django/django` (`BSD-3-Clause`), `laravel/laravel` (`MIT`), `phoenix_live_view` (`MIT`), and `Dioxus`/`Leptos` (`MIT OR Apache-2.0`) into three non-OOP Rust pillars:

1. **Model (`crates/interlinked-model`, Ring 1):** Immutable `DataCoreSnapshot`, transactional `DataCoreTx`/`DataCoreHistory`, phantom-typed `EntityId<T>`, `RnaStructDesc` reflection schema, `NotifierMask(u64)`, and Django-inspired declarative `SchemaMigrationDag` over `drongo-cas` / `turso` / `loro`.
2. **Algebraic Dispatch Engine (`crates/interlinked-dispatch`, Ring 1 — non-OOP replacement for Controller):**
   - Universal `Intent` enum + `IngressCodec` translating Desktop GPUI, CPU-GUI, Web/WASM, TUI, CLI, MCP, P2P, and OS Compositor inputs identically.
   - Curry-Howard Typestate Middleware Onion + centralized `PolicyGate` minting unforgeable `Authorized<Principal, Cap>` tokens (making auth bypass a compile error).
   - Pure Sans-I/O `reduce(&DataCoreSnapshot, VerifiedIntent) -> (DataCoreTx, Vec<EffectEnvelope>, NotifierMask)` (deterministic, `wasm32-wasip1`, native `F9` undo/redo).
   - Explicit `EffectRuntime` executing `AfterCommit` outbox work, `Continuable` resumable jobs, PQ `drongo-mesh` sync, broker SSE, and PTY I/O.
3. **View (`crates/interlinked-view-ir` + Ring-2 Projectors):** $O(1)$ `NotifierMask` subscription, `RnaAutoView` (schema-driven auto-projection to GPUI forms, CPU widgets, Web admin, TUI tables, CLI flags, and MCP JSON Schemas), and Phoenix/Turbo-inspired `LiveDeltaFrame` sparse wire diffing.

## 3. Tauri / Wry / Tao / GPUI Disassembly & GPU-Optional Graphics Stack

Disassembles `zed-industries/gpui` (v0.3.0, standalone `Apache-2.0`), `tauri-apps/{tauri,wry,tao}`, `linebender/vello` (`vello_common`/`vello_cpu`/`vello_gpu`), `winit`+`softbuffer`, and `DioxusLabs/blitz` into one canonical hardware-agnostic **`MiaSceneFrame`** IR (`UberPrimitiveInstance` + `DamageRects[64]` + `HybridCanvasPass` + `NativeViewPlacement` + `A11yNodeDelta`):

- **Tier 1 (Hardware GPU):** Metal 3 / D3D11-DX12 / Vulkan 1.3 (`wgpu` or disassembled `gpui_renderer_*`) with 4-step liveness checks and **1-frame zero-state-loss hot-fallback** on `DXGI_DEVICE_REMOVED` / `VK_DEVICE_LOST` / RDP switch.
- **Tier 2 (Pure-Rust CPU — Zero GPU Required):** Upgraded `mia-ui::raster_tier_c` (`#![forbid(unsafe_code)]`, persistent dirty-rect framebuffer, parallel tile bands) or Ring-2 `vello_cpu`, blitted via Win32 GDI DIB, Wayland `wl_shm`, X11 `MIT-SHM`/`PutImage`, Cocoa `CALayer`, or bare-metal Linux `DRM/KMS` `DumbBuffer`.
- **Tier 3 (Optional Projections):** Headless golden CI, semantic SSH TUI, remote `MiaSceneFrame` streaming, and quarantined Ring-2 `mia-dom-blitz` / `mia-webview-wry` + harvested Tauri Capability ACLs (`tauri-utils/src/acl`).

## 4. URSDP ("Tessera-Wire"): Dual-Place Live App Sharing & OS Display Manager Bedrock

Aligns Interlinked with `Trivium OS` (`RFC-0007`, `RFC-0008`, `RFC-0010`), `Menhir`, and `Vellum` using one 4-plane protocol (`ModelPlane`, `ScenePlane` with `SpatialNode`/`ClipNode`/`PresentCredits`, `PresencePlane` with `SymbolId`/`CausalPin` cursors, and `IntentPlane` stamped with unforgeable `InputOrigin::{HardwareLocal, RemotePeer}`):

- **Tier 1 (`ModelTwin`):** `2.2–4 KB/s` active coding, `0` WAN RTT on local keystrokes, independent HiDPI/theme/a11y.
- **Tier 2 (`RetainedSceneMirror` == Local OS Compositor IPC):** `40–90 KB/s` at 4K120 smooth scroll (**30×–100× less than 4K60 H.264 video**), native vector text, local AccessKit a11y.
- **Tier 3 (`PixelEscapeHatch`):** Scoped strictly to 3D/video/legacy Wayland sub-rects (`Sysmem` zero-copy locally; tile/AV1 fallback on WAN).
- **Security & OS Path:** Enforces `SecureAttentionOverlay`, unspoofable trust-domain frame chrome, single-use `TransferCapability` clipboard/DnD, `< 10 ms` Host `Esc`/HID Kill Switch, Ring-1 `crates/interlinked-surface-proto` + `crates/interlinked-compositor-core`, and Phase-4 Ring-2 `Smithay` (`MIT`) Linux DRM/KMS compositor wrapper.

## 5. `stkeights/mia` Audit & 13 Missing Architectural Pillars

- **`stkeights/mia` Verdict:** Single extraction commit `d9abd557` pulled 13 misplaced `interlinked-*`/`drongo-*` crates (`62,181` LOC = `69.4%` of `mia`). `165/166` files are byte-identical to `interlinked`; `causal_buffer.rs` is stale in `mia`. Zero backporting needed; strip the 13 misplaced crates from `stkeights/mia`.
- **13 Prioritized Gaps Tracked for Implementation:**
  - *Critical Now:* (1) Ring-1/Ring-2 Cargo & CLA license firewall, (2) Deterministic Simulation Testing (`SimWorld`/`turmoil`), `bolero` fuzzing & `ssimulacra2` GPU/CPU visual parity, (3) 3-tier storage (`drongo-cas` + `tursodatabase/turso` + `refinery` CoW migrations + `tantivy`), (4) `passkey-rs`/FIDO2/TUF/Sigstore identity & signed releases, (5) forward-tolerant canonical wire/schema evolution & data portability.
  - *Important Soon:* (6) `interlinked-dap` debugging (MCP-accessible) + `tracing`/`samply`/`puffin`, (7) WASM Component Model / WIT plugins (`wasmtime` + `wasmi`), (8) `parley`/`fontique`/`harfrust` + `icu4x` + `fluent-rs` + `accesskit`, (9) `linebender/color` linear-light alpha & OKLCH WCAG-AAA tokens + spring physics, (10) `str0m` Sans-I/O WebRTC voice huddles + `stkeights/nrp-foundry` zero-dep codecs + `stkeights/eulogonix` offline TTS, (11) `ResourceGovernor` thermal/RAM/battery sympathy.
  - *Strategic Later:* (12) `Smithay` Linux DRM/KMS compositor & `AreaContent` shell abstraction, (13) `iroh` ALPN capability-scoped port sharing & WASI P2 previews.

## 6. Composite Application Topology (7-Pattern Architectural Verdict)

Interlinked deliberately composes four topologies where each dominates and mechanically bans three anti-patterns via Cargo acyclic crate DAGs and `.agents/fitness.json`:

- **Adopted:**
  1. **Sliceable Modular Monolith Workspace (Macro):** Separate `ring1/Cargo.toml` (author-owned + strictly permissive) and `ring2/Cargo.toml` (`AGPL-3.0` workstation + copyleft quarantine), `lto = "fat"`, 19/22 `#![forbid(unsafe_code)]` crates, value-serializable boundaries.
  2. **Selective Hexagonal Ports & Adapters (7 Real I/O Seams Only):** Strictly governed by the Two-Adapter Seam Rule (`>= 2` concrete impls, zero hollow mock traits on pure domain logic): Graphics/RHI (`RhiBackend`/`ActivePresenter`), Storage (`drongo-cas`/`Turso`/`SimStorage`), Sans-I/O P2P (`drongo-mesh`), LLM/Vault (`interlinked-broker`), OS Sandbox/CoW (`interlinked-sandbox`/`drongo-fs`), Platform Ingress/View/Compositor, and Plugin Engine (`wasmtime`/`wasmi`).
  3. **Synchronous-Local Event-Driven / CQRS (`MV-Dispatch`):** Typed `Intent` -> Curry-Howard `PolicyGate` -> pure `reduce()` -> synchronous atomic `Arc<DataCoreSnapshot>` (`0 ms` local read-after-write lag + `F9` undo/redo) + `AfterCommit` `EffectRuntime` + rebuildable epoch-watermarked projections (`cortex.bin` mmap, `tantivy`, `VirtualTrack`, `RetainedSceneDelta`) routed via $O(1)$ `NotifierMask(u64)`.
  4. **Capability-Scoped Microkernel + Ring-C Sidecar:** First-party `SpacePlugin` (zero cross-Space imports) + untrusted third-party **WASM Component Model / WIT** (`wasmtime` fuel+mem preemption / `wasmi`) + OS-sandboxed MCP/ACP/LSP/DAP + optional Ring-C `interlinked-brain` sidecar (`150 ms` circuit breaker -> silent L1 `cortex.bin` fallback).
- **Explicitly Banned:** (a) Horizontal **Layered / 3-Tier** domain/UI code, (b) **Clean / Onion** pass-through ceremony rings (`InputBoundary`/`UseCaseInteractor`/`OutputBoundary`/`Presenter`/`DtoMapper`), (c) **Microservices / SOA** inside the core workstation (avoiding Plane's 13-container & Huly's 30+-service collapse), (d) native `dlopen` plugins, and (e) stringly-typed global event buses.

## 7. Qt 6 Clean-Room Internals Harvest (`qtbase`, `qtdeclarative`, `qtshadertools`, `qtwayland`)

- **License Firewall:** Zero C/C++ code copied or linked (`qtbase`/`qtdeclarative`/`qtshadertools` = `LGPL-3.0-only OR GPL-* OR Commercial`; **`qtwayland/src/compositor/**` = `GPL-3.0-only OR Commercial` with NO LGPL option**). Clean-room Rust architectural extraction only.
- **10 Clean-Room Patterns Mapped to Ring 1 & Ring 2:**
  1. `QRhi` explicit `TransferBatch` + `FrameOpDeviceLost`/`SwapChainOutOfDate` + `Null` CI backend + compile-time typed multi-variant shader bundles (`mia-gpu::rhi`).
  2. `QSGSoftwareRenderer` 2-pass front-to-back inner-floor opaque occlusion (`QTBUG-113745` AA-edge fix) + `prev_bounds` union + `32×32` (`<= 4×` area) tiled damage cap + back-to-front translucent/fractional-edge re-dirtying (`mia-ui::raster_tier_c`).
  3. `QAbstractItemModel` + `QModelRoleDataSpan` + composable zero-copy `FilterProxy`/`SortProxy`/`IdentityDecorator` chains (`interlinked-model` for 2M-commit Drongo DAG, AppFlowy/Turso DBs, and 5M-row logs).
  4. `QUndoCommand::mergeWith()` + `clean_epoch` save-point barrier + `MergedToNoOp` self-deletion + nested `MacroTxGuard` (`interlinked-model` `DataCoreHistory`).
  5. Qt 6 lazy push-dirty / pull-evaluate `QProperty` reactive DAG with cycle detection & `DataCoreTx::commit()` transactional `UpdateGroup` batching (`interlinked-model`).
  6. `QPA` capability-driven `PlatformIntegration` / `PlatformCaps` seam across Win32/Cocoa/Wayland/X11/DRM-KMS/WASM/Headless/`SimPlatform` (`mia-gpu::hal`).
  7. `Qt::QueuedConnection` compile-time `Send` mailboxes + `QSGThreadedRenderLoop` single-barrier sync decoupling 120 Hz render-thread springs from UI thread stalls (`interlinked-dispatch` / `mia-ui`).
  8. `QWaylandSurface` / `QWaylandView` / `QWaylandQuickItem` 1-to-N multi-view foreign surface nodes (`primary_pacer`, `buffer_locked`) + GTK4 `GskOffload` DRM direct-scanout hints (`interlinked-compositor-core` + Ring-2 `MIT` `Smithay`).
  9. `TableView` `DelegateReusePool` (`on_pool`/`on_reuse`) paired with `VirtualTrack` over `UiSoaSlabs` (`mia-ui`).
  10. 4-tier `ShortcutScope` + pull-based `ImeQuerySnapshot` + distinct `LogicalPx`/`PhysicalPx` HiDPI types + lazy on-demand `A11yDemandGate` (`interlinked-dispatch` / `interlinked-view-ir`).
- **Decisive Rust Advantages Over Qt:** Zero `moc` preprocessor, zero `QObject` non-`Send` / raw-pointer UB, zero QML V4 JS GC VM, `< 15 MB` static binary vs. 80–150+ MB Qt runtime, bit-exact analytic GPU ↔ CPU equation parity, and native `2.2–90 KB/s` URSDP live app sharing.
