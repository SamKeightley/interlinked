//! Zero-dependency explicit GPU RHI ([`UploadRing`], [`BindlessTable`], `80-byte`
//! [`UberPrimitiveInstance`], `.miapso` [`MiaPsoCache`]) and `LoadLibraryW` / `dlopen` OS
//! Display/Font/A11y/IME HAL (`mia_gpu::hal`).

#![deny(unsafe_op_in_unsafe_fn)]

pub mod camera_origin;
pub mod hal;
pub mod hal_invariants;
pub mod pso_cache;
pub mod rhi;
pub mod ring_bindless;

pub use camera_origin::{
    CameraOrigin, DVec3, MAX_ORIGIN_DRIFT_FACTOR, ZOOM_QUANTIZE_RATIO, choose_origin_3d,
};
pub use hal::{
    A11yBridgeState, A11yDirtyBatch, A11yNodeDelta, A11yRole, DbusBodyBuilder, DbusEndian,
    DbusMessage, DbusMessageType, DbusWireError, DynLibError, FramePresenter, HeadlessWindowReport,
    HostHalReport, ImeCandidateRect, KeyCode, ModifiersState, MouseButton, ProbedLibrary,
    SharedLib, WindowConfig, WindowControlFlow, WindowEvent, WindowWaker, encode_bmp_bgra32,
    probe_host_graphics_hal, run_desktop_window, run_headless_window,
};
pub use hal_invariants::{
    DEFAULT_FRAME_WATCHDOG_MS, LiveResizePumpState, MenuLoopKeyFlusher, WaylandFrameWatchdog,
    clamp_swapchain_extent,
};
pub use pso_cache::{
    AotShaderBlob, AotShaderRegistry, CachedPsoEntry, MIAPSO_MAGIC, MIAPSO_VERSION, MiaPsoCache,
    PsoCacheError, PsoDeviceKey, PsoPassKind, SPIRV_MAGIC_LE, fnv1a_64,
};
pub use rhi::{
    BackendApi, BufferHandle, BufferTag, CustomCanvasPass, DamageAccumulator, DamageRect, Handle,
    MAX_DAMAGE_RECTS, NullRhiBackend, PipelineHandle, PipelineTag, PrimKind, RhiBackend,
    TextureHandle, TextureTag, UberPrimitiveInstance,
};
pub use ring_bindless::{
    BindlessTable, FRAMES_IN_FLIGHT, MAX_BINDLESS_TEXTURE_SLOTS, UPLOAD_SLAB_BYTES, UploadRing,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "mia-gpu"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_root_contracts_and_end_to_end_frame_flow() {
        assert_eq!(crate_id(), "mia-gpu");
        assert_eq!(std::mem::size_of::<UberPrimitiveInstance>(), 80);

        let hal_report = probe_host_graphics_hal();
        assert!(!hal_report.host_os.is_empty());

        let mut bindless = BindlessTable::new();
        let glyph_atlas = TextureHandle::new(1, 1);
        let tex_slot = bindless.register_texture(glyph_atlas);
        assert_eq!(bindless.lookup(tex_slot), Some(glyph_atlas));

        let mut ring = UploadRing::with_slab_capacity(1024);
        let mut damage = DamageAccumulator::new();
        let mut backend = NullRhiBackend::new();

        ring.begin_frame(backend.current_fence());
        let opaque = UberPrimitiveInstance::rounded_quad(
            [0.0, 0.0, 1280.0, 720.0],
            [0.0, 0.0, 1280.0, 720.0],
            [0.0; 4],
            [0.0; 4],
            0xFF18_1A1F,
            0,
            1,
        );
        let glyph = UberPrimitiveInstance::glyph(
            PrimKind::GlyphSubpixel,
            [24.0, 16.0, 8.0, 16.0],
            [0.0, 0.0, 1280.0, 720.0],
            [0.0, 0.0, 0.1, 0.1],
            tex_slot,
            0xFFFF_FFFF,
            2,
        );
        let staged_opaque = ring.alloc_aligned(&opaque.to_le_bytes(), 16);
        let staged_glyph = ring.alloc_aligned(&glyph.to_le_bytes(), 16);
        assert_eq!(staged_opaque, Some((0, 0)));
        assert_eq!(staged_glyph, Some((0, 80)));

        damage.push(DamageRect::new(24, 16, 8, 16));
        let ring_fence = ring.end_frame();
        let rhi_fence = backend.submit_instances(&[opaque], &[glyph], damage.rects());
        assert_eq!(ring_fence, 1);
        assert_eq!(rhi_fence, 1);
    }
}
