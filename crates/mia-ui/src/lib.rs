//! Pre-reserved 8,192-node SoA UI engine, FNV immediate builder, 6-pass `O(N)` layout,
//! 8-lane `BoundsTree`, Slug `PathTile`, pure-Rust TTF & `5x7` `FontAtlas`, `f64` `VirtualTrack`,
//! and bit-exact Tier-C CPU strip rasterizer.

#![forbid(unsafe_code)]

pub mod bounds_slug;
pub mod builder;
pub mod engine;
pub mod font_atlas;
pub mod layout;
pub mod layout_waterfill;
pub mod raster_tier_c;
pub mod soa;
pub mod soa_types;
pub mod tier_c_damage;
pub mod virtual_track;

pub use bounds_slug::{
    BoundsTree, QuadCurve, SLUG_TILE_SIZE, SlugPathTile, SlugScene, eval_quadratic_winding,
    monotonize_quad_curve, pack_kind_tex_flags, split_pso_batches, unpack_kind_tex_flags,
};
pub use builder::{
    TextInputResponse, UiBuilder, UiEngine, UiFrameBuilder, UiFrameOutput, WidgetResponse,
};
pub use font_atlas::{
    ATLAS_DIM, AtlasGlyph, FontAtlas, GlyphRunSpec, TtfFont, bitmap_font_row_bits,
    glyph_advance_5x7, is_glyph_primitive, line_height_5x7, measure_text_5x7,
};
pub use layout::{LayoutScratch, LayoutStats, snap_rect_edges, snap_stroke_px, solve_layout};
pub use raster_tier_c::{
    analytic_shadow_alpha, erf_f32, golden_frame_fnv1a, rasterize_frame_rgba8, sdf_rounded_box,
};
pub use soa::{
    A11yRole, A11ySlab, Align, Axis, BoxSpec, DirtyMask, FNV1A_OFFSET_64, FNV1A_PRIME_64,
    FocusGraphSlab, FocusNode, INVALID_SLOT, MAX_LOGICAL_EXTENT, NodeId, NodePayload,
    PRE_RESERVED_NODES, ReconcileTable, RetainedTextRun, SignalId, SignalSlab, Sizing, Style,
    TextSlab, TreeLinks, UiSoaSlabs, VisualStyle, WrappedLineSpan, interaction_bits,
    next_generation_12bit, pack_rgba8, premultiply_rgba8, unpack_rgba8,
};
pub use tier_c_damage::PersistentCpuSurface;
pub use virtual_track::{
    CursorHint, GizmoEntry, GizmoKind, GizmoMap, VirtualTrack, VirtualVisibleRange,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "mia-ui"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_contract_exports_and_crate_id_are_accessible() {
        assert_eq!(crate_id(), "mia-ui");
        let mut engine = UiEngine::new();
        assert!(engine.is_idle());
        let track = VirtualTrack::uniform(1_000_000, 20.0);
        assert_eq!(track.total_extent(), 20_000_000.0);

        let out = engine.build_frame([128, 64], 1.25, |ui| {
            ui.row(Style::fill().bg(0x1E1E_2EFF), |ui| {
                ui.label("mia-ui");
                ui.spacer();
                let _ = ui.button("OK");
            });
        });
        assert!(!out.skipped_idle);
        let rgba = engine.rasterize_tier_c_rgba8(128, 64, &out);
        assert_ne!(UiEngine::golden_frame_fnv1a(&rgba), FNV1A_OFFSET_64);
    }
}
