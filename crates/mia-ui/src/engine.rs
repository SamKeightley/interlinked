//! `UiEngine` retained frame orchestrator, `0.0%` idle skip, 64-rect LVGL/Slint damage coalescer,
//! PSO-1/PSO-2 `UberPrimitiveInstance` display batch emitter, and Tier-C CPU rasterizer entrypoints.

use mia_gpu::{DamageRect, PrimKind, UberPrimitiveInstance};

use crate::bounds_slug::{
    BoundsTree, QuadCurve, SlugScene, pack_kind_tex_flags, split_pso_batches,
};
use crate::builder::{
    InputSnapshot, UiBuilder, detach_children_list, fnv_mix_u64, reconcile_child_order_and_evict,
};
use crate::font_atlas::{FontAtlas, GlyphRunSpec, TtfFont, glyph_advance_5x7, line_height_5x7};
use crate::layout::{LayoutScratch, snap_stroke_px, solve_layout};
use crate::raster_tier_c::{golden_frame_fnv1a, rasterize_frame_rgba8};
use crate::soa::{
    BoxSpec, DirtyMask, FNV1A_OFFSET_64, INVALID_SLOT, NodeId, NodePayload, SignalId, UiSoaSlabs,
    VisualStyle, premultiply_rgba8,
};
use crate::tier_c_damage::PersistentCpuSurface;

const MAX_DAMAGE_RECTS: usize = 64;

/// Output of one [`UiEngine::build_frame`] invocation.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct UiFrameOutput {
    /// PSO-1 opaque sharp instances ordered Front-to-Back (`z_order` descending) for Early-Z.
    pub opaque_instances: Vec<UberPrimitiveInstance>,
    /// PSO-2 rounded, shadowed, glyph, gradient & Slug instances ordered Back-to-Front.
    pub alpha_instances: Vec<UberPrimitiveInstance>,
    /// Coalesced dirty physical pixel rectangles (`<= 64`) for partial swapchain/CPU raster.
    pub damage: Vec<DamageRect>,
    /// Streaming 64-bit FNV-1a structural + visual frame fingerprint.
    pub frame_fingerprint: u64,
    /// `true` when `dirty[root].is_clean()` or `frame_fingerprint` matched (`0` layout/paint ran).
    pub skipped_idle: bool,
}

/// Retained `8,192`-node SoA UI engine with FNV immediate reconciliation, 6-pass `O(N)` layout,
/// 8-lane `BoundsTree`, Slug `PathTile` binner, `FontAtlas`, and Tier-C CPU strip rasterizer.
#[derive(Debug, Clone)]
pub struct UiEngine {
    slabs: UiSoaSlabs,
    layout_scratch: LayoutScratch,
    bounds_tree: BoundsTree,
    atlas: FontAtlas,
    primary_ttf: Option<TtfFont>,
    slug_scene: SlugScene,
    vector_paths: Vec<(u32, Vec<QuadCurve>)>,
    raw_instances: Vec<UberPrimitiveInstance>,
    root_node: Option<NodeId>,
    active_press_node: Option<NodeId>,
    pointer_px: [f32; 2],
    pointer_down: bool,
    prev_pointer_down: bool,
    typed_text: String,
    backspace_count: u32,
    enter_pressed: bool,
    pending_tab_steps: i32,
    pending_input_dirty: bool,
    explicit_external_dirty: bool,
    frame_epoch: u64,
    last_viewport_px: [u32; 2],
    last_scale_factor: f32,
    last_fingerprint: u64,
}

impl Default for UiEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl UiEngine {
    /// Initializes a pre-reserved `8,192`-node [`UiEngine`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            slabs: UiSoaSlabs::new(),
            layout_scratch: LayoutScratch::new(),
            bounds_tree: BoundsTree::new(),
            atlas: FontAtlas::new(),
            primary_ttf: None,
            slug_scene: SlugScene::new(),
            vector_paths: Vec::with_capacity(64),
            raw_instances: Vec::with_capacity(2_048),
            root_node: None,
            active_press_node: None,
            pointer_px: [-1.0, -1.0],
            pointer_down: false,
            prev_pointer_down: false,
            typed_text: String::new(),
            backspace_count: 0,
            enter_pressed: false,
            pending_tab_steps: 0,
            pending_input_dirty: false,
            explicit_external_dirty: false,
            frame_epoch: 0,
            last_viewport_px: [0, 0],
            last_scale_factor: 1.0,
            last_fingerprint: 0,
        }
    }

    /// Returns `true` when zero dirty bits or pending input events exist (`0.0%` CPU/GPU sleep).
    #[must_use]
    pub fn is_idle(&self) -> bool {
        if self.pending_input_dirty || self.explicit_external_dirty {
            return false;
        }
        self.root_node
            .is_none_or(|r| self.slabs.dirty.get(r.slot()).is_none_or(|d| d.is_clean()))
    }

    /// Read-only access to the underlying [`UiSoaSlabs`].
    #[must_use]
    pub const fn slabs(&self) -> &UiSoaSlabs {
        &self.slabs
    }

    /// Returns the solved physical pixel rectangle `[x, y, w, h]` of `node`.
    #[must_use]
    pub fn node_rect(&self, node: NodeId) -> [i32; 4] {
        self.slabs
            .physical_rect
            .get(node.slot())
            .copied()
            .unwrap_or([0; 4])
    }

    /// Mutable access to the underlying [`UiSoaSlabs`].
    pub fn slabs_mut(&mut self) -> &mut UiSoaSlabs {
        &mut self.slabs
    }

    /// Read-only access to the `2048x2048` [`FontAtlas`].
    #[must_use]
    pub const fn font_atlas(&self) -> &FontAtlas {
        &self.atlas
    }

    /// Mutable access to the `2048x2048` [`FontAtlas`].
    pub fn font_atlas_mut(&mut self) -> &mut FontAtlas {
        &mut self.atlas
    }

    /// Returns the optional primary [`TtfFont`] installed on this engine.
    #[must_use]
    pub const fn primary_ttf(&self) -> Option<&TtfFont> {
        self.primary_ttf.as_ref()
    }

    /// Split borrow returning `(&mut FontAtlas, Option<&TtfFont>)` for direct Space glyph shaping.
    pub fn font_shaper(&mut self) -> (&mut FontAtlas, Option<&TtfFont>) {
        (&mut self.atlas, self.primary_ttf.as_ref())
    }

    /// Forces the next [`Self::build_frame`] call to emit full display batches even when declarative
    /// widget props are unchanged (used when an outer shell re-composites dirty sub-panes).
    pub fn request_repaint(&mut self) {
        self.explicit_external_dirty = true;
        if let Some(root) = self.root_node {
            self.slabs.mark_dirty(root, DirtyMask::REQ_PAINT);
        }
    }

    /// Shapes a single-line UTF-8 text run directly into `out` using this engine's [`FontAtlas`].
    pub fn shape_text_run(
        &mut self,
        text: &str,
        spec: GlyphRunSpec,
        out: &mut Vec<UberPrimitiveInstance>,
    ) -> f32 {
        self.atlas
            .shape_text_run(self.primary_ttf.as_ref(), text, spec, out)
    }

    /// Shapes a single character glyph using this engine's [`FontAtlas`].
    pub fn shape_glyph_at(
        &mut self,
        ch: char,
        spec: GlyphRunSpec,
    ) -> Option<UberPrimitiveInstance> {
        self.atlas
            .shape_glyph_at(self.primary_ttf.as_ref(), ch, spec)
    }

    /// Installs an optional pure-Rust parsed [`TtfFont`] for vector outline glyph rasterization.
    pub fn set_primary_ttf(&mut self, font: TtfFont) {
        let mut em_table = [0.6f32; 95];
        for (i, slot) in em_table.iter_mut().enumerate() {
            let ch = char::from((i as u8) + 32);
            let adv = font.char_advance_px(ch, 1.0);
            if adv > 0.0 {
                *slot = adv;
            }
        }
        self.slabs.text.ascii_advance_em = Some(Box::new(em_table));
        self.primary_ttf = Some(font);
        self.explicit_external_dirty = true;
    }

    /// Allocates a reactive 64-bit signal cell inside `UiSoaSlabs::signals`.
    pub fn create_signal(&mut self, initial: u64) -> SignalId {
        self.slabs.signals.alloc(initial)
    }

    /// Reads the current value of `signal`.
    #[must_use]
    pub fn get_signal(&self, signal: SignalId) -> Option<u64> {
        self.slabs.signals.get(signal)
    }

    /// Updates `signal` and bubbles subscriber dirty masks (`O(1)` short-circuiting).
    pub fn set_signal(&mut self, signal: SignalId, value: u64) -> usize {
        let touched = self.slabs.set_signal(signal, value);
        if touched > 0 {
            self.explicit_external_dirty = true;
        }
        touched
    }

    /// Explicitly marks `node` dirty with `mask`.
    pub fn mark_dirty(&mut self, node: NodeId, mask: DirtyMask) -> usize {
        let touched = self.slabs.mark_dirty(node, mask);
        if touched > 0 {
            self.explicit_external_dirty = true;
        }
        touched
    }

    /// Updates pointer coordinates (in physical pixels) and primary button state.
    pub fn set_pointer(&mut self, pos_px: [f32; 2], primary_down: bool) {
        let moved = (self.pointer_px[0] - pos_px[0]).abs() > 0.01
            || (self.pointer_px[1] - pos_px[1]).abs() > 0.01;
        if moved || self.pointer_down != primary_down {
            self.pointer_px = pos_px;
            self.pointer_down = primary_down;
            self.pending_input_dirty = true;
        }
    }

    /// Enqueues UTF-8 text input for the currently focused [`UiBuilder::text_input`].
    pub fn push_text_input(&mut self, text: &str) {
        if !text.is_empty() {
            self.typed_text.push_str(text);
            self.pending_input_dirty = true;
        }
    }

    /// Enqueues a Backspace key press for the focused [`UiBuilder::text_input`].
    pub fn press_backspace(&mut self) {
        self.backspace_count = self.backspace_count.saturating_add(1);
        self.pending_input_dirty = true;
    }

    /// Enqueues an Enter key submission for the focused [`UiBuilder::text_input`].
    pub fn press_enter(&mut self) {
        self.enter_pressed = true;
        self.pending_input_dirty = true;
    }

    /// Enqueues a Tab (`shift = false`) or Shift+Tab (`shift = true`) focus traversal step.
    pub fn press_tab(&mut self, shift: bool) {
        self.pending_tab_steps += if shift { -1 } else { 1 };
        self.pending_input_dirty = true;
    }

    /// Reconciles declarative UI closure `f`, skipping layout and paint completely (`0.0%` idle)
    /// whenever `dirty[root].is_clean()` or `FrameFingerprint` is unchanged.
    pub fn build_frame<F: FnOnce(&mut UiBuilder)>(
        &mut self,
        viewport_px: [u32; 2],
        scale_factor: f32,
        f: F,
    ) -> UiFrameOutput {
        let safe_scale = scale_factor.max(0.25);
        self.frame_epoch = self.frame_epoch.wrapping_add(1).max(1);
        let viewport_changed = viewport_px != self.last_viewport_px
            || (safe_scale - self.last_scale_factor).abs() > 1e-4;

        let logical_vp = [
            (viewport_px[0] as f32) / safe_scale,
            (viewport_px[1] as f32) / safe_scale,
        ];
        let root_id = self.ensure_root_node(logical_vp, viewport_changed);
        let root_slot = root_id.slot() as u32;

        let input = InputSnapshot {
            pointer_px: self.pointer_px,
            pointer_down: self.pointer_down,
            just_pressed: self.pointer_down && !self.prev_pointer_down,
            just_released: !self.pointer_down && self.prev_pointer_down,
        };
        self.prev_pointer_down = self.pointer_down;
        self.slabs.focus.begin_frame();
        self.vector_paths.clear();

        let (frame_fp, evicted_rects) =
            self.run_declarative_builder(root_id, viewport_px, safe_scale, input, f);
        self.finish_frame_inputs(input.just_released);

        let root_dirty = self.slabs.dirty[root_slot as usize];
        let can_skip_idle = self.frame_epoch > 1
            && !viewport_changed
            && evicted_rects.is_empty()
            && (root_dirty.is_clean()
                || (!self.explicit_external_dirty && frame_fp == self.last_fingerprint));

        if can_skip_idle {
            self.slabs.clear_all_dirty();
            return UiFrameOutput {
                opaque_instances: Vec::new(),
                alpha_instances: Vec::new(),
                damage: Vec::new(),
                frame_fingerprint: frame_fp,
                skipped_idle: true,
            };
        }

        self.slabs
            .prev_physical_rect
            .copy_from_slice(&self.slabs.physical_rect);
        self.solve_dirty_layouts(root_slot, logical_vp, safe_scale);

        let damage =
            self.collect_damage_rects(viewport_px, viewport_changed, safe_scale, &evicted_rects);
        let (opaque_instances, alpha_instances) =
            self.emit_display_batches(root_slot, viewport_px, safe_scale);

        self.slabs.clear_all_dirty();
        self.explicit_external_dirty = false;
        self.last_viewport_px = viewport_px;
        self.last_scale_factor = safe_scale;
        self.last_fingerprint = frame_fp;

        UiFrameOutput {
            opaque_instances,
            alpha_instances,
            damage,
            frame_fingerprint: frame_fp,
            skipped_idle: false,
        }
    }

    /// Evaluates `output` via the bit-exact pure-Rust Tier-C CPU strip rasterizer into RGBA8 bytes.
    #[must_use]
    pub fn rasterize_tier_c_rgba8(
        &self,
        width: u32,
        height: u32,
        output: &UiFrameOutput,
    ) -> Vec<u8> {
        rasterize_frame_rgba8(width, height, output, &self.atlas, &self.slug_scene)
    }

    /// Incrementally rasterizes `output` into a persistent Tier-C CPU surface using 2-pass
    /// opaque occlusion subtraction and `32x32` tiled damage compaction.
    pub fn rasterize_tier_c_persistent(
        &self,
        surface: &mut PersistentCpuSurface,
        output: &UiFrameOutput,
    ) -> Vec<DamageRect> {
        surface.render_frame(output, &self.atlas, &self.slug_scene)
    }

    /// Computes the deterministic 64-bit FNV-1a golden-frame checksum over an RGBA8 framebuffer.
    #[must_use]
    pub fn golden_frame_fnv1a(rgba: &[u8]) -> u64 {
        golden_frame_fnv1a(rgba)
    }

    fn finish_frame_inputs(&mut self, just_released: bool) {
        while self.pending_tab_steps > 0 {
            if let Some(next) = self.slabs.focus.cycle_tab(true) {
                self.slabs.mark_dirty(next, DirtyMask::REQ_PAINT);
            }
            self.pending_tab_steps -= 1;
        }
        while self.pending_tab_steps < 0 {
            if let Some(prev) = self.slabs.focus.cycle_tab(false) {
                self.slabs.mark_dirty(prev, DirtyMask::REQ_PAINT);
            }
            self.pending_tab_steps += 1;
        }
        if just_released {
            self.active_press_node = None;
        }
        self.typed_text.clear();
        self.backspace_count = 0;
        self.enter_pressed = false;
        self.pending_input_dirty = false;
    }

    fn ensure_root_node(&mut self, logical_vp: [f32; 2], viewport_changed: bool) -> NodeId {
        let root_spec = BoxSpec::col().fixed(logical_vp[0], logical_vp[1]);
        if let Some(existing) = self.root_node
            && self.slabs.is_alive(existing)
        {
            let slot = existing.slot();
            if self.slabs.box_spec[slot] != root_spec || viewport_changed {
                self.slabs.box_spec[slot] = root_spec;
                self.slabs
                    .mark_dirty(existing, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);
            }
            return existing;
        }
        let allocated = self
            .slabs
            .alloc_node(INVALID_SLOT, FNV1A_OFFSET_64)
            .unwrap_or(NodeId::ROOT_FALLBACK);
        self.slabs.box_spec[allocated.slot()] = root_spec;
        self.slabs
            .mark_dirty(allocated, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);
        self.root_node = Some(allocated);
        allocated
    }

    fn run_declarative_builder<F: FnOnce(&mut UiBuilder)>(
        &mut self,
        root_id: NodeId,
        viewport_px: [u32; 2],
        scale_factor: f32,
        input: InputSnapshot,
        f: F,
    ) -> (u64, Vec<[i32; 4]>) {
        let root_slot = root_id.slot() as u32;
        self.slabs.visited_frame[root_id.slot()] = self.frame_epoch;
        let old_root_children = detach_children_list(&mut self.slabs, root_slot);

        let mut fp = FNV1A_OFFSET_64;
        fp = fnv_mix_u64(fp, u64::from(viewport_px[0]));
        fp = fnv_mix_u64(fp, u64::from(viewport_px[1]));
        fp = fnv_mix_u64(fp, u64::from(scale_factor.to_bits()));

        let mut evicted_rects = Vec::new();
        {
            let mut ui = UiBuilder::new_root(
                &mut self.slabs,
                &mut self.vector_paths,
                &mut self.active_press_node,
                (
                    &self.typed_text,
                    self.backspace_count,
                    self.enter_pressed,
                    input,
                ),
                self.frame_epoch,
                &mut evicted_rects,
                (root_slot, fp),
            );
            f(&mut ui);
            fp = ui.stream_fingerprint();
        }

        reconcile_child_order_and_evict(
            &mut self.slabs,
            root_slot,
            &old_root_children,
            self.frame_epoch,
            &mut evicted_rects,
        );
        self.slabs.subtree_hashes[root_id.slot()] = fp;
        (fp, evicted_rects)
    }

    fn solve_dirty_layouts(&mut self, root_slot: u32, logical_vp: [f32; 2], scale: f32) {
        let root_dirty = self.slabs.dirty[root_slot as usize];
        if self.frame_epoch == 1
            || root_dirty.contains(DirtyMask::NEEDS_LAYOUT)
            || root_dirty.contains(DirtyMask::REQ_LAYOUT)
        {
            solve_layout(
                &mut self.slabs,
                &mut self.layout_scratch,
                root_slot,
                logical_vp,
                scale,
            );
            return;
        }
        if !root_dirty.contains(DirtyMask::NEEDS_BOUNDARY_LAYOUT) {
            return;
        }

        let mut dirty_boundaries = Vec::new();
        for slot in 0..self.slabs.capacity() {
            if self.slabs.visited_frame[slot] == self.frame_epoch
                && self.slabs.tree_links[slot].relayout_boundary == slot as u32
                && self.slabs.dirty[slot]
                    .intersects(DirtyMask::NEEDS_LAYOUT | DirtyMask::REQ_LAYOUT)
            {
                dirty_boundaries.push(slot as u32);
            }
        }
        for b_slot in dirty_boundaries {
            solve_layout(
                &mut self.slabs,
                &mut self.layout_scratch,
                b_slot,
                logical_vp,
                scale,
            );
        }
    }

    fn collect_damage_rects(
        &self,
        viewport_px: [u32; 2],
        full_damage: bool,
        scale: f32,
        evicted_rects: &[[i32; 4]],
    ) -> Vec<DamageRect> {
        let vw = viewport_px[0] as i32;
        let vh = viewport_px[1] as i32;
        if vw <= 0 || vh <= 0 {
            return Vec::new();
        }
        if full_damage || self.frame_epoch == 1 {
            return vec![DamageRect {
                x: 0,
                y: 0,
                w: vw,
                h: vh,
            }];
        }

        let mut acc = Vec::with_capacity(MAX_DAMAGE_RECTS);
        for &old in evicted_rects {
            push_coalesced_damage(&mut acc, expand_and_clamp_rect(old, 0, vw, vh));
        }

        let local_paint_mask = DirtyMask::REQ_STYLE
            | DirtyMask::REQ_LAYOUT
            | DirtyMask::REQ_COMPOSE
            | DirtyMask::REQ_PAINT
            | DirtyMask::REQ_ANIM;

        for slot in 0..self.slabs.capacity() {
            if self.slabs.visited_frame[slot] != self.frame_epoch {
                continue;
            }
            let cur_r = self.slabs.physical_rect[slot];
            let prev_r = self.slabs.prev_physical_rect[slot];
            if cur_r != prev_r || self.slabs.dirty[slot].intersects(local_paint_mask) {
                let halo = node_damage_halo(self.slabs.visual[slot], scale);
                push_coalesced_damage(&mut acc, expand_and_clamp_rect(prev_r, halo, vw, vh));
                push_coalesced_damage(&mut acc, expand_and_clamp_rect(cur_r, halo, vw, vh));
            }
        }
        acc
    }

    fn emit_display_batches(
        &mut self,
        root_slot: u32,
        viewport_px: [u32; 2],
        scale: f32,
    ) -> (Vec<UberPrimitiveInstance>, Vec<UberPrimitiveInstance>) {
        self.bounds_tree.clear();
        self.slug_scene.clear();
        self.raw_instances.clear();

        let root_clip = [0.0, 0.0, viewport_px[0] as f32, viewport_px[1] as f32];
        let mut stack = Vec::with_capacity(64);
        stack.push((root_slot, root_clip, 0.0_f32));

        let cap = self.slabs.capacity();
        let mut guard = 0usize;
        while let Some((slot, clip_px, clip_r)) = stack.pop() {
            let idx = slot as usize;
            if idx >= cap || guard >= cap {
                break;
            }
            guard += 1;
            if !self.slabs.box_spec[idx].visible {
                continue;
            }
            let links = self.slabs.tree_links[idx];
            if links.next_sibling != INVALID_SLOT {
                stack.push((links.next_sibling, clip_px, clip_r));
            }
            let phys = self.slabs.physical_rect[idx];
            let vis = self.slabs.visual[idx];
            self.emit_node_primitives(idx, phys, vis, clip_px, clip_r, scale);
            self.push_child_clip_frame(
                &mut stack,
                idx,
                links.first_child,
                phys,
                vis,
                (clip_px, clip_r, scale),
            );
        }

        let mut opaque = Vec::new();
        let mut alpha = Vec::new();
        split_pso_batches(&self.raw_instances, &mut opaque, &mut alpha);
        (opaque, alpha)
    }

    fn push_child_clip_frame(
        &self,
        stack: &mut Vec<(u32, [f32; 4], f32)>,
        idx: usize,
        first_child: u32,
        phys: [i32; 4],
        vis: VisualStyle,
        clip_ctx: ([f32; 4], f32, f32),
    ) {
        if first_child == INVALID_SLOT {
            return;
        }
        let (clip_px, clip_r, scale) = clip_ctx;
        let spec = self.slabs.box_spec[idx];
        let (child_clip, child_clip_r) = if spec.clip_x || spec.clip_y {
            (
                intersect_clip_rects(clip_px, phys_to_f32(phys)),
                clip_r.max(vis.radii[0] * scale),
            )
        } else {
            (clip_px, clip_r)
        };
        if child_clip[2] > 0.0 && child_clip[3] > 0.0 {
            stack.push((first_child, child_clip, child_clip_r));
        }
    }

    fn emit_node_primitives(
        &mut self,
        idx: usize,
        phys: [i32; 4],
        vis: VisualStyle,
        clip_px: [f32; 4],
        clip_r: f32,
        scale: f32,
    ) {
        if phys[2] <= 0 || phys[3] <= 0 {
            return;
        }
        let bounds_f = phys_to_f32(phys);
        let radii_px = [
            vis.radii[0] * scale,
            vis.radii[1] * scale,
            vis.radii[2] * scale,
            vis.radii[3] * scale,
        ];
        if vis.shadow_blur > 0.0 && (vis.shadow_rgba & 0xFF) > 0 {
            self.emit_drop_shadow_instance(bounds_f, vis, radii_px[0], clip_px, clip_r, scale);
        }
        self.emit_surface_quad_instance(phys, vis, radii_px, clip_px, clip_r, scale);

        match self.slabs.payload[idx] {
            NodePayload::TextRun(run_id) => {
                self.emit_text_run_glyphs(idx, run_id, clip_px, clip_r, scale);
            }
            NodePayload::VectorPath(path_slot) => {
                self.emit_slug_vector_tiles(path_slot, phys, clip_px, clip_r);
            }
            NodePayload::Empty | NodePayload::Image(_) | NodePayload::CustomCanvas(_) => {}
        }
    }

    fn emit_drop_shadow_instance(
        &mut self,
        bounds_f: [f32; 4],
        vis: VisualStyle,
        radius_px: f32,
        clip_px: [f32; 4],
        clip_r: f32,
        scale: f32,
    ) {
        let sigma = (vis.shadow_blur * scale * 0.5).max(0.5);
        let spread = vis.shadow_spread * scale;
        let halo = 3.0 * sigma + spread;
        let sx = bounds_f[0] + vis.shadow_offset[0] * scale - halo;
        let sy = bounds_f[1] + vis.shadow_offset[1] * scale - halo;
        let sw = (bounds_f[2] + 2.0 * halo).max(1.0);
        let sh = (bounds_f[3] + 2.0 * halo).max(1.0);
        let z = self.bounds_tree.insert([
            sx.floor() as i32,
            sy.floor() as i32,
            sw.ceil() as i32,
            sh.ceil() as i32,
        ]);
        self.raw_instances.push(UberPrimitiveInstance {
            bounds_px: [sx, sy, sw, sh],
            clip_px,
            param_a: [radius_px + spread.max(0.0), sigma, spread, 0.0],
            param_b: [0.0; 4],
            color_fill: scale_rgba_opacity(vis.shadow_rgba, vis.opacity),
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::DropShadow, 0, clip_r),
            z_order: z,
        });
    }

    fn emit_surface_quad_instance(
        &mut self,
        phys: [i32; 4],
        vis: VisualStyle,
        radii_px: [f32; 4],
        clip_px: [f32; 4],
        clip_r: f32,
        scale: f32,
    ) {
        let bounds_f = phys_to_f32(phys);
        let has_fill = (vis.fill_rgba & 0xFF) > 0;
        let borders_px = [
            snap_stroke_px(vis.borders[0], scale),
            snap_stroke_px(vis.borders[1], scale),
            snap_stroke_px(vis.borders[2], scale),
            snap_stroke_px(vis.borders[3], scale),
        ];
        let has_border = borders_px.iter().any(|&b| b > 0.0) && (vis.border_rgba & 0xFF) > 0;
        if !has_fill && !has_border {
            return;
        }
        let z = self.bounds_tree.insert(phys);
        if let Some(rel) = vis.gradient_rel {
            let p_line = [
                bounds_f[0] + bounds_f[2] * rel[0],
                bounds_f[1] + bounds_f[3] * rel[1],
                bounds_f[0] + bounds_f[2] * rel[2],
                bounds_f[1] + bounds_f[3] * rel[3],
            ];
            self.raw_instances.push(UberPrimitiveInstance {
                bounds_px: bounds_f,
                clip_px,
                param_a: radii_px,
                param_b: p_line,
                color_fill: scale_rgba_opacity(vis.fill_rgba, vis.opacity),
                color_alt: scale_rgba_opacity(vis.gradient_end_rgba, vis.opacity),
                kind_tex_flags: pack_kind_tex_flags(PrimKind::LinearGradient, 0, clip_r),
                z_order: z,
            });
        } else {
            self.raw_instances.push(UberPrimitiveInstance {
                bounds_px: bounds_f,
                clip_px,
                param_a: radii_px,
                param_b: if has_border { borders_px } else { [0.0; 4] },
                color_fill: scale_rgba_opacity(vis.fill_rgba, vis.opacity),
                color_alt: scale_rgba_opacity(vis.border_rgba, vis.opacity),
                kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, clip_r),
                z_order: z,
            });
        }
    }

    fn emit_text_run_glyphs(
        &mut self,
        node_idx: usize,
        run_id: u32,
        clip_px: [f32; 4],
        clip_r: f32,
        scale: f32,
    ) {
        let Some(run) = self.slabs.text.runs.get(run_id as usize).copied() else {
            return;
        };
        let spec = self.slabs.box_spec[node_idx];
        let phys = self.slabs.physical_rect[node_idx];
        let origin_x = (phys[0] as f32) + spec.pad[0] * scale;
        let origin_y = (phys[1] as f32) + spec.pad[1] * scale;
        let phys_font_px = (run.font_size_px * scale).max(7.0);
        let line_h_px = line_height_5x7(run.font_size_px) * scale;
        let color = premultiply_rgba8(run.color_rgba);

        if run.wrapped_line_count == 0 || run.first_wrapped_line == INVALID_SLOT {
            let start = run.byte_offset as usize;
            let end = start + (run.byte_len as usize);
            self.emit_glyph_span(
                start..end,
                [origin_x, origin_y],
                phys_font_px,
                color,
                clip_px,
                clip_r,
            );
        } else {
            for li in 0..run.wrapped_line_count {
                let Some(span) = self
                    .slabs
                    .text
                    .wrapped_lines
                    .get((run.first_wrapped_line + li) as usize)
                    .copied()
                else {
                    break;
                };
                let start = (run.byte_offset + span.rel_start) as usize;
                let end = start + (span.byte_len as usize);
                let ly = origin_y + (li as f32) * line_h_px;
                self.emit_glyph_span(
                    start..end,
                    [origin_x, ly],
                    phys_font_px,
                    color,
                    clip_px,
                    clip_r,
                );
            }
        }
        if run.caret_byte_offset != u32::MAX {
            self.emit_caret_bar(run, [origin_x, origin_y], line_h_px, clip_px, clip_r, scale);
        }
    }

    fn emit_caret_bar(
        &mut self,
        run: crate::soa::RetainedTextRun,
        origin: [f32; 2],
        line_h_px: f32,
        clip_px: [f32; 4],
        clip_r: f32,
        scale: f32,
    ) {
        let caret_off = (run.caret_byte_offset as usize).min(run.byte_len as usize);
        let s = run.byte_offset as usize;
        let bytes = self
            .slabs
            .text
            .utf8_arena
            .get(s..s + caret_off)
            .unwrap_or(&[]);
        let adv_x: f32 = if let Some(ttf) = &self.primary_ttf {
            std::str::from_utf8(bytes)
                .map(|s| {
                    s.chars()
                        .map(|c| ttf.char_advance_px(c, run.font_size_px * scale))
                        .sum()
                })
                .unwrap_or(0.0)
        } else {
            bytes
                .iter()
                .map(|&b| glyph_advance_5x7(b, run.font_size_px) * scale)
                .sum()
        };
        let cx = (origin[0] + adv_x).round();
        let cy = origin[1].round();
        let ch = line_h_px.round().max(8.0);
        let z = self
            .bounds_tree
            .insert([cx as i32, cy as i32, 2, ch as i32]);
        self.raw_instances.push(UberPrimitiveInstance {
            bounds_px: [cx, cy, 2.0, ch],
            clip_px,
            param_a: [0.0; 4],
            param_b: [0.0; 4],
            color_fill: 0x8AAD_F4FF,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, clip_r),
            z_order: z,
        });
    }

    fn emit_glyph_span(
        &mut self,
        byte_range: std::ops::Range<usize>,
        line_origin_px: [f32; 2],
        phys_font_px: f32,
        premul_color: u32,
        clip_px: [f32; 4],
        clip_r: f32,
    ) {
        let Some(slice) = self.slabs.text.utf8_arena.get(byte_range) else {
            return;
        };
        let Ok(text_str) = std::str::from_utf8(slice) else {
            return;
        };
        let chars: Vec<char> = text_str.chars().collect();
        let mut pen_x = line_origin_px[0];

        for ch in chars {
            if ch == ' ' || ch == '\t' {
                pen_x += self.primary_ttf.as_ref().map_or_else(
                    || glyph_advance_5x7(ch as u8, phys_font_px),
                    |font| font.char_advance_px(ch, phys_font_px),
                );
                continue;
            }
            let packed = if let Some(ttf) = &self.primary_ttf {
                self.atlas.get_or_pack_ttf(1, ttf, ch, phys_font_px, true)
            } else {
                self.atlas.get_or_pack_5x7(ch, phys_font_px, true)
            };
            if let Some(g) = packed {
                self.push_packed_glyph(
                    g,
                    ch,
                    [pen_x, line_origin_px[1]],
                    premul_color,
                    clip_px,
                    clip_r,
                );
                pen_x += g.advance_px;
            }
        }
    }

    fn push_packed_glyph(
        &mut self,
        g: crate::font_atlas::AtlasGlyph,
        ch: char,
        pen: [f32; 2],
        premul_color: u32,
        clip_px: [f32; 4],
        clip_r: f32,
    ) {
        let gw = g.atlas_rect[2] as f32;
        let gh = g.atlas_rect[3] as f32;
        if gw <= 0.0 || gh <= 0.0 {
            return;
        }
        let gx = (pen[0] + g.bearing_px[0]).round();
        let gy = (pen[1] + g.bearing_px[1]).round();
        let z = self
            .bounds_tree
            .insert([gx as i32, gy as i32, gw as i32, gh as i32]);
        let kind = if g.is_subpixel {
            PrimKind::GlyphSubpixel
        } else {
            PrimKind::GlyphMono
        };
        self.raw_instances.push(UberPrimitiveInstance {
            bounds_px: [gx, gy, gw, gh],
            clip_px,
            param_a: g.uv_rect,
            param_b: [1.0, 1.0, u32::from(ch) as f32, 0.0],
            color_fill: premul_color,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(kind, 0, clip_r),
            z_order: z,
        });
    }

    fn emit_slug_vector_tiles(
        &mut self,
        path_slot: u32,
        phys: [i32; 4],
        clip_px: [f32; 4],
        clip_r: f32,
    ) {
        let Some((color_rgba, curves)) = self.vector_paths.get(path_slot as usize) else {
            return;
        };
        let fill = premultiply_rgba8(*color_rgba);
        let tiles = self
            .slug_scene
            .bin_path(curves, [phys[0] as f32, phys[1] as f32], 1.0);
        for t in tiles {
            let z = self.bounds_tree.insert(t.bounds_px);
            self.raw_instances.push(UberPrimitiveInstance {
                bounds_px: phys_to_f32(t.bounds_px),
                clip_px,
                param_a: [0.0, 0.0, t.curve_offset as f32, t.curve_count as f32],
                param_b: [t.backdrop as f32, 0.0, 0.0, 0.0],
                color_fill: fill,
                color_alt: 0,
                kind_tex_flags: pack_kind_tex_flags(PrimKind::SlugPathTile, 0, clip_r),
                z_order: z,
            });
        }
    }
}

#[must_use]
fn node_damage_halo(vis: VisualStyle, scale: f32) -> i32 {
    if vis.shadow_blur > 0.0 {
        ((vis.shadow_blur * 1.5 + vis.shadow_spread.abs() + 2.0) * scale).ceil() as i32
    } else {
        1
    }
}

#[must_use]
const fn phys_to_f32(r: [i32; 4]) -> [f32; 4] {
    [r[0] as f32, r[1] as f32, r[2] as f32, r[3] as f32]
}

#[must_use]
fn intersect_clip_rects(a: [f32; 4], b: [f32; 4]) -> [f32; 4] {
    let x0 = a[0].max(b[0]);
    let y0 = a[1].max(b[1]);
    let x1 = (a[0] + a[2]).min(b[0] + b[2]);
    let y1 = (a[1] + a[3]).min(b[1] + b[3]);
    [x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0)]
}

#[must_use]
fn scale_rgba_opacity(rgba: u32, opacity: f32) -> u32 {
    let clamped = opacity.clamp(0.0, 1.0);
    if clamped >= 0.999 {
        return premultiply_rgba8(rgba);
    }
    let [r, g, b, a] = rgba.to_be_bytes();
    let scaled_a = ((f32::from(a) * clamped).round() as u8).min(a);
    premultiply_rgba8(u32::from_be_bytes([r, g, b, scaled_a]))
}

#[must_use]
fn expand_and_clamp_rect(rect: [i32; 4], halo: i32, vw: i32, vh: i32) -> DamageRect {
    if rect[2] <= 0 || rect[3] <= 0 {
        return DamageRect::default();
    }
    let x0 = (rect[0] - halo).max(0);
    let y0 = (rect[1] - halo).max(0);
    let x1 = (rect[0].saturating_add(rect[2]).saturating_add(halo)).min(vw);
    let y1 = (rect[1].saturating_add(rect[3]).saturating_add(halo)).min(vh);
    DamageRect {
        x: x0,
        y: y0,
        w: (x1 - x0).max(0),
        h: (y1 - y0).max(0),
    }
}

/// LVGL zero-waste union + Slint minimum-area-growth 64-slot damage accumulator.
fn push_coalesced_damage(rects: &mut Vec<DamageRect>, incoming: DamageRect) {
    if incoming.w <= 0 || incoming.h <= 0 {
        return;
    }
    let mut candidate = incoming;
    let mut idx = 0usize;
    while idx < rects.len() {
        let existing = rects[idx];
        let merged = existing.union(candidate);
        if existing.intersects(candidate) && merged.area() <= existing.area() + candidate.area() {
            candidate = merged;
            rects.swap_remove(idx);
        } else {
            idx += 1;
        }
    }
    if rects.len() < MAX_DAMAGE_RECTS {
        rects.push(candidate);
        return;
    }
    let mut best_idx = 0usize;
    let mut best_waste = i64::MAX;
    for (i, &r) in rects.iter().enumerate() {
        let waste = r.union(candidate).area() - r.area() - candidate.area();
        if waste < best_waste {
            best_waste = waste;
            best_idx = i;
        }
    }
    rects[best_idx] = rects[best_idx].union(candidate);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soa::Style;

    #[test]
    fn damage_coalescer_caps_at_64_rects_and_engine_renders_slug_paths() {
        let mut rects = Vec::new();
        for i in 0..100i32 {
            push_coalesced_damage(
                &mut rects,
                DamageRect {
                    x: i * 20,
                    y: 0,
                    w: 10,
                    h: 10,
                },
            );
        }
        assert!(rects.len() <= MAX_DAMAGE_RECTS);

        let mut engine = UiEngine::new();
        let tri = [
            QuadCurve::line([4.0, 4.0], [28.0, 4.0]),
            QuadCurve::line([28.0, 4.0], [16.0, 28.0]),
            QuadCurve::line([16.0, 28.0], [4.0, 4.0]),
        ];
        let out = engine.build_frame([64, 64], 1.0, |ui| {
            ui.panel("bg", Style::default().expand_both().bg(0x1112_1DFF), |ui| {
                ui.vector_path("tri_icon", [32.0, 32.0], 0xF5A9_7FFF, &tri);
            });
        });
        assert!(!out.skipped_idle);
        assert!(!out.opaque_instances.is_empty());
        assert!(!out.alpha_instances.is_empty());

        let img = engine.rasterize_tier_c_rgba8(64, 64, &out);
        let center_px = &img[(12 * 64 + 16) * 4..(12 * 64 + 16) * 4 + 4];
        assert_eq!(center_px, &[0xF5, 0xA9, 0x7F, 0xFF]);
    }
}
