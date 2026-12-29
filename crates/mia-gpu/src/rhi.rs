//! Safe Render Hardware Interface (`mia_gpu::rhi`) contracts: generational handles,
//! `80-byte` [`UberPrimitiveInstance`] GPU ABI, 64-rect LVGL/Slint [`DamageAccumulator`],
//! [`CustomCanvasPass`], [`RhiBackend`], and headless [`NullRhiBackend`].

#![forbid(unsafe_code)]

use std::marker::PhantomData;
use std::mem::{align_of, size_of};

/// Maximum tracked dirty damage rectangles per frame before min-waste coalescing.
pub const MAX_DAMAGE_RECTS: usize = 64;

/// Strongly typed generational GPU resource handle (`index` + `generation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handle<T> {
    pub index: u32,
    pub generation: u32,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Handle<T> {
    /// Sentinel invalid handle (`index = u32::MAX`, `generation = 0`).
    pub const INVALID: Self = Self::new(u32::MAX, 0);

    /// Constructs a typed generational handle.
    #[must_use]
    pub const fn new(index: u32, generation: u32) -> Self {
        Self {
            index,
            generation,
            _marker: PhantomData,
        }
    }

    /// Returns `true` when this handle is not [`Self::INVALID`].
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.index != u32::MAX
    }
}

impl<T> Default for Handle<T> {
    fn default() -> Self {
        Self::INVALID
    }
}

/// Marker tag for GPU buffer handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BufferTag;

/// Marker tag for GPU texture handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TextureTag;

/// Marker tag for GPU pipeline state object handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PipelineTag;

/// Generational GPU buffer handle.
pub type BufferHandle = Handle<BufferTag>;
/// Generational GPU texture handle.
pub type TextureHandle = Handle<TextureTag>;
/// Generational GPU pipeline handle.
pub type PipelineHandle = Handle<PipelineTag>;

/// Active graphics backend API driving `mia-gpu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackendApi {
    DirectX12,
    Vulkan13,
    Metal3,
    HeadlessCpu,
}

impl BackendApi {
    /// Encodes this backend into its canonical 1-byte wire tag.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::DirectX12 => 0,
            Self::Vulkan13 => 1,
            Self::Metal3 => 2,
            Self::HeadlessCpu => 3,
        }
    }

    /// Decodes a 1-byte wire tag into a [`BackendApi`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::DirectX12),
            1 => Some(Self::Vulkan13),
            2 => Some(Self::Metal3),
            3 => Some(Self::HeadlessCpu),
            _ => None,
        }
    }

    /// Human-readable backend identifier.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DirectX12 => "DirectX 12",
            Self::Vulkan13 => "Vulkan 1.3",
            Self::Metal3 => "Metal 3",
            Self::HeadlessCpu => "Headless Tier-C CPU",
        }
    }
}

/// Analytic uber-shader primitive variant stored in `kind_tex_flags[3:0]`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrimKind {
    RoundedQuad = 0,
    DropShadow = 1,
    GlyphMono = 2,
    GlyphSubpixel = 3,
    GlyphEmoji = 4,
    SlugPathTile = 5,
    LinearGradient = 6,
}

impl PrimKind {
    /// Returns the 4-bit shader discriminant (`0..=6`).
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Decodes the low 4-bit shader discriminant from `kind_tex_flags`.
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::RoundedQuad),
            1 => Some(Self::DropShadow),
            2 => Some(Self::GlyphMono),
            3 => Some(Self::GlyphSubpixel),
            4 => Some(Self::GlyphEmoji),
            5 => Some(Self::SlugPathTile),
            6 => Some(Self::LinearGradient),
            _ => None,
        }
    }
}

/// Single `80-byte` (`5 x 16 B`) analytic GPU UI instance synthesized from `SV_VertexID` /
/// `vertex_index` `0..5` without vertex buffers.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UberPrimitiveInstance {
    /// Edge-snapped physical bounds `[x, y, w, h]` in device pixels.
    pub bounds_px: [f32; 4],
    /// Analytic rounded physical clip rectangle `[cx, cy, cw, ch]`.
    pub clip_px: [f32; 4],
    /// Variant parameters A (corner radii, shadow `[r, sigma, spread, 0]`, glyph UV, or Slug tile).
    pub param_a: [f32; 4],
    /// Variant parameters B (border widths, gradient endpoints, or ClearType `[gamma, contrast, 0, 0]`).
    pub param_b: [f32; 4],
    /// Premultiplied linear-light primary RGBA8 color.
    pub color_fill: u32,
    /// Premultiplied linear-light border or gradient-stop RGBA8 color.
    pub color_alt: u32,
    /// Bitfield: `[3:0]` = [`PrimKind`], `[19:4]` = `bindless_tex_id`, `[31:20]` = `clip_radius_q8_4`.
    pub kind_tex_flags: u32,
    /// Monotonic depth key from the 8-lane R-tree `BoundsTree`.
    pub z_order: u32,
}

const _: () = assert!(size_of::<UberPrimitiveInstance>() == 80);
const _: () = assert!(align_of::<UberPrimitiveInstance>() == 16);

impl Default for UberPrimitiveInstance {
    fn default() -> Self {
        Self {
            bounds_px: [0.0; 4],
            clip_px: [0.0; 4],
            param_a: [0.0; 4],
            param_b: [0.0; 4],
            color_fill: 0,
            color_alt: 0,
            kind_tex_flags: PrimKind::RoundedQuad.as_u32(),
            z_order: 0,
        }
    }
}

impl UberPrimitiveInstance {
    /// Packs `[3:0]=kind`, `[19:4]=bindless_tex_id`, and `[31:20]=clip_radius_q8_4`.
    #[must_use]
    pub const fn pack_kind_tex_flags(
        kind: PrimKind,
        bindless_tex_id: u16,
        clip_radius_q8_4: u16,
    ) -> u32 {
        let kind_bits = kind.as_u32() & 0x0000_000F;
        let tex_bits = (bindless_tex_id as u32) << 4;
        let clip_bits = ((clip_radius_q8_4 as u32) & 0x0000_0FFF) << 20;
        kind_bits | tex_bits | clip_bits
    }

    /// Extracts the decoded [`PrimKind`] from `kind_tex_flags[3:0]`.
    #[must_use]
    pub const fn prim_kind(&self) -> Option<PrimKind> {
        PrimKind::from_u32(self.kind_tex_flags & 0x0000_000F)
    }

    /// Extracts the 16-bit bindless texture slot from `kind_tex_flags[19:4]`.
    #[must_use]
    pub const fn bindless_tex_id(&self) -> u16 {
        ((self.kind_tex_flags >> 4) & 0x0000_FFFF) as u16
    }

    /// Extracts the 12-bit `UQ8.4` analytic clip corner radius from `kind_tex_flags[31:20]`.
    #[must_use]
    pub const fn clip_radius_q8_4(&self) -> u16 {
        ((self.kind_tex_flags >> 20) & 0x0000_0FFF) as u16
    }

    /// Constructs an analytic 4-corner SDF rounded rectangle with optional concentric borders.
    #[must_use]
    pub const fn rounded_quad(
        bounds_px: [f32; 4],
        clip_px: [f32; 4],
        radii_px: [f32; 4],
        borders_px: [f32; 4],
        color_fill: u32,
        color_border: u32,
        z_order: u32,
    ) -> Self {
        Self {
            bounds_px,
            clip_px,
            param_a: radii_px,
            param_b: borders_px,
            color_fill,
            color_alt: color_border,
            kind_tex_flags: Self::pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 0),
            z_order,
        }
    }

    /// Constructs an Evan Wallace 1D `erf` x 6-tap Gaussian rounded box drop shadow.
    #[must_use]
    pub const fn drop_shadow(
        bounds_px: [f32; 4],
        clip_px: [f32; 4],
        corner_radius_px: f32,
        sigma_px: f32,
        spread_px: f32,
        color_rgba: u32,
        z_order: u32,
    ) -> Self {
        Self {
            bounds_px,
            clip_px,
            param_a: [corner_radius_px, sigma_px, spread_px, 0.0],
            param_b: [0.0; 4],
            color_fill: color_rgba,
            color_alt: 0,
            kind_tex_flags: Self::pack_kind_tex_flags(PrimKind::DropShadow, 0, 0),
            z_order,
        }
    }

    /// Constructs a bindless atlas glyph instance (`GlyphMono`, `GlyphSubpixel`, or `GlyphEmoji`).
    #[must_use]
    pub const fn glyph(
        kind: PrimKind,
        bounds_px: [f32; 4],
        clip_px: [f32; 4],
        uv_rect: [f32; 4],
        bindless_tex_id: u16,
        color_rgba: u32,
        z_order: u32,
    ) -> Self {
        Self {
            bounds_px,
            clip_px,
            param_a: uv_rect,
            param_b: [1.8, 1.0, 0.0, 0.0],
            color_fill: color_rgba,
            color_alt: 0,
            kind_tex_flags: Self::pack_kind_tex_flags(kind, bindless_tex_id, 0),
            z_order,
        }
    }

    /// Constructs a Slug-style `16x16` monotone-quadratic vector `PathTile` instance.
    #[must_use]
    pub const fn slug_tile(
        bounds_px: [f32; 4],
        clip_px: [f32; 4],
        tile_origin_uv: [f32; 2],
        curve_offset_and_count: [u32; 2],
        bindless_tex_id: u16,
        color_fill: u32,
        z_order: u32,
    ) -> Self {
        Self {
            bounds_px,
            clip_px,
            param_a: [
                tile_origin_uv[0],
                tile_origin_uv[1],
                curve_offset_and_count[0] as f32,
                curve_offset_and_count[1] as f32,
            ],
            param_b: [0.0; 4],
            color_fill,
            color_alt: 0,
            kind_tex_flags: Self::pack_kind_tex_flags(PrimKind::SlugPathTile, bindless_tex_id, 0),
            z_order,
        }
    }

    /// Constructs a linear-light 2-stop rounded gradient quad (`endpoints_px = [x0, y0, x1, y1]`).
    #[must_use]
    pub const fn linear_gradient(
        bounds_px: [f32; 4],
        clip_px: [f32; 4],
        radii_px: [f32; 4],
        endpoints_px: [f32; 4],
        color_start: u32,
        color_end: u32,
        z_order: u32,
    ) -> Self {
        Self {
            bounds_px,
            clip_px,
            param_a: radii_px,
            param_b: endpoints_px,
            color_fill: color_start,
            color_alt: color_end,
            kind_tex_flags: Self::pack_kind_tex_flags(PrimKind::LinearGradient, 0, 0),
            z_order,
        }
    }

    /// Sets the `UQ8.4` analytic rounded clip radius (`0..=4095`, where `16 == 1.0 px`).
    #[must_use]
    pub const fn with_clip_radius_q8_4(mut self, clip_radius_q8_4: u16) -> Self {
        let low = self.kind_tex_flags & 0x000F_FFFF;
        let clip_bits = ((clip_radius_q8_4 as u32) & 0x0000_0FFF) << 20;
        self.kind_tex_flags = low | clip_bits;
        self
    }

    /// Overrides ClearType subpixel gamma and stem-contrast parameters on a glyph instance.
    #[must_use]
    pub const fn with_cleartype_params(mut self, gamma_idx: f32, contrast: f32) -> Self {
        self.param_b = [gamma_idx, contrast, 0.0, 0.0];
        self
    }

    /// Serializes this `80-byte` instance into deterministic little-endian bytes for [`crate::UploadRing`].
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        write_f32x4_le(&mut out[0..16], self.bounds_px);
        write_f32x4_le(&mut out[16..32], self.clip_px);
        write_f32x4_le(&mut out[32..48], self.param_a);
        write_f32x4_le(&mut out[48..64], self.param_b);
        out[64..68].copy_from_slice(&self.color_fill.to_le_bytes());
        out[68..72].copy_from_slice(&self.color_alt.to_le_bytes());
        out[72..76].copy_from_slice(&self.kind_tex_flags.to_le_bytes());
        out[76..80].copy_from_slice(&self.z_order.to_le_bytes());
        out
    }
}

fn write_f32x4_le(dst: &mut [u8], vals: [f32; 4]) {
    dst[0..4].copy_from_slice(&vals[0].to_bits().to_le_bytes());
    dst[4..8].copy_from_slice(&vals[1].to_bits().to_le_bytes());
    dst[8..12].copy_from_slice(&vals[2].to_bits().to_le_bytes());
    dst[12..16].copy_from_slice(&vals[3].to_bits().to_le_bytes());
}

/// Physical pixel damage rectangle for partial presentation (`Present1` / `VK_KHR_incremental_present`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct DamageRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl DamageRect {
    /// Constructs a physical pixel damage rectangle.
    #[must_use]
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    /// Returns `true` if either dimension is zero or negative.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    /// Computes non-negative pixel area (`0` when `w <= 0 || h <= 0`) without 32-bit overflow.
    #[must_use]
    pub fn area(&self) -> i64 {
        if self.is_empty() {
            0
        } else {
            i64::from(self.w) * i64::from(self.h)
        }
    }

    /// Computes the bounding-box union of two damage rectangles, ignoring empty inputs.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return if other.is_empty() {
                Self::default()
            } else {
                other
            };
        }
        if other.is_empty() {
            return self;
        }
        let x0 = i64::from(self.x).min(i64::from(other.x));
        let y0 = i64::from(self.y).min(i64::from(other.y));
        let x1 =
            (i64::from(self.x) + i64::from(self.w)).max(i64::from(other.x) + i64::from(other.w));
        let y1 =
            (i64::from(self.y) + i64::from(self.h)).max(i64::from(other.y) + i64::from(other.h));
        let x = clamp_i64_to_i32(x0);
        let y = clamp_i64_to_i32(y0);
        Self {
            x,
            y,
            w: clamp_i64_to_i32(x1 - i64::from(x)),
            h: clamp_i64_to_i32(y1 - i64::from(y)),
        }
    }

    /// Returns `true` when both rectangles are non-empty and overlap by at least 1 physical pixel.
    #[must_use]
    pub fn intersects(self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let ax0 = i64::from(self.x);
        let ay0 = i64::from(self.y);
        let ax1 = ax0 + i64::from(self.w);
        let ay1 = ay0 + i64::from(self.h);
        let bx0 = i64::from(other.x);
        let by0 = i64::from(other.y);
        let bx1 = bx0 + i64::from(other.w);
        let by1 = by0 + i64::from(other.h);
        ax0 < bx1 && bx0 < ax1 && ay0 < by1 && by0 < ay1
    }
}

fn clamp_i64_to_i32(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// Fixed 64-rect LVGL zero-waste + Slint minimum-area-growth damage coalescer (`0` heap allocs).
#[derive(Debug, Clone)]
pub struct DamageAccumulator {
    rects: [DamageRect; MAX_DAMAGE_RECTS],
    len: usize,
}

impl Default for DamageAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl DamageAccumulator {
    /// Creates an empty 64-slot damage accumulator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rects: [DamageRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            }; MAX_DAMAGE_RECTS],
            len: 0,
        }
    }

    /// Coalesces `r` using LVGL zero-waste union (`area(A U B) <= area(A) + area(B)`),
    /// falling back to Slint minimum-wasted-area-growth merging when all 64 slots are occupied.
    pub fn push(&mut self, r: DamageRect) {
        if r.is_empty() {
            return;
        }
        let mut candidate = self.absorb_zero_waste(r);
        if self.len < MAX_DAMAGE_RECTS {
            self.rects[self.len] = candidate;
            self.len += 1;
            return;
        }
        candidate = self.merge_lowest_waste_on_overflow(candidate);
        let settled = self.absorb_zero_waste(candidate);
        if self.len < MAX_DAMAGE_RECTS {
            self.rects[self.len] = settled;
            self.len += 1;
        }
    }

    /// Active coalesced damage rectangles (`<= 64`).
    #[must_use]
    pub fn rects(&self) -> &[DamageRect] {
        &self.rects[..self.len]
    }

    /// Number of active damage rectangles (`0..=64`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no dirty regions have been accumulated this frame.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Resets the accumulator to zero dirty regions in `O(1)`.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Total pixel area across all currently accumulated damage rectangles.
    #[must_use]
    pub fn total_area(&self) -> i64 {
        self.rects().iter().map(DamageRect::area).sum()
    }

    fn absorb_zero_waste(&mut self, mut candidate: DamageRect) -> DamageRect {
        while let Some(idx) = self.find_zero_waste_partner(candidate) {
            candidate = self.rects[idx].union(candidate);
            self.remove_at(idx);
        }
        candidate
    }

    fn find_zero_waste_partner(&self, candidate: DamageRect) -> Option<usize> {
        let cand_area = candidate.area();
        for (idx, existing) in self.rects[..self.len].iter().copied().enumerate() {
            if existing.union(candidate).area() <= existing.area().saturating_add(cand_area) {
                return Some(idx);
            }
        }
        None
    }

    fn merge_lowest_waste_on_overflow(&mut self, candidate: DamageRect) -> DamageRect {
        let (cand_idx, cand_waste) = self.best_candidate_merge_target(candidate);
        if let Some((i, j, _)) = self
            .best_existing_pair_merge()
            .filter(|&(_, _, pair_waste)| pair_waste < cand_waste)
        {
            let merged_pair = self.rects[i].union(self.rects[j]);
            self.remove_at(j);
            self.remove_at(i);
            let settled_pair = self.absorb_zero_waste(merged_pair);
            if self.len < MAX_DAMAGE_RECTS {
                self.rects[self.len] = settled_pair;
                self.len += 1;
            }
            return candidate;
        }
        let merged = self.rects[cand_idx].union(candidate);
        self.remove_at(cand_idx);
        merged
    }

    fn best_candidate_merge_target(&self, candidate: DamageRect) -> (usize, i64) {
        let mut best_idx = 0;
        let mut best_waste = i64::MAX;
        let cand_area = candidate.area();
        for (idx, existing) in self.rects[..self.len].iter().copied().enumerate() {
            let waste = existing
                .union(candidate)
                .area()
                .saturating_sub(existing.area().saturating_add(cand_area));
            if waste < best_waste {
                best_waste = waste;
                best_idx = idx;
            }
        }
        (best_idx, best_waste)
    }

    fn best_existing_pair_merge(&self) -> Option<(usize, usize, i64)> {
        if self.len < 2 {
            return None;
        }
        let mut best: Option<(usize, usize, i64)> = None;
        let active = &self.rects[..self.len];
        for (i, &ri) in active.iter().enumerate() {
            let area_i = ri.area();
            for (offset, &rj) in active[i + 1..].iter().enumerate() {
                let waste = ri
                    .union(rj)
                    .area()
                    .saturating_sub(area_i.saturating_add(rj.area()));
                if best.is_none_or(|(_, _, prev)| waste < prev) {
                    best = Some((i, i + 1 + offset, waste));
                }
            }
        }
        best
    }

    fn remove_at(&mut self, idx: usize) {
        if idx >= self.len {
            return;
        }
        self.rects.copy_within(idx + 1..self.len, idx);
        self.len -= 1;
    }
}

/// Embedded custom GPU viewport pass descriptor breaking between the 2 standard UI uber-PSOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomCanvasPass {
    pub canvas_id: u32,
    pub pipeline: PipelineHandle,
    pub viewport_px: DamageRect,
    pub scissor_px: DamageRect,
    pub payload_buffer: BufferHandle,
    pub payload_offset_bytes: u32,
    pub instance_count: u32,
}

impl CustomCanvasPass {
    /// Creates a custom canvas pass clipped to `viewport_px`.
    #[must_use]
    pub const fn new(canvas_id: u32, pipeline: PipelineHandle, viewport_px: DamageRect) -> Self {
        Self {
            canvas_id,
            pipeline,
            viewport_px,
            scissor_px: viewport_px,
            payload_buffer: BufferHandle::INVALID,
            payload_offset_bytes: 0,
            instance_count: 1,
        }
    }

    /// Attaches a structured payload buffer range and draw count to this custom canvas pass.
    #[must_use]
    pub const fn with_payload(
        mut self,
        buffer: BufferHandle,
        offset_bytes: u32,
        instance_count: u32,
    ) -> Self {
        self.payload_buffer = buffer;
        self.payload_offset_bytes = offset_bytes;
        self.instance_count = instance_count;
        self
    }
}

/// Explicit Render Hardware Interface backend trait for 2-pass `UberPrimitiveInstance` submission.
pub trait RhiBackend {
    /// Active graphics API driving this backend.
    fn api(&self) -> BackendApi;

    /// Submits PSO 1 (`opaque_front_to_back` Early-Z) and PSO 2 (`alpha_back_to_front` Dual-Source)
    /// restricted to `damage` partial-present regions, returning the signaled 64-bit timeline fence.
    fn submit_instances(
        &mut self,
        opaque_front_to_back: &[UberPrimitiveInstance],
        alpha_back_to_front: &[UberPrimitiveInstance],
        damage: &[DamageRect],
    ) -> u64;

    /// Optional hook for embedded [`CustomCanvasPass`] viewports (`SpaceCommandCentre` heatmaps/DAGs).
    fn submit_custom_canvases(&mut self, _passes: &[CustomCanvasPass]) {}
}

/// Deterministic zero-GPU headless [`RhiBackend`] implementation for unit tests and Tier-C CI.
#[derive(Debug, Clone, Default)]
pub struct NullRhiBackend {
    fence_value: u64,
    submitted_frames: u64,
    last_opaque_count: usize,
    last_alpha_count: usize,
    last_damage_count: usize,
    total_instances_submitted: u64,
    custom_canvas_passes: u64,
}

impl NullRhiBackend {
    /// Creates a fresh headless `NullRhiBackend` at timeline fence `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fence_value: 0,
            submitted_frames: 0,
            last_opaque_count: 0,
            last_alpha_count: 0,
            last_damage_count: 0,
            total_instances_submitted: 0,
            custom_canvas_passes: 0,
        }
    }

    /// Most recently signaled 64-bit timeline fence value.
    #[must_use]
    pub const fn current_fence(&self) -> u64 {
        self.fence_value
    }

    /// Total frames submitted through [`RhiBackend::submit_instances`].
    #[must_use]
    pub const fn submitted_frames(&self) -> u64 {
        self.submitted_frames
    }

    /// Count of PSO-1 opaque instances recorded in the latest submission.
    #[must_use]
    pub const fn last_opaque_count(&self) -> usize {
        self.last_opaque_count
    }

    /// Count of PSO-2 alpha/ClearType/Slug instances recorded in the latest submission.
    #[must_use]
    pub const fn last_alpha_count(&self) -> usize {
        self.last_alpha_count
    }

    /// Count of partial-present damage rectangles recorded in the latest submission.
    #[must_use]
    pub const fn last_damage_count(&self) -> usize {
        self.last_damage_count
    }

    /// Cumulative instances submitted across all frames.
    #[must_use]
    pub const fn total_instances_submitted(&self) -> u64 {
        self.total_instances_submitted
    }

    /// Cumulative custom canvas passes recorded.
    #[must_use]
    pub const fn custom_canvas_passes(&self) -> u64 {
        self.custom_canvas_passes
    }
}

impl RhiBackend for NullRhiBackend {
    fn api(&self) -> BackendApi {
        BackendApi::HeadlessCpu
    }

    fn submit_instances(
        &mut self,
        opaque_front_to_back: &[UberPrimitiveInstance],
        alpha_back_to_front: &[UberPrimitiveInstance],
        damage: &[DamageRect],
    ) -> u64 {
        self.fence_value = self.fence_value.saturating_add(1);
        self.submitted_frames = self.submitted_frames.saturating_add(1);
        self.last_opaque_count = opaque_front_to_back.len();
        self.last_alpha_count = alpha_back_to_front.len();
        self.last_damage_count = damage.len();
        let batch_total =
            (opaque_front_to_back.len() as u64).saturating_add(alpha_back_to_front.len() as u64);
        self.total_instances_submitted = self.total_instances_submitted.saturating_add(batch_total);
        self.fence_value
    }

    fn submit_custom_canvases(&mut self, passes: &[CustomCanvasPass]) {
        self.custom_canvas_passes = self
            .custom_canvas_passes
            .saturating_add(passes.len() as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uber_primitive_instance_exact_80_byte_16_aligned_abi() {
        assert_eq!(size_of::<UberPrimitiveInstance>(), 80);
        assert_eq!(align_of::<UberPrimitiveInstance>(), 16);

        let quad = UberPrimitiveInstance::rounded_quad(
            [10.0, 20.0, 200.0, 80.0],
            [0.0, 0.0, 1920.0, 1080.0],
            [6.0, 6.0, 6.0, 6.0],
            [1.0, 1.0, 1.0, 1.0],
            0xFF22_3344,
            0xFF55_6677,
            42,
        )
        .with_clip_radius_q8_4(0x0080);

        assert_eq!(quad.prim_kind(), Some(PrimKind::RoundedQuad));
        assert_eq!(quad.bindless_tex_id(), 0);
        assert_eq!(quad.clip_radius_q8_4(), 0x0080);
        assert_eq!(quad.z_order, 42);
        assert_eq!(quad.to_le_bytes().len(), 80);

        let shadow = UberPrimitiveInstance::drop_shadow(
            [4.0, 4.0, 128.0, 64.0],
            [0.0, 0.0, 800.0, 600.0],
            8.0,
            12.0,
            2.0,
            0x8000_0000,
            7,
        );
        assert_eq!(shadow.prim_kind(), Some(PrimKind::DropShadow));
        assert_eq!(shadow.param_a, [8.0, 12.0, 2.0, 0.0]);

        let glyph = UberPrimitiveInstance::glyph(
            PrimKind::GlyphSubpixel,
            [32.0, 48.0, 9.0, 16.0],
            [0.0, 0.0, 800.0, 600.0],
            [0.125, 0.25, 0.25, 0.5],
            317,
            0xFFFF_FFFF,
            99,
        )
        .with_cleartype_params(2.2, 1.15);
        assert_eq!(glyph.prim_kind(), Some(PrimKind::GlyphSubpixel));
        assert_eq!(glyph.bindless_tex_id(), 317);
        assert_eq!(glyph.param_b[0], 2.2);

        let slug = UberPrimitiveInstance::slug_tile(
            [64.0, 64.0, 16.0, 16.0],
            [0.0, 0.0, 800.0, 600.0],
            [0.5, 0.5],
            [1024, 14],
            12,
            0xFF00_FF88,
            105,
        );
        assert_eq!(slug.prim_kind(), Some(PrimKind::SlugPathTile));
        assert_eq!(slug.bindless_tex_id(), 12);
        assert_eq!(slug.param_a[2], 1024.0);
        assert_eq!(slug.param_a[3], 14.0);
    }

    #[test]
    fn damage_rect_geometry_and_overflow_safety() {
        let empty = DamageRect::new(10, 10, 0, 20);
        assert!(empty.is_empty());
        assert_eq!(empty.area(), 0);

        let a = DamageRect::new(10, 20, 30, 40);
        let b = DamageRect::new(25, 35, 50, 20);
        assert!(a.intersects(b));
        assert_eq!(a.area(), 1200);

        let u = a.union(b);
        assert_eq!(u, DamageRect::new(10, 20, 65, 40));
        assert_eq!(a.union(empty), a);
        assert_eq!(empty.union(b), b);

        let disjoint = DamageRect::new(40, 20, 10, 40);
        assert!(!a.intersects(disjoint));

        let extreme_a = DamageRect::new(i32::MIN + 10, -100, 1000, 200);
        let extreme_b = DamageRect::new(i32::MAX - 1000, 100, 500, 200);
        let extreme_u = extreme_a.union(extreme_b);
        assert!(extreme_u.area() > 0);
    }

    #[test]
    fn damage_accumulator_zero_waste_and_64_rect_overflow_coalescing() {
        let mut acc = DamageAccumulator::new();
        assert!(acc.is_empty());

        // Ignore empty rects.
        acc.push(DamageRect::new(0, 0, -5, 10));
        assert_eq!(acc.len(), 0);

        // Adjacent horizontal tiles of equal height share zero-waste union!
        acc.push(DamageRect::new(0, 0, 50, 20));
        acc.push(DamageRect::new(50, 0, 30, 20));
        assert_eq!(acc.rects(), &[DamageRect::new(0, 0, 80, 20)]);

        // Contained rect adds zero waste and collapses into existing rect.
        acc.push(DamageRect::new(10, 5, 15, 10));
        assert_eq!(acc.rects(), &[DamageRect::new(0, 0, 80, 20)]);

        acc.clear();
        assert!(acc.is_empty());

        // Push 64 strictly disjoint diagonal islands (each 10x10 spaced by 100 px),
        // except slots 12 and 13 which sit only 2 px apart so Slint min-waste overflow merges them!
        for idx in 0..MAX_DAMAGE_RECTS {
            let rect = if idx == 13 {
                let prev_base = 12 * 100;
                DamageRect::new(prev_base + 12, prev_base, 10, 10)
            } else {
                let base = (idx as i32) * 100;
                DamageRect::new(base, base, 10, 10)
            };
            acc.push(rect);
        }
        assert_eq!(acc.len(), MAX_DAMAGE_RECTS);

        // Pushing a 65th far-away island must keep len <= 64 and merge the 2 px neighbor pair
        // (wasted area = 22*10 - 200 = 20 px^2) instead of spanning thousands of pixels.
        let far_island = DamageRect::new(50_000, 50_000, 10, 10);
        acc.push(far_island);
        assert_eq!(acc.len(), MAX_DAMAGE_RECTS);
        assert!(acc.rects().contains(&far_island));
        assert!(acc.rects().contains(&DamageRect::new(1200, 1200, 22, 10)));
        // Total area of 63 (10x10) rects + 1 merged (22x10) rect = 6300 + 220 = 6520 px^2.
        assert_eq!(acc.total_area(), 6520);
    }

    #[test]
    fn null_rhi_backend_tracks_fences_and_handles() {
        let buf = BufferHandle::new(3, 1);
        let pipe = PipelineHandle::new(1, 1);
        assert!(buf.is_valid());
        assert!(!BufferHandle::INVALID.is_valid());

        let mut backend = NullRhiBackend::new();
        assert_eq!(backend.api(), BackendApi::HeadlessCpu);

        let quad = UberPrimitiveInstance::default();
        let dmg = [DamageRect::new(0, 0, 640, 480)];
        let f1 = backend.submit_instances(&[quad, quad], &[quad], &dmg);
        assert_eq!(f1, 1);
        assert_eq!(backend.last_opaque_count(), 2);
        assert_eq!(backend.last_alpha_count(), 1);
        assert_eq!(backend.last_damage_count(), 1);
        assert_eq!(backend.total_instances_submitted(), 3);

        let canvas = CustomCanvasPass::new(7, pipe, dmg[0]).with_payload(buf, 256, 128);
        backend.submit_custom_canvases(&[canvas]);
        assert_eq!(backend.custom_canvas_passes(), 1);
    }
}
