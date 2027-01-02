//! Tier-C persistent CPU surface with 2-pass `QSGSoftwareRenderer`-style damage optimization,
//! `QTBUG-113745` inner-floored opaque occlusion invariants, and `32x32` tiled damage compaction.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use mia_gpu::{DamageRect, PrimKind, UberPrimitiveInstance};

use crate::UiFrameOutput;
use crate::bounds_slug::{SlugScene, unpack_kind_tex_flags};
use crate::font_atlas::FontAtlas;
use crate::raster_tier_c::rasterize_strip_rgba8;
use crate::soa::unpack_rgba8;

/// Bit shift for `32x32` damage compaction tiles (`1 << 5 = 32 px`).
pub const DAMAGE_TILE_SHIFT: i32 = 5;

/// Minimum damage rectangle count before `32x32` tile-grid compaction is attempted.
pub const DAMAGE_TILE_THRESHOLD: usize = 32;

/// Maximum allowed area expansion factor (`tiled_area <= dirty_area * 4`) for tile compaction.
pub const DAMAGE_TILE_MAX_AREA_GROWTH: u64 = 4;

const MAX_COALESCED_RECTS: usize = 64;
const MAX_TILE_GRID_CELLS: u64 = 262_144;

type InstanceKey = [u8; 80];
type InstanceCountMap = HashMap<InstanceKey, usize>;

/// Computes the strictly **inner-floored** opaque pixel rectangle `[ceil(x0), ceil(y0), floor(x1), floor(y1)]`
/// ONLY for sharp, borderless, non-rounded-clip, `alpha == 255` opaque quads (`QTBUG-113745`).
#[must_use]
pub fn inner_opaque_rect(inst: &UberPrimitiveInstance) -> Option<[i32; 4]> {
    let (kind, _, clip_r) = unpack_kind_tex_flags(inst.kind_tex_flags);
    if kind != (PrimKind::RoundedQuad as u8) || clip_r > 0.0 {
        return None;
    }
    if inst.param_a.iter().any(|&r| r > 0.0) || inst.param_b.iter().any(|&b| b > 0.0) {
        return None;
    }
    if unpack_rgba8(inst.color_fill)[3] != 255 {
        return None;
    }
    let [bx, by, bw, bh] = inst.bounds_px;
    let [cx, cy, cw, ch] = inst.clip_px;
    if bw <= 0.0 || bh <= 0.0 || cw <= 0.0 || ch <= 0.0 {
        return None;
    }
    let x0 = bx.max(cx).ceil() as i32;
    let y0 = by.max(cy).ceil() as i32;
    let x1 = (bx + bw).min(cx + cw).floor() as i32;
    let y1 = (by + bh).min(cy + ch).floor() as i32;
    if x1 > x0 && y1 > y0 {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

/// Returns `true` when any edge of `inst.bounds_px` lies on a non-integer pixel coordinate.
#[must_use]
pub fn has_fractional_edges(inst: &UberPrimitiveInstance) -> bool {
    let [x, y, w, h] = inst.bounds_px;
    let x1 = x + w;
    let y1 = y + h;
    x.floor() != x.ceil()
        || y.floor() != y.ceil()
        || x1.floor() != x1.ceil()
        || y1.floor() != y1.ceil()
}

/// Compacts fragmented damage lists (`rects.len() > 32`) onto a `32x32` tile grid with horizontal
/// run merging, adopting the tiled list only when `tiled_area <= dirty_area * 4` (otherwise
/// coalescing the original list to `<= 64` rectangles).
#[must_use]
pub fn tile_damage_if_fragmented(rects: Vec<DamageRect>, vw: i32, vh: i32) -> Vec<DamageRect> {
    if vw <= 0 || vh <= 0 {
        return Vec::new();
    }
    if rects.len() <= DAMAGE_TILE_THRESHOLD {
        return rects;
    }

    let tile_size = 1_i32 << DAMAGE_TILE_SHIFT;
    let tile_cols = (vw + tile_size - 1) >> DAMAGE_TILE_SHIFT;
    let tile_rows = (vh + tile_size - 1) >> DAMAGE_TILE_SHIFT;
    let total_tiles = (tile_cols as u64).saturating_mul(tile_rows as u64);
    if total_tiles == 0 || total_tiles > MAX_TILE_GRID_CELLS {
        return coalesce_damage_list(rects, vw, vh, MAX_COALESCED_RECTS);
    }

    let mut dirty_area = 0_u64;
    let mut grid = vec![false; total_tiles as usize];
    for &r in &rects {
        let Some([x0, y0, x1, y1]) = clamp_rect_to_viewport(r, vw, vh) else {
            continue;
        };
        dirty_area = dirty_area.saturating_add(((x1 - x0) as u64) * ((y1 - y0) as u64));
        mark_tiles(&mut grid, tile_cols, tile_rows, [x0, y0, x1, y1]);
    }
    if dirty_area == 0 {
        return Vec::new();
    }

    let (tiled, tiled_area) = merge_horizontal_tile_runs(&grid, tile_cols, tile_rows, vw, vh);
    if !tiled.is_empty() && tiled_area <= dirty_area.saturating_mul(DAMAGE_TILE_MAX_AREA_GROWTH) {
        tiled
    } else {
        coalesce_damage_list(rects, vw, vh, MAX_COALESCED_RECTS)
    }
}

fn mark_tiles(grid: &mut [bool], tile_cols: i32, tile_rows: i32, rect: [i32; 4]) {
    let tx0 = (rect[0] >> DAMAGE_TILE_SHIFT).max(0);
    let ty0 = (rect[1] >> DAMAGE_TILE_SHIFT).max(0);
    let tx1 = ((rect[2] - 1) >> DAMAGE_TILE_SHIFT).min(tile_cols - 1);
    let ty1 = ((rect[3] - 1) >> DAMAGE_TILE_SHIFT).min(tile_rows - 1);
    let cols = tile_cols as usize;
    for ty in ty0..=ty1 {
        let row_base = (ty as usize) * cols;
        for tx in tx0..=tx1 {
            grid[row_base + (tx as usize)] = true;
        }
    }
}

fn merge_horizontal_tile_runs(
    grid: &[bool],
    tile_cols: i32,
    tile_rows: i32,
    vw: i32,
    vh: i32,
) -> (Vec<DamageRect>, u64) {
    let mut out = Vec::new();
    let mut area = 0_u64;
    let cols = tile_cols as usize;

    for ty in 0..tile_rows {
        let row_base = (ty as usize) * cols;
        let ry = ty << DAMAGE_TILE_SHIFT;
        let ry1 = ((ty + 1) << DAMAGE_TILE_SHIFT).min(vh);
        let mut tx = 0_i32;
        while tx < tile_cols {
            if !grid[row_base + (tx as usize)] {
                tx += 1;
                continue;
            }
            let run_start = tx;
            while tx < tile_cols && grid[row_base + (tx as usize)] {
                tx += 1;
            }
            let rx = run_start << DAMAGE_TILE_SHIFT;
            let rx1 = (tx << DAMAGE_TILE_SHIFT).min(vw);
            let rect = DamageRect::new(rx, ry, rx1 - rx, ry1 - ry);
            area = area.saturating_add(rect.area().max(0) as u64);
            out.push(rect);
        }
    }
    (out, area)
}

fn coalesce_damage_list(
    rects: Vec<DamageRect>,
    vw: i32,
    vh: i32,
    max_rects: usize,
) -> Vec<DamageRect> {
    let mut acc = Vec::with_capacity(max_rects);
    for r in rects {
        if let Some([x0, y0, x1, y1]) = clamp_rect_to_viewport(r, vw, vh) {
            push_coalesced(
                &mut acc,
                DamageRect::new(x0, y0, x1 - x0, y1 - y0),
                max_rects,
            );
        }
    }
    acc
}

fn push_coalesced(rects: &mut Vec<DamageRect>, incoming: DamageRect, max_rects: usize) {
    if incoming.is_empty() {
        return;
    }
    let mut candidate = incoming;
    let mut idx = 0_usize;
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
    if rects.len() < max_rects {
        rects.push(candidate);
        return;
    }
    let mut best_idx = 0_usize;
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

/// Persistent Tier-C CPU framebuffer retaining RGBA8 pixels, Early-Z depth, and previous primitive
/// state across frames for incremental 2-pass `QSGSoftwareRenderer`-style damage rasterization.
#[derive(Debug, Clone)]
pub struct PersistentCpuSurface {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    depth: Vec<u32>,
    initialized: bool,
    prev_bounds: Vec<[i32; 4]>,
    prev_opaque: Vec<UberPrimitiveInstance>,
    prev_alpha: Vec<UberPrimitiveInstance>,
}

impl PersistentCpuSurface {
    /// Allocates a new persistent CPU surface of `width x height` physical pixels.
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        let pixel_count = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            rgba: vec![0_u8; pixel_count.saturating_mul(4)],
            depth: vec![0_u32; pixel_count],
            initialized: false,
            prev_bounds: Vec::new(),
            prev_opaque: Vec::new(),
            prev_alpha: Vec::new(),
        }
    }

    /// Resizes the persistent surface, invalidating cached pixels when dimensions change.
    pub fn resize(&mut self, width: u32, height: u32) {
        if self.width == width && self.height == height {
            return;
        }
        let pixel_count = (width as usize).saturating_mul(height as usize);
        self.width = width;
        self.height = height;
        self.rgba = vec![0_u8; pixel_count.saturating_mul(4)];
        self.depth = vec![0_u32; pixel_count];
        self.initialized = false;
        self.prev_bounds.clear();
        self.prev_opaque.clear();
        self.prev_alpha.clear();
    }

    /// Returns the retained premultiplied RGBA8 framebuffer bytes (`width * height * 4`).
    #[must_use]
    pub fn pixels_rgba8(&self) -> &[u8] {
        &self.rgba
    }

    /// Incrementally renders `output` into this persistent surface, returning the optimized
    /// physical pixel [`DamageRect`] strips that were actually cleared and repainted.
    pub fn render_frame(
        &mut self,
        output: &UiFrameOutput,
        atlas: &FontAtlas,
        slug: &SlugScene,
    ) -> Vec<DamageRect> {
        let vw = self.width as i32;
        let vh = self.height as i32;
        if vw <= 0 || vh <= 0 {
            self.initialized = true;
            self.prev_bounds.clear();
            self.prev_opaque.clear();
            self.prev_alpha.clear();
            return Vec::new();
        }
        if output.skipped_idle && self.initialized {
            return Vec::new();
        }

        let cur_bounds = collect_sorted_bounds(output, vw, vh);
        let optimized = if !self.initialized {
            if output.skipped_idle {
                self.initialized = true;
                self.snapshot_state(cur_bounds, output);
                return Vec::new();
            }
            vec![DamageRect::new(0, 0, vw, vh)]
        } else {
            self.compute_optimized_damage(output, &cur_bounds, vw, vh)
        };

        for &dmg in &optimized {
            if let Some(strip) = clamp_rect_to_viewport(dmg, vw, vh) {
                clear_strip(&mut self.rgba, &mut self.depth, vw as usize, strip);
                rasterize_strip_rgba8(
                    [vw, vh],
                    (&mut self.rgba, &mut self.depth),
                    strip,
                    output,
                    (atlas, slug),
                );
            }
        }

        self.initialized = true;
        self.snapshot_state(cur_bounds, output);
        optimized
    }

    fn snapshot_state(&mut self, cur_bounds: Vec<[i32; 4]>, output: &UiFrameOutput) {
        self.prev_bounds = cur_bounds;
        self.prev_opaque.clear();
        self.prev_opaque.extend_from_slice(&output.opaque_instances);
        self.prev_alpha.clear();
        self.prev_alpha.extend_from_slice(&output.alpha_instances);
    }

    fn compute_optimized_damage(
        &self,
        output: &UiFrameOutput,
        cur_bounds: &[[i32; 4]],
        vw: i32,
        vh: i32,
    ) -> Vec<DamageRect> {
        let prev_counts = build_instance_counts(&self.prev_opaque, &self.prev_alpha);
        let cur_counts = build_instance_counts(&output.opaque_instances, &output.alpha_instances);
        let changed_events = collect_changed_events(
            (&self.prev_opaque, &self.prev_alpha),
            (&output.opaque_instances, &output.alpha_instances),
            (&prev_counts, &cur_counts),
            [vw, vh],
        );

        let mut raw_boxes = collect_raw_damage_boxes(
            &output.damage,
            &self.prev_bounds,
            cur_bounds,
            &changed_events,
            [vw, vh],
        );
        if raw_boxes.is_empty() {
            return Vec::new();
        }

        // Pass 1 (Front-to-Back): subtract unchanged sharp opaque occluders where no
        // higher-or-equal-Z change overlaps.
        raw_boxes = subtract_frontmost_opaque_occluders(
            raw_boxes,
            &output.opaque_instances,
            &prev_counts,
            &changed_events,
            [vw, vh],
        );
        if raw_boxes.is_empty() {
            return Vec::new();
        }

        let candidate_rects: Vec<DamageRect> = raw_boxes
            .into_iter()
            .map(|b| DamageRect::new(b[0], b[1], b[2] - b[0], b[3] - b[1]))
            .collect();
        let compacted = tile_damage_if_fragmented(candidate_rects, vw, vh);

        // Pass 2 (Back-to-Front): ensure any changed alpha or fractional-edge instance
        // intersecting the dirty set has its full outer AA bounds cleanly covered.
        ensure_alpha_and_fractional_bounds(compacted, output, &prev_counts, [vw, vh])
    }
}

fn build_instance_counts(
    opaque: &[UberPrimitiveInstance],
    alpha: &[UberPrimitiveInstance],
) -> InstanceCountMap {
    let mut map = HashMap::with_capacity(opaque.len() + alpha.len());
    for inst in opaque.iter().chain(alpha.iter()) {
        *map.entry(inst.to_le_bytes()).or_insert(0) += 1;
    }
    map
}

fn collect_changed_events(
    prev: (&[UberPrimitiveInstance], &[UberPrimitiveInstance]),
    cur: (&[UberPrimitiveInstance], &[UberPrimitiveInstance]),
    counts: (&InstanceCountMap, &InstanceCountMap),
    dims: [i32; 2],
) -> Vec<([i32; 4], u32)> {
    let mut events = Vec::new();
    let (prev_counts, cur_counts) = counts;

    for inst in cur.0.iter().chain(cur.1.iter()) {
        let key = inst.to_le_bytes();
        let c_cnt = cur_counts.get(&key).copied().unwrap_or(0);
        let p_cnt = prev_counts.get(&key).copied().unwrap_or(0);
        if c_cnt > p_cnt
            && let Some(rect) = outer_clipped_rect(inst, dims[0], dims[1])
        {
            events.push((rect, inst.z_order));
        }
    }
    for inst in prev.0.iter().chain(prev.1.iter()) {
        let key = inst.to_le_bytes();
        let p_cnt = prev_counts.get(&key).copied().unwrap_or(0);
        let c_cnt = cur_counts.get(&key).copied().unwrap_or(0);
        if p_cnt > c_cnt
            && let Some(rect) = outer_clipped_rect(inst, dims[0], dims[1])
        {
            events.push((rect, inst.z_order));
        }
    }
    events
}

fn collect_raw_damage_boxes(
    output_damage: &[DamageRect],
    prev_bounds: &[[i32; 4]],
    cur_bounds: &[[i32; 4]],
    changed_events: &[([i32; 4], u32)],
    dims: [i32; 2],
) -> Vec<[i32; 4]> {
    let mut rects = Vec::with_capacity(output_damage.len() + changed_events.len());
    for &d in output_damage {
        if let Some(b) = clamp_rect_to_viewport(d, dims[0], dims[1]) {
            push_coalesced(
                &mut rects,
                DamageRect::new(b[0], b[1], b[2] - b[0], b[3] - b[1]),
                MAX_COALESCED_RECTS,
            );
        }
    }
    push_sorted_bounds_symdiff(&mut rects, prev_bounds, cur_bounds);
    for &(b, _) in changed_events {
        push_coalesced(
            &mut rects,
            DamageRect::new(b[0], b[1], b[2] - b[0], b[3] - b[1]),
            MAX_COALESCED_RECTS,
        );
    }
    rects
        .into_iter()
        .filter_map(|r| clamp_rect_to_viewport(r, dims[0], dims[1]))
        .collect()
}

fn push_sorted_bounds_symdiff(
    rects: &mut Vec<DamageRect>,
    prev_bounds: &[[i32; 4]],
    cur_bounds: &[[i32; 4]],
) {
    let (mut i, mut j) = (0_usize, 0_usize);
    while i < prev_bounds.len() && j < cur_bounds.len() {
        match prev_bounds[i].cmp(&cur_bounds[j]) {
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                let b = prev_bounds[i];
                push_coalesced(
                    rects,
                    DamageRect::new(b[0], b[1], b[2] - b[0], b[3] - b[1]),
                    MAX_COALESCED_RECTS,
                );
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                let b = cur_bounds[j];
                push_coalesced(
                    rects,
                    DamageRect::new(b[0], b[1], b[2] - b[0], b[3] - b[1]),
                    MAX_COALESCED_RECTS,
                );
                j += 1;
            }
        }
    }
    for &b in &prev_bounds[i..] {
        push_coalesced(
            rects,
            DamageRect::new(b[0], b[1], b[2] - b[0], b[3] - b[1]),
            MAX_COALESCED_RECTS,
        );
    }
    for &b in &cur_bounds[j..] {
        push_coalesced(
            rects,
            DamageRect::new(b[0], b[1], b[2] - b[0], b[3] - b[1]),
            MAX_COALESCED_RECTS,
        );
    }
}

fn subtract_frontmost_opaque_occluders(
    mut dirty_boxes: Vec<[i32; 4]>,
    opaque_instances: &[UberPrimitiveInstance],
    prev_counts: &InstanceCountMap,
    changed_events: &[([i32; 4], u32)],
    dims: [i32; 2],
) -> Vec<[i32; 4]> {
    for inst in opaque_instances {
        if dirty_boxes.is_empty() {
            break;
        }
        if !prev_counts.contains_key(&inst.to_le_bytes()) {
            continue;
        }
        let Some(raw_occ) = inner_opaque_rect(inst) else {
            continue;
        };
        let Some(occ) = clamp_box_to_viewport(raw_occ, dims[0], dims[1]) else {
            continue;
        };
        let mut effective_occ = vec![occ];
        for &(chg_rect, chg_z) in changed_events {
            if chg_z >= inst.z_order && boxes_intersect(occ, chg_rect) {
                effective_occ = subtract_box_from_list(effective_occ, chg_rect);
                if effective_occ.is_empty() {
                    break;
                }
            }
        }
        for piece in effective_occ {
            dirty_boxes = subtract_box_from_list(dirty_boxes, piece);
        }
    }
    dirty_boxes
}

fn ensure_alpha_and_fractional_bounds(
    mut strips: Vec<DamageRect>,
    output: &UiFrameOutput,
    prev_counts: &InstanceCountMap,
    dims: [i32; 2],
) -> Vec<DamageRect> {
    if strips.is_empty() {
        return strips;
    }
    let alpha_or_frac = output.alpha_instances.iter().chain(
        output
            .opaque_instances
            .iter()
            .filter(|inst| has_fractional_edges(inst)),
    );
    for inst in alpha_or_frac {
        if prev_counts.contains_key(&inst.to_le_bytes()) {
            continue;
        }
        let Some(outer) = outer_clipped_rect(inst, dims[0], dims[1]) else {
            continue;
        };
        let outer_dmg =
            DamageRect::new(outer[0], outer[1], outer[2] - outer[0], outer[3] - outer[1]);
        if strips.iter().any(|&s| s.intersects(outer_dmg)) {
            push_coalesced(&mut strips, outer_dmg, MAX_COALESCED_RECTS);
        }
    }
    strips
}

fn collect_sorted_bounds(output: &UiFrameOutput, vw: i32, vh: i32) -> Vec<[i32; 4]> {
    let mut bounds =
        Vec::with_capacity(output.opaque_instances.len() + output.alpha_instances.len());
    for inst in output
        .opaque_instances
        .iter()
        .chain(output.alpha_instances.iter())
    {
        if let Some(b) = outer_clipped_rect(inst, vw, vh) {
            bounds.push(b);
        }
    }
    bounds.sort_unstable();
    bounds
}

#[must_use]
fn outer_clipped_rect(inst: &UberPrimitiveInstance, vw: i32, vh: i32) -> Option<[i32; 4]> {
    let [bx, by, bw, bh] = inst.bounds_px;
    let [cx, cy, cw, ch] = inst.clip_px;
    if bw <= 0.0 || bh <= 0.0 || cw <= 0.0 || ch <= 0.0 {
        return None;
    }
    let x0 = (bx.floor() as i32).max(cx.floor() as i32).max(0);
    let y0 = (by.floor() as i32).max(cy.floor() as i32).max(0);
    let x1 = ((bx + bw).ceil() as i32)
        .min((cx + cw).ceil() as i32)
        .min(vw);
    let y1 = ((by + bh).ceil() as i32)
        .min((cy + ch).ceil() as i32)
        .min(vh);
    if x1 > x0 && y1 > y0 {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

#[must_use]
fn clamp_rect_to_viewport(dmg: DamageRect, vw: i32, vh: i32) -> Option<[i32; 4]> {
    if dmg.is_empty() {
        return None;
    }
    let x0 = dmg.x.max(0);
    let y0 = dmg.y.max(0);
    let x1 = dmg.x.saturating_add(dmg.w).min(vw);
    let y1 = dmg.y.saturating_add(dmg.h).min(vh);
    if x1 > x0 && y1 > y0 {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

#[must_use]
fn clamp_box_to_viewport(b: [i32; 4], vw: i32, vh: i32) -> Option<[i32; 4]> {
    let x0 = b[0].max(0);
    let y0 = b[1].max(0);
    let x1 = b[2].min(vw);
    let y1 = b[3].min(vh);
    if x1 > x0 && y1 > y0 {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

#[must_use]
const fn boxes_intersect(a: [i32; 4], b: [i32; 4]) -> bool {
    a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]
}

fn subtract_box_from_list(boxes: Vec<[i32; 4]>, sub: [i32; 4]) -> Vec<[i32; 4]> {
    let mut out = Vec::with_capacity(boxes.len());
    for r in boxes {
        if !boxes_intersect(r, sub) {
            out.push(r);
            continue;
        }
        if sub[1] > r[1] {
            out.push([r[0], r[1], r[2], sub[1]]);
        }
        if sub[3] < r[3] {
            out.push([r[0], sub[3], r[2], r[3]]);
        }
        let mid_y0 = r[1].max(sub[1]);
        let mid_y1 = r[3].min(sub[3]);
        if sub[0] > r[0] {
            out.push([r[0], mid_y0, sub[0], mid_y1]);
        }
        if sub[2] < r[2] {
            out.push([sub[2], mid_y0, r[2], mid_y1]);
        }
    }
    out
}

fn clear_strip(rgba: &mut [u8], depth: &mut [u32], stride: usize, strip: [i32; 4]) {
    let [x0, y0, x1, y1] = strip;
    for py in y0..y1 {
        let row_base = (py as usize) * stride;
        let start = row_base + (x0 as usize);
        let end = row_base + (x1 as usize);
        depth[start..end].fill(0);
        rgba[start * 4..end * 4].fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bounds_slug::pack_kind_tex_flags;
    use crate::raster_tier_c::{golden_frame_fnv1a, rasterize_frame_rgba8};

    fn full_ref_hash(
        w: u32,
        h: u32,
        out: &UiFrameOutput,
        atlas: &FontAtlas,
        slug: &SlugScene,
    ) -> u64 {
        let full = UiFrameOutput {
            opaque_instances: out.opaque_instances.clone(),
            alpha_instances: out.alpha_instances.clone(),
            damage: vec![DamageRect::new(0, 0, w as i32, h as i32)],
            frame_fingerprint: out.frame_fingerprint,
            skipped_idle: false,
        };
        golden_frame_fnv1a(&rasterize_frame_rgba8(w, h, &full, atlas, slug))
    }

    fn sharp_opaque_quad(
        bounds: [f32; 4],
        color: u32,
        z: u32,
        vp: [f32; 2],
    ) -> UberPrimitiveInstance {
        UberPrimitiveInstance {
            bounds_px: bounds,
            clip_px: [0.0, 0.0, vp[0], vp[1]],
            param_a: [0.0; 4],
            param_b: [0.0; 4],
            color_fill: color,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 0.0),
            z_order: z,
        }
    }

    #[test]
    fn inner_opaque_rect_enforces_qtbug_113745_and_fractional_edges() {
        let sharp_frac = sharp_opaque_quad([10.5, 12.25, 20.0, 15.5], 0x1122_33FF, 5, [64.0, 64.0]);
        assert!(has_fractional_edges(&sharp_frac));
        // x0=ceil(10.5)=11, y0=ceil(12.25)=13, x1=floor(30.5)=30, y1=floor(27.75)=27
        assert_eq!(inner_opaque_rect(&sharp_frac), Some([11, 13, 30, 27]));

        let sharp_int = sharp_opaque_quad([4.0, 8.0, 16.0, 12.0], 0x1122_33FF, 5, [64.0, 64.0]);
        assert!(!has_fractional_edges(&sharp_int));
        assert_eq!(inner_opaque_rect(&sharp_int), Some([4, 8, 20, 20]));

        // Translucent, rounded, bordered, or rounded-clip quads must return None.
        let mut translucent = sharp_int;
        translucent.color_fill = 0x1122_3380;
        assert_eq!(inner_opaque_rect(&translucent), None);

        let mut rounded = sharp_int;
        rounded.param_a = [2.0; 4];
        assert_eq!(inner_opaque_rect(&rounded), None);

        let mut bordered = sharp_int;
        bordered.param_b = [1.0; 4];
        assert_eq!(inner_opaque_rect(&bordered), None);

        let mut clipped = sharp_int;
        clipped.kind_tex_flags = pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 4.0);
        assert_eq!(inner_opaque_rect(&clipped), None);
    }

    #[test]
    fn persistent_surface_parity_initial_idle_and_moved_quad() {
        let atlas = FontAtlas::new();
        let slug = SlugScene::new();
        let mut surface = PersistentCpuSurface::new(64, 64);

        let bg = sharp_opaque_quad([0.0, 0.0, 64.0, 64.0], 0x1819_26FF, 1, [64.0, 64.0]);
        let box_a = sharp_opaque_quad([8.0, 8.0, 16.0, 16.0], 0xF5A9_7FFF, 2, [64.0, 64.0]);

        // (a) Full initial paint.
        let frame1 = UiFrameOutput {
            opaque_instances: vec![box_a, bg],
            alpha_instances: Vec::new(),
            damage: vec![DamageRect::new(0, 0, 64, 64)],
            frame_fingerprint: 1,
            skipped_idle: false,
        };
        let d1 = surface.render_frame(&frame1, &atlas, &slug);
        assert_eq!(d1, vec![DamageRect::new(0, 0, 64, 64)]);
        let h1 = golden_frame_fnv1a(surface.pixels_rgba8());
        assert_eq!(h1, full_ref_hash(64, 64, &frame1, &atlas, &slug));

        // (b) Idle skip returns 0 dirty rects and leaves framebuffer unchanged.
        let idle = UiFrameOutput {
            opaque_instances: Vec::new(),
            alpha_instances: Vec::new(),
            damage: Vec::new(),
            frame_fingerprint: 1,
            skipped_idle: true,
        };
        let d_idle = surface.render_frame(&idle, &atlas, &slug);
        assert!(d_idle.is_empty());
        assert_eq!(golden_frame_fnv1a(surface.pixels_rgba8()), h1);

        // (c) Localized partial mutation + moved quad leaving vacated background.
        let box_b = sharp_opaque_quad([36.0, 32.0, 16.0, 16.0], 0xA6DA_95FF, 2, [64.0, 64.0]);
        let frame2 = UiFrameOutput {
            opaque_instances: vec![box_b, bg],
            alpha_instances: Vec::new(),
            // Deliberately supply only the new rect; prev_bounds must recover vacated [8,8,16,16]!
            damage: vec![DamageRect::new(36, 32, 16, 16)],
            frame_fingerprint: 2,
            skipped_idle: false,
        };
        let d2 = surface.render_frame(&frame2, &atlas, &slug);
        assert!(!d2.is_empty());
        assert_eq!(
            golden_frame_fnv1a(surface.pixels_rgba8()),
            full_ref_hash(64, 64, &frame2, &atlas, &slug)
        );
    }

    #[test]
    fn opaque_frontmost_occlusion_culls_hidden_back_quads() {
        let atlas = FontAtlas::new();
        let slug = SlugScene::new();
        let mut surface = PersistentCpuSurface::new(64, 64);

        let front = sharp_opaque_quad([0.0, 0.0, 64.0, 64.0], 0x1122_CCFF, 10, [64.0, 64.0]);
        let back_v1 = sharp_opaque_quad([16.0, 16.0, 24.0, 24.0], 0xFF00_00FF, 2, [64.0, 64.0]);
        let frame1 = UiFrameOutput {
            opaque_instances: vec![front, back_v1],
            alpha_instances: Vec::new(),
            damage: vec![DamageRect::new(0, 0, 64, 64)],
            frame_fingerprint: 1,
            skipped_idle: false,
        };
        let _ = surface.render_frame(&frame1, &atlas, &slug);
        let h1 = golden_frame_fnv1a(surface.pixels_rgba8());

        // Mutate the completely occluded back quad; front opaque quad is unchanged.
        let back_v2 = sharp_opaque_quad([16.0, 16.0, 24.0, 24.0], 0x00FF_00FF, 2, [64.0, 64.0]);
        let frame2 = UiFrameOutput {
            opaque_instances: vec![front, back_v2],
            alpha_instances: Vec::new(),
            damage: vec![DamageRect::new(16, 16, 24, 24)],
            frame_fingerprint: 2,
            skipped_idle: false,
        };
        let d2 = surface.render_frame(&frame2, &atlas, &slug);
        assert!(d2.is_empty(), "hidden back quad should be 100% occluded");
        assert_eq!(golden_frame_fnv1a(surface.pixels_rgba8()), h1);
        assert_eq!(
            golden_frame_fnv1a(surface.pixels_rgba8()),
            full_ref_hash(64, 64, &frame2, &atlas, &slug)
        );
    }

    #[test]
    fn translucent_and_fractional_edge_primitives_stay_bit_exact() {
        let atlas = FontAtlas::new();
        let slug = SlugScene::new();
        let mut surface = PersistentCpuSurface::new(64, 64);

        let bg = sharp_opaque_quad([0.0, 0.0, 64.0, 64.0], 0x1E1E_2EFF, 1, [64.0, 64.0]);
        let frac_front = sharp_opaque_quad([10.5, 10.5, 24.0, 24.0], 0x363A_4FFF, 6, [64.0, 64.0]);
        let back_v1 = sharp_opaque_quad([8.0, 8.0, 30.0, 30.0], 0xED87_96FF, 2, [64.0, 64.0]);
        let glass_v1 = UberPrimitiveInstance {
            bounds_px: [14.5, 14.5, 28.0, 28.0],
            clip_px: [0.0, 0.0, 64.0, 64.0],
            param_a: [4.0; 4],
            param_b: [0.0; 4],
            color_fill: 0x8AAD_F480,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 0.0),
            z_order: 8,
        };

        let frame1 = UiFrameOutput {
            opaque_instances: vec![frac_front, back_v1, bg],
            alpha_instances: vec![glass_v1],
            damage: vec![DamageRect::new(0, 0, 64, 64)],
            frame_fingerprint: 1,
            skipped_idle: false,
        };
        let _ = surface.render_frame(&frame1, &atlas, &slug);
        assert_eq!(
            golden_frame_fnv1a(surface.pixels_rgba8()),
            full_ref_hash(64, 64, &frame1, &atlas, &slug)
        );

        // Mutate both the back quad (touching fractional AA edges of frac_front) and the
        // translucent glass overlay above it (verifying zero stale alpha overdraw).
        let back_v2 = sharp_opaque_quad([8.0, 8.0, 30.0, 30.0], 0xA6DA_95FF, 2, [64.0, 64.0]);
        let mut glass_v2 = glass_v1;
        glass_v2.color_fill = 0xC6A0_F680;
        let frame2 = UiFrameOutput {
            opaque_instances: vec![frac_front, back_v2, bg],
            alpha_instances: vec![glass_v2],
            damage: vec![DamageRect::new(8, 8, 36, 36)],
            frame_fingerprint: 2,
            skipped_idle: false,
        };
        let d2 = surface.render_frame(&frame2, &atlas, &slug);
        assert!(!d2.is_empty());
        assert_eq!(
            golden_frame_fnv1a(surface.pixels_rgba8()),
            full_ref_hash(64, 64, &frame2, &atlas, &slug)
        );
    }

    #[test]
    fn tiled_damage_compacts_dense_fragments_and_aborts_on_4x_bloat() {
        // Dense >32 rects (40 x 20x20 rects in 2 rows of 20 tiles): tiled_area <= 4 * dirty_area.
        let mut dense = Vec::new();
        for row in 0..2_i32 {
            for col in 0..20_i32 {
                dense.push(DamageRect::new(col * 32 + 4, row * 32 + 4, 20, 20));
            }
        }
        assert!(dense.len() > DAMAGE_TILE_THRESHOLD);
        let tiled = tile_damage_if_fragmented(dense, 640, 64);
        // Horizontal run merging collapses 40 rects into 2 full-width 32px-tall strips!
        assert_eq!(
            tiled,
            vec![
                DamageRect::new(0, 0, 640, 32),
                DamageRect::new(0, 32, 640, 32),
            ]
        );

        // Sparse >32 tiny 2x2 rects scattered in distinct 32x32 tiles:
        // dirty_area = 40 * 4 = 160, tiled_area = 40 * 1024 = 40960 > 160 * 4 => MUST abort!
        let mut sparse = Vec::new();
        for row in 0..4_i32 {
            for col in 0..10_i32 {
                sparse.push(DamageRect::new(col * 64 + 1, row * 64 + 1, 2, 2));
            }
        }
        assert_eq!(sparse.len(), 40);
        let kept = tile_damage_if_fragmented(sparse.clone(), 640, 256);
        assert!(kept.len() <= MAX_COALESCED_RECTS);
        let kept_area: i64 = kept.iter().map(DamageRect::area).sum();
        assert_eq!(kept_area, 160);
    }

    #[test]
    fn engine_persistent_entrypoint_matches_fresh_raster_across_frames_and_resize() {
        use crate::UiEngine;
        use crate::soa::Style;

        let mut engine = UiEngine::new();
        let mut surface = PersistentCpuSurface::new(96, 64);

        let f1 = engine.build_frame([96, 64], 1.0, |ui| {
            ui.row(Style::fill().bg(0x1E1E_2EFF), |ui| {
                ui.label("Alpha");
                ui.spacer();
                let _ = ui.button("Go");
            });
        });
        let d1 = engine.rasterize_tier_c_persistent(&mut surface, &f1);
        assert_eq!(d1, vec![DamageRect::new(0, 0, 96, 64)]);
        assert_eq!(
            UiEngine::golden_frame_fnv1a(surface.pixels_rgba8()),
            UiEngine::golden_frame_fnv1a(&engine.rasterize_tier_c_rgba8(96, 64, &f1))
        );

        // Identical frame hits idle skip.
        let f_idle = engine.build_frame([96, 64], 1.0, |ui| {
            ui.row(Style::fill().bg(0x1E1E_2EFF), |ui| {
                ui.label("Alpha");
                ui.spacer();
                let _ = ui.button("Go");
            });
        });
        assert!(f_idle.skipped_idle);
        assert!(
            engine
                .rasterize_tier_c_persistent(&mut surface, &f_idle)
                .is_empty()
        );

        // Partial text mutation + resize parity.
        let f2 = engine.build_frame([96, 64], 1.0, |ui| {
            ui.row(Style::fill().bg(0x1E1E_2EFF), |ui| {
                ui.label("Beta!");
                ui.spacer();
                let _ = ui.button("Go");
            });
        });
        assert!(!f2.skipped_idle);
        let _ = engine.rasterize_tier_c_persistent(&mut surface, &f2);
        let full_f2 = UiFrameOutput {
            damage: vec![DamageRect::new(0, 0, 96, 64)],
            ..f2
        };
        assert_eq!(
            UiEngine::golden_frame_fnv1a(surface.pixels_rgba8()),
            UiEngine::golden_frame_fnv1a(&engine.rasterize_tier_c_rgba8(96, 64, &full_f2))
        );

        surface.resize(128, 64);
        let f3 = engine.build_frame([128, 64], 1.0, |ui| {
            ui.row(Style::fill().bg(0x2427_3AFF), |ui| {
                ui.label("Resized");
            });
        });
        let d3 = engine.rasterize_tier_c_persistent(&mut surface, &f3);
        assert_eq!(d3, vec![DamageRect::new(0, 0, 128, 64)]);
        assert_eq!(
            UiEngine::golden_frame_fnv1a(surface.pixels_rgba8()),
            UiEngine::golden_frame_fnv1a(&engine.rasterize_tier_c_rgba8(128, 64, &f3))
        );
    }
}
