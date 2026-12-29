//! 8-lane SoA R-tree `BoundsTree` for Z-layer coalescing (splitting PSO-1 Front-to-Back opaque
//! instances from PSO-2 Back-to-Front alpha instances) and Slug-style $xy$-monotone quadratic
//! Bezier `16x16` `PathTile` binner + exact horizontal-ray winding evaluator.

use mia_gpu::{PrimKind, UberPrimitiveInstance};

/// Side length in physical pixels of one Slug vector path bin tile (`16x16 px`).
pub const SLUG_TILE_SIZE: i32 = 16;

const LANE_WIDTH: usize = 8;

#[derive(Debug, Clone, Copy)]
struct BoundsNode8 {
    min_x: [i32; LANE_WIDTH],
    min_y: [i32; LANE_WIDTH],
    max_x: [i32; LANE_WIDTH],
    max_y: [i32; LANE_WIDTH],
    max_order: [u32; LANE_WIDTH],
    child: [u32; LANE_WIDTH],
    len: u8,
    is_leaf: bool,
}

impl Default for BoundsNode8 {
    fn default() -> Self {
        Self {
            min_x: [0; LANE_WIDTH],
            min_y: [0; LANE_WIDTH],
            max_x: [0; LANE_WIDTH],
            max_y: [0; LANE_WIDTH],
            max_order: [0; LANE_WIDTH],
            child: [0; LANE_WIDTH],
            len: 0,
            is_leaf: true,
        }
    }
}

/// 8-lane Structure-of-Arrays spatial R-tree assigning monotonic `z_order` depth keys so
/// non-overlapping sibling subtrees share identical Z-layers and batch together.
#[derive(Debug, Clone)]
pub struct BoundsTree {
    nodes: Vec<BoundsNode8>,
    root: u32,
    query_stack: Vec<u32>,
    path_stack: Vec<(u32, usize)>,
}

impl Default for BoundsTree {
    fn default() -> Self {
        Self::new()
    }
}

impl BoundsTree {
    /// Pre-reserves an 8-lane `BoundsTree` capable of indexing `8,192` primitives without growth.
    #[must_use]
    pub fn new() -> Self {
        let mut nodes = Vec::with_capacity(2_048);
        nodes.push(BoundsNode8::default());
        Self {
            nodes,
            root: 0,
            query_stack: Vec::with_capacity(64),
            path_stack: Vec::with_capacity(32),
        }
    }

    /// Resets the tree for a new frame while retaining node capacity.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.nodes.push(BoundsNode8::default());
        self.root = 0;
    }

    /// Assigns the minimum valid monotonic `z_order` (`>= 1`) strictly greater than any
    /// overlapping previously inserted `[x, y, w, h]` AABB, then inserts the AABB.
    pub fn insert(&mut self, rect_px: [i32; 4]) -> u32 {
        let [x, y, w, h] = rect_px;
        if w <= 0 || h <= 0 {
            return 1;
        }
        let aabb = [x, y, x.saturating_add(w), y.saturating_add(h)];
        let max_overlap = self.query_max_overlapping_order(aabb);
        let assigned = max_overlap.saturating_add(1);
        self.insert_aabb(aabb, assigned);
        assigned
    }

    fn query_max_overlapping_order(&mut self, aabb: [i32; 4]) -> u32 {
        self.query_stack.clear();
        self.query_stack.push(self.root);
        let mut best = 0u32;

        while let Some(node_idx) = self.query_stack.pop() {
            if let Some(node) = self.nodes.get(node_idx as usize).copied() {
                scan_overlapping_lanes(&node, aabb, &mut best, &mut self.query_stack);
            }
        }
        best
    }

    fn insert_aabb(&mut self, aabb: [i32; 4], order: u32) {
        self.path_stack.clear();
        let mut cur = self.root;

        loop {
            let Some(node) = self.nodes.get(cur as usize).copied() else {
                return;
            };
            if node.is_leaf {
                break;
            }
            let lane = choose_best_lane(&node, aabb);
            if let Some(nm) = self.nodes.get_mut(cur as usize) {
                expand_lane_aabb(nm, lane, aabb, order);
            }
            self.path_stack.push((cur, lane));
            cur = node.child[lane];
        }

        let cur_len = self
            .nodes
            .get(cur as usize)
            .map_or(0, |n| usize::from(n.len));
        if cur_len < LANE_WIDTH {
            if let Some(leaf) = self.nodes.get_mut(cur as usize) {
                write_lane(leaf, cur_len, aabb, order, 0);
                leaf.len = (cur_len + 1) as u8;
            }
            return;
        }
        self.split_and_propagate(cur, aabb, order, 0, true);
    }

    fn split_and_propagate(
        &mut self,
        full_idx: u32,
        extra_aabb: [i32; 4],
        extra_order: u32,
        extra_child: u32,
        is_leaf: bool,
    ) {
        let Some(old) = self.nodes.get(full_idx as usize).copied() else {
            return;
        };
        let mut left = BoundsNode8 {
            is_leaf,
            len: 4,
            ..BoundsNode8::default()
        };
        let mut right = BoundsNode8 {
            is_leaf,
            len: 5,
            ..BoundsNode8::default()
        };

        for i in 0..4 {
            let a = [old.min_x[i], old.min_y[i], old.max_x[i], old.max_y[i]];
            write_lane(&mut left, i, a, old.max_order[i], old.child[i]);
        }
        for i in 4..LANE_WIDTH {
            let a = [old.min_x[i], old.min_y[i], old.max_x[i], old.max_y[i]];
            write_lane(&mut right, i - 4, a, old.max_order[i], old.child[i]);
        }
        write_lane(&mut right, 4, extra_aabb, extra_order, extra_child);

        let left_sum = summarize_node(&left);
        let right_sum = summarize_node(&right);
        if let Some(slot) = self.nodes.get_mut(full_idx as usize) {
            *slot = left;
        }
        let right_idx = self.nodes.len() as u32;
        self.nodes.push(right);

        if let Some((parent_idx, parent_lane)) = self.path_stack.pop() {
            if let Some(pm) = self.nodes.get_mut(parent_idx as usize) {
                write_lane(pm, parent_lane, left_sum.0, left_sum.1, full_idx);
                let plen = usize::from(pm.len);
                if plen < LANE_WIDTH {
                    write_lane(pm, plen, right_sum.0, right_sum.1, right_idx);
                    pm.len = (plen + 1) as u8;
                    return;
                }
            }
            self.split_and_propagate(parent_idx, right_sum.0, right_sum.1, right_idx, false);
        } else {
            let mut new_root = BoundsNode8 {
                is_leaf: false,
                len: 2,
                ..BoundsNode8::default()
            };
            write_lane(&mut new_root, 0, left_sum.0, left_sum.1, full_idx);
            write_lane(&mut new_root, 1, right_sum.0, right_sum.1, right_idx);
            self.root = self.nodes.len() as u32;
            self.nodes.push(new_root);
        }
    }
}

fn scan_overlapping_lanes(
    node: &BoundsNode8,
    aabb: [i32; 4],
    best: &mut u32,
    stack: &mut Vec<u32>,
) {
    let count = usize::from(node.len).min(LANE_WIDTH);
    for lane in 0..count {
        if node.max_order[lane] <= *best {
            continue;
        }
        let overlaps = aabb[0] < node.max_x[lane]
            && aabb[2] > node.min_x[lane]
            && aabb[1] < node.max_y[lane]
            && aabb[3] > node.min_y[lane];
        if !overlaps {
            continue;
        }
        if node.is_leaf {
            *best = (*best).max(node.max_order[lane]);
        } else {
            stack.push(node.child[lane]);
        }
    }
}

fn choose_best_lane(node: &BoundsNode8, aabb: [i32; 4]) -> usize {
    let count = usize::from(node.len).clamp(1, LANE_WIDTH);
    let mut best_lane = 0usize;
    let mut best_growth = i64::MAX;

    for i in 0..count {
        let cur_w = i64::from(node.max_x[i]) - i64::from(node.min_x[i]);
        let cur_h = i64::from(node.max_y[i]) - i64::from(node.min_y[i]);
        let cur_area = cur_w.max(0) * cur_h.max(0);

        let ux0 = i64::from(node.min_x[i].min(aabb[0]));
        let uy0 = i64::from(node.min_y[i].min(aabb[1]));
        let ux1 = i64::from(node.max_x[i].max(aabb[2]));
        let uy1 = i64::from(node.max_y[i].max(aabb[3]));
        let growth = (ux1 - ux0).max(0) * (uy1 - uy0).max(0) - cur_area;
        if growth < best_growth {
            best_growth = growth;
            best_lane = i;
        }
    }
    best_lane
}

fn expand_lane_aabb(node: &mut BoundsNode8, lane: usize, aabb: [i32; 4], order: u32) {
    node.min_x[lane] = node.min_x[lane].min(aabb[0]);
    node.min_y[lane] = node.min_y[lane].min(aabb[1]);
    node.max_x[lane] = node.max_x[lane].max(aabb[2]);
    node.max_y[lane] = node.max_y[lane].max(aabb[3]);
    node.max_order[lane] = node.max_order[lane].max(order);
}

fn write_lane(node: &mut BoundsNode8, lane: usize, aabb: [i32; 4], order: u32, child: u32) {
    node.min_x[lane] = aabb[0];
    node.min_y[lane] = aabb[1];
    node.max_x[lane] = aabb[2];
    node.max_y[lane] = aabb[3];
    node.max_order[lane] = order;
    node.child[lane] = child;
}

fn summarize_node(node: &BoundsNode8) -> ([i32; 4], u32) {
    let count = usize::from(node.len).clamp(1, LANE_WIDTH);
    let mut x0 = node.min_x[0];
    let mut y0 = node.min_y[0];
    let mut x1 = node.max_x[0];
    let mut y1 = node.max_y[0];
    let mut ord = node.max_order[0];
    for i in 1..count {
        x0 = x0.min(node.min_x[i]);
        y0 = y0.min(node.min_y[i]);
        x1 = x1.max(node.max_x[i]);
        y1 = y1.max(node.max_y[i]);
        ord = ord.max(node.max_order[i]);
    }
    ([x0, y0, x1, y1], ord)
}

/// Packs `(PrimKind, bindless_tex_id, clip_radius_px)` into `UberPrimitiveInstance::kind_tex_flags`:
/// - `[3:0]` = `PrimKind`
/// - `[19:4]` = `bindless_tex_id` (`u16`)
/// - `[31:20]` = `clip_radius_q8_4` (`12`-bit Q8.4 physical pixel radius).
#[must_use]
pub fn pack_kind_tex_flags(kind: PrimKind, bindless_tex_id: u16, clip_radius_px: f32) -> u32 {
    let kind_bits = (kind as u32) & 0x0F;
    let tex_bits = u32::from(bindless_tex_id) << 4;
    let clip_q8_4 = ((clip_radius_px.clamp(0.0, 255.0) * 16.0).round() as u32) & 0x0FFF;
    kind_bits | tex_bits | (clip_q8_4 << 20)
}

/// Unpacks `kind_tex_flags` into `(kind_discriminant, bindless_tex_id, clip_radius_px)`.
#[must_use]
pub fn unpack_kind_tex_flags(flags: u32) -> (u8, u16, f32) {
    let kind = (flags & 0x0F) as u8;
    let tex_id = ((flags >> 4) & 0xFFFF) as u16;
    let clip_r = ((flags >> 20) & 0x0FFF) as f32 * (1.0 / 16.0);
    (kind, tex_id, clip_r)
}

/// Returns `true` when `inst` qualifies for PSO-1 Front-to-Back Early-Z opaque submission.
#[must_use]
pub fn is_pso1_opaque_candidate(inst: &UberPrimitiveInstance) -> bool {
    let (kind, _, clip_r) = unpack_kind_tex_flags(inst.kind_tex_flags);
    if kind != (PrimKind::RoundedQuad as u8) || clip_r > 0.0 {
        return false;
    }
    let fill_alpha = inst.color_fill & 0xFF;
    if fill_alpha != 0xFF {
        return false;
    }
    let sharp_corners = inst.param_a.iter().all(|&r| r <= 0.0);
    let has_border = inst.param_b.iter().any(|&b| b > 0.0);
    let border_opaque = !has_border || (inst.color_alt & 0xFF) == 0xFF;
    sharp_corners && border_opaque
}

/// Splits raw instances into PSO-1 Front-to-Back (`z_order` descending) opaque instances and
/// PSO-2 Back-to-Front (`z_order` ascending, stable submission tie-break) alpha instances.
pub fn split_pso_batches(
    raw: &[UberPrimitiveInstance],
    opaque_front_to_back: &mut Vec<UberPrimitiveInstance>,
    alpha_back_to_front: &mut Vec<UberPrimitiveInstance>,
) {
    opaque_front_to_back.clear();
    alpha_back_to_front.clear();

    let mut opaque_tagged = Vec::with_capacity(raw.len() / 2);
    let mut alpha_tagged = Vec::with_capacity(raw.len());

    for (seq, &inst) in raw.iter().enumerate() {
        if is_pso1_opaque_candidate(&inst) {
            opaque_tagged.push((inst.z_order, seq, inst));
        } else {
            alpha_tagged.push((inst.z_order, seq, inst));
        }
    }

    // PSO-1: Front-to-Back (higher z_order first; later sibling seq first on tie).
    opaque_tagged.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, inst) in opaque_tagged {
        opaque_front_to_back.push(inst);
    }

    // PSO-2: Back-to-Front (lower z_order first; earlier seq first on tie).
    alpha_tagged.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, _, inst) in alpha_tagged {
        alpha_back_to_front.push(inst);
    }
}

/// Quadratic Bezier curve segment $B(t) = (1-t)^2 P_0 + 2t(1-t) P_1 + t^2 P_2$ for $t \in [0, 1]$.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuadCurve {
    /// Start on-curve control point `[x, y]`.
    pub p0: [f32; 2],
    /// Off-curve quadratic control point `[x, y]`.
    pub p1: [f32; 2],
    /// End on-curve control point `[x, y]`.
    pub p2: [f32; 2],
}

impl QuadCurve {
    /// Constructs a quadratic Bezier representing a straight line segment `p0 -> p2`.
    #[must_use]
    pub fn line(p0: [f32; 2], p2: [f32; 2]) -> Self {
        Self {
            p0,
            p1: [(p0[0] + p2[0]) * 0.5, (p0[1] + p2[1]) * 0.5],
            p2,
        }
    }
}

/// Subdivides `c` at parameter `t` in `[0.0, 1.0]` via De Casteljau's algorithm.
#[must_use]
pub fn split_quad_at(c: QuadCurve, t: f32) -> (QuadCurve, QuadCurve) {
    let q0 = [
        c.p0[0] + (c.p1[0] - c.p0[0]) * t,
        c.p0[1] + (c.p1[1] - c.p0[1]) * t,
    ];
    let q1 = [
        c.p1[0] + (c.p2[0] - c.p1[0]) * t,
        c.p1[1] + (c.p2[1] - c.p1[1]) * t,
    ];
    let mid = [q0[0] + (q1[0] - q0[0]) * t, q0[1] + (q1[1] - q0[1]) * t];
    (
        QuadCurve {
            p0: c.p0,
            p1: q0,
            p2: mid,
        },
        QuadCurve {
            p0: mid,
            p1: q1,
            p2: c.p2,
        },
    )
}

#[must_use]
fn interior_extremum_t(v0: f32, v1: f32, v2: f32) -> Option<f32> {
    let denom = v0 - 2.0 * v1 + v2;
    if denom.abs() <= 1e-6 {
        return None;
    }
    let t = (v0 - v1) / denom;
    if t > 1e-4 && t < (1.0 - 1e-4) {
        Some(t)
    } else {
        None
    }
}

/// Subdivides an arbitrary [`QuadCurve`] into `1..=3` strictly $xy$-monotone quadratic curves.
pub fn monotonize_quad_curve(curve: QuadCurve, out: &mut Vec<QuadCurve>) {
    let mut y_pieces = [curve; 2];
    let y_count = if let Some(ty) = interior_extremum_t(curve.p0[1], curve.p1[1], curve.p2[1]) {
        let (a, b) = split_quad_at(curve, ty);
        y_pieces[0] = a;
        y_pieces[1] = b;
        2
    } else {
        1
    };

    for &piece in y_pieces.iter().take(y_count) {
        if let Some(tx) = interior_extremum_t(piece.p0[0], piece.p1[0], piece.p2[0]) {
            let (left, right) = split_quad_at(piece, tx);
            out.push(left);
            out.push(right);
        } else {
            out.push(piece);
        }
    }
}

#[must_use]
fn eval_y_monotone_ray_x(px: f32, py: f32, c: QuadCurve) -> f32 {
    let (dir, p0, p1, p2) = if c.p0[1] < c.p2[1] {
        (1.0_f32, c.p0, c.p1, c.p2)
    } else if c.p2[1] < c.p0[1] {
        (-1.0_f32, c.p2, c.p1, c.p0)
    } else {
        return 0.0;
    };

    // Half-open scanline interval [y_min, y_max) guarantees zero vertex double-counting.
    if py < p0[1] || py >= p2[1] {
        return 0.0;
    }

    let y0 = p0[1] - py;
    let y1 = (p1[1] - py).clamp(y0, p2[1] - py);
    let y2 = p2[1] - py;

    // Solve a*t^2 - 2*b*t + y0 = 0 via cancellation-free Citardauq root t = y0 / (b - sqrt(b^2 - a*y0)).
    let a = y0 - 2.0 * y1 + y2;
    let b = y0 - y1;
    let disc = (b * b - a * y0).max(0.0).sqrt();
    let denom = b - disc;
    let t = if denom.abs() > 1e-8 {
        (y0 / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let inv = 1.0 - t;
    let x_curve = inv * inv * p0[0] + 2.0 * inv * t * p1[0] + t * t * p2[0];
    let x_rel = x_curve - px;
    dir * (x_rel + 0.5).clamp(0.0, 1.0)
}

/// Evaluates the exact horizontal-ray (`+X`) fractional quadratic Bezier winding number at
/// physical sample `(px, py)` across `curves` (handles both monotone and non-monotone inputs).
#[must_use]
pub fn eval_quadratic_winding(px: f32, py: f32, curves: &[QuadCurve]) -> f32 {
    let mut winding = 0.0f32;
    for &curve in curves {
        if let Some(ty) = interior_extremum_t(curve.p0[1], curve.p1[1], curve.p2[1]) {
            let (a, b) = split_quad_at(curve, ty);
            winding += eval_y_monotone_ray_x(px, py, a);
            winding += eval_y_monotone_ray_x(px, py, b);
        } else {
            winding += eval_y_monotone_ray_x(px, py, curve);
        }
    }
    winding
}

/// One binned `16x16` (or merged horizontal solid) Slug vector path tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlugPathTile {
    /// Physical tile rectangle `[x, y, w, h]`.
    pub bounds_px: [i32; 4],
    /// Precomputed rightward integer winding backdrop across the entire tile.
    pub backdrop: i32,
    /// Start index in `SlugScene::binned_curves`.
    pub curve_offset: u32,
    /// Number of monotone curves intersecting this tile (`0` = merged solid interior tile).
    pub curve_count: u32,
}

/// Retained per-frame Slug vector curve arena and `16x16 px` adaptive tile binner.
#[derive(Debug, Clone, Default)]
pub struct SlugScene {
    /// Flat array of binned $xy$-monotone quadratic curves referenced by [`SlugPathTile`]s.
    pub binned_curves: Vec<QuadCurve>,
    monotone_scratch: Vec<QuadCurve>,
}

impl SlugScene {
    /// Pre-reserves a [`SlugScene`] curve buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binned_curves: Vec::with_capacity(2_048),
            monotone_scratch: Vec::with_capacity(256),
        }
    }

    /// Resets per-frame binned curve storage while preserving capacity.
    pub fn clear(&mut self) {
        self.binned_curves.clear();
        self.monotone_scratch.clear();
    }

    /// Monotonizes `raw_curves` (transformed by `origin_px` and `scale`) and bins them into
    /// `16x16 px` [`SlugPathTile`]s, discarding empty `0`-winding tiles and merging solid runs.
    pub fn bin_path(
        &mut self,
        raw_curves: &[QuadCurve],
        origin_px: [f32; 2],
        scale: f32,
    ) -> Vec<SlugPathTile> {
        self.monotone_scratch.clear();
        for &c in raw_curves {
            let xformed = QuadCurve {
                p0: [
                    origin_px[0] + c.p0[0] * scale,
                    origin_px[1] + c.p0[1] * scale,
                ],
                p1: [
                    origin_px[0] + c.p1[0] * scale,
                    origin_px[1] + c.p1[1] * scale,
                ],
                p2: [
                    origin_px[0] + c.p2[0] * scale,
                    origin_px[1] + c.p2[1] * scale,
                ],
            };
            monotonize_quad_curve(xformed, &mut self.monotone_scratch);
        }
        if self.monotone_scratch.is_empty() {
            return Vec::new();
        }

        let Some(grid_aabb) = compute_curve_aabb(&self.monotone_scratch) else {
            return Vec::new();
        };
        self.emit_grid_tiles(grid_aabb)
    }

    fn emit_grid_tiles(&mut self, aabb: [f32; 4]) -> Vec<SlugPathTile> {
        let tx0 = ((aabb[0] - 1.0).floor() as i32).div_euclid(SLUG_TILE_SIZE);
        let ty0 = ((aabb[1] - 1.0).floor() as i32).div_euclid(SLUG_TILE_SIZE);
        let tx1 = ((aabb[2] + 1.0).ceil() as i32).div_euclid(SLUG_TILE_SIZE);
        let ty1 = ((aabb[3] + 1.0).ceil() as i32).div_euclid(SLUG_TILE_SIZE);

        let cols = (tx1 - tx0 + 1).clamp(1, 256);
        let rows = (ty1 - ty0 + 1).clamp(1, 256);
        let mut tiles = Vec::new();

        for r in 0..rows {
            let y0 = (ty0 + r) * SLUG_TILE_SIZE;
            let y1 = y0 + SLUG_TILE_SIZE;
            self.emit_tile_row(tx0, cols, y0, y1, &mut tiles);
        }
        tiles
    }

    fn emit_tile_row(
        &mut self,
        tx0: i32,
        cols: i32,
        y0: i32,
        y1: i32,
        out_tiles: &mut Vec<SlugPathTile>,
    ) {
        let mut pending_solid: Option<SlugPathTile> = None;
        for c in 0..cols {
            let x0 = (tx0 + c) * SLUG_TILE_SIZE;
            let tile = self.bin_single_tile([x0, y0, SLUG_TILE_SIZE, y1 - y0]);
            append_or_merge_tile(tile, &mut pending_solid, out_tiles);
        }
        if let Some(solid) = pending_solid.take() {
            out_tiles.push(solid);
        }
    }

    fn bin_single_tile(&mut self, bounds_px: [i32; 4]) -> SlugPathTile {
        let [x0, y0, w, h] = bounds_px;
        let fy0 = y0 as f32;
        let fy1 = (y0 + h) as f32;
        let fx0 = (x0 as f32) - 0.5;
        let fx1 = ((x0 + w) as f32) + 0.5;

        let curve_offset = self.binned_curves.len() as u32;
        let mut backdrop = 0i32;
        for &mc in &self.monotone_scratch {
            classify_curve_for_tile(
                mc,
                [fx0, fy0, fx1, fy1],
                &mut backdrop,
                &mut self.binned_curves,
            );
        }
        let curve_count = (self.binned_curves.len() as u32) - curve_offset;
        SlugPathTile {
            bounds_px,
            backdrop,
            curve_offset,
            curve_count,
        }
    }
}

fn classify_curve_for_tile(
    mc: QuadCurve,
    tile_box: [f32; 4],
    backdrop: &mut i32,
    out_curves: &mut Vec<QuadCurve>,
) {
    let [fx0, fy0, fx1, fy1] = tile_box;
    let cy_min = mc.p0[1].min(mc.p2[1]);
    let cy_max = mc.p0[1].max(mc.p2[1]);
    if cy_max <= fy0 || cy_min >= fy1 {
        return;
    }
    let cx_min = mc.p0[0].min(mc.p2[0]);
    let cx_max = mc.p0[0].max(mc.p2[0]);
    if cx_max <= fx0 {
        return;
    }
    if cx_min >= fx1 && cy_min <= fy0 && cy_max >= fy1 {
        *backdrop += if mc.p0[1] < mc.p2[1] { 1 } else { -1 };
    } else {
        out_curves.push(mc);
    }
}

fn append_or_merge_tile(
    tile: SlugPathTile,
    pending_solid: &mut Option<SlugPathTile>,
    out_tiles: &mut Vec<SlugPathTile>,
) {
    if tile.curve_count == 0 && tile.backdrop == 0 {
        if let Some(solid) = pending_solid.take() {
            out_tiles.push(solid);
        }
        return;
    }
    if tile.curve_count == 0 {
        if let Some(prev) = pending_solid.as_mut()
            && prev.backdrop == tile.backdrop
            && prev.bounds_px[0] + prev.bounds_px[2] == tile.bounds_px[0]
        {
            prev.bounds_px[2] += tile.bounds_px[2];
            return;
        }
        if let Some(solid) = pending_solid.take() {
            out_tiles.push(solid);
        }
        *pending_solid = Some(tile);
    } else {
        if let Some(solid) = pending_solid.take() {
            out_tiles.push(solid);
        }
        out_tiles.push(tile);
    }
}

fn compute_curve_aabb(curves: &[QuadCurve]) -> Option<[f32; 4]> {
    let first = curves.first()?;
    let mut x0 = first.p0[0].min(first.p2[0]);
    let mut y0 = first.p0[1].min(first.p2[1]);
    let mut x1 = first.p0[0].max(first.p2[0]);
    let mut y1 = first.p0[1].max(first.p2[1]);
    for c in &curves[1..] {
        x0 = x0.min(c.p0[0].min(c.p2[0]));
        y0 = y0.min(c.p0[1].min(c.p2[1]));
        x1 = x1.max(c.p0[0].max(c.p2[0]));
        y1 = y1.max(c.p0[1].max(c.p2[1]));
    }
    Some([x0, y0, x1, y1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_tree_coalesces_disjoint_siblings_and_orders_overlaps() {
        let mut tree = BoundsTree::new();

        // 24 non-overlapping toolbar buttons all share z_order == 1!
        for i in 0..24i32 {
            let z = tree.insert([i * 40, 0, 36, 28]);
            assert_eq!(z, 1);
        }

        // Overlapping popover increments strictly above underlying layers.
        let z_card = tree.insert([20, 10, 120, 80]);
        assert_eq!(z_card, 2);
        let z_badge = tree.insert([50, 20, 24, 16]);
        assert_eq!(z_badge, 3);
    }

    #[test]
    fn pso_splitter_orders_opaque_front_to_back_and_alpha_back_to_front() {
        let mk = |z: u32, radius: f32, fill: u32| UberPrimitiveInstance {
            bounds_px: [0.0, 0.0, 100.0, 50.0],
            clip_px: [0.0, 0.0, 200.0, 200.0],
            param_a: [radius; 4],
            param_b: [0.0; 4],
            color_fill: fill,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 0.0),
            z_order: z,
        };

        let raw = vec![
            mk(1, 0.0, 0x1E1E_2EFF), // sharp opaque bg
            mk(2, 6.0, 0x2427_3AFF), // rounded alpha/AA card
            mk(3, 0.0, 0x363A_4FFF), // sharp opaque front panel
            mk(4, 0.0, 0x0000_0080), // translucent overlay
        ];

        let mut opaque = Vec::new();
        let mut alpha = Vec::new();
        split_pso_batches(&raw, &mut opaque, &mut alpha);

        assert_eq!(opaque.len(), 2);
        assert_eq!(opaque[0].z_order, 3);
        assert_eq!(opaque[1].z_order, 1);

        assert_eq!(alpha.len(), 2);
        assert_eq!(alpha[0].z_order, 2);
        assert_eq!(alpha[1].z_order, 4);
    }

    #[test]
    fn slug_winding_and_16x16_binner_evaluate_closed_contours_and_merge_solid_spans() {
        // Clockwise 64x48 rectangle [10..74] x [10..58]:
        // Top (10,10)->(74,10), Right (74,10)->(74,58), Bottom (74,58)->(10,58), Left (10,58)->(10,10).
        let square = [
            QuadCurve::line([10.0, 10.0], [74.0, 10.0]),
            QuadCurve::line([74.0, 10.0], [74.0, 58.0]),
            QuadCurve::line([74.0, 58.0], [10.0, 58.0]),
            QuadCurve::line([10.0, 58.0], [10.0, 10.0]),
        ];

        assert!((eval_quadratic_winding(32.0, 32.0, &square) - 1.0).abs() < 1e-5);
        assert!(eval_quadratic_winding(5.0, 32.0, &square).abs() < 1e-5);
        assert!(eval_quadratic_winding(80.0, 32.0, &square).abs() < 1e-5);
        // Exact right boundary center x = 74.0 gives 0.5 fractional AA coverage!
        assert!((eval_quadratic_winding(74.0, 32.0, &square) - 0.5).abs() < 1e-5);

        let mut scene = SlugScene::new();
        let tiles = scene.bin_path(&square, [0.0, 0.0], 1.0);
        assert!(!tiles.is_empty());
        // Interior row [16..32] across x=[16..64] has zero curves and merges into a wide solid tile!
        let has_merged_solid = tiles
            .iter()
            .any(|t| t.curve_count == 0 && t.backdrop != 0 && t.bounds_px[2] >= 32);
        assert!(has_merged_solid);
    }
}
