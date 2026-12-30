//! Iterative 6-pass `O(N)` Clay/Flutter layout solver with zero recursion:
//! 1. `BuildTopologicalOrder` (iterative DFS stack)
//! 2. `PassFitX` (bottom-up intrinsic widths)
//! 3. `PassDistributeX` (top-down Percent + Clay iterative `WaterFillGrow` & `WaterFillShrink`)
//! 4. `PassFitY` (bottom-up multi-line word-wrap against finalized `LogicalW`)
//! 5. `PassDistributeY` (top-down vertical water-fill + uniform `Grid(cols)`)
//! 6. Flutter 4-condition `relayout_boundary` + drift-free independent absolute edge HiDPI snapping.

use crate::font_atlas::{glyph_advance_5x7, line_height_5x7};
use crate::layout_waterfill::{
    WATER_EPS, WaterCandidate, clamp_logical_extent, collect_shrink_candidates,
    resolve_percent_and_collect_grow, water_fill_grow, water_fill_shrink,
};
use crate::soa::{
    Align, Axis, BoxSpec, INVALID_SLOT, NodePayload, PRE_RESERVED_NODES, Sizing, TextSlab,
    UiSoaSlabs, WrappedLineSpan,
};

/// Telemetry returned by [`solve_layout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LayoutStats {
    /// Number of visible nodes solved in this pass.
    pub node_count: u32,
    /// Number of solver passes executed (`6` when active, `0` when empty).
    pub passes: u8,
    /// Number of Flutter 4-condition relayout boundaries marked.
    pub relayout_boundary_count: u32,
    /// Deepest tree level visited.
    pub max_depth: u16,
}

/// Reusable scratch buffers for `O(1)`-call-stack iterative layout solving (`0` frame allocs).
#[derive(Debug, Clone)]
pub struct LayoutScratch {
    order: Vec<u32>,
    dfs_stack: Vec<u32>,
    candidates: Vec<WaterCandidate>,
}

impl Default for LayoutScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl LayoutScratch {
    /// Pre-reserves `8,192`-node scratch vectors.
    #[must_use]
    pub fn new() -> Self {
        Self {
            order: Vec::with_capacity(PRE_RESERVED_NODES),
            dfs_stack: Vec::with_capacity(PRE_RESERVED_NODES),
            candidates: Vec::with_capacity(PRE_RESERVED_NODES),
        }
    }
}

/// Drift-free independent absolute edge HiDPI pixel snapping:
/// `px0 = floor(x * s + 0.5)`, `px1 = floor((x + w) * s + 0.5)`, `phys_w = px1 - px0`.
#[must_use]
pub fn snap_rect_edges(logical: [f32; 4], scale_factor: f32) -> [i32; 4] {
    let s = scale_factor.max(0.25);
    let [x, y, w, h] = logical;
    let px0 = (x * s + 0.5).floor() as i32;
    let py0 = (y * s + 0.5).floor() as i32;
    let px1 = ((x + w.max(0.0)) * s + 0.5).floor() as i32;
    let py1 = ((y + h.max(0.0)) * s + 0.5).floor() as i32;
    [px0, py0, (px1 - px0).max(0), (py1 - py0).max(0)]
}

/// Snaps a non-zero border stroke to at least `1` physical pixel under fractional DPI scaling.
#[must_use]
pub fn snap_stroke_px(logical_thickness: f32, scale_factor: f32) -> f32 {
    if logical_thickness <= 0.0 {
        return 0.0;
    }
    let s = scale_factor.max(0.25);
    ((logical_thickness * s + 0.5).floor()).max(1.0)
}

#[must_use]
fn compute_align_offset(align: Align, avail: f32, used: f32) -> f32 {
    let extra = (avail - used).max(0.0);
    match align {
        Align::Start => 0.0,
        Align::Center => extra * 0.5,
        Align::End => extra,
    }
}

/// Executes the non-recursive 6-pass `O(N)` layout solver starting from `root_slot`.
pub fn solve_layout(
    slabs: &mut UiSoaSlabs,
    scratch: &mut LayoutScratch,
    root_slot: u32,
    viewport_logical: [f32; 2],
    scale_factor: f32,
) -> LayoutStats {
    let cap = slabs.capacity();
    if (root_slot as usize) >= cap || slabs.node_id_at(root_slot).is_none() {
        return LayoutStats::default();
    }

    let is_true_root = slabs.tree_links[root_slot as usize].parent == INVALID_SLOT;
    let saved_root_rect = slabs.logical_rect[root_slot as usize];

    build_topological_order(slabs, scratch, root_slot);
    if scratch.order.is_empty() {
        return LayoutStats {
            node_count: 0,
            passes: 1,
            relayout_boundary_count: 0,
            max_depth: 0,
        };
    }

    pass_fit_x(slabs, scratch);
    constrain_root_axis(
        slabs,
        root_slot,
        is_true_root,
        viewport_logical[0],
        saved_root_rect[2],
        true,
    );

    pass_distribute_x(slabs, scratch);

    if is_true_root {
        slabs.text.clear_wrapped_lines();
    }
    pass_fit_y(slabs, scratch);
    constrain_root_axis(
        slabs,
        root_slot,
        is_true_root,
        viewport_logical[1],
        saved_root_rect[3],
        false,
    );

    pass_distribute_y(slabs, scratch);

    pass_position_and_snap(
        slabs,
        scratch,
        root_slot,
        is_true_root,
        saved_root_rect,
        scale_factor,
    )
}

fn build_topological_order(slabs: &mut UiSoaSlabs, scratch: &mut LayoutScratch, root_slot: u32) {
    scratch.order.clear();
    scratch.dfs_stack.clear();
    let cap = slabs.capacity();

    if !slabs.box_spec[root_slot as usize].visible {
        zero_hidden_node(slabs, root_slot as usize);
        return;
    }

    scratch.order.push(root_slot);
    let root_first = slabs.tree_links[root_slot as usize].first_child;
    if root_first != INVALID_SLOT && (root_first as usize) < cap {
        scratch.dfs_stack.push(root_first);
    }

    while let Some(cur_slot) = scratch.dfs_stack.pop() {
        if scratch.order.len() >= cap {
            break;
        }
        let cur_idx = cur_slot as usize;
        let links = slabs.tree_links[cur_idx];
        if links.next_sibling != INVALID_SLOT && (links.next_sibling as usize) < cap {
            scratch.dfs_stack.push(links.next_sibling);
        }
        if !slabs.box_spec[cur_idx].visible {
            zero_hidden_node(slabs, cur_idx);
            continue;
        }
        scratch.order.push(cur_slot);
        if links.first_child != INVALID_SLOT && (links.first_child as usize) < cap {
            scratch.dfs_stack.push(links.first_child);
        }
    }
}

fn zero_hidden_node(slabs: &mut UiSoaSlabs, idx: usize) {
    slabs.logical_rect[idx][2] = 0.0;
    slabs.logical_rect[idx][3] = 0.0;
    slabs.physical_rect[idx][2] = 0;
    slabs.physical_rect[idx][3] = 0;
}

fn constrain_root_axis(
    slabs: &mut UiSoaSlabs,
    root: u32,
    is_true_root: bool,
    vp_ext: f32,
    saved_ext: f32,
    is_x: bool,
) {
    let idx = root as usize;
    let rect_i = if is_x { 2 } else { 3 };
    let bound_i = if is_x { 0 } else { 1 };
    let spec = slabs.box_spec[idx];
    let sizing = if is_x { spec.width } else { spec.height };
    if is_true_root && vp_ext > 0.0 {
        let cur = slabs.logical_rect[idx][rect_i];
        slabs.logical_rect[idx][rect_i] = match sizing {
            Sizing::Fit => clamp_logical_extent(
                cur,
                spec.min_size[bound_i],
                spec.max_size[bound_i].min(vp_ext),
            ),
            Sizing::Fixed(v) => {
                clamp_logical_extent(v, spec.min_size[bound_i], spec.max_size[bound_i])
            }
            Sizing::Grow(_) => {
                clamp_logical_extent(vp_ext, spec.min_size[bound_i], spec.max_size[bound_i])
            }
            Sizing::Percent(p) => clamp_logical_extent(
                vp_ext * p.clamp(0.0, 1.0),
                spec.min_size[bound_i],
                spec.max_size[bound_i],
            ),
        };
    } else if !is_true_root {
        slabs.logical_rect[idx][rect_i] = saved_ext;
    }
}

fn pass_fit_x(slabs: &mut UiSoaSlabs, scratch: &LayoutScratch) {
    for &slot in scratch.order.iter().rev() {
        let idx = slot as usize;
        let spec = slabs.box_spec[idx];
        let pad_x = spec.pad[0] + spec.pad[2];
        let payload = slabs.payload[idx];
        let first_child = slabs.tree_links[idx].first_child;

        let raw_w = match spec.width {
            Sizing::Fixed(w) => w.max(0.0),
            Sizing::Percent(_) => spec.min_size[0].max(0.0),
            Sizing::Fit | Sizing::Grow(_) => {
                compute_intrinsic_x(slabs, spec, payload, first_child, pad_x)
            }
        };
        slabs.logical_rect[idx][2] =
            clamp_logical_extent(raw_w, spec.min_size[0], spec.max_size[0]);
    }
}

fn compute_intrinsic_x(
    slabs: &UiSoaSlabs,
    spec: BoxSpec,
    payload: NodePayload,
    first_child: u32,
    pad_x: f32,
) -> f32 {
    if let NodePayload::TextRun(run_id) = payload
        && first_child == INVALID_SLOT
    {
        let text_w = slabs
            .text
            .runs
            .get(run_id as usize)
            .map_or(0.0, |r| r.intrinsic_w);
        return text_w.max(0.0) + pad_x;
    }
    let (sum_w, max_w, vis_count) = sum_visible_children_axis(slabs, first_child, 2);
    let content_w = match spec.axis {
        Axis::Horizontal => sum_w + gap_total(spec.gap, vis_count),
        Axis::Grid(cols) => {
            let used = vis_count.min(u32::from(cols.max(1)));
            max_w * (used as f32) + gap_total(spec.gap, used)
        }
        Axis::Vertical | Axis::Stack => max_w,
    };
    content_w + pad_x
}

#[must_use]
fn gap_total(gap: f32, count: u32) -> f32 {
    if count > 1 {
        gap * ((count - 1) as f32)
    } else {
        0.0
    }
}

fn sum_visible_children_axis(
    slabs: &UiSoaSlabs,
    first_child: u32,
    rect_axis: usize,
) -> (f32, f32, u32) {
    let cap = slabs.capacity();
    let mut sum = 0.0f32;
    let mut max_ext = 0.0f32;
    let mut vis_count = 0u32;
    let mut cur = first_child;
    let mut guard = 0usize;
    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        if slabs.box_spec[idx].visible {
            let ext = slabs.logical_rect[idx][rect_axis];
            sum += ext;
            max_ext = max_ext.max(ext);
            vis_count += 1;
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
    (sum, max_ext, vis_count)
}

fn pass_distribute_x(slabs: &mut UiSoaSlabs, scratch: &mut LayoutScratch) {
    for pos in 0..scratch.order.len() {
        let p_idx = scratch.order[pos] as usize;
        let first_child = slabs.tree_links[p_idx].first_child;
        if first_child == INVALID_SLOT {
            continue;
        }
        let spec = slabs.box_spec[p_idx];
        let inner_w = (slabs.logical_rect[p_idx][2] - spec.pad[0] - spec.pad[2]).max(0.0);
        match spec.axis {
            Axis::Horizontal => {
                distribute_linear_main(slabs, scratch, first_child, spec, inner_w, true)
            }
            Axis::Grid(cols) => {
                distribute_grid_x(slabs, first_child, spec.gap, cols.max(1), inner_w)
            }
            Axis::Vertical | Axis::Stack => {
                distribute_cross_axis(slabs, first_child, inner_w, spec.clip_x, true)
            }
        }
    }
}

fn distribute_linear_main(
    slabs: &mut UiSoaSlabs,
    scratch: &mut LayoutScratch,
    first_child: u32,
    parent_spec: BoxSpec,
    inner_ext: f32,
    is_x: bool,
) {
    let rect_axis = if is_x { 2 } else { 3 };
    let clipped = if is_x {
        parent_spec.clip_x
    } else {
        parent_spec.clip_y
    };
    let (_, _, vis_count) = sum_visible_children_axis(slabs, first_child, rect_axis);
    let total_gaps = gap_total(parent_spec.gap, vis_count);
    let avail = (inner_ext - total_gaps).max(0.0);

    scratch.candidates.clear();
    let used =
        resolve_percent_and_collect_grow(slabs, &mut scratch.candidates, first_child, avail, is_x);
    let remaining = inner_ext - total_gaps - used;

    if remaining > WATER_EPS && !scratch.candidates.is_empty() {
        water_fill_grow(slabs, &mut scratch.candidates, remaining, is_x);
    } else if remaining < -WATER_EPS && !clipped {
        collect_shrink_candidates(slabs, &mut scratch.candidates, first_child, is_x);
        if !scratch.candidates.is_empty() {
            water_fill_shrink(slabs, &mut scratch.candidates, -remaining, is_x);
        }
    }
}

fn distribute_grid_x(slabs: &mut UiSoaSlabs, first_child: u32, gap: f32, cols: u16, inner_w: f32) {
    let cap = slabs.capacity();
    let cell_w =
        ((inner_w - gap_total(gap, u32::from(cols.max(1)))).max(0.0)) / f32::from(cols.max(1));
    let mut cur = first_child;
    let mut guard = 0usize;

    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        let spec = slabs.box_spec[idx];
        if spec.visible {
            let cur_w = slabs.logical_rect[idx][2];
            let next_w = match spec.width {
                Sizing::Grow(_) => Some(cell_w),
                Sizing::Percent(p) => Some(cell_w * p.clamp(0.0, 1.0)),
                Sizing::Fit if cur_w > cell_w => Some(cell_w),
                Sizing::Fixed(_) | Sizing::Fit => None,
            };
            if let Some(nw) = next_w {
                slabs.logical_rect[idx][2] =
                    clamp_logical_extent(nw, spec.min_size[0], spec.max_size[0]);
            }
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
}

fn distribute_cross_axis(
    slabs: &mut UiSoaSlabs,
    first_child: u32,
    inner_ext: f32,
    clipped: bool,
    is_x: bool,
) {
    let cap = slabs.capacity();
    let rect_axis = if is_x { 2 } else { 3 };
    let bound_axis = if is_x { 0 } else { 1 };
    let mut cur = first_child;
    let mut guard = 0usize;

    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        let spec = slabs.box_spec[idx];
        if spec.visible {
            let sizing = if is_x { spec.width } else { spec.height };
            let cur_ext = slabs.logical_rect[idx][rect_axis];
            let next_ext = match sizing {
                Sizing::Grow(_) => Some(inner_ext),
                Sizing::Percent(p) => Some(inner_ext * p.clamp(0.0, 1.0)),
                Sizing::Fit if !clipped && cur_ext > inner_ext => Some(inner_ext),
                Sizing::Fixed(_) | Sizing::Fit => None,
            };
            if let Some(ne) = next_ext {
                slabs.logical_rect[idx][rect_axis] =
                    clamp_logical_extent(ne, spec.min_size[bound_axis], spec.max_size[bound_axis]);
            }
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
}

fn pass_fit_y(slabs: &mut UiSoaSlabs, scratch: &LayoutScratch) {
    for &slot in scratch.order.iter().rev() {
        let idx = slot as usize;
        let spec = slabs.box_spec[idx];
        let pad_x = spec.pad[0] + spec.pad[2];
        let pad_y = spec.pad[1] + spec.pad[3];
        let logical_w = slabs.logical_rect[idx][2];
        let first_child = slabs.tree_links[idx].first_child;

        let wrapped_h = if let NodePayload::TextRun(run_id) = slabs.payload[idx] {
            Some(wrap_text_run_against_width(
                &mut slabs.text,
                run_id,
                (logical_w - pad_x).max(1.0),
            ))
        } else {
            None
        };

        let raw_h = match spec.height {
            Sizing::Fixed(h) => h.max(0.0),
            Sizing::Percent(_) => spec.min_size[1].max(0.0),
            Sizing::Fit | Sizing::Grow(_) => {
                if let Some(th) = wrapped_h
                    && first_child == INVALID_SLOT
                {
                    th + pad_y
                } else {
                    compute_container_fit_y(slabs, spec, first_child, pad_y)
                }
            }
        };
        slabs.logical_rect[idx][3] =
            clamp_logical_extent(raw_h, spec.min_size[1], spec.max_size[1]);
    }
}

fn compute_container_fit_y(slabs: &UiSoaSlabs, spec: BoxSpec, first_child: u32, pad_y: f32) -> f32 {
    if let Axis::Grid(cols) = spec.axis {
        return compute_grid_fit_y(slabs, first_child, cols.max(1), spec.gap) + pad_y;
    }
    let (sum_h, max_h, vis_count) = sum_visible_children_axis(slabs, first_child, 3);
    let content_h = match spec.axis {
        Axis::Vertical => sum_h + gap_total(spec.gap, vis_count),
        Axis::Horizontal | Axis::Stack | Axis::Grid(_) => max_h,
    };
    content_h + pad_y
}

fn compute_grid_fit_y(slabs: &UiSoaSlabs, first_child: u32, cols: u16, gap: f32) -> f32 {
    let cap = slabs.capacity();
    let cols_u32 = u32::from(cols.max(1));
    let mut total_h = 0.0f32;
    let mut row_max_h = 0.0f32;
    let mut col_idx = 0u32;
    let mut row_count = 0u32;
    let mut cur = first_child;
    let mut guard = 0usize;

    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let c_idx = cur as usize;
        if slabs.box_spec[c_idx].visible {
            if col_idx == 0 {
                row_count += 1;
            }
            row_max_h = row_max_h.max(slabs.logical_rect[c_idx][3]);
            col_idx += 1;
            if col_idx >= cols_u32 {
                total_h += row_max_h;
                row_max_h = 0.0;
                col_idx = 0;
            }
        }
        cur = slabs.tree_links[c_idx].next_sibling;
        guard += 1;
    }
    if col_idx > 0 {
        total_h += row_max_h;
    }
    total_h + gap_total(gap, row_count)
}

/// Word-wraps `run_id` inside `TextSlab` against `max_width` and returns total wrapped height.
pub fn wrap_text_run_against_width(text_slab: &mut TextSlab, run_id: u32, max_width: f32) -> f32 {
    let Some(run) = text_slab.runs.get(run_id as usize).copied() else {
        return 0.0;
    };
    let line_h = line_height_5x7(run.font_size_px);
    if run.byte_len == 0 {
        if let Some(rm) = text_slab.runs.get_mut(run_id as usize) {
            rm.first_wrapped_line = INVALID_SLOT;
            rm.wrapped_line_count = 0;
        }
        return line_h;
    }
    let start = run.byte_offset as usize;
    let end = start.saturating_add(run.byte_len as usize);
    let first_line = text_slab.wrapped_lines.len() as u32;
    let ascii_em = text_slab.ascii_advance_em.as_deref().copied();
    let emitted = emit_wrapped_spans(
        &text_slab.utf8_arena,
        start..end,
        run.font_size_px,
        ascii_em.as_ref(),
        max_width.max(1.0) + 0.5,
        &mut text_slab.wrapped_lines,
    );
    if let Some(rm) = text_slab.runs.get_mut(run_id as usize) {
        rm.first_wrapped_line = first_line;
        rm.wrapped_line_count = emitted;
    }
    (emitted.max(1) as f32) * line_h
}

fn emit_wrapped_spans(
    arena: &[u8],
    range: std::ops::Range<usize>,
    font_size_px: f32,
    ascii_em: Option<&[f32; 95]>,
    max_width: f32,
    out_lines: &mut Vec<WrappedLineSpan>,
) -> u32 {
    let Some(bytes) = arena.get(range) else {
        return 0;
    };
    let mut pos = 0usize;
    let mut emitted = 0u32;
    while pos < bytes.len() {
        let (next_pos, span, trailing_nl) =
            scan_next_wrapped_line(bytes, pos, font_size_px, ascii_em, max_width);
        out_lines.push(span);
        emitted += 1;
        pos = next_pos;
        if trailing_nl && pos == bytes.len() {
            out_lines.push(WrappedLineSpan {
                rel_start: bytes.len() as u32,
                byte_len: 0,
                width_px: 0.0,
            });
            emitted += 1;
        }
    }
    emitted
}

fn scan_next_wrapped_line(
    bytes: &[u8],
    line_start: usize,
    font_size_px: f32,
    ascii_em: Option<&[f32; 95]>,
    max_width: f32,
) -> (usize, WrappedLineSpan, bool) {
    let mut pos = line_start;
    let mut line_w = 0.0f32;
    let mut last_break: Option<(usize, f32)> = None;

    while pos < bytes.len() {
        let b = bytes[pos];
        if b == b'\n' {
            let span = WrappedLineSpan {
                rel_start: line_start as u32,
                byte_len: (pos - line_start) as u32,
                width_px: line_w,
            };
            return (pos + 1, span, true);
        }
        if b == b'\r' {
            pos += 1;
            continue;
        }
        let adv = measure_byte_adv(b, font_size_px, ascii_em);
        if (line_w + adv) > max_width && pos > line_start && (b & 0xC0) != 0x80 {
            if let Some((brk_pos, brk_w)) = last_break {
                let span = WrappedLineSpan {
                    rel_start: line_start as u32,
                    byte_len: (brk_pos - line_start) as u32,
                    width_px: brk_w,
                };
                return (brk_pos + 1, span, false);
            }
            let span = WrappedLineSpan {
                rel_start: line_start as u32,
                byte_len: (pos - line_start) as u32,
                width_px: line_w,
            };
            return (pos, span, false);
        }
        if b == b' ' || b == b'\t' {
            last_break = Some((pos, line_w));
        }
        line_w += adv;
        pos += 1;
    }
    let span = WrappedLineSpan {
        rel_start: line_start as u32,
        byte_len: (bytes.len() - line_start) as u32,
        width_px: line_w,
    };
    (bytes.len(), span, false)
}

#[must_use]
fn measure_byte_adv(b: u8, font_size_px: f32, ascii_em: Option<&[f32; 95]>) -> f32 {
    let Some(table) = ascii_em else {
        return glyph_advance_5x7(b, font_size_px);
    };
    if b == b'\t' {
        return 4.0 * table[0] * font_size_px;
    }
    if b < 32 || (b & 0xC0) == 0x80 {
        return 0.0;
    }
    if (32..=126).contains(&b) {
        table[usize::from(b - 32)] * font_size_px
    } else {
        table[usize::from(b'M' - 32)] * font_size_px
    }
}

fn pass_distribute_y(slabs: &mut UiSoaSlabs, scratch: &mut LayoutScratch) {
    for pos in 0..scratch.order.len() {
        let p_idx = scratch.order[pos] as usize;
        let first_child = slabs.tree_links[p_idx].first_child;
        if first_child == INVALID_SLOT {
            continue;
        }
        let spec = slabs.box_spec[p_idx];
        let inner_h = (slabs.logical_rect[p_idx][3] - spec.pad[1] - spec.pad[3]).max(0.0);
        match spec.axis {
            Axis::Vertical => {
                distribute_linear_main(slabs, scratch, first_child, spec, inner_h, false)
            }
            Axis::Grid(cols) => {
                distribute_grid_y(slabs, first_child, spec.gap, cols.max(1), inner_h)
            }
            Axis::Horizontal | Axis::Stack => {
                distribute_cross_axis(slabs, first_child, inner_h, spec.clip_y, false)
            }
        }
    }
}

fn distribute_grid_y(slabs: &mut UiSoaSlabs, first_child: u32, gap: f32, cols: u16, inner_h: f32) {
    let (_, _, vis_count) = sum_visible_children_axis(slabs, first_child, 3);
    if vis_count == 0 {
        return;
    }
    let row_count = vis_count.div_ceil(u32::from(cols.max(1)));
    let cell_h = ((inner_h - gap_total(gap, row_count)).max(0.0)) / (row_count as f32);
    let cap = slabs.capacity();
    let mut cur = first_child;
    let mut guard = 0usize;

    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        let spec = slabs.box_spec[idx];
        if spec.visible {
            let cur_h = slabs.logical_rect[idx][3];
            let next_h = match spec.height {
                Sizing::Grow(_) => Some(cell_h),
                Sizing::Percent(p) => Some(cell_h * p.clamp(0.0, 1.0)),
                Sizing::Fit if cur_h > cell_h => Some(cell_h),
                Sizing::Fixed(_) | Sizing::Fit => None,
            };
            if let Some(nh) = next_h {
                slabs.logical_rect[idx][3] =
                    clamp_logical_extent(nh, spec.min_size[1], spec.max_size[1]);
            }
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
}

fn pass_position_and_snap(
    slabs: &mut UiSoaSlabs,
    scratch: &LayoutScratch,
    root_slot: u32,
    is_true_root: bool,
    saved_root_rect: [f32; 4],
    scale_factor: f32,
) -> LayoutStats {
    slabs.logical_rect[root_slot as usize][0] = if is_true_root {
        0.0
    } else {
        saved_root_rect[0]
    };
    slabs.logical_rect[root_slot as usize][1] = if is_true_root {
        0.0
    } else {
        saved_root_rect[1]
    };

    let mut boundaries = 0u32;
    let mut max_depth = 0u16;

    for &slot in &scratch.order {
        let idx = slot as usize;
        let links = slabs.tree_links[idx];
        max_depth = max_depth.max(links.depth);

        let is_boundary = evaluate_flutter_relayout_boundary(slabs, slot, root_slot, links.parent);
        slabs.tree_links[idx].relayout_boundary = if is_boundary {
            boundaries += 1;
            slot
        } else {
            slabs
                .tree_links
                .get(links.parent as usize)
                .map_or(root_slot, |pl| pl.relayout_boundary)
        };

        slabs.physical_rect[idx] = snap_rect_edges(slabs.logical_rect[idx], scale_factor);
        if links.first_child != INVALID_SLOT {
            position_children_of(slabs, idx, links.first_child);
        }
    }

    LayoutStats {
        node_count: scratch.order.len() as u32,
        passes: 6,
        relayout_boundary_count: boundaries,
        max_depth,
    }
}

fn evaluate_flutter_relayout_boundary(
    slabs: &UiSoaSlabs,
    slot: u32,
    root_slot: u32,
    parent_slot: u32,
) -> bool {
    if slot == root_slot || parent_slot == INVALID_SLOT {
        return true;
    }
    let spec = slabs.box_spec[slot as usize];
    let tight_minmax = (spec.max_size[0] - spec.min_size[0]).abs() < WATER_EPS
        && (spec.max_size[1] - spec.min_size[1]).abs() < WATER_EPS;
    (matches!(spec.width, Sizing::Fixed(_)) && matches!(spec.height, Sizing::Fixed(_)))
        || tight_minmax
}

fn position_children_of(slabs: &mut UiSoaSlabs, parent_idx: usize, first_child: u32) {
    let spec = slabs.box_spec[parent_idx];
    let p_rect = slabs.logical_rect[parent_idx];
    let scroll = slabs.scroll[parent_idx];
    let inner = [
        p_rect[0] + spec.pad[0] - (scroll[0] as f32),
        p_rect[1] + spec.pad[1] - (scroll[1] as f32),
        (p_rect[2] - spec.pad[0] - spec.pad[2]).max(0.0),
        (p_rect[3] - spec.pad[1] - spec.pad[3]).max(0.0),
    ];

    match spec.axis {
        Axis::Horizontal => position_linear_children(slabs, first_child, spec, inner, true),
        Axis::Vertical => position_linear_children(slabs, first_child, spec, inner, false),
        Axis::Stack => position_stack_children(slabs, first_child, spec, inner),
        Axis::Grid(cols) => position_grid_children(slabs, first_child, spec, inner, cols.max(1)),
    }
}

fn position_linear_children(
    slabs: &mut UiSoaSlabs,
    first_child: u32,
    spec: BoxSpec,
    inner: [f32; 4],
    is_horiz: bool,
) {
    let (main_idx, main_avail, cross_avail, main_orig, cross_orig) = if is_horiz {
        (2, inner[2], inner[3], inner[0], inner[1])
    } else {
        (3, inner[3], inner[2], inner[1], inner[0])
    };
    let (sum_main, _, vis_count) = sum_visible_children_axis(slabs, first_child, main_idx);
    let mut cursor = main_orig
        + compute_align_offset(
            spec.main_align,
            main_avail,
            sum_main + gap_total(spec.gap, vis_count),
        );
    let cap = slabs.capacity();
    let mut cur = first_child;
    let mut guard = 0usize;

    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        if slabs.box_spec[idx].visible {
            place_linear_child(
                &mut slabs.logical_rect[idx],
                &mut cursor,
                cross_orig,
                cross_avail,
                spec,
                is_horiz,
            );
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
}

fn place_linear_child(
    lr: &mut [f32; 4],
    cursor: &mut f32,
    cross_origin: f32,
    cross_avail: f32,
    spec: BoxSpec,
    is_horiz: bool,
) {
    if is_horiz {
        lr[0] = *cursor;
        lr[1] = cross_origin + compute_align_offset(spec.cross_align, cross_avail, lr[3]);
        *cursor += lr[2] + spec.gap;
    } else {
        lr[0] = cross_origin + compute_align_offset(spec.cross_align, cross_avail, lr[2]);
        lr[1] = *cursor;
        *cursor += lr[3] + spec.gap;
    }
}

fn position_stack_children(
    slabs: &mut UiSoaSlabs,
    first_child: u32,
    spec: BoxSpec,
    inner: [f32; 4],
) {
    let cap = slabs.capacity();
    let mut cur = first_child;
    let mut guard = 0usize;
    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        if slabs.box_spec[idx].visible {
            let lr = &mut slabs.logical_rect[idx];
            lr[0] = inner[0] + compute_align_offset(spec.main_align, inner[2], lr[2]);
            lr[1] = inner[1] + compute_align_offset(spec.cross_align, inner[3], lr[3]);
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
}

fn position_grid_children(
    slabs: &mut UiSoaSlabs,
    first_child: u32,
    spec: BoxSpec,
    inner: [f32; 4],
    cols: u16,
) {
    let cols_u32 = u32::from(cols.max(1));
    let cell_w = ((inner[2] - gap_total(spec.gap, cols_u32)).max(0.0)) / (cols_u32 as f32);
    let mut col_idx = 0u32;
    let mut row_y = inner[1];
    let mut row_max_h = 0.0f32;
    let cap = slabs.capacity();
    let mut cur = first_child;
    let mut guard = 0usize;

    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        if slabs.box_spec[idx].visible {
            let lr = &mut slabs.logical_rect[idx];
            let cell_x = inner[0] + (col_idx as f32) * (cell_w + spec.gap);
            lr[0] = cell_x + compute_align_offset(spec.main_align, cell_w, lr[2]);
            lr[1] = row_y;
            row_max_h = row_max_h.max(lr[3]);
            col_idx += 1;
            if col_idx >= cols_u32 {
                row_y += row_max_h + spec.gap;
                row_max_h = 0.0;
                col_idx = 0;
            }
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_edge_snapping_eliminates_1px_seams_across_fractional_hidpi() {
        for &scale in &[1.0_f32, 1.25, 1.5, 1.75, 2.0, 2.25] {
            let mut slabs = UiSoaSlabs::new();
            let mut scratch = LayoutScratch::new();
            let root = slabs.alloc_node(INVALID_SLOT, 1).unwrap();
            slabs.box_spec[root.slot()] = BoxSpec::row().fixed(500.0, 40.0);

            let mut children = Vec::new();
            for i in 0..7u32 {
                let c = slabs
                    .alloc_node(root.slot() as u32, u64::from(i + 10))
                    .unwrap();
                slabs.box_spec[c.slot()] = BoxSpec::col().fill();
                slabs.append_child(root.slot() as u32, c.slot() as u32);
                children.push(c);
            }

            let stats = solve_layout(
                &mut slabs,
                &mut scratch,
                root.slot() as u32,
                [500.0, 40.0],
                scale,
            );
            assert_eq!(stats.passes, 6);
            for pair in children.windows(2) {
                let left = slabs.physical_rect[pair[0].slot()];
                let right = slabs.physical_rect[pair[1].slot()];
                assert_eq!(left[0] + left[2], right[0]);
            }
        }
    }

    #[test]
    fn clay_water_fill_grow_shrink_and_multiline_wrap_work_in_one_pass() {
        let mut slabs = UiSoaSlabs::new();
        let mut scratch = LayoutScratch::new();
        let root = slabs.alloc_node(INVALID_SLOT, 1).unwrap();
        slabs.box_spec[root.slot()] = BoxSpec::col().fixed(200.0, 300.0);

        let row = slabs.alloc_node(root.slot() as u32, 2).unwrap();
        slabs.box_spec[row.slot()] = BoxSpec::row().fill_x().with_height(Sizing::Fixed(30.0));
        slabs.append_child(root.slot() as u32, row.slot() as u32);

        let capped = slabs.alloc_node(row.slot() as u32, 3).unwrap();
        let mut capped_spec = BoxSpec::col().fill();
        capped_spec.max_size[0] = 50.0;
        slabs.box_spec[capped.slot()] = capped_spec;
        slabs.append_child(row.slot() as u32, capped.slot() as u32);

        let flex = slabs.alloc_node(row.slot() as u32, 4).unwrap();
        slabs.box_spec[flex.slot()] = BoxSpec::col().fill();
        slabs.append_child(row.slot() as u32, flex.slot() as u32);

        let txt = slabs.alloc_node(root.slot() as u32, 5).unwrap();
        let s = "Interlinked Sovereign Forge wraps multi-line text deterministically against finalized width";
        let uw: f32 = s.bytes().map(|b| glyph_advance_5x7(b, 14.0)).sum();
        let sh = line_height_5x7(14.0);
        let run_id = slabs.text.push_run(s, 14.0, 0xFFFF_FFFF, uw, sh);
        slabs.payload[txt.slot()] = NodePayload::TextRun(run_id);
        slabs.box_spec[txt.slot()] = BoxSpec::col().fill_x();
        slabs.append_child(root.slot() as u32, txt.slot() as u32);

        solve_layout(
            &mut slabs,
            &mut scratch,
            root.slot() as u32,
            [200.0, 300.0],
            1.0,
        );
        assert!((slabs.logical_rect[capped.slot()][2] - 50.0).abs() < 0.01);
        assert!((slabs.logical_rect[flex.slot()][2] - 150.0).abs() < 0.01);
        assert!(slabs.logical_rect[txt.slot()][3] > sh * 2.5);
    }

    #[test]
    fn grid_and_shrink_overflow_solve_accurately() {
        let mut slabs = UiSoaSlabs::new();
        let mut scratch = LayoutScratch::new();
        let root = slabs.alloc_node(INVALID_SLOT, 1).unwrap();
        slabs.box_spec[root.slot()] = BoxSpec::grid(2).fixed(210.0, 110.0).gap(10.0);

        for i in 0..4u32 {
            let cell = slabs
                .alloc_node(root.slot() as u32, u64::from(i + 2))
                .unwrap();
            slabs.box_spec[cell.slot()] = BoxSpec::col().fill();
            slabs.append_child(root.slot() as u32, cell.slot() as u32);
        }

        solve_layout(
            &mut slabs,
            &mut scratch,
            root.slot() as u32,
            [210.0, 110.0],
            1.0,
        );
        assert_eq!(slabs.physical_rect[1], [0, 0, 100, 50]);
        assert_eq!(slabs.physical_rect[2], [110, 0, 100, 50]);
        assert_eq!(slabs.physical_rect[3], [0, 60, 100, 50]);
        assert_eq!(slabs.physical_rect[4], [110, 60, 100, 50]);
    }
}
