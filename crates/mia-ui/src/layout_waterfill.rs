//! Clay iterative `WaterFillGrow` and `WaterFillShrink` passes for `mia-ui`'s 6-pass solver.

use crate::soa::{INVALID_SLOT, MAX_LOGICAL_EXTENT, Sizing, UiSoaSlabs};

pub(crate) const WATER_EPS: f32 = 0.001;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WaterCandidate {
    pub(crate) slot: u32,
    pub(crate) weight: f32,
    pub(crate) active: bool,
}

#[must_use]
pub(crate) fn clamp_logical_extent(val: f32, min_val: f32, max_val: f32) -> f32 {
    let lo = min_val.max(0.0);
    let hi = max_val.max(lo);
    val.clamp(lo, hi)
}

pub(crate) fn resolve_percent_and_collect_grow(
    slabs: &mut UiSoaSlabs,
    candidates: &mut Vec<WaterCandidate>,
    first_child: u32,
    avail: f32,
    is_x: bool,
) -> f32 {
    let cap = slabs.capacity();
    let rect_axis = if is_x { 2 } else { 3 };
    let bound_axis = if is_x { 0 } else { 1 };
    let mut used = 0.0f32;
    let mut cur = first_child;
    let mut guard = 0usize;

    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        let idx = cur as usize;
        let spec = slabs.box_spec[idx];
        if spec.visible {
            let sizing = if is_x { spec.width } else { spec.height };
            let mut ext = slabs.logical_rect[idx][rect_axis];
            match sizing {
                Sizing::Percent(p) => {
                    ext = clamp_logical_extent(
                        avail * p.clamp(0.0, 1.0),
                        spec.min_size[bound_axis],
                        spec.max_size[bound_axis],
                    );
                    slabs.logical_rect[idx][rect_axis] = ext;
                }
                Sizing::Grow(w) => {
                    candidates.push(WaterCandidate {
                        slot: cur,
                        weight: if w > 0.0 { w } else { 1.0 },
                        active: true,
                    });
                }
                Sizing::Fixed(_) | Sizing::Fit => {}
            }
            used += ext;
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
    used
}

pub(crate) fn collect_shrink_candidates(
    slabs: &UiSoaSlabs,
    candidates: &mut Vec<WaterCandidate>,
    first_child: u32,
    is_x: bool,
) {
    candidates.clear();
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
            let ext = slabs.logical_rect[idx][rect_axis];
            if !matches!(sizing, Sizing::Fixed(_)) && ext > spec.min_size[bound_axis] + WATER_EPS {
                candidates.push(WaterCandidate {
                    slot: cur,
                    weight: 1.0,
                    active: true,
                });
            }
        }
        cur = slabs.tree_links[idx].next_sibling;
        guard += 1;
    }
}

/// Clay iterative water-filling growth pass (supports both equal and weighted `Sizing::Grow(w)`).
pub(crate) fn water_fill_grow(
    slabs: &mut UiSoaSlabs,
    candidates: &mut [WaterCandidate],
    mut remaining: f32,
    is_x: bool,
) {
    let rect_axis = if is_x { 2 } else { 3 };
    let bound_axis = if is_x { 0 } else { 1 };
    let max_iters = candidates.len() + 2;

    for _ in 0..max_iters {
        if remaining <= WATER_EPS {
            break;
        }
        let (smallest_lvl, second_lvl, weight_sum) =
            scan_smallest_water_level(slabs, candidates, rect_axis, bound_axis);
        if weight_sum <= 0.0 {
            break;
        }
        let mut delta_lvl = remaining / weight_sum;
        if second_lvl < MAX_LOGICAL_EXTENT && (second_lvl - smallest_lvl) < delta_lvl {
            delta_lvl = second_lvl - smallest_lvl;
        }
        if delta_lvl <= 1e-5 {
            break;
        }
        let distributed = apply_grow_step(
            slabs,
            candidates,
            smallest_lvl,
            delta_lvl,
            rect_axis,
            bound_axis,
        );
        if distributed <= 1e-5 {
            break;
        }
        remaining = (remaining - distributed).max(0.0);
    }
}

fn scan_smallest_water_level(
    slabs: &UiSoaSlabs,
    candidates: &mut [WaterCandidate],
    rect_axis: usize,
    bound_axis: usize,
) -> (f32, f32, f32) {
    let mut smallest = MAX_LOGICAL_EXTENT;
    let mut second = MAX_LOGICAL_EXTENT;
    let mut weight_sum = 0.0f32;

    for cand in candidates.iter_mut() {
        if !cand.active {
            continue;
        }
        let idx = cand.slot as usize;
        let cur_val = slabs.logical_rect[idx][rect_axis];
        let max_val = slabs.box_spec[idx].max_size[bound_axis];
        if cur_val >= max_val - WATER_EPS {
            cand.active = false;
            continue;
        }
        let lvl = cur_val / cand.weight;
        if lvl < smallest - WATER_EPS {
            second = smallest;
            smallest = lvl;
            weight_sum = cand.weight;
        } else if (lvl - smallest).abs() <= WATER_EPS {
            weight_sum += cand.weight;
        } else if lvl < second {
            second = lvl;
        }
    }
    (smallest, second, weight_sum)
}

fn apply_grow_step(
    slabs: &mut UiSoaSlabs,
    candidates: &mut [WaterCandidate],
    smallest_lvl: f32,
    delta_lvl: f32,
    rect_axis: usize,
    bound_axis: usize,
) -> f32 {
    let mut distributed = 0.0f32;
    for cand in candidates.iter_mut() {
        if !cand.active {
            continue;
        }
        let idx = cand.slot as usize;
        let cur_val = slabs.logical_rect[idx][rect_axis];
        if ((cur_val / cand.weight) - smallest_lvl).abs() > WATER_EPS {
            continue;
        }
        let max_val = slabs.box_spec[idx].max_size[bound_axis];
        let target = (cur_val + delta_lvl * cand.weight).min(max_val);
        if target >= max_val - WATER_EPS {
            cand.active = false;
        }
        slabs.logical_rect[idx][rect_axis] = target;
        distributed += (target - cur_val).max(0.0);
    }
    distributed
}

/// Symmetric Clay iterative water-filling shrink pass down to `min_size`.
pub(crate) fn water_fill_shrink(
    slabs: &mut UiSoaSlabs,
    candidates: &mut [WaterCandidate],
    mut deficit: f32,
    is_x: bool,
) {
    let rect_axis = if is_x { 2 } else { 3 };
    let bound_axis = if is_x { 0 } else { 1 };
    let max_iters = candidates.len() + 2;

    for _ in 0..max_iters {
        if deficit <= WATER_EPS {
            break;
        }
        let (largest, second, count) =
            scan_largest_water_level(slabs, candidates, rect_axis, bound_axis);
        if count == 0 {
            break;
        }
        let mut delta = deficit / (count as f32);
        if (largest - second) < delta {
            delta = largest - second;
        }
        if delta <= 1e-5 {
            break;
        }
        let removed = apply_shrink_step(slabs, candidates, largest, delta, rect_axis, bound_axis);
        if removed <= 1e-5 {
            break;
        }
        deficit = (deficit - removed).max(0.0);
    }
}

fn scan_largest_water_level(
    slabs: &UiSoaSlabs,
    candidates: &mut [WaterCandidate],
    rect_axis: usize,
    bound_axis: usize,
) -> (f32, f32, u32) {
    let mut largest = 0.0f32;
    let mut second = 0.0f32;
    let mut count = 0u32;

    for cand in candidates.iter_mut() {
        if !cand.active {
            continue;
        }
        let idx = cand.slot as usize;
        let cur_val = slabs.logical_rect[idx][rect_axis];
        let floor_val = slabs.box_spec[idx].min_size[bound_axis];
        if cur_val <= floor_val + WATER_EPS {
            cand.active = false;
            continue;
        }
        if cur_val > largest + WATER_EPS {
            second = largest;
            largest = cur_val;
            count = 1;
        } else if (cur_val - largest).abs() <= WATER_EPS {
            count += 1;
        } else if cur_val > second {
            second = cur_val;
        }
    }
    (largest, second, count)
}

fn apply_shrink_step(
    slabs: &mut UiSoaSlabs,
    candidates: &mut [WaterCandidate],
    largest: f32,
    delta: f32,
    rect_axis: usize,
    bound_axis: usize,
) -> f32 {
    let mut removed = 0.0f32;
    for cand in candidates.iter_mut() {
        if !cand.active {
            continue;
        }
        let idx = cand.slot as usize;
        let cur_val = slabs.logical_rect[idx][rect_axis];
        if (cur_val - largest).abs() > WATER_EPS {
            continue;
        }
        let floor_val = slabs.box_spec[idx].min_size[bound_axis];
        let target = (cur_val - delta).max(floor_val);
        if target <= floor_val + WATER_EPS {
            cand.active = false;
        }
        slabs.logical_rect[idx][rect_axis] = target;
        removed += (cur_val - target).max(0.0);
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soa::BoxSpec;

    #[test]
    fn weighted_water_fill_grow_and_shrink_respect_min_max_caps() {
        let mut slabs = UiSoaSlabs::new();
        let root = slabs.alloc_node(INVALID_SLOT, 1).unwrap();
        let a = slabs.alloc_node(root.slot() as u32, 2).unwrap();
        let b = slabs.alloc_node(root.slot() as u32, 3).unwrap();
        slabs.append_child(root.slot() as u32, a.slot() as u32);
        slabs.append_child(root.slot() as u32, b.slot() as u32);

        slabs.box_spec[a.slot()] = BoxSpec::col().with_width(Sizing::Grow(1.0));
        slabs.box_spec[b.slot()] = BoxSpec::col().with_width(Sizing::Grow(3.0));

        let mut cands = Vec::new();
        let used =
            resolve_percent_and_collect_grow(&mut slabs, &mut cands, a.slot() as u32, 400.0, true);
        assert_eq!(used, 0.0);
        water_fill_grow(&mut slabs, &mut cands, 400.0, true);
        assert!((slabs.logical_rect[a.slot()][2] - 100.0).abs() < 0.01);
        assert!((slabs.logical_rect[b.slot()][2] - 300.0).abs() < 0.01);

        slabs.box_spec[b.slot()].min_size[0] = 220.0;
        collect_shrink_candidates(&slabs, &mut cands, a.slot() as u32, true);
        water_fill_shrink(&mut slabs, &mut cands, 100.0, true);
        assert!((slabs.logical_rect[b.slot()][2] - 220.0).abs() < 0.01);
        assert!((slabs.logical_rect[a.slot()][2] - 80.0).abs() < 0.01);
    }
}
