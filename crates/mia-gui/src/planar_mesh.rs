//! Blender-inspired 2D axis-aligned planar rectangular screen mesh (`ScrVert`, `ScrEdge`,
//! `ScrArea`), 7 canonical `ARegion` slots, `< 40 us` zero-allocation `spacedata` MRU hot-swap,
//! collinear `+`-junction sliding, cousin-subtree `area_join` + degree-2 vertex welding, and
//! non-destructive `Ctrl+Space` `Maximized` override (`SHL-01`).

mod types;

use std::collections::{BTreeMap, BTreeSet};

use self::types::COORD_EPS;
pub use self::types::{
    ARegion, ActionZone, ActionZoneKind, AreaId, EdgeId, RegionSlot, ScrArea, ScrEdge, ScrVert,
    SpaceInstance, SpaceKind, SpaceSlot, SpaceViewState, SplitOrientation, VertId, vert_flags,
};

const MIN_AREA_NORM: f64 = 0.05;

/// Non-destructive `Ctrl+Space` / `Ctrl+Alt+Space` viewport override leaving the planar mesh intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScreenOverrideMode {
    #[default]
    None,
    Maximized(AreaId),
    DistractionFree(AreaId),
}

/// 2D axis-aligned planar rectangular screen mesh (`bScreen` clean-room counterpart).
#[derive(Debug, Clone)]
pub struct PlanarScreenMesh {
    verts: BTreeMap<VertId, ScrVert>,
    edges: BTreeMap<EdgeId, ScrEdge>,
    areas: BTreeMap<AreaId, ScrArea>,
    next_vert: u16,
    next_edge: u16,
    next_area: u16,
    override_mode: ScreenOverrideMode,
    canvas_rect_px: [i32; 4],
}

impl Default for PlanarScreenMesh {
    fn default() -> Self {
        Self::new(SpaceKind::Editor)
    }
}

impl PlanarScreenMesh {
    /// Creates a normalized `[0.0, 1.0] x [0.0, 1.0]` root mesh with 4 corner `ScrVert`s,
    /// 4 boundary `ScrEdge`s, and 1 root `ScrArea`.
    #[must_use]
    pub fn new(initial_space: SpaceKind) -> Self {
        let mut mesh = Self {
            verts: BTreeMap::new(),
            edges: BTreeMap::new(),
            areas: BTreeMap::new(),
            next_vert: 0,
            next_edge: 0,
            next_area: 0,
            override_mode: ScreenOverrideMode::None,
            canvas_rect_px: [0, 0, 1280, 720],
        };
        let v_tl = mesh.alloc_vert(0.0, 0.0);
        let v_tr = mesh.alloc_vert(1.0, 0.0);
        let v_bl = mesh.alloc_vert(0.0, 1.0);
        let v_br = mesh.alloc_vert(1.0, 1.0);

        mesh.alloc_edge(v_tl, v_tr, true);
        mesh.alloc_edge(v_bl, v_br, true);
        mesh.alloc_edge(v_tl, v_bl, true);
        mesh.alloc_edge(v_tr, v_br, true);

        let root_id = mesh.alloc_area_id();
        mesh.areas.insert(
            root_id,
            ScrArea::new(root_id, (v_tl, v_tr, v_bl, v_br), initial_space),
        );
        mesh.snap_pixels(0, 0, 1280, 720);
        mesh
    }

    #[must_use]
    pub const fn override_mode(&self) -> ScreenOverrideMode {
        self.override_mode
    }

    #[must_use]
    pub const fn canvas_rect_px(&self) -> [i32; 4] {
        self.canvas_rect_px
    }

    #[must_use]
    pub fn vert_count(&self) -> usize {
        self.verts.len()
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    #[must_use]
    pub fn area_count(&self) -> usize {
        self.areas.len()
    }

    #[must_use]
    pub fn vert(&self, id: VertId) -> Option<&ScrVert> {
        self.verts.get(&id)
    }

    #[must_use]
    pub fn edge(&self, id: EdgeId) -> Option<&ScrEdge> {
        self.edges.get(&id)
    }

    #[must_use]
    pub fn area(&self, id: AreaId) -> Option<&ScrArea> {
        self.areas.get(&id)
    }

    pub fn area_mut(&mut self, id: AreaId) -> Option<&mut ScrArea> {
        self.areas.get_mut(&id)
    }

    #[must_use]
    pub fn area_ids(&self) -> Vec<AreaId> {
        self.areas.keys().copied().collect()
    }

    #[must_use]
    pub fn edge_ids(&self) -> Vec<EdgeId> {
        self.edges.keys().copied().collect()
    }

    /// Returns the IDs of areas currently visible on screen (1 area when `Maximized` /
    /// `DistractionFree`, otherwise all areas in deterministic `AreaId` order).
    #[must_use]
    pub fn visible_area_ids(&self) -> Vec<AreaId> {
        match self.override_mode {
            ScreenOverrideMode::Maximized(id) | ScreenOverrideMode::DistractionFree(id)
                if self.areas.contains_key(&id) =>
            {
                vec![id]
            }
            _ => self.area_ids(),
        }
    }

    /// Clears all areas while leaving external `DataCoreSnapshot` state intact (`SHL-01`).
    pub fn close_all_areas(&mut self) {
        self.areas.clear();
        self.edges.clear();
        self.verts.clear();
        self.override_mode = ScreenOverrideMode::None;
    }

    /// Toggles `Ctrl+Space` non-destructive `Maximized` override in `O(1)` (`SHL-01`).
    pub fn toggle_maximize(&mut self, area_id: AreaId) -> ScreenOverrideMode {
        if !self.areas.contains_key(&area_id) {
            return self.override_mode;
        }
        self.override_mode = match self.override_mode {
            ScreenOverrideMode::Maximized(cur) if cur == area_id => ScreenOverrideMode::None,
            _ => ScreenOverrideMode::Maximized(area_id),
        };
        self.resnap_current_canvas();
        self.override_mode
    }

    /// Toggles `Ctrl+Alt+Space` non-destructive `DistractionFree` override in `O(1)`.
    pub fn toggle_distraction_free(&mut self, area_id: AreaId) -> ScreenOverrideMode {
        if !self.areas.contains_key(&area_id) {
            return self.override_mode;
        }
        self.override_mode = match self.override_mode {
            ScreenOverrideMode::DistractionFree(cur) if cur == area_id => ScreenOverrideMode::None,
            _ => ScreenOverrideMode::DistractionFree(area_id),
        };
        self.resnap_current_canvas();
        self.override_mode
    }

    /// Computes physical pixel coordinates **ONCE per shared `VertId`** (`SHL-01`), guaranteeing
    /// `left_area.right_px() == right_area.left_px()` across every shared edge at any window size.
    pub fn snap_pixels(&mut self, canvas_x: i32, canvas_y: i32, canvas_w: u32, canvas_h: u32) {
        let cw = i32::try_from(canvas_w).unwrap_or(i32::MAX);
        let ch = i32::try_from(canvas_h).unwrap_or(i32::MAX);
        self.canvas_rect_px = [canvas_x, canvas_y, cw, ch];

        let fw = f64::from(canvas_w);
        let fh = f64::from(canvas_h);
        for vert in self.verts.values_mut() {
            vert.px_x = canvas_x + (vert.norm_x * fw).round() as i32;
            vert.px_y = canvas_y + (vert.norm_y * fh).round() as i32;
        }

        let override_mode = self.override_mode;
        let full_rect = self.canvas_rect_px;
        for area in self.areas.values_mut() {
            let (Some(tl), Some(tr), Some(bl)) = (
                self.verts.get(&area.v_tl),
                self.verts.get(&area.v_tr),
                self.verts.get(&area.v_bl),
            ) else {
                continue;
            };
            let mesh_rect = [
                tl.px_x,
                tl.px_y,
                (tr.px_x - tl.px_x).max(0),
                (bl.px_y - tl.px_y).max(0),
            ];
            apply_area_override_rect(area, mesh_rect, full_rect, override_mode);
        }
    }

    /// Splits `area_id` along `orientation` at normalized `factor` (`0.1..=0.9`), reusing any
    /// existing vertex on perpendicular edges and duplicating active `SpaceViewState`.
    pub fn area_split(
        &mut self,
        area_id: AreaId,
        orientation: SplitOrientation,
        factor: f64,
    ) -> Option<AreaId> {
        let t = factor.clamp(0.1, 0.9);
        let (corners, kind, dup_view) = self.snapshot_area_for_split(area_id)?;
        let (v_tl, v_tr, v_bl, v_br) = corners;
        let (x0, y0) = self.vert_norm(v_tl)?;
        let (x1, y1) = self.vert_norm(v_br)?;

        let new_area_id = match orientation {
            SplitOrientation::Vertical => {
                let split_x = x0 + (x1 - x0) * t;
                if (split_x - x0) < MIN_AREA_NORM || (x1 - split_x) < MIN_AREA_NORM {
                    return None;
                }
                let v_top =
                    self.get_or_split_point_on_line(split_x, y0, SplitOrientation::Horizontal);
                let v_bot =
                    self.get_or_split_point_on_line(split_x, y1, SplitOrientation::Horizontal);
                self.ensure_edge(v_top, v_bot, false);
                if let Some(orig) = self.areas.get_mut(&area_id) {
                    orig.v_tr = v_top;
                    orig.v_br = v_bot;
                }
                let new_id = self.alloc_area_id();
                self.areas.insert(
                    new_id,
                    ScrArea::with_view_state(new_id, (v_top, v_tr, v_bot, v_br), kind, dup_view),
                );
                new_id
            }
            SplitOrientation::Horizontal => {
                let split_y = y0 + (y1 - y0) * t;
                if (split_y - y0) < MIN_AREA_NORM || (y1 - split_y) < MIN_AREA_NORM {
                    return None;
                }
                let v_left =
                    self.get_or_split_point_on_line(x0, split_y, SplitOrientation::Vertical);
                let v_right =
                    self.get_or_split_point_on_line(x1, split_y, SplitOrientation::Vertical);
                self.ensure_edge(v_left, v_right, false);
                if let Some(orig) = self.areas.get_mut(&area_id) {
                    orig.v_bl = v_left;
                    orig.v_br = v_right;
                }
                let new_id = self.alloc_area_id();
                self.areas.insert(
                    new_id,
                    ScrArea::with_view_state(new_id, (v_left, v_right, v_bl, v_br), kind, dup_view),
                );
                new_id
            }
        };

        self.resnap_current_canvas();
        Some(new_area_id)
    }

    /// Slides the maximal connected collinear edge chain containing `edge_id` to `target_norm`.
    pub fn slide_edge_chain(&mut self, edge_id: EdgeId, target_norm: f64) -> bool {
        let Some(seed_edge) = self.edges.get(&edge_id).copied() else {
            return false;
        };
        if seed_edge.is_boundary {
            return false;
        }
        let (Some(a), Some(b)) = (self.verts.get(&seed_edge.v1), self.verts.get(&seed_edge.v2))
        else {
            return false;
        };

        let is_vertical = (a.norm_x - b.norm_x).abs() <= COORD_EPS;
        let is_horizontal = (a.norm_y - b.norm_y).abs() <= COORD_EPS;
        if is_vertical == is_horizontal {
            return false;
        }

        let chain_verts = self.collect_collinear_chain_verts(edge_id, is_vertical);
        let (min_allowed, max_allowed) = self.compute_slide_bounds(&chain_verts, is_vertical);
        if min_allowed > max_allowed {
            return false;
        }
        let clamped = target_norm.clamp(min_allowed, max_allowed);

        for vid in chain_verts {
            if let Some(v) = self.verts.get_mut(&vid) {
                if is_vertical {
                    v.norm_x = clamped;
                } else {
                    v.norm_y = clamped;
                }
                v.refresh_flags();
            }
        }
        self.resnap_current_canvas();
        true
    }

    /// Joins `survivor_id` into `victim_id` across ANY shared aligned edge (including cousin
    /// subtrees and wider targets), followed by degree-2 collinear vertex welding.
    pub fn area_join(&mut self, survivor_id: AreaId, victim_id: AreaId) -> bool {
        if survivor_id == victim_id
            || !self.areas.contains_key(&survivor_id)
            || !self.areas.contains_key(&victim_id)
        {
            return false;
        }

        let Some(effective_victim) = self.align_victim_for_join(survivor_id, victim_id) else {
            return false;
        };
        if !self.merge_aligned_pair(survivor_id, effective_victim) {
            return false;
        }

        self.areas.remove(&effective_victim);
        if matches!(
            self.override_mode,
            ScreenOverrideMode::Maximized(id) | ScreenOverrideMode::DistractionFree(id)
                if id == effective_victim
        ) {
            self.override_mode = ScreenOverrideMode::None;
        }

        self.prune_dead_interior_edges();
        self.weld_collinear_degree2_vertices();
        self.resnap_current_canvas();
        true
    }

    #[allow(clippy::type_complexity)]
    fn snapshot_area_for_split(
        &self,
        area_id: AreaId,
    ) -> Option<((VertId, VertId, VertId, VertId), SpaceKind, SpaceViewState)> {
        let area = self.areas.get(&area_id)?;
        let mut active_view = area
            .spaces
            .first()
            .map_or_else(SpaceViewState::default, |s| s.view_state);
        active_view.snapshot_from_regions(&area.regions);
        Some((
            (area.v_tl, area.v_tr, area.v_bl, area.v_br),
            area.active_space(),
            active_view.duplicate_view_state(),
        ))
    }

    fn resnap_current_canvas(&mut self) {
        let [cx, cy, cw, ch] = self.canvas_rect_px;
        let uw = u32::try_from(cw.max(0)).unwrap_or(0);
        let uh = u32::try_from(ch.max(0)).unwrap_or(0);
        self.snap_pixels(cx, cy, uw, uh);
    }

    fn alloc_vert(&mut self, norm_x: f64, norm_y: f64) -> VertId {
        let id = VertId(self.next_vert);
        self.next_vert = self.next_vert.saturating_add(1);
        self.verts.insert(id, ScrVert::new(id, norm_x, norm_y));
        id
    }

    fn alloc_edge(&mut self, v1: VertId, v2: VertId, is_boundary: bool) -> EdgeId {
        let id = EdgeId(self.next_edge);
        self.next_edge = self.next_edge.saturating_add(1);
        self.edges.insert(
            id,
            ScrEdge {
                id,
                v1,
                v2,
                is_boundary,
            },
        );
        id
    }

    fn alloc_area_id(&mut self) -> AreaId {
        let id = AreaId(self.next_area);
        self.next_area = self.next_area.saturating_add(1);
        id
    }

    fn vert_norm(&self, id: VertId) -> Option<(f64, f64)> {
        self.verts.get(&id).map(|v| (v.norm_x, v.norm_y))
    }

    fn area_bounds_norm(&self, id: AreaId) -> Option<(f64, f64, f64, f64)> {
        let area = self.areas.get(&id)?;
        let (x0, y0) = self.vert_norm(area.v_tl)?;
        let (x1, y1) = self.vert_norm(area.v_br)?;
        Some((x0, y0, x1, y1))
    }

    fn find_vert_at(&self, nx: f64, ny: f64) -> Option<VertId> {
        self.verts
            .values()
            .find(|v| (v.norm_x - nx).abs() <= COORD_EPS && (v.norm_y - ny).abs() <= COORD_EPS)
            .map(|v| v.id)
    }

    fn ensure_edge(&mut self, v1: VertId, v2: VertId, is_boundary: bool) {
        let exists = self
            .edges
            .values()
            .any(|e| (e.v1 == v1 && e.v2 == v2) || (e.v1 == v2 && e.v2 == v1));
        if !exists {
            self.alloc_edge(v1, v2, is_boundary);
        }
    }

    fn get_or_split_point_on_line(
        &mut self,
        nx: f64,
        ny: f64,
        line_axis: SplitOrientation,
    ) -> VertId {
        if let Some(existing) = self.find_vert_at(nx, ny) {
            return existing;
        }
        let vid = self.alloc_vert(nx, ny);
        let hit_edge = self
            .edges
            .values()
            .copied()
            .find(|e| self.edge_strictly_contains(*e, nx, ny, line_axis));

        if let Some(edge) = hit_edge {
            self.edges.remove(&edge.id);
            self.alloc_edge(edge.v1, vid, edge.is_boundary);
            self.alloc_edge(vid, edge.v2, edge.is_boundary);
        }
        vid
    }

    fn edge_strictly_contains(
        &self,
        edge: ScrEdge,
        nx: f64,
        ny: f64,
        line_axis: SplitOrientation,
    ) -> bool {
        let (Some((x1, y1)), Some((x2, y2))) = (self.vert_norm(edge.v1), self.vert_norm(edge.v2))
        else {
            return false;
        };
        match line_axis {
            SplitOrientation::Horizontal => {
                let same_y = (y1 - ny).abs() <= COORD_EPS && (y2 - ny).abs() <= COORD_EPS;
                same_y && nx > x1.min(x2) + COORD_EPS && nx < x1.max(x2) - COORD_EPS
            }
            SplitOrientation::Vertical => {
                let same_x = (x1 - nx).abs() <= COORD_EPS && (x2 - nx).abs() <= COORD_EPS;
                same_x && ny > y1.min(y2) + COORD_EPS && ny < y1.max(y2) - COORD_EPS
            }
        }
    }

    fn collect_collinear_chain_verts(
        &self,
        seed_edge_id: EdgeId,
        is_vertical: bool,
    ) -> BTreeSet<VertId> {
        let mut visited = BTreeSet::new();
        let Some(seed) = self.edges.get(&seed_edge_id) else {
            return visited;
        };
        let mut stack = vec![seed.v1, seed.v2];
        visited.insert(seed.v1);
        visited.insert(seed.v2);

        while let Some(v) = stack.pop() {
            let Some(v_coord) = self.vert_norm(v) else {
                continue;
            };
            for edge in self.edges.values() {
                if let Some(other) = self.collinear_neighbor_of(edge, v, v_coord, is_vertical)
                    && visited.insert(other)
                {
                    stack.push(other);
                }
            }
        }
        visited
    }

    fn collinear_neighbor_of(
        &self,
        edge: &ScrEdge,
        v: VertId,
        v_coord: (f64, f64),
        is_vertical: bool,
    ) -> Option<VertId> {
        if edge.is_boundary {
            return None;
        }
        let other = if edge.v1 == v {
            edge.v2
        } else if edge.v2 == v {
            edge.v1
        } else {
            return None;
        };
        let (ox, oy) = self.vert_norm(other)?;
        let same_line = if is_vertical {
            (ox - v_coord.0).abs() <= COORD_EPS
        } else {
            (oy - v_coord.1).abs() <= COORD_EPS
        };
        same_line.then_some(other)
    }

    fn compute_slide_bounds(
        &self,
        chain_verts: &BTreeSet<VertId>,
        is_vertical: bool,
    ) -> (f64, f64) {
        let mut lo = MIN_AREA_NORM;
        let mut hi = 1.0 - MIN_AREA_NORM;

        for area in self.areas.values() {
            if let Some(bounds) = self.area_bounds_norm(area.id) {
                clamp_area_slide_bounds(area, bounds, chain_verts, is_vertical, &mut lo, &mut hi);
            }
        }
        (lo, hi)
    }

    fn align_victim_for_join(&mut self, survivor_id: AreaId, victim_id: AreaId) -> Option<AreaId> {
        let (sx0, sy0, sx1, sy1) = self.area_bounds_norm(survivor_id)?;
        let (vx0, vy0, vx1, vy1) = self.area_bounds_norm(victim_id)?;

        let touches_vert_border = (sx1 - vx0).abs() <= COORD_EPS || (sx0 - vx1).abs() <= COORD_EPS;
        if touches_vert_border && vy0 <= sy0 + COORD_EPS && vy1 >= sy1 - COORD_EPS {
            return self.subdivide_victim_span_y(victim_id, sy0, sy1);
        }

        let touches_horiz_border = (sy1 - vy0).abs() <= COORD_EPS || (sy0 - vy1).abs() <= COORD_EPS;
        if touches_horiz_border && vx0 <= sx0 + COORD_EPS && vx1 >= sx1 - COORD_EPS {
            return self.subdivide_victim_span_x(victim_id, sx0, sx1);
        }
        None
    }

    fn subdivide_victim_span_y(
        &mut self,
        mut target_id: AreaId,
        sy0: f64,
        sy1: f64,
    ) -> Option<AreaId> {
        let (_, vy0, _, vy1) = self.area_bounds_norm(target_id)?;
        if sy0 - vy0 > MIN_AREA_NORM {
            let factor = (sy0 - vy0) / (vy1 - vy0);
            target_id = self.area_split(target_id, SplitOrientation::Horizontal, factor)?;
        }
        let (_, ny0, _, ny1) = self.area_bounds_norm(target_id)?;
        if ny1 - sy1 > MIN_AREA_NORM {
            let factor = (sy1 - ny0) / (ny1 - ny0);
            let _ = self.area_split(target_id, SplitOrientation::Horizontal, factor)?;
        }
        Some(target_id)
    }

    fn subdivide_victim_span_x(
        &mut self,
        mut target_id: AreaId,
        sx0: f64,
        sx1: f64,
    ) -> Option<AreaId> {
        let (vx0, _, vx1, _) = self.area_bounds_norm(target_id)?;
        if sx0 - vx0 > MIN_AREA_NORM {
            let factor = (sx0 - vx0) / (vx1 - vx0);
            target_id = self.area_split(target_id, SplitOrientation::Vertical, factor)?;
        }
        let (nx0, _, nx1, _) = self.area_bounds_norm(target_id)?;
        if nx1 - sx1 > MIN_AREA_NORM {
            let factor = (sx1 - nx0) / (nx1 - nx0);
            let _ = self.area_split(target_id, SplitOrientation::Vertical, factor)?;
        }
        Some(target_id)
    }

    fn merge_aligned_pair(&mut self, survivor_id: AreaId, victim_id: AreaId) -> bool {
        let (Some(sa), Some(va)) = (self.areas.get(&survivor_id), self.areas.get(&victim_id))
        else {
            return false;
        };
        let (s_tl, s_tr, s_bl, s_br) = (sa.v_tl, sa.v_tr, sa.v_bl, sa.v_br);
        let (v_tl, v_tr, v_bl, v_br) = (va.v_tl, va.v_tr, va.v_bl, va.v_br);

        let Some(surv) = self.areas.get_mut(&survivor_id) else {
            return false;
        };
        if s_tr == v_tl && s_br == v_bl {
            surv.v_tr = v_tr;
            surv.v_br = v_br;
            true
        } else if s_tl == v_tr && s_bl == v_br {
            surv.v_tl = v_tl;
            surv.v_bl = v_bl;
            true
        } else if s_bl == v_tl && s_br == v_tr {
            surv.v_bl = v_bl;
            surv.v_br = v_br;
            true
        } else if s_tl == v_bl && s_tr == v_br {
            surv.v_tl = v_tl;
            surv.v_tr = v_tr;
            true
        } else {
            false
        }
    }

    fn prune_dead_interior_edges(&mut self) {
        let dead_ids: Vec<EdgeId> = self
            .edges
            .values()
            .filter(|e| !e.is_boundary && !self.edge_supports_any_area(**e))
            .map(|e| e.id)
            .collect();
        for eid in dead_ids {
            self.edges.remove(&eid);
        }
    }

    fn edge_supports_any_area(&self, edge: ScrEdge) -> bool {
        let (Some((ex1, ey1)), Some((ex2, ey2))) =
            (self.vert_norm(edge.v1), self.vert_norm(edge.v2))
        else {
            return false;
        };
        let elo = (ex1.min(ex2), ey1.min(ey2));
        let ehi = (ex1.max(ex2), ey1.max(ey2));
        let is_vert = (ex1 - ex2).abs() <= COORD_EPS;

        self.areas.values().any(|area| {
            self.area_bounds_norm(area.id)
                .is_some_and(|ab| edge_lies_on_area_border((ex1, ey1), elo, ehi, is_vert, ab))
        })
    }

    fn weld_collinear_degree2_vertices(&mut self) {
        let corner_verts: BTreeSet<VertId> = self
            .areas
            .values()
            .flat_map(|a| [a.v_tl, a.v_tr, a.v_bl, a.v_br])
            .collect();

        while self.weld_pass_once(&corner_verts) {}
    }

    fn weld_pass_once(&mut self, corner_verts: &BTreeSet<VertId>) -> bool {
        let candidates: Vec<VertId> = self
            .verts
            .keys()
            .copied()
            .filter(|vid| !corner_verts.contains(vid))
            .collect();

        for vid in candidates {
            let incident: Vec<ScrEdge> = self
                .edges
                .values()
                .copied()
                .filter(|e| e.v1 == vid || e.v2 == vid)
                .collect();

            if incident.is_empty() {
                self.verts.remove(&vid);
                return true;
            }
            if incident.len() == 2 && self.try_weld_pair(vid, incident[0], incident[1]) {
                return true;
            }
        }
        false
    }

    fn try_weld_pair(&mut self, mid: VertId, e1: ScrEdge, e2: ScrEdge) -> bool {
        let u = if e1.v1 == mid { e1.v2 } else { e1.v1 };
        let w = if e2.v1 == mid { e2.v2 } else { e2.v1 };
        if u == w {
            return false;
        }
        let (Some((ux, uy)), Some((mx, my)), Some((wx, wy))) =
            (self.vert_norm(u), self.vert_norm(mid), self.vert_norm(w))
        else {
            return false;
        };
        let both_vert = (ux - mx).abs() <= COORD_EPS && (mx - wx).abs() <= COORD_EPS;
        let both_horiz = (uy - my).abs() <= COORD_EPS && (my - wy).abs() <= COORD_EPS;
        if !both_vert && !both_horiz {
            return false;
        }

        self.edges.remove(&e1.id);
        self.edges.remove(&e2.id);
        self.verts.remove(&mid);
        self.ensure_edge(u, w, e1.is_boundary && e2.is_boundary);
        true
    }
}

fn apply_area_override_rect(
    area: &mut ScrArea,
    mesh_rect: [i32; 4],
    full_rect: [i32; 4],
    override_mode: ScreenOverrideMode,
) {
    match override_mode {
        ScreenOverrideMode::Maximized(target) if target == area.id => {
            area.rect_px = full_rect;
            area.layout_regions(false);
        }
        ScreenOverrideMode::DistractionFree(target) if target == area.id => {
            area.rect_px = full_rect;
            area.layout_regions(true);
        }
        _ => {
            area.rect_px = mesh_rect;
            area.layout_regions(false);
        }
    }
}

fn clamp_area_slide_bounds(
    area: &ScrArea,
    bounds: (f64, f64, f64, f64),
    chain_verts: &BTreeSet<VertId>,
    is_vertical: bool,
    lo: &mut f64,
    hi: &mut f64,
) {
    let (ax0, ay0, ax1, ay1) = bounds;
    if is_vertical {
        if chain_verts.contains(&area.v_tr) || chain_verts.contains(&area.v_br) {
            *lo = lo.max(ax0 + MIN_AREA_NORM);
        }
        if chain_verts.contains(&area.v_tl) || chain_verts.contains(&area.v_bl) {
            *hi = hi.min(ax1 - MIN_AREA_NORM);
        }
    } else {
        if chain_verts.contains(&area.v_bl) || chain_verts.contains(&area.v_br) {
            *lo = lo.max(ay0 + MIN_AREA_NORM);
        }
        if chain_verts.contains(&area.v_tl) || chain_verts.contains(&area.v_tr) {
            *hi = hi.min(ay1 - MIN_AREA_NORM);
        }
    }
}

fn edge_lies_on_area_border(
    e_pt: (f64, f64),
    elo: (f64, f64),
    ehi: (f64, f64),
    is_vert: bool,
    ab: (f64, f64, f64, f64),
) -> bool {
    let (ax0, ay0, ax1, ay1) = ab;
    if is_vert {
        let on_x = (e_pt.0 - ax0).abs() <= COORD_EPS || (e_pt.0 - ax1).abs() <= COORD_EPS;
        on_x && elo.1 >= ay0 - COORD_EPS && ehi.1 <= ay1 + COORD_EPS
    } else {
        let on_y = (e_pt.1 - ay0).abs() <= COORD_EPS || (e_pt.1 - ay1).abs() <= COORD_EPS;
        on_y && elo.0 >= ax0 - COORD_EPS && ehi.0 <= ax1 + COORD_EPS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_vertex_snapping_has_zero_pixel_seam_across_arbitrary_resolutions() {
        let mut mesh = PlanarScreenMesh::new(SpaceKind::Editor);
        let root = mesh.area_ids()[0];
        let mid_right = mesh
            .area_split(root, SplitOrientation::Vertical, 0.333_333_3)
            .unwrap();
        let far_right = mesh
            .area_split(mid_right, SplitOrientation::Vertical, 0.5)
            .unwrap();
        let bottom_left = mesh
            .area_split(root, SplitOrientation::Horizontal, 0.618_033_9)
            .unwrap();

        for (w, h) in [(1367u32, 769u32), (1920, 1080), (2561, 1441), (803, 509)] {
            mesh.snap_pixels(0, 28, w, h);
            let tl = mesh.area(root).unwrap();
            let bl = mesh.area(bottom_left).unwrap();
            let mid = mesh.area(mid_right).unwrap();
            let right = mesh.area(far_right).unwrap();

            assert_eq!(tl.right_px(), mid.left_px());
            assert_eq!(bl.right_px(), mid.left_px());
            assert_eq!(mid.right_px(), right.left_px());
            assert_eq!(tl.bottom_px(), bl.top_px());
            assert_eq!(right.right_px(), w as i32);
            assert_eq!(bl.bottom_px(), 28 + h as i32);
        }
    }

    #[test]
    fn four_way_plus_junction_slides_collinearly_and_cousin_panes_join_and_weld() {
        let mut mesh = PlanarScreenMesh::new(SpaceKind::Editor);
        let tl_id = mesh.area_ids()[0];
        let tr_id = mesh
            .area_split(tl_id, SplitOrientation::Vertical, 0.5)
            .unwrap();
        let bl_id = mesh
            .area_split(tl_id, SplitOrientation::Horizontal, 0.5)
            .unwrap();
        let br_id = mesh
            .area_split(tr_id, SplitOrientation::Horizontal, 0.5)
            .unwrap();

        assert_eq!(mesh.area_count(), 4);
        assert_eq!(mesh.vert_count(), 9);

        let horiz_interior_edge = mesh
            .edge_ids()
            .into_iter()
            .find(|&eid| {
                let e = mesh.edge(eid).unwrap();
                !e.is_boundary
                    && (mesh.vert(e.v1).unwrap().norm_y - 0.5).abs() < 1e-6
                    && (mesh.vert(e.v2).unwrap().norm_y - 0.5).abs() < 1e-6
            })
            .unwrap();
        assert!(mesh.slide_edge_chain(horiz_interior_edge, 0.65));
        mesh.snap_pixels(0, 0, 1000, 1000);
        assert_eq!(mesh.area(tl_id).unwrap().bottom_px(), 650);
        assert_eq!(mesh.area(tr_id).unwrap().bottom_px(), 650);
        assert_eq!(mesh.area(bl_id).unwrap().top_px(), 650);
        assert_eq!(mesh.area(br_id).unwrap().top_px(), 650);

        assert!(mesh.area_join(tl_id, tr_id));
        assert_eq!(mesh.area_count(), 3);
        assert_eq!(mesh.area(tl_id).unwrap().width_px(), 1000);

        assert!(mesh.area_join(bl_id, br_id));
        assert_eq!(mesh.area_count(), 2);
        assert!(mesh.area_join(tl_id, bl_id));
        assert_eq!(mesh.area_count(), 1);
        assert_eq!(mesh.vert_count(), 4);
        assert_eq!(mesh.edge_count(), 4);
    }

    #[test]
    fn switch_space_mru_rotation_is_zero_alloc_and_maximize_is_nondestructive() {
        let mut mesh = PlanarScreenMesh::new(SpaceKind::Editor);
        let a1 = mesh.area_ids()[0];
        let a2 = mesh
            .area_split(a1, SplitOrientation::Vertical, 0.4)
            .unwrap();
        mesh.snap_pixels(0, 0, 1200, 800);
        let saved_a1_rect = mesh.area(a1).unwrap().rect_px;

        {
            let area = mesh.area_mut(a1).unwrap();
            area.region_mut(RegionSlot::Main).scroll_offset = [12.0, 480.0];
            let initial_ptr = area.spaces.as_ptr();
            let initial_cap = area.spaces.capacity();

            assert!(!area.switch_space(SpaceKind::Vcs));
            area.region_mut(RegionSlot::Main).scroll_offset = [0.0, 96.0];
            assert!(!area.switch_space(SpaceKind::Agent));
            assert!(!area.switch_space(SpaceKind::Terminal));
            assert!(!area.switch_space(SpaceKind::CommandCentre));

            assert!(area.switch_space(SpaceKind::Editor));
            assert_eq!(area.region(RegionSlot::Main).scroll_offset, [12.0, 480.0]);
            assert!(area.switch_space(SpaceKind::Vcs));
            assert_eq!(area.region(RegionSlot::Main).scroll_offset, [0.0, 96.0]);
            assert_eq!(area.spaces.as_ptr(), initial_ptr);
            assert_eq!(area.spaces.capacity(), initial_cap);
        }

        assert_eq!(mesh.toggle_maximize(a1), ScreenOverrideMode::Maximized(a1));
        assert_eq!(mesh.visible_area_ids(), vec![a1]);
        assert_eq!(mesh.area(a1).unwrap().rect_px, [0, 0, 1200, 800]);
        assert!(mesh.area(a2).is_some());

        assert_eq!(mesh.toggle_maximize(a1), ScreenOverrideMode::None);
        assert_eq!(mesh.visible_area_ids().len(), 2);
        assert_eq!(mesh.area(a1).unwrap().rect_px, saved_a1_rect);
    }
}
