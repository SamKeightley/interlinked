//! Core planar screen mesh types: [`VertId`], [`EdgeId`], [`AreaId`], [`ScrVert`], [`ScrEdge`],
//! [`SpaceKind`], 7 [`RegionSlot`] / [`ARegion`] slots, `< 40 us` zero-allocation [`SpaceSlot`]
//! MRU `spacedata` stack, and [`ScrArea`].

pub(super) const COORD_EPS: f64 = 1e-7;
const CORNER_ZONE_PX: i32 = 10;
const EDGE_ZONE_PX: i32 = 4;

/// Shared planar vertex identifier inside [`PlanarScreenMesh`](super::PlanarScreenMesh).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct VertId(pub u16);

/// Shared planar edge identifier inside [`PlanarScreenMesh`](super::PlanarScreenMesh).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EdgeId(pub u16);

/// Rectangular screen area identifier inside [`PlanarScreenMesh`](super::PlanarScreenMesh).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AreaId(pub u16);

/// Outer canvas border flags carried by [`ScrVert::flags`].
pub mod vert_flags {
    pub const BORDER_LEFT: u8 = 1 << 0;
    pub const BORDER_RIGHT: u8 = 1 << 1;
    pub const BORDER_TOP: u8 = 1 << 2;
    pub const BORDER_BOTTOM: u8 = 1 << 3;
}

/// Shared 2D vertex in normalized `[0.0, 1.0]` screen coordinates and once-snapped physical pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScrVert {
    pub id: VertId,
    pub norm_x: f64,
    pub norm_y: f64,
    pub px_x: i32,
    pub px_y: i32,
    pub flags: u8,
}

impl ScrVert {
    #[must_use]
    pub fn new(id: VertId, norm_x: f64, norm_y: f64) -> Self {
        let flags = compute_border_flags(norm_x, norm_y);
        Self {
            id,
            norm_x,
            norm_y,
            px_x: 0,
            px_y: 0,
            flags,
        }
    }

    pub(crate) fn refresh_flags(&mut self) {
        self.flags = compute_border_flags(self.norm_x, self.norm_y);
    }
}

fn compute_border_flags(norm_x: f64, norm_y: f64) -> u8 {
    let mut flags = 0u8;
    if norm_x.abs() <= COORD_EPS {
        flags |= vert_flags::BORDER_LEFT;
    }
    if (norm_x - 1.0).abs() <= COORD_EPS {
        flags |= vert_flags::BORDER_RIGHT;
    }
    if norm_y.abs() <= COORD_EPS {
        flags |= vert_flags::BORDER_TOP;
    }
    if (norm_y - 1.0).abs() <= COORD_EPS {
        flags |= vert_flags::BORDER_BOTTOM;
    }
    flags
}

/// Axis-aligned edge connecting two [`ScrVert`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrEdge {
    pub id: EdgeId,
    pub v1: VertId,
    pub v2: VertId,
    pub is_boundary: bool,
}

/// Axis along which an area is split or an edge runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitOrientation {
    /// Vertical divider line (`x = const`), splitting an area into Left and Right halves.
    Vertical,
    /// Horizontal divider line (`y = const`), splitting an area into Top and Bottom halves.
    Horizontal,
}

/// Polymorphic GUI Space selector (`Shift+F5`..`Shift+F10`), including Command Centre and Creative Studio.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SpaceKind {
    #[default]
    Editor = 0,
    Vcs = 1,
    Agent = 2,
    Terminal = 3,
    CommandCentre = 4,
    Creative = 5,
}

impl SpaceKind {
    pub const ALL: [Self; 6] = [
        Self::Editor,
        Self::Vcs,
        Self::Agent,
        Self::Terminal,
        Self::CommandCentre,
        Self::Creative,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Editor => "Editor",
            Self::Vcs => "VCS",
            Self::Agent => "Agent",
            Self::Terminal => "Terminal",
            Self::CommandCentre => "CommandCentre",
            Self::Creative => "Creative",
        }
    }
}

/// The 7 standardized `ARegion` slots inside every [`ScrArea`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegionSlot {
    Header = 0,
    ToolHeader = 1,
    Navigation = 2,
    Main = 3,
    Inspector = 4,
    Footer = 5,
    HudOverlay = 6,
}

impl RegionSlot {
    pub const ALL: [Self; 7] = [
        Self::Header,
        Self::ToolHeader,
        Self::Navigation,
        Self::Main,
        Self::Inspector,
        Self::Footer,
        Self::HudOverlay,
    ];

    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Realized area region — the sole unit in `mia-gui` that owns `f64` `View2D` scroll/zoom and draws pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ARegion {
    pub slot: RegionSlot,
    pub visible: bool,
    pub rect_px: [i32; 4],
    pub scroll_offset: [f64; 2],
    pub zoom: f64,
    pub extent_px: i32,
}

impl ARegion {
    #[must_use]
    pub const fn default_for(slot: RegionSlot) -> Self {
        let (visible, extent_px) = match slot {
            RegionSlot::Header => (true, 26),
            RegionSlot::ToolHeader => (false, 24),
            RegionSlot::Navigation => (true, 180),
            RegionSlot::Main => (true, 0),
            RegionSlot::Inspector => (false, 220),
            RegionSlot::Footer => (true, 22),
            RegionSlot::HudOverlay => (false, 140),
        };
        Self {
            slot,
            visible,
            rect_px: [0, 0, 0, 0],
            scroll_offset: [0.0, 0.0],
            zoom: 1.0,
            extent_px,
        }
    }
}

/// Per-space saved `View2D` & region dock layout preserved across `< 40 us` MRU space switches and splits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpaceViewState {
    pub region_visible: [bool; 7],
    pub region_extents_px: [i32; 7],
    pub region_scrolls: [[f64; 2]; 7],
    pub region_zooms: [f64; 7],
    pub active_entity_uid: Option<u64>,
}

impl Default for SpaceViewState {
    fn default() -> Self {
        let mut region_visible = [false; 7];
        let mut region_extents_px = [0i32; 7];
        for slot in RegionSlot::ALL {
            let reg = ARegion::default_for(slot);
            let idx = slot.index();
            region_visible[idx] = reg.visible;
            region_extents_px[idx] = reg.extent_px;
        }
        Self {
            region_visible,
            region_extents_px,
            region_scrolls: [[0.0, 0.0]; 7],
            region_zooms: [1.0; 7],
            active_entity_uid: None,
        }
    }
}

impl SpaceViewState {
    /// Clones this view state in `< 20 us` for inward corner `ActionZone` area splits.
    #[must_use]
    pub const fn duplicate_view_state(&self) -> Self {
        *self
    }

    pub(crate) fn snapshot_from_regions(&mut self, regions: &[ARegion; 7]) {
        for (idx, reg) in regions.iter().enumerate() {
            self.region_visible[idx] = reg.visible;
            self.region_extents_px[idx] = reg.extent_px;
            self.region_scrolls[idx] = reg.scroll_offset;
            self.region_zooms[idx] = reg.zoom;
        }
    }

    pub(crate) fn hydrate_regions(&self, regions: &mut [ARegion; 7]) {
        for (idx, reg) in regions.iter_mut().enumerate() {
            reg.visible = self.region_visible[idx];
            reg.extent_px = self.region_extents_px[idx];
            reg.scroll_offset = self.region_scrolls[idx];
            reg.zoom = self.region_zooms[idx];
        }
    }
}

/// Entry in [`ScrArea::spaces`] (`spacedata` MRU stack: `spaces[0]` active, `spaces[1..]` dormant).
#[derive(Debug, Clone, PartialEq)]
pub struct SpaceSlot {
    pub kind: SpaceKind,
    pub view_state: SpaceViewState,
    pub activation_count: u64,
}

impl SpaceSlot {
    #[must_use]
    pub fn new(kind: SpaceKind) -> Self {
        Self {
            kind,
            view_state: SpaceViewState::default(),
            activation_count: 1,
        }
    }
}

/// Canonical alias matching Blender's `SpaceInstance` terminology.
pub type SpaceInstance = SpaceSlot;

/// Spatial hit-zone category around each [`ScrArea`] perimeter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionZoneKind {
    CornerTopLeft,
    CornerTopRight,
    CornerBottomLeft,
    CornerBottomRight,
    EdgeLeft,
    EdgeRight,
    EdgeTop,
    EdgeBottom,
}

/// Interactive corner split/join triangle or edge slide zone on a [`ScrArea`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionZone {
    pub kind: ActionZoneKind,
    pub rect_px: [i32; 4],
}

/// Non-overlapping screen tile referencing 4 shared [`VertId`] corners, 7 [`ARegion`]s,
/// and an inline-reserved `spacedata` MRU stack (`Vec<SpaceSlot>`).
#[derive(Debug, Clone, PartialEq)]
pub struct ScrArea {
    pub id: AreaId,
    pub v_tl: VertId,
    pub v_tr: VertId,
    pub v_bl: VertId,
    pub v_br: VertId,
    pub rect_px: [i32; 4],
    pub regions: [ARegion; 7],
    pub spaces: Vec<SpaceSlot>,
    pub action_zones: [ActionZone; 8],
}

impl ScrArea {
    #[must_use]
    pub fn new(
        id: AreaId,
        corners: (VertId, VertId, VertId, VertId),
        initial_kind: SpaceKind,
    ) -> Self {
        Self::with_view_state(id, corners, initial_kind, SpaceViewState::default())
    }

    #[must_use]
    pub fn with_view_state(
        id: AreaId,
        corners: (VertId, VertId, VertId, VertId),
        initial_kind: SpaceKind,
        view_state: SpaceViewState,
    ) -> Self {
        let (v_tl, v_tr, v_bl, v_br) = corners;
        let mut regions = [
            ARegion::default_for(RegionSlot::Header),
            ARegion::default_for(RegionSlot::ToolHeader),
            ARegion::default_for(RegionSlot::Navigation),
            ARegion::default_for(RegionSlot::Main),
            ARegion::default_for(RegionSlot::Inspector),
            ARegion::default_for(RegionSlot::Footer),
            ARegion::default_for(RegionSlot::HudOverlay),
        ];
        view_state.hydrate_regions(&mut regions);

        let mut spaces = Vec::with_capacity(SpaceKind::ALL.len());
        spaces.push(SpaceSlot {
            kind: initial_kind,
            view_state,
            activation_count: 1,
        });

        Self {
            id,
            v_tl,
            v_tr,
            v_bl,
            v_br,
            rect_px: [0, 0, 0, 0],
            regions,
            spaces,
            action_zones: build_action_zones([0, 0, 0, 0]),
        }
    }

    #[inline]
    #[must_use]
    pub const fn left_px(&self) -> i32 {
        self.rect_px[0]
    }

    #[inline]
    #[must_use]
    pub const fn top_px(&self) -> i32 {
        self.rect_px[1]
    }

    #[inline]
    #[must_use]
    pub const fn width_px(&self) -> i32 {
        self.rect_px[2]
    }

    #[inline]
    #[must_use]
    pub const fn height_px(&self) -> i32 {
        self.rect_px[3]
    }

    #[inline]
    #[must_use]
    pub const fn right_px(&self) -> i32 {
        self.rect_px[0] + self.rect_px[2]
    }

    #[inline]
    #[must_use]
    pub const fn bottom_px(&self) -> i32 {
        self.rect_px[1] + self.rect_px[3]
    }

    #[must_use]
    pub fn active_space(&self) -> SpaceKind {
        self.spaces
            .first()
            .map_or(SpaceKind::Editor, |slot| slot.kind)
    }

    #[must_use]
    pub const fn region(&self, slot: RegionSlot) -> &ARegion {
        &self.regions[slot.index()]
    }

    pub const fn region_mut(&mut self, slot: RegionSlot) -> &mut ARegion {
        &mut self.regions[slot.index()]
    }

    /// Hot-swaps the active [`SpaceKind`] in `< 40 us`, rotating an existing dormant
    /// `SpaceSlot` from `spaces[1..]` to `spaces[0]` in-place with `0` heap allocations on hit.
    pub fn switch_space(&mut self, target: SpaceKind) -> bool {
        if let Some(active) = self.spaces.first_mut() {
            active.view_state.snapshot_from_regions(&self.regions);
            if active.kind == target {
                return true;
            }
        }

        if let Some(hit_idx) = self.spaces.iter().position(|slot| slot.kind == target) {
            self.spaces[..=hit_idx].rotate_right(1);
            if let Some(now_active) = self.spaces.first_mut() {
                now_active.activation_count = now_active.activation_count.saturating_add(1);
                now_active.view_state.hydrate_regions(&mut self.regions);
            }
            self.layout_regions(false);
            return true;
        }

        self.spaces.push(SpaceSlot::new(target));
        let len = self.spaces.len();
        self.spaces[..len].rotate_right(1);
        if let Some(now_active) = self.spaces.first() {
            now_active.view_state.hydrate_regions(&mut self.regions);
        }
        self.layout_regions(false);
        false
    }

    /// Computes non-overlapping device-pixel bounds for all 7 `ARegion` slots inside `rect_px`.
    pub fn layout_regions(&mut self, distraction_free: bool) {
        let [ax, ay, aw, ah] = self.rect_px;
        self.action_zones = build_action_zones(self.rect_px);

        if distraction_free {
            for reg in &mut self.regions {
                reg.rect_px = if reg.slot == RegionSlot::Main {
                    [ax, ay, aw, ah]
                } else {
                    [ax, ay, 0, 0]
                };
            }
            return;
        }

        let mut cur_y = ay;
        let mut rem_h = ah.max(0);
        cur_y = place_top_bar(
            &mut self.regions[RegionSlot::Header.index()],
            ax,
            cur_y,
            aw,
            &mut rem_h,
        );
        cur_y = place_top_bar(
            &mut self.regions[RegionSlot::ToolHeader.index()],
            ax,
            cur_y,
            aw,
            &mut rem_h,
        );

        let footer_h = clamp_bar_extent(&self.regions[RegionSlot::Footer.index()], rem_h);
        rem_h -= footer_h;
        self.regions[RegionSlot::Footer.index()].rect_px = [ax, cur_y + rem_h, aw, footer_h];

        let mut cur_x = ax;
        let mut rem_w = aw.max(0);
        let nav_w = clamp_side_extent(&self.regions[RegionSlot::Navigation.index()], rem_w);
        self.regions[RegionSlot::Navigation.index()].rect_px = [cur_x, cur_y, nav_w, rem_h];
        cur_x += nav_w;
        rem_w -= nav_w;

        let insp_w = clamp_side_extent(&self.regions[RegionSlot::Inspector.index()], rem_w);
        rem_w -= insp_w;
        self.regions[RegionSlot::Main.index()].rect_px = [cur_x, cur_y, rem_w, rem_h];
        self.regions[RegionSlot::Inspector.index()].rect_px = [cur_x + rem_w, cur_y, insp_w, rem_h];

        layout_hud_overlay(
            &mut self.regions[RegionSlot::HudOverlay.index()],
            cur_x,
            cur_y,
            rem_w,
            rem_h,
        );
    }
}

fn layout_hud_overlay(hud: &mut ARegion, cur_x: i32, cur_y: i32, rem_w: i32, rem_h: i32) {
    if hud.visible && rem_w > 16 && rem_h > 16 {
        let hw = (rem_w - 16).min(320);
        let hh = hud.extent_px.clamp(32, rem_h - 16);
        hud.rect_px = [cur_x + 8, cur_y + rem_h - hh - 8, hw, hh];
    } else {
        hud.rect_px = [cur_x, cur_y + rem_h, 0, 0];
    }
}

fn place_top_bar(reg: &mut ARegion, x: i32, y: i32, w: i32, rem_h: &mut i32) -> i32 {
    let h = clamp_bar_extent(reg, *rem_h);
    reg.rect_px = [x, y, w, h];
    *rem_h -= h;
    y + h
}

fn clamp_bar_extent(reg: &ARegion, rem_h: i32) -> i32 {
    if !reg.visible || rem_h <= 0 {
        0
    } else {
        reg.extent_px.max(0).min(rem_h / 3)
    }
}

fn clamp_side_extent(reg: &ARegion, rem_w: i32) -> i32 {
    if !reg.visible || rem_w <= 64 {
        0
    } else {
        reg.extent_px.max(0).min(rem_w / 3)
    }
}

fn build_action_zones(rect_px: [i32; 4]) -> [ActionZone; 8] {
    let [x, y, w, h] = rect_px;
    let cw = CORNER_ZONE_PX.min(w.max(0) / 2);
    let ch = CORNER_ZONE_PX.min(h.max(0) / 2);
    let ew = EDGE_ZONE_PX.min(w);
    let eh = EDGE_ZONE_PX.min(h);
    let rx = x + w;
    let by = y + h;
    [
        ActionZone {
            kind: ActionZoneKind::CornerTopLeft,
            rect_px: [x, y, cw, ch],
        },
        ActionZone {
            kind: ActionZoneKind::CornerTopRight,
            rect_px: [rx - cw, y, cw, ch],
        },
        ActionZone {
            kind: ActionZoneKind::CornerBottomLeft,
            rect_px: [x, by - ch, cw, ch],
        },
        ActionZone {
            kind: ActionZoneKind::CornerBottomRight,
            rect_px: [rx - cw, by - ch, cw, ch],
        },
        ActionZone {
            kind: ActionZoneKind::EdgeLeft,
            rect_px: [x, y + ch, ew, (h - 2 * ch).max(0)],
        },
        ActionZone {
            kind: ActionZoneKind::EdgeRight,
            rect_px: [rx - ew, y + ch, ew, (h - 2 * ch).max(0)],
        },
        ActionZone {
            kind: ActionZoneKind::EdgeTop,
            rect_px: [x + cw, y, (w - 2 * cw).max(0), eh],
        },
        ActionZone {
            kind: ActionZoneKind::EdgeBottom,
            rect_px: [x + cw, by - eh, (w - 2 * cw).max(0), eh],
        },
    ]
}
