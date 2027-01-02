//! Top-level `WorkstationShell` integrating [`PlanarScreenMesh`], [`DataCoreHistory`],
//! [`NotifierBus`], 5-tier [`OperatorRegistry`], polymorphic [`SpacePlugin`] seam (reserving
//! Phase-7 [`SpaceKind::CommandCentre`] with zero refactoring required), `0.0%` idle frame
//! skipping (`UIG-01`), and scoped partial-damage `UberPrimitiveInstance` submission.

use std::collections::BTreeMap;

use mia_gpu::{DamageRect, PrimKind, RhiBackend, UberPrimitiveInstance};
use mia_ui::{
    BoxSpec, DirtyMask, FontAtlas, GlyphRunSpec, Sizing, Style, TtfFont, UiEngine, UiFrameBuilder,
    UiFrameOutput, VirtualTrack, VisualStyle,
};

use crate::operator::OperatorRegistry;
use crate::planar_mesh::{
    AreaId, PlanarScreenMesh, RegionSlot, ScrArea, ScreenOverrideMode, SpaceKind, SplitOrientation,
};
use crate::rna_notifier::{
    DataCoreHistory, DataCoreSnapshot, Notifier, NotifierAction, NotifierBus, NotifierMask,
    RnaStructDesc,
};
use crate::space_agent::{AgentMode, SpaceAgentState, SpacePart};
use crate::space_command_centre::SpaceCommandCentrePlugin;
use crate::space_creative::CreativeViewportState;
use crate::space_editor::SpaceEditorState;
use crate::space_terminal::SpaceTerminalState;
use crate::space_vcs::VcsStore;

const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

/// Read-only region paint parameters passed into [`SpacePlugin::emit_region_primitives`].
#[derive(Debug, Clone, Copy)]
pub struct PluginPaintCtx<'a> {
    pub area_id: AreaId,
    pub slot: RegionSlot,
    pub rect_px: [i32; 4],
    pub snapshot: &'a DataCoreSnapshot,
    pub z_base: u32,
}

/// Polymorphic extension seam enabling Phase-7 `SpaceCommandCentre` (or custom domain spaces)
/// to plug into [`WorkstationShell`] without modifying shell layout, `RNA`, or `Notifier` routing.
pub trait SpacePlugin: Send + Sync {
    fn kind(&self) -> SpaceKind;
    fn subscribed_notifiers(&self) -> NotifierMask;
    fn rna_schema(&self) -> &'static RnaStructDesc;
    fn emit_region_primitives(
        &self,
        ctx: &PluginPaintCtx<'_>,
        out_opaque: &mut Vec<UberPrimitiveInstance>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    );
}

/// Compatibility re-export of the first-party Phase-7 Command Centre plugin.
pub use crate::space_command_centre::CommandCentreSeamPlugin;

/// Unified Blender-style 6-layer workstation shell hosting [`SpaceEditorState`],
/// [`SpaceTerminalState`], [`VcsStore`], [`SpaceAgentState`], and [`SpacePlugin`] seams.
pub struct WorkstationShell {
    pub mesh: PlanarScreenMesh,
    pub history: DataCoreHistory,
    pub bus: NotifierBus,
    pub operators: OperatorRegistry,
    editors: BTreeMap<AreaId, SpaceEditorState>,
    terminals: BTreeMap<AreaId, SpaceTerminalState>,
    pub vcs: VcsStore,
    pub agent: SpaceAgentState,
    pub creative: CreativeViewportState,
    plugins: BTreeMap<SpaceKind, Box<dyn SpacePlugin>>,
    virtual_track: Option<VirtualTrack>,
    dirty_areas: BTreeMap<AreaId, DirtyMask>,
    chrome_dirty: bool,
    chrome_epoch: u64,
    last_viewport: [u32; 2],
    last_scale: f32,
    last_fingerprint: u64,
    has_rendered_once: bool,
}

impl Default for WorkstationShell {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkstationShell {
    #[must_use]
    pub fn new() -> Self {
        let mesh = PlanarScreenMesh::new(SpaceKind::Editor);
        let root_id = mesh.area_ids().first().copied().unwrap_or(AreaId(0));
        let mut editors = BTreeMap::new();
        editors.insert(root_id, SpaceEditorState::new(1));

        let mut plugins: BTreeMap<SpaceKind, Box<dyn SpacePlugin>> = BTreeMap::new();
        plugins.insert(SpaceKind::CommandCentre, Box::new(SpaceCommandCentrePlugin));

        let mut dirty_areas = BTreeMap::new();
        dirty_areas.insert(root_id, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);

        Self {
            mesh,
            history: DataCoreHistory::default(),
            bus: NotifierBus::new(),
            operators: OperatorRegistry::new(),
            editors,
            terminals: BTreeMap::new(),
            vcs: VcsStore::new(),
            agent: SpaceAgentState::default(),
            creative: CreativeViewportState::default(),
            plugins,
            virtual_track: None,
            dirty_areas,
            chrome_dirty: true,
            chrome_epoch: 0,
            last_viewport: [0, 0],
            last_scale: 0.0,
            last_fingerprint: 0,
            has_rendered_once: false,
        }
    }

    /// Installs or replaces a polymorphic [`SpacePlugin`] (e.g. Phase-7 `SpaceCommandCentre`).
    pub fn register_space_plugin(&mut self, plugin: Box<dyn SpacePlugin>) {
        let kind = plugin.kind();
        self.plugins.insert(kind, plugin);
        self.bus.emit(Notifier {
            mask: NotifierMask::ND_WORKSPACE,
            action: NotifierAction::WorkspaceLayout,
            target: None,
        });
    }

    pub fn bind_virtual_track(&mut self, track: VirtualTrack) {
        self.virtual_track = Some(track);
    }

    #[must_use]
    pub const fn virtual_track(&self) -> Option<&VirtualTrack> {
        self.virtual_track.as_ref()
    }

    pub fn editor_mut(&mut self, area_id: AreaId) -> &mut SpaceEditorState {
        self.editors
            .entry(area_id)
            .or_insert_with(|| SpaceEditorState::new(1))
    }

    #[must_use]
    pub fn editor(&self, area_id: AreaId) -> Option<&SpaceEditorState> {
        self.editors.get(&area_id)
    }

    pub fn terminal_mut(&mut self, area_id: AreaId) -> &mut SpaceTerminalState {
        self.terminals
            .entry(area_id)
            .or_insert_with(|| SpaceTerminalState::new(80, 24))
    }

    #[must_use]
    pub fn terminal(&self, area_id: AreaId) -> Option<&SpaceTerminalState> {
        self.terminals.get(&area_id)
    }

    pub fn set_terminal_state(&mut self, area_id: AreaId, state: SpaceTerminalState) {
        self.terminals.insert(area_id, state);
        self.dirty_areas
            .insert(area_id, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);
    }

    #[must_use]
    pub fn area_dirty_mask(&self, area_id: AreaId) -> DirtyMask {
        self.dirty_areas.get(&area_id).copied().unwrap_or_default()
    }

    pub fn split_area(
        &mut self,
        area_id: AreaId,
        orientation: SplitOrientation,
        factor: f64,
    ) -> Option<AreaId> {
        let new_id = self.mesh.area_split(area_id, orientation, factor)?;
        self.bus.emit(Notifier {
            mask: NotifierMask::ND_WORKSPACE,
            action: NotifierAction::WorkspaceLayout,
            target: None,
        });
        Some(new_id)
    }

    pub fn join_areas(&mut self, survivor_id: AreaId, victim_id: AreaId) -> bool {
        let joined = self.mesh.area_join(survivor_id, victim_id);
        if joined {
            self.editors.remove(&victim_id);
            self.terminals.remove(&victim_id);
            self.dirty_areas.remove(&victim_id);
            self.bus.emit(Notifier {
                mask: NotifierMask::ND_WORKSPACE,
                action: NotifierAction::WorkspaceLayout,
                target: None,
            });
        }
        joined
    }

    pub fn switch_area_space(&mut self, area_id: AreaId, target: SpaceKind) -> bool {
        let Some(area) = self.mesh.area_mut(area_id) else {
            return false;
        };
        let hit = area.switch_space(target);
        apply_space_chrome(area, target);
        if target == SpaceKind::Editor {
            self.editors
                .entry(area_id)
                .or_insert_with(|| SpaceEditorState::new(1));
        } else if target == SpaceKind::Terminal {
            self.terminals
                .entry(area_id)
                .or_insert_with(|| SpaceTerminalState::new(80, 24));
        }
        if hit {
            self.chrome_dirty = true;
        }
        self.dirty_areas
            .insert(area_id, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);
        hit
    }

    pub fn toggle_maximize(&mut self, area_id: AreaId) -> ScreenOverrideMode {
        let mode = self.mesh.toggle_maximize(area_id);
        self.bus.emit(Notifier {
            mask: NotifierMask::ND_WORKSPACE,
            action: NotifierAction::WorkspaceLayout,
            target: None,
        });
        mode
    }

    /// Alias for [`Self::toggle_maximize`] (`Ctrl+Space` area maximize toggle, `SHL-01`).
    pub fn toggle_maximize_area(&mut self, area_id: AreaId) -> ScreenOverrideMode {
        self.toggle_maximize(area_id)
    }

    /// Undoes the most recent `DataCoreHistory` transaction or active `SpaceEditor` buffer edit.
    pub fn undo(&mut self) -> bool {
        if self.history.undo().is_some() {
            self.bus.emit(Notifier {
                mask: NotifierMask::ND_WORKSPACE,
                action: NotifierAction::PropertyMutated,
                target: None,
            });
            return true;
        }
        let mut undone = false;
        for ed in self.editors.values_mut() {
            if ed.undo_active() {
                undone = true;
                break;
            }
        }
        if undone {
            self.bus.emit(Notifier {
                mask: NotifierMask::ND_BUFFER | NotifierMask::ND_CORTEX,
                action: NotifierAction::Edited,
                target: None,
            });
        }
        undone
    }

    /// Redoes the most recently undone `DataCoreHistory` transaction or active `SpaceEditor` edit.
    pub fn redo(&mut self) -> bool {
        if self.history.redo().is_some() {
            self.bus.emit(Notifier {
                mask: NotifierMask::ND_WORKSPACE,
                action: NotifierAction::PropertyMutated,
                target: None,
            });
            return true;
        }
        let mut redone = false;
        for ed in self.editors.values_mut() {
            if ed.redo_active() {
                redone = true;
                break;
            }
        }
        if redone {
            self.bus.emit(Notifier {
                mask: NotifierMask::ND_BUFFER | NotifierMask::ND_CORTEX,
                action: NotifierAction::Edited,
                target: None,
            });
        }
        redone
    }

    /// Computes `(top_bar_h, status_bar_h, canvas_h)` in physical pixels for `viewport` at `scale`.
    #[must_use]
    pub fn bar_layout_px(viewport: [u32; 2], scale: f32) -> (i32, i32, i32) {
        let safe_scale = if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            1.0
        };
        let vp_h_i32 = i32::try_from(viewport[1]).unwrap_or(i32::MAX);
        let top_bar_h = ((28.0 * safe_scale).round() as i32).min(vp_h_i32 / 4);
        let status_bar_h = ((22.0 * safe_scale).round() as i32).min(vp_h_i32 / 4);
        let canvas_h = (vp_h_i32 - top_bar_h - status_bar_h).max(0);
        (top_bar_h, status_bar_h, canvas_h)
    }

    pub fn emit_notifier(&mut self, notifier: Notifier) {
        self.bus.emit(notifier);
    }

    /// Routes pending [`Notifier`]s onto subscribed `ScrArea`s without rendering, allowing tests
    /// and event loops to inspect per-area [`DirtyMask`] state in `O(1)`.
    pub fn route_pending_notifiers(&mut self) {
        let (union_mask, _) = self.bus.drain_all();
        if union_mask.is_empty() {
            return;
        }
        if union_mask.intersects(NotifierMask::ND_WORKSPACE) {
            self.chrome_dirty = true;
            for aid in self.mesh.visible_area_ids() {
                self.dirty_areas
                    .insert(aid, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);
            }
            return;
        }
        for aid in self.mesh.visible_area_ids() {
            let Some(area) = self.mesh.area(aid) else {
                continue;
            };
            let sub = self.subscribed_mask_for(area.active_space());
            if union_mask.intersects(sub) {
                let entry = self.dirty_areas.entry(aid).or_default();
                *entry |= DirtyMask::REQ_PAINT;
            }
        }
    }

    /// Renders one workstation frame through `mia-ui` and submits damage-scoped
    /// [`UberPrimitiveInstance`] batches to `rhi` (skipping layout, paint, and RHI submission
    /// completely when `DirtyMask` is clean for `0.0%` idle CPU/GPU, `UIG-01`).
    pub fn render_frame(
        &mut self,
        ui: &mut UiEngine,
        rhi: &mut dyn RhiBackend,
        viewport: [u32; 2],
        scale: f32,
    ) -> UiFrameOutput {
        let safe_scale = if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            1.0
        };
        self.route_pending_notifiers();

        if !self.has_rendered_once
            || viewport != self.last_viewport
            || (safe_scale - self.last_scale).abs() > f32::EPSILON
        {
            self.chrome_dirty = true;
            self.last_viewport = viewport;
            self.last_scale = safe_scale;
            for aid in self.mesh.visible_area_ids() {
                self.dirty_areas
                    .insert(aid, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);
            }
        }

        let all_areas_clean = self.dirty_areas.values().all(|m| m.is_clean());
        if !self.chrome_dirty && all_areas_clean {
            return UiFrameOutput {
                opaque_instances: Vec::new(),
                alpha_instances: Vec::new(),
                damage: Vec::new(),
                frame_fingerprint: self.last_fingerprint,
                skipped_idle: true,
            };
        }

        let vp_w_i32 = i32::try_from(viewport[0]).unwrap_or(i32::MAX);
        let vp_h_i32 = i32::try_from(viewport[1]).unwrap_or(i32::MAX);
        let (top_bar_h, status_bar_h, canvas_h) = Self::bar_layout_px(viewport, safe_scale);
        let canvas_h_u32 = u32::try_from(canvas_h).unwrap_or(0);

        self.mesh
            .snap_pixels(0, top_bar_h, viewport[0], canvas_h_u32);

        if self.chrome_dirty || self.chrome_epoch == 0 {
            self.chrome_epoch = self.chrome_epoch.saturating_add(1);
        }

        let visible_ids = self.mesh.visible_area_ids();
        let active_spaces: Vec<SpaceKind> = visible_ids
            .iter()
            .filter_map(|&aid| self.mesh.area(aid).map(|a| a.active_space()))
            .collect();
        let primary_space = active_spaces.first().copied().unwrap_or(SpaceKind::Editor);
        let agent_mode = self.agent.mode;
        let chrome_epoch = self.chrome_epoch;

        ui.request_repaint();
        let mut frame_out = ui.build_frame(viewport, safe_scale, |builder| {
            build_workstation_chrome(
                builder,
                (top_bar_h, status_bar_h, safe_scale),
                primary_space,
                &active_spaces,
                agent_mode,
                chrome_epoch,
            );
        });
        frame_out.damage.clear();

        {
            let (atlas, ttf) = ui.font_shaper();
            for (idx, aid) in visible_ids.iter().copied().enumerate() {
                let z_area = 20 + (idx as u32) * 16;
                self.emit_area_primitives(
                    aid,
                    z_area,
                    (atlas, ttf),
                    &mut frame_out.opaque_instances,
                    &mut frame_out.alpha_instances,
                );
            }
        }

        // Opaque Front-to-Back (descending z_order), Alpha Back-to-Front (ascending z_order).
        frame_out
            .opaque_instances
            .sort_by_key(|a| std::cmp::Reverse(a.z_order));
        frame_out.alpha_instances.sort_by_key(|a| a.z_order);

        frame_out.damage = self.collect_frame_damage(vp_w_i32, vp_h_i32);
        frame_out.frame_fingerprint =
            fingerprint_instances(&frame_out.opaque_instances, &frame_out.alpha_instances);
        frame_out.skipped_idle = false;

        let _ = rhi.submit_instances(
            &frame_out.opaque_instances,
            &frame_out.alpha_instances,
            &frame_out.damage,
        );

        self.last_fingerprint = frame_out.frame_fingerprint;
        self.has_rendered_once = true;
        self.chrome_dirty = false;
        self.dirty_areas.clear();
        frame_out
    }

    fn subscribed_mask_for(&self, kind: SpaceKind) -> NotifierMask {
        if let Some(plugin) = self.plugins.get(&kind) {
            return plugin.subscribed_notifiers();
        }
        match kind {
            SpaceKind::Editor => NotifierMask::ND_BUFFER | NotifierMask::ND_CORTEX,
            SpaceKind::Vcs => NotifierMask::ND_VCS | NotifierMask::ND_CORTEX,
            SpaceKind::Agent => NotifierMask::ND_AGENT | NotifierMask::ND_CORTEX,
            SpaceKind::Terminal => NotifierMask::ND_TERMINAL,
            SpaceKind::CommandCentre => NotifierMask::ND_COMMAND_CENTRE | NotifierMask::ND_CORTEX,
            SpaceKind::Creative => NotifierMask::ND_CREATIVE | NotifierMask::ND_CORTEX,
        }
    }

    fn emit_area_primitives(
        &self,
        area_id: AreaId,
        z_base: u32,
        shaper: (&mut FontAtlas, Option<&TtfFont>),
        out_opaque: &mut Vec<UberPrimitiveInstance>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let Some(area) = self.mesh.area(area_id) else {
            return;
        };
        let active_kind = area.active_space();
        let snapshot = self.history.current();

        for reg in &area.regions {
            let [rx, ry, rw, rh] = reg.rect_px;
            if rw <= 0 || rh <= 0 {
                continue;
            }
            let bounds = [rx as f32, ry as f32, rw as f32, rh as f32];
            if reg.slot == RegionSlot::HudOverlay {
                out_alpha.push(solid_quad(bounds, bounds, 6.0, 0x2125_2BE6, z_base + 10));
                continue;
            }

            // Non-overlapping region background tile in opaque pass.
            let bg = region_bg_rgba(active_kind, reg.slot);
            out_opaque.push(solid_quad(bounds, bounds, 0.0, bg, z_base));

            // 1 px subtle top/left separator line in alpha pass.
            out_alpha.push(solid_quad(
                [rx as f32, ry as f32, rw as f32, 1.0],
                bounds,
                0.0,
                0x2C31_3CFF,
                z_base + 1,
            ));

            if reg.slot == RegionSlot::Header {
                emit_area_header_badge(
                    reg.rect_px,
                    active_kind,
                    self.agent.mode,
                    z_base + 2,
                    (shaper.0, shaper.1),
                    out_alpha,
                );
            }

            if let Some(plugin) = self.plugins.get(&active_kind) {
                let pctx = PluginPaintCtx {
                    area_id,
                    slot: reg.slot,
                    rect_px: reg.rect_px,
                    snapshot,
                    z_base: z_base + 2,
                };
                plugin.emit_region_primitives(&pctx, out_opaque, out_alpha);
            } else if reg.slot == RegionSlot::Main {
                self.emit_builtin_main_region(
                    area_id,
                    active_kind,
                    reg.rect_px,
                    z_base + 2,
                    (shaper.0, shaper.1),
                    out_alpha,
                );
            }
        }
    }

    fn emit_builtin_main_region(
        &self,
        area_id: AreaId,
        kind: SpaceKind,
        rect_px: [i32; 4],
        z_base: u32,
        shaper: (&mut FontAtlas, Option<&TtfFont>),
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let (atlas, ttf) = shaper;
        match kind {
            SpaceKind::Editor => {
                if let Some(ed) = self.editors.get(&area_id) {
                    ed.emit_editor_primitives_with_atlas(rect_px, z_base, atlas, ttf, out_alpha);
                }
            }
            SpaceKind::Terminal => {
                if let Some(term) = self.terminals.get(&area_id) {
                    term.emit_terminal_primitives_with_atlas(
                        rect_px, z_base, atlas, ttf, out_alpha,
                    );
                }
            }
            SpaceKind::Vcs => {
                self.vcs
                    .emit_vcs_primitives_with_atlas(rect_px, z_base, atlas, ttf, out_alpha);
            }
            SpaceKind::Agent => {
                self.agent.emit_agent_primitives(rect_px, z_base, out_alpha);
                self.emit_agent_shell_overlay_glyphs(rect_px, z_base, atlas, ttf, out_alpha);
            }
            SpaceKind::Creative => {
                self.creative
                    .emit_creative_quads(rect_px, z_base, out_alpha);
                self.emit_creative_shell_overlay_glyphs(rect_px, z_base, atlas, ttf, out_alpha);
            }
            SpaceKind::CommandCentre => {}
        }
    }

    fn emit_creative_shell_overlay_glyphs(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        atlas: &mut FontAtlas,
        ttf: Option<&TtfFont>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 16 || rh <= 16 {
            return;
        }
        let clip = [
            (rx + 8) as f32,
            (ry + 6) as f32,
            (rw - 16).max(8) as f32,
            18.0,
        ];
        let frame = self.creative.playhead_frame().unwrap_or(0);
        let save_tag = if self.creative.is_clean() {
            "CLEAN"
        } else {
            "DIRTY"
        };
        let label = format!(
            "STUDIO: {} | F{frame} | {save_tag}",
            self.creative.active_tool.label()
        );
        let _ = atlas.shape_text_run(
            ttf,
            &label,
            GlyphRunSpec {
                origin_px: [(rx + 12) as f32, (ry + 9) as f32],
                font_size_px: 8.5,
                color_rgba: 0xECEF_F4FF,
                clip_px: clip,
                z_order: z_base + 4,
                subpixel: true,
            },
            out_alpha,
        );
    }

    fn emit_agent_shell_overlay_glyphs(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        atlas: &mut FontAtlas,
        ttf: Option<&TtfFont>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 16 || rh <= 16 {
            return;
        }
        let banner_clip = [
            (rx + 8) as f32,
            (ry + 6) as f32,
            (rw - 16).max(8) as f32,
            16.0,
        ];
        let mode_label = agent_mode_badge(self.agent.mode);
        let _ = atlas.shape_text_run(
            ttf,
            mode_label,
            GlyphRunSpec {
                origin_px: [(rx + 14) as f32, (ry + 9) as f32],
                font_size_px: 8.5,
                color_rgba: 0x1115_1CFF,
                clip_px: banner_clip,
                z_order: z_base + 3,
                subpixel: true,
            },
            out_alpha,
        );

        let mut cur_y = (ry + 28) as f32;
        for part in self.agent.transcript_parts().values().take(12) {
            if cur_y + 20.0 > (ry + rh) as f32 {
                break;
            }
            let card_clip = [(rx + 8) as f32, cur_y, (rw - 16).max(8) as f32, 18.0];
            let _ = atlas.shape_text_run(
                ttf,
                agent_part_overlay_tag(part),
                GlyphRunSpec {
                    origin_px: [(rx + 14) as f32, cur_y + 4.0],
                    font_size_px: 8.0,
                    color_rgba: 0x1115_1CFF,
                    clip_px: card_clip,
                    z_order: z_base + 3,
                    subpixel: true,
                },
                out_alpha,
            );
            cur_y += 22.0;
        }
    }

    fn collect_frame_damage(&self, vp_w: i32, vp_h: i32) -> Vec<DamageRect> {
        let full = DamageRect {
            x: 0,
            y: 0,
            w: vp_w.max(0),
            h: vp_h.max(0),
        };
        if self.chrome_dirty {
            return vec![full];
        }
        let mut rects = Vec::new();
        for (&aid, &mask) in &self.dirty_areas {
            if mask.is_clean() {
                continue;
            }
            if let Some(area) = self.mesh.area(aid) {
                let [x, y, w, h] = area.rect_px;
                if w > 0 && h > 0 {
                    rects.push(DamageRect { x, y, w, h });
                }
            }
        }
        if rects.is_empty() { vec![full] } else { rects }
    }
}

fn build_workstation_chrome(
    builder: &mut UiFrameBuilder<'_>,
    bars_and_scale: (i32, i32, f32),
    primary_space: SpaceKind,
    active_spaces: &[SpaceKind],
    agent_mode: AgentMode,
    chrome_epoch: u64,
) {
    let (top_h, status_h, scale) = bars_and_scale;
    if top_h > 0 {
        let top_logical_h = (top_h as f32) / scale;
        let top_style = Style {
            layout: BoxSpec::row()
                .fill_x()
                .with_height(Sizing::Fixed(top_logical_h))
                .pad_xy(8.0, 3.0)
                .gap(6.0)
                .align_center()
                .clipped(true, true),
            visual: VisualStyle::solid(0x1619_20FF),
        };
        builder.row(top_style, |ui| {
            let tabs = [
                ("tab_code", SpaceKind::Editor, "1:CODE"),
                ("tab_vcs", SpaceKind::Vcs, "2:DRONGO"),
                ("tab_agent", SpaceKind::Agent, "3:AGENT"),
                ("tab_term", SpaceKind::Terminal, "4:TERM"),
            ];
            for (key, kind, label) in tabs {
                emit_space_strip_tab(
                    ui,
                    key,
                    label,
                    kind == primary_space,
                    active_spaces.contains(&kind),
                    space_accent_rgba(kind),
                );
            }
            if active_spaces.contains(&SpaceKind::CommandCentre) {
                emit_space_strip_tab(
                    ui,
                    "tab_cmd",
                    "5:CMD",
                    primary_space == SpaceKind::CommandCentre,
                    true,
                    space_accent_rgba(SpaceKind::CommandCentre),
                );
            }
            if active_spaces.contains(&SpaceKind::Creative) {
                emit_space_strip_tab(
                    ui,
                    "tab_studio",
                    "6:STUDIO",
                    primary_space == SpaceKind::Creative,
                    true,
                    space_accent_rgba(SpaceKind::Creative),
                );
            }
            ui.spacer();
            ui.label_styled(agent_mode_badge(agent_mode), 8.5, 0xE5C0_7BFF);
        });
    }

    builder.spacer();

    if status_h > 0 {
        let status_logical_h = (status_h as f32) / scale;
        let status_style = Style {
            layout: BoxSpec::row()
                .fill_x()
                .with_height(Sizing::Fixed(status_logical_h))
                .pad_xy(8.0, 2.0)
                .gap(10.0)
                .align_center()
                .clipped(true, true),
            visual: VisualStyle::solid(0x1417_1DFF),
        };
        let active_summary = format!(
            "ACTIVE {} | {}",
            space_short_badge(primary_space),
            agent_mode_badge(agent_mode)
        );
        let fps_badge = format!("60FPS F{chrome_epoch:04}");
        builder.row(status_style, |ui| {
            ui.label_styled(&active_summary, 8.0, 0xABB2_BFFF);
            ui.spacer();
            ui.label_styled(&fps_badge, 8.0, 0x98C3_79FF);
        });
    }
}

fn emit_space_strip_tab(
    ui: &mut UiFrameBuilder<'_>,
    key: &str,
    label: &str,
    is_primary: bool,
    is_visible: bool,
    accent_rgba: u32,
) {
    let (bg_rgba, border_rgba, text_rgba) = if is_primary {
        (0x2E34_40FF, accent_rgba, 0xECEF_F4FF)
    } else if is_visible {
        (0x252A_34FF, 0x434C_5EFF, 0xD8DE_E9FF)
    } else {
        (0x1E22_2BFF, 0x2C31_3CFF, 0x8289_97FF)
    };
    let style = Style {
        layout: BoxSpec::row()
            .with_height(Sizing::Fixed(20.0))
            .pad_xy(6.0, 3.0)
            .align_center(),
        visual: VisualStyle::solid(bg_rgba)
            .radius(4.0)
            .border(1.0, border_rgba),
    };
    ui.panel(key, style, |ui| {
        ui.label_styled(label, 8.5, text_rgba);
    });
}

fn emit_area_header_badge(
    rect_px: [i32; 4],
    kind: SpaceKind,
    agent_mode: AgentMode,
    z_order: u32,
    shaper: (&mut FontAtlas, Option<&TtfFont>),
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let [rx, ry, rw, rh] = rect_px;
    let bounds = [rx as f32, ry as f32, rw as f32, rh as f32];
    let pill_w = 72.0f32.min((rw - 12).max(4) as f32);
    let pill_h = (rh - 10).max(4) as f32;
    let pill_bounds = [(rx + 6) as f32, (ry + 5) as f32, pill_w, pill_h];

    out_alpha.push(solid_quad(
        pill_bounds,
        bounds,
        4.0,
        space_accent_rgba(kind),
        z_order,
    ));

    let (atlas, ttf) = shaper;
    let _ = atlas.shape_text_run(
        ttf,
        space_short_badge(kind),
        GlyphRunSpec {
            origin_px: [(rx + 10) as f32, (ry + 7) as f32],
            font_size_px: 8.0,
            color_rgba: 0x1115_1CFF,
            clip_px: pill_bounds,
            z_order: z_order + 1,
            subpixel: true,
        },
        out_alpha,
    );

    if kind == SpaceKind::Agent && rw > 120 {
        let _ = atlas.shape_text_run(
            ttf,
            agent_mode_badge(agent_mode),
            GlyphRunSpec {
                origin_px: [(rx + 84) as f32, (ry + 7) as f32],
                font_size_px: 8.0,
                color_rgba: 0xE5C0_7BFF,
                clip_px: bounds,
                z_order: z_order + 1,
                subpixel: true,
            },
            out_alpha,
        );
    }
}

const fn space_short_badge(kind: SpaceKind) -> &'static str {
    match kind {
        SpaceKind::Editor => "1:CODE",
        SpaceKind::Vcs => "2:DRONGO",
        SpaceKind::Agent => "3:AGENT",
        SpaceKind::Terminal => "4:TERM",
        SpaceKind::CommandCentre => "5:CMD",
        SpaceKind::Creative => "6:STUDIO",
    }
}

const fn agent_mode_badge(mode: AgentMode) -> &'static str {
    match mode {
        AgentMode::DivergePlanL0 => "DIVERGE L0",
        AgentMode::ConvergeExecute => "CONVERGE",
    }
}

const fn agent_part_overlay_tag(part: &SpacePart) -> &'static str {
    match part {
        SpacePart::Prose { is_user: true, .. } => "USER",
        SpacePart::Prose { is_user: false, .. } => "AGENT",
        SpacePart::Reasoning { .. } => "THINK",
        SpacePart::SymbolAttachment { .. } => "SYMBOL",
        SpacePart::Assumption(_) => "ASSUMPTION",
        SpacePart::AdvisorCheckpoint(_) => "ADVISOR",
        SpacePart::WorkSpecBatch { .. } => "SPECDAG",
        SpacePart::SwimlaneCard { .. } => "WORKSPEC",
        SpacePart::ToolCall { .. } => "TOOL",
        SpacePart::SignedPatch { .. } => "PATCH",
        SpacePart::StepMetrics { .. } => "METRICS",
        SpacePart::CompactionBoundary { .. } => "COMPACT",
    }
}

fn apply_space_chrome(area: &mut ScrArea, target: SpaceKind) {
    let vcs = target == SpaceKind::Vcs;
    {
        let inspector = area.region_mut(RegionSlot::Inspector);
        inspector.visible = vcs;
        inspector.extent_px = 260;
    }
    {
        let tool = area.region_mut(RegionSlot::ToolHeader);
        tool.visible = vcs;
        tool.extent_px = 28;
    }
    area.region_mut(RegionSlot::Navigation).extent_px = if vcs { 236 } else { 180 };
    area.layout_regions(false);
}

const fn region_bg_rgba(kind: SpaceKind, slot: RegionSlot) -> u32 {
    match kind {
        SpaceKind::Vcs => match slot {
            RegionSlot::Header | RegionSlot::ToolHeader => 0x2326_2EFF,
            RegionSlot::Navigation | RegionSlot::Inspector => 0x1B1E_26FF,
            RegionSlot::Footer => 0x181B_22FF,
            RegionSlot::Main | RegionSlot::HudOverlay => 0x2124_2CFF,
        },
        SpaceKind::Editor
        | SpaceKind::Agent
        | SpaceKind::Terminal
        | SpaceKind::CommandCentre
        | SpaceKind::Creative => match slot {
            RegionSlot::Header | RegionSlot::ToolHeader => 0x1D21_2AFF,
            RegionSlot::Navigation | RegionSlot::Inspector => 0x191D_25FF,
            RegionSlot::Footer => 0x171A_22FF,
            RegionSlot::Main | RegionSlot::HudOverlay => match kind {
                SpaceKind::Editor => 0x2025_30FF,
                SpaceKind::Agent => 0x1E21_2EFF,
                SpaceKind::Terminal => 0x1115_1CFF,
                SpaceKind::CommandCentre => 0x1B24_2AFF,
                SpaceKind::Creative => 0x1B22_28FF,
                SpaceKind::Vcs => 0x2124_2CFF,
            },
        },
    }
}

const fn space_accent_rgba(kind: SpaceKind) -> u32 {
    match kind {
        SpaceKind::Editor => 0x61AF_EFFF,
        SpaceKind::Vcs => 0x3DCC_C7FF,
        SpaceKind::Agent => 0xC678_DDFF,
        SpaceKind::Terminal => 0xE5C0_7BFF,
        SpaceKind::CommandCentre => 0x56B6_C2FF,
        SpaceKind::Creative => 0x98C3_79FF,
    }
}

fn solid_quad(
    bounds_px: [f32; 4],
    clip_px: [f32; 4],
    radius: f32,
    color_fill: u32,
    z_order: u32,
) -> UberPrimitiveInstance {
    UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a: [radius, radius, radius, radius],
        param_b: [0.0; 4],
        color_fill,
        color_alt: color_fill,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order,
    }
}

fn fingerprint_instances(opaque: &[UberPrimitiveInstance], alpha: &[UberPrimitiveInstance]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    hash = fnv_fold_u64(hash, opaque.len() as u64);
    for inst in opaque {
        hash = fnv_fold_instance(hash, inst);
    }
    hash = fnv_fold_u64(hash, alpha.len() as u64);
    for inst in alpha {
        hash = fnv_fold_instance(hash, inst);
    }
    hash
}

fn fnv_fold_instance(mut hash: u64, inst: &UberPrimitiveInstance) -> u64 {
    for f in inst.bounds_px {
        hash = fnv_fold_u32(hash, f.to_bits());
    }
    for f in inst.clip_px {
        hash = fnv_fold_u32(hash, f.to_bits());
    }
    for f in inst.param_a {
        hash = fnv_fold_u32(hash, f.to_bits());
    }
    for f in inst.param_b {
        hash = fnv_fold_u32(hash, f.to_bits());
    }
    hash = fnv_fold_u32(hash, inst.color_fill);
    hash = fnv_fold_u32(hash, inst.color_alt);
    hash = fnv_fold_u32(hash, inst.kind_tex_flags);
    fnv_fold_u32(hash, inst.z_order)
}

fn fnv_fold_u32(mut hash: u64, val: u32) -> u64 {
    for b in val.to_le_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

fn fnv_fold_u64(mut hash: u64, val: u64) -> u64 {
    for b in val.to_le_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}
