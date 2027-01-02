//! Interactive [`WorkstationApp`] event controller driving [`WorkstationShell`] with dedicated
//! per-tool tabs (`1: Code`, `2: Drongo`, `3: Agent`, `4: Terminal`, `5: Command`, `6: Studio`)
//! or multi-pane planar splits across [`mia_gpu::run_desktop_window`] and
//! [`mia_gpu::run_headless_window`] with `0.0%` idle CPU sleep (`UIG-01`).

mod creative_overlay;
mod interactions;
pub mod overlays;
pub mod view_projection;

use std::collections::BTreeMap;

use drongo_graph::{CommitTopology, LaneCheckpoints, LayerTrack, SymbolDelta};
use drongo_syntax::SymbolId;
use interlinked_core::PrefixedId;
use interlinked_cortex::PrimitiveSet;
use interlinked_crypto::blake3_hash;
use interlinked_pm::PmError;
use mia_gpu::{
    DamageRect, FramePresenter, ImeCandidateRect, KeyCode, ModifiersState, MouseButton,
    NullRhiBackend, UberPrimitiveInstance, WindowControlFlow, WindowEvent,
};
use mia_ui::{A11yRole, PersistentCpuSurface, UiEngine, UiFrameOutput};

use self::overlays::{
    EDITOR_NAV_MAX_FILES, OverlayBuildCtx, TOOL_TABS, build_overlay_tree,
    hit_test_editor_nav_file_index, hit_test_tool_tab, hit_test_vcs_nav_layer_index,
    sanitize_ascii_line, tool_tab_title,
};
use crate::mv_bridge::WorkstationDispatchBridge;
use crate::planar_mesh::{
    AreaId, EdgeId, PlanarScreenMesh, RegionSlot, ScrArea, ScreenOverrideMode, SpaceKind,
    SplitOrientation,
};
use crate::rna_notifier::{DataCoreTx, Notifier, NotifierAction, NotifierMask};
use crate::shell::WorkstationShell;
use crate::space_agent::{
    AssumptionId, AssumptionPill, AssumptionState, OverlayGreenTree, PartSeq,
    QuickAskEphemeralReceipt, SpaceAgentState, SpacePart, TurnSeq, WalEventDelta, WorkSpec,
    WorkSpecId,
};
use crate::space_command_centre::CommandCentreController;
use crate::space_terminal::TerminalSession;
use crate::space_vcs::{PreparedVcsFacts, VcsMsg};

const OVERLAY_Z_OFFSET: u32 = 1_000;
const SPLITTER_HIT_TOLERANCE_PX: i32 = 5;

pub(super) const STARTER_EDITOR_PATH: &str = "src/workstation.rs";
pub(super) const STARTER_EDITOR_SOURCE: &str = "\
pub fn run_workstation(seed: u64) -> u64 {
    // Deterministic tabbed Sovereign Forge core
    seed.wrapping_add(1)
}
";

/// Active pointer drag state for an interior [`PlanarScreenMesh`] split border.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitterDragState {
    pub edge_id: EdgeId,
    pub orientation: SplitOrientation,
}

/// Queued host-executed VCS mutation emitted by interactive [`WorkstationApp`] controls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingVcsAction {
    StagePath(String),
    UnstagePath(String),
    CommitStaged { message: String },
}

/// Complete interactive workstation application controller coupling [`WorkstationShell`],
/// separate retained shell/overlay [`UiEngine`] trees, clickable top-bar tool tabs,
/// keyboard/pointer/IME routing, Quick-Ask `CacheReadEphemeral` HUD, and live piped
/// [`TerminalSession`] subprocesses.
pub struct WorkstationApp {
    pub shell: WorkstationShell,
    pub ui: UiEngine,
    overlay_ui: UiEngine,
    pub rhi: NullRhiBackend,
    pub dispatch_bridge: WorkstationDispatchBridge,
    pub command_controller: CommandCentreController,
    pub share_active: bool,
    pub share_kill_switch_revoked: bool,
    pub focused_area: AreaId,
    pub splitter_drag: Option<SplitterDragState>,
    creative_drag_anchor: Option<[f32; 2]>,
    pub show_quick_ask_hud: bool,
    pub prompt_draft: String,
    pub status_banner: String,
    pub repo_title: String,
    pub commit_log_rows: Vec<String>,
    pub commit_authors: Vec<String>,
    pub commit_dates: Vec<String>,
    pub vcs_branch: String,
    pub vcs_local_branches: Vec<String>,
    pub vcs_remote_branches: Vec<String>,
    pub vcs_unstaged: Vec<String>,
    pub vcs_staged: Vec<String>,
    pub vcs_commit_draft: String,
    pending_vcs_action: Option<PendingVcsAction>,
    pub viewport_px: [u32; 2],
    pub scale_factor: f32,
    pub vcs_area: AreaId,
    pub editor_area: AreaId,
    pub agent_area: AreaId,
    pointer_px: [f32; 2],
    pointer_down: bool,
    pm_dirty: bool,
    overlay_dirty: bool,
    force_full_damage: bool,
    has_presented_once: bool,
    cpu_surface: PersistentCpuSurface,
    last_damage: Vec<DamageRect>,
    last_shell_opaque: Vec<UberPrimitiveInstance>,
    last_shell_alpha: Vec<UberPrimitiveInstance>,
    last_overlay_opaque: Vec<UberPrimitiveInstance>,
    last_overlay_alpha: Vec<UberPrimitiveInstance>,
    last_ime_caret_px: [i32; 4],
    last_quick_ask: Option<QuickAskEphemeralReceipt>,
    terminal_sessions: BTreeMap<AreaId, TerminalSession>,
    terminal_epochs: BTreeMap<AreaId, u64>,
}

impl Default for WorkstationApp {
    fn default() -> Self {
        Self::new_tabbed([1280, 720])
    }
}

impl WorkstationApp {
    /// Initializes the workstation with **each tool on its own dedicated full-viewport tab**
    /// (`1: Code`, `2: Drongo`, `3: Agent`, `4: Terminal`, `5: Command`), starting on `1: Code`.
    #[must_use]
    pub fn new_tabbed(viewport_px: [u32; 2]) -> Self {
        let clamped_vp = [viewport_px[0].max(1), viewport_px[1].max(1)];
        let mut shell = WorkstationShell::new();
        let root_area = shell.mesh.area_ids().first().copied().unwrap_or(AreaId(0));
        shell.switch_area_space(root_area, SpaceKind::Editor);

        seed_starter_vcs(&mut shell);
        seed_starter_editor(&mut shell, root_area);
        seed_starter_agent(&mut shell);
        seed_starter_terminal(&mut shell, root_area);
        seed_starter_command_centre(&mut shell, "interlinked");

        Self::from_seeded_shell(
            shell,
            clamped_vp,
            (root_area, root_area, root_area, root_area),
            "Ready -- Tabbed Workstation [1:Code | 2:Drongo | 3:Agent | 4:Terminal | 5:Command | 6:Studio]"
                .to_owned(),
        )
    }

    /// Initializes a `[SpaceVcs | SpaceEditor | SpaceAgent]` 3-way side-by-side split shell
    /// (retained for planar splitter & multi-pane workflows).
    #[must_use]
    pub fn new_three_space(viewport_px: [u32; 2]) -> Self {
        let clamped_vp = [viewport_px[0].max(1), viewport_px[1].max(1)];
        let mut shell = WorkstationShell::new();
        let vcs_area = shell.mesh.area_ids().first().copied().unwrap_or(AreaId(0));
        let editor_area = shell
            .split_area(vcs_area, SplitOrientation::Vertical, 1.0 / 3.0)
            .unwrap_or(vcs_area);
        let agent_area = shell
            .split_area(editor_area, SplitOrientation::Vertical, 0.5)
            .unwrap_or(editor_area);

        shell.switch_area_space(vcs_area, SpaceKind::Vcs);
        shell.switch_area_space(editor_area, SpaceKind::Editor);
        shell.switch_area_space(agent_area, SpaceKind::Agent);

        seed_starter_vcs(&mut shell);
        seed_starter_editor(&mut shell, editor_area);
        seed_starter_agent(&mut shell);

        Self::from_seeded_shell(
            shell,
            clamped_vp,
            (editor_area, vcs_area, editor_area, agent_area),
            "Ready -- [SpaceVcs | SpaceEditor | SpaceAgent]".to_owned(),
        )
    }

    fn from_seeded_shell(
        shell: WorkstationShell,
        viewport_px: [u32; 2],
        areas: (AreaId, AreaId, AreaId, AreaId),
        status_banner: String,
    ) -> Self {
        let (focused_area, vcs_area, editor_area, agent_area) = areas;
        let mut ui = UiEngine::new();
        let mut overlay_ui = UiEngine::new();
        if let Some(ttf) = mia_ui::TtfFont::system_monospace() {
            ui.set_primary_ttf(ttf.clone());
            overlay_ui.set_primary_ttf(ttf);
        }
        Self {
            shell,
            ui,
            overlay_ui,
            rhi: NullRhiBackend::new(),
            dispatch_bridge: WorkstationDispatchBridge::new(blake3_hash(
                b"mia-gui-local-workstation",
            )),
            command_controller: CommandCentreController::default(),
            share_active: false,
            share_kill_switch_revoked: false,
            focused_area,
            splitter_drag: None,
            creative_drag_anchor: None,
            show_quick_ask_hud: false,
            prompt_draft: String::new(),
            status_banner,
            repo_title: "interlinked".to_owned(),
            commit_log_rows: Vec::new(),
            commit_authors: Vec::new(),
            commit_dates: Vec::new(),
            vcs_branch: "main".to_owned(),
            vcs_local_branches: vec!["main".to_owned()],
            vcs_remote_branches: vec!["origin/main".to_owned()],
            vcs_unstaged: Vec::new(),
            vcs_staged: Vec::new(),
            vcs_commit_draft: String::new(),
            pending_vcs_action: None,
            viewport_px,
            scale_factor: 1.0,
            vcs_area,
            editor_area,
            agent_area,
            pointer_px: [-1.0, -1.0],
            pointer_down: false,
            pm_dirty: false,
            overlay_dirty: true,
            force_full_damage: true,
            has_presented_once: false,
            cpu_surface: PersistentCpuSurface::new(viewport_px[0], viewport_px[1]),
            last_damage: Vec::new(),
            last_shell_opaque: Vec::new(),
            last_shell_alpha: Vec::new(),
            last_overlay_opaque: Vec::new(),
            last_overlay_alpha: Vec::new(),
            last_ime_caret_px: [24, 64, 2, 16],
            last_quick_ask: None,
            terminal_sessions: BTreeMap::new(),
            terminal_epochs: BTreeMap::new(),
        }
    }

    /// Updates the displayed repository title in the top workstation bar and Command Centre tab.
    pub fn set_repo_title(&mut self, title: impl Into<String>) {
        let clean = sanitize_ascii_line(&title.into(), 64);
        seed_starter_command_centre(&mut self.shell, &clean);
        self.repo_title = clean;
        self.overlay_dirty = true;
    }

    /// Populates human-readable commit history rows (`"<short_sha> <subject>"`) for `2: Drongo`.
    pub fn set_commit_log_rows(&mut self, rows: Vec<String>) {
        self.commit_log_rows = rows;
        self.overlay_dirty = true;
    }

    /// Populates author and relative-date columns aligned with [`Self::commit_log_rows`].
    pub fn set_commit_log_meta(&mut self, authors: Vec<String>, dates: Vec<String>) {
        self.commit_authors = authors
            .into_iter()
            .map(|s| sanitize_ascii_line(&s, 32))
            .collect();
        self.commit_dates = dates
            .into_iter()
            .map(|s| sanitize_ascii_line(&s, 24))
            .collect();
        self.overlay_dirty = true;
    }

    /// Populates GitKraken-style branch lists and working-tree file status for `2: Drongo`.
    pub fn set_vcs_chrome(
        &mut self,
        branch: impl Into<String>,
        local_branches: Vec<String>,
        remote_branches: Vec<String>,
        unstaged: Vec<String>,
        staged: Vec<String>,
    ) {
        self.vcs_branch = sanitize_ascii_line(&branch.into(), 48);
        self.vcs_local_branches = sanitize_branch_list(local_branches);
        self.vcs_remote_branches = sanitize_branch_list(remote_branches);
        self.vcs_unstaged = sanitize_branch_list(unstaged);
        self.vcs_staged = sanitize_branch_list(staged);
        if self.vcs_local_branches.is_empty() {
            self.vcs_local_branches.push(self.vcs_branch.clone());
        }
        self.overlay_dirty = true;
    }

    /// Switches the focused workspace tab (or focused split area) to `target_space`.
    pub fn switch_tab(&mut self, target_space: SpaceKind) {
        let prev_space = self.focused_space();
        self.shell
            .switch_area_space(self.focused_area, target_space);
        if prev_space != target_space {
            let _ = self.dispatch_bridge.on_focus_area_changed();
        }
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_WORKSPACE,
            action: NotifierAction::WorkspaceLayout,
            target: None,
        });
        self.status_banner = format!("Active Tab -> {}", tool_tab_title(target_space));
        self.creative_drag_anchor = None;
        self.overlay_dirty = true;
        self.force_full_damage = true;
    }

    /// Updates `self.focused_area` and advances [`WorkstationDispatchBridge::focus_epoch`]
    /// and IME reset barrier whenever focus moves to a different area.
    pub fn set_focused_area(&mut self, area_id: AreaId) -> bool {
        if area_id == self.focused_area {
            return false;
        }
        self.focused_area = area_id;
        let _ = self.dispatch_bridge.on_focus_area_changed();
        true
    }

    /// Cycles forward (`reverse = false`) or backward (`reverse = true`) through the 6 tool tabs.
    pub fn cycle_tab(&mut self, reverse: bool) {
        let current = self.focused_space();
        let cur_idx = TOOL_TABS
            .iter()
            .position(|&(k, _, _)| k == current)
            .unwrap_or(0);
        let next_idx = if reverse {
            (cur_idx + TOOL_TABS.len() - 1) % TOOL_TABS.len()
        } else {
            (cur_idx + 1) % TOOL_TABS.len()
        };
        self.switch_tab(TOOL_TABS[next_idx].0);
    }

    /// Toggles the URSDP Live Share session indicator and returns the new active state.
    pub fn toggle_live_share(&mut self) -> bool {
        self.share_active = !self.share_active;
        if self.share_active {
            self.share_kill_switch_revoked = false;
            self.status_banner =
                "URSDP Live Share ACTIVE (press hardware Esc to revoke immediately)".to_owned();
        } else {
            self.status_banner = "URSDP Live Share stopped".to_owned();
        }
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_WORKSPACE,
            action: NotifierAction::PropertyMutated,
            target: None,
        });
        self.overlay_dirty = true;
        self.force_full_damage = true;
        self.share_active
    }

    /// Immediately revokes an active URSDP Live Share session via the hardware `Esc` kill switch.
    pub fn trigger_hardware_esc_kill_switch(&mut self) -> bool {
        if !self.share_active {
            return false;
        }
        self.share_active = false;
        self.share_kill_switch_revoked = true;
        self.status_banner = "HARDWARE ESC KILL SWITCH: URSDP Live Share REVOKED".to_owned();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_WORKSPACE,
            action: NotifierAction::GateChanged,
            target: None,
        });
        self.overlay_dirty = true;
        self.force_full_damage = true;
        true
    }

    /// Marks the Command Centre PM workspace state dirty so the host persists it.
    pub fn mark_pm_dirty(&mut self) {
        self.pm_dirty = true;
    }

    /// Returns `true` if unpersisted Command Centre PM mutations have occurred.
    #[must_use]
    pub const fn is_pm_dirty(&self) -> bool {
        self.pm_dirty
    }

    /// Returns whether PM state was dirty and resets the flag to `false`.
    pub fn take_pm_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.pm_dirty, false)
    }

    /// Captures a new idea in [`Self::command_controller`] and emits `NotifierMask::ND_COMMAND_CENTRE`.
    pub fn capture_command_idea(
        &mut self,
        title: &str,
        summary: &str,
        tags: Vec<String>,
        timestamp_ms: u64,
    ) -> Result<PrefixedId, PmError> {
        let id = self
            .command_controller
            .capture_idea(title, summary, tags, timestamp_ms)?;
        self.mark_pm_dirty();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_COMMAND_CENTRE,
            action: NotifierAction::Edited,
            target: None,
        });
        self.overlay_dirty = true;
        Ok(id)
    }

    /// Toggles `id` in [`Self::command_controller`]'s `FocusQueue` and emits `NotifierMask::ND_COMMAND_CENTRE`.
    pub fn toggle_command_focus_item(&mut self, id: &PrefixedId) -> Result<bool, PmError> {
        let focused = self.command_controller.toggle_focus_item(id)?;
        self.mark_pm_dirty();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_COMMAND_CENTRE,
            action: NotifierAction::PropertyMutated,
            target: None,
        });
        self.overlay_dirty = true;
        Ok(focused)
    }

    /// Returns `true` if a live piped [`TerminalSession`] is already attached to `area_id`.
    #[must_use]
    pub fn has_terminal_session(&self, area_id: AreaId) -> bool {
        self.terminal_sessions.contains_key(&area_id)
    }

    /// Opens a file buffer inside `self.editor_area` and positions the caret at the end of the file.
    pub fn open_editor_file(&mut self, path: impl Into<String>, source: &str) -> u64 {
        let ed = self.shell.editor_mut(self.editor_area);
        let id = ed.open_buffer(path, source);
        ed.place_caret_at_end();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_BUFFER | NotifierMask::ND_CORTEX,
            action: NotifierAction::Edited,
            target: None,
        });
        self.overlay_dirty = true;
        id
    }

    /// Binds a live piped [`TerminalSession`] to `area_id`, sharing its [`SpaceTerminalState`]
    /// with `self.shell`.
    pub fn attach_terminal_session(&mut self, area_id: AreaId, session: TerminalSession) {
        let shared_state = session.state().lock().clone();
        let epoch = shared_state.output_epoch();
        self.shell.set_terminal_state(area_id, shared_state);
        self.terminal_epochs.insert(area_id, epoch);
        self.terminal_sessions.insert(area_id, session);
        self.overlay_dirty = true;
    }

    /// Mutable access to an attached [`TerminalSession`] on `area_id`.
    pub fn terminal_session_mut(&mut self, area_id: AreaId) -> Option<&mut TerminalSession> {
        self.terminal_sessions.get_mut(&area_id)
    }

    /// Returns the most recent ephemeral Quick-Ask HUD receipt (`0` WAL mutations).
    #[must_use]
    pub const fn last_quick_ask_receipt(&self) -> Option<&QuickAskEphemeralReceipt> {
        self.last_quick_ask.as_ref()
    }

    /// Returns the latest retained `viewport_px[0] x viewport_px[1]` RGBA8 framebuffer.
    #[must_use]
    pub fn last_rgba8(&self) -> &[u8] {
        self.cpu_surface.pixels_rgba8()
    }

    /// Returns the persistent Tier-C CPU framebuffer bytes (`viewport_px[0] x viewport_px[1] x 4`).
    #[must_use]
    pub fn framebuffer_rgba8(&self) -> &[u8] {
        self.cpu_surface.pixels_rgba8()
    }

    /// Returns the damage rectangles painted on the most recent frame (empty when idle-skipped).
    #[must_use]
    pub fn last_damage(&self) -> &[DamageRect] {
        &self.last_damage
    }

    /// Returns a shared reference to the retained Tier-C [`PersistentCpuSurface`].
    #[must_use]
    pub const fn cpu_surface(&self) -> &PersistentCpuSurface {
        &self.cpu_surface
    }

    /// Returns the active [`SpaceKind`] of `self.focused_area`.
    #[must_use]
    pub fn focused_space(&self) -> SpaceKind {
        self.shell
            .mesh
            .area(self.focused_area)
            .map_or(SpaceKind::Editor, ScrArea::active_space)
    }

    /// Processes one batch of normalized OS/headless [`WindowEvent`]s, rendering and presenting
    /// ONLY when `!frame.skipped_idle`, and returning [`WindowControlFlow::WaitIdle`] when idle
    /// (`0.0%` CPU wakeups, `UIG-01`).
    pub fn handle_window_step(
        &mut self,
        events: &[WindowEvent],
        presenter: &mut dyn FramePresenter,
    ) -> WindowControlFlow {
        if events.iter().any(|ev| {
            matches!(ev, WindowEvent::CloseRequested)
                || matches!(
                    ev,
                    WindowEvent::Key {
                        code: KeyCode::Char('q' | 'Q'),
                        pressed: true,
                        modifiers,
                    } if modifiers.ctrl && !modifiers.alt && !modifiers.shift
                )
        }) {
            return WindowControlFlow::Exit;
        }

        self.sync_mesh_pixel_snap();
        for ev in events {
            self.process_single_event(ev);
        }
        self.poll_terminal_epochs();
        self.render_and_present_if_dirty(presenter);
        WindowControlFlow::WaitIdle
    }

    fn sync_mesh_pixel_snap(&mut self) {
        let (top_h, _, canvas_h) =
            WorkstationShell::bar_layout_px(self.viewport_px, self.scale_factor);
        let canvas_h_u32 = u32::try_from(canvas_h).unwrap_or(0);
        self.shell
            .mesh
            .snap_pixels(0, top_h, self.viewport_px[0], canvas_h_u32);
    }

    fn process_single_event(&mut self, ev: &WindowEvent) {
        match *ev {
            WindowEvent::Resized { width, height } => self.on_resized(width, height),
            WindowEvent::ScaleFactorChanged(scale) => self.on_scale_changed(scale),
            WindowEvent::PointerMoved { x, y } => self.on_pointer_moved(x, y),
            WindowEvent::PointerButton {
                button,
                pressed,
                x,
                y,
            } => self.on_pointer_button(button, pressed, x, y),
            WindowEvent::MouseWheel { delta_y, .. } => self.on_mouse_wheel(delta_y),
            WindowEvent::Key {
                code,
                pressed: true,
                modifiers,
            } => self.on_key_pressed(code, modifiers),
            WindowEvent::TextInput(ref text) => self.on_text_input(text),
            WindowEvent::Key { pressed: false, .. }
            | WindowEvent::RedrawRequested
            | WindowEvent::CloseRequested => {}
        }
    }

    fn on_resized(&mut self, width: u32, height: u32) {
        let next = [width.max(1), height.max(1)];
        if next != self.viewport_px {
            self.viewport_px = next;
            self.sync_mesh_pixel_snap();
            self.overlay_dirty = true;
            self.force_full_damage = true;
        }
    }

    fn on_scale_changed(&mut self, scale: f32) {
        if !scale.is_finite() || scale <= 0.0 {
            return;
        }
        let clamped = scale.clamp(0.5, 8.0);
        if (clamped - self.scale_factor).abs() > 1e-4 {
            self.scale_factor = clamped;
            self.sync_mesh_pixel_snap();
            self.overlay_dirty = true;
            self.force_full_damage = true;
        }
    }

    fn on_pointer_moved(&mut self, x: f32, y: f32) {
        self.pointer_px = [x, y];
        self.ui.set_pointer([x, y], self.pointer_down);
        self.overlay_ui.set_pointer([x, y], self.pointer_down);
        let Some(drag) = self.splitter_drag else {
            let _ = self.try_update_creative_drag(x, y);
            return;
        };
        if !self.pointer_down {
            self.splitter_drag = None;
            return;
        }
        let [cx, cy, cw, ch] = self.shell.mesh.canvas_rect_px();
        let target_norm = match drag.orientation {
            SplitOrientation::Vertical if cw > 0 => f64::from(x - (cx as f32)) / f64::from(cw),
            SplitOrientation::Horizontal if ch > 0 => f64::from(y - (cy as f32)) / f64::from(ch),
            _ => return,
        };
        if self.shell.mesh.slide_edge_chain(drag.edge_id, target_norm) {
            self.shell.emit_notifier(Notifier {
                mask: NotifierMask::ND_WORKSPACE,
                action: NotifierAction::WorkspaceLayout,
                target: None,
            });
            self.status_banner = format!("Resized split border #{}", drag.edge_id.0);
            self.overlay_dirty = true;
            self.force_full_damage = true;
        }
    }

    fn on_pointer_button(&mut self, button: MouseButton, pressed: bool, x: f32, y: f32) {
        self.pointer_px = [x, y];
        if button != MouseButton::Left {
            return;
        }
        self.pointer_down = pressed;
        self.ui.set_pointer([x, y], pressed);
        self.overlay_ui.set_pointer([x, y], pressed);
        if !pressed {
            self.splitter_drag = None;
            self.creative_drag_anchor = None;
            return;
        }

        let ix = x.round() as i32;
        let iy = y.round() as i32;
        let (top_h, _, _) = WorkstationShell::bar_layout_px(self.viewport_px, self.scale_factor);

        if let Some(tab_space) = hit_test_tool_tab(ix, iy, top_h, self.scale_factor) {
            self.creative_drag_anchor = None;
            self.switch_tab(tab_space);
            return;
        }

        if self.shell.mesh.override_mode() == ScreenOverrideMode::None
            && let Some(hit) =
                hit_test_interior_splitter(&self.shell.mesh, ix, iy, SPLITTER_HIT_TOLERANCE_PX)
        {
            self.creative_drag_anchor = None;
            self.splitter_drag = Some(hit);
            return;
        }

        if let Some(hit_area) = find_visible_area_at(&self.shell.mesh, ix, iy) {
            if self.set_focused_area(hit_area) {
                self.status_banner = format!(
                    "Focused area #{} ({})",
                    hit_area.0,
                    self.focused_space().label()
                );
                self.overlay_dirty = true;
            }
            self.try_handle_sidebar_click(hit_area, ix, iy);
            self.try_begin_creative_drag(hit_area, x, y);
        } else {
            self.creative_drag_anchor = None;
        }
    }

    fn try_handle_sidebar_click(&mut self, area_id: AreaId, ix: i32, iy: i32) {
        let Some(area) = self.shell.mesh.area(area_id) else {
            return;
        };
        let kind = area.active_space();
        let nav_rect = area.region(RegionSlot::Navigation).rect_px;

        match kind {
            SpaceKind::Editor => {
                let files = self
                    .shell
                    .editor(area_id)
                    .map(|e| e.open_buffer_paths(EDITOR_NAV_MAX_FILES))
                    .unwrap_or_default();
                if let Some(idx) =
                    hit_test_editor_nav_file_index(ix, iy, nav_rect, files.len(), self.scale_factor)
                    && let Some((bid, path)) = files.get(idx)
                    && self.shell.editor_mut(area_id).set_active_buffer(*bid)
                {
                    self.shell.emit_notifier(Notifier {
                        mask: NotifierMask::ND_BUFFER,
                        action: NotifierAction::SelectionChanged,
                        target: None,
                    });
                    self.status_banner = format!("Opened {path}");
                    self.overlay_dirty = true;
                    self.force_full_damage = true;
                }
            }
            SpaceKind::Vcs => {
                let mut layers = self.shell.vcs.state().layers.clone();
                if let Some(idx) = hit_test_vcs_nav_layer_index(
                    ix,
                    iy,
                    nav_rect,
                    (
                        self.vcs_local_branches.len(),
                        self.vcs_remote_branches.len(),
                        layers.len(),
                    ),
                    self.scale_factor,
                ) && let Some(layer) = layers.get_mut(idx)
                {
                    layer.muted = !layer.muted;
                    let msg_txt = format!(
                        "Track '{}' -> {}",
                        layer.name,
                        if layer.muted { "MUTED" } else { "ACTIVE" }
                    );
                    let facts = PreparedVcsFacts {
                        lane_slices: self.shell.vcs.state().visible_lanes.clone(),
                        ..PreparedVcsFacts::default()
                    };
                    let _ = self.shell.vcs.dispatch(VcsMsg::SetLayers(layers), &facts);
                    self.shell.emit_notifier(Notifier {
                        mask: NotifierMask::ND_VCS,
                        action: NotifierAction::PropertyMutated,
                        target: None,
                    });
                    self.status_banner = msg_txt;
                    self.overlay_dirty = true;
                }
            }
            SpaceKind::Agent
            | SpaceKind::Terminal
            | SpaceKind::CommandCentre
            | SpaceKind::Creative => {}
        }
    }

    fn on_mouse_wheel(&mut self, delta_y: f32) {
        if delta_y.abs() <= f32::EPSILON {
            return;
        }
        let raw_lines = (-delta_y * 3.0).round() as i32;
        let lines = if raw_lines != 0 {
            raw_lines
        } else if delta_y > 0.0 {
            -1
        } else {
            1
        };

        let ix = self.pointer_px[0].round() as i32;
        let iy = self.pointer_px[1].round() as i32;
        let target_area =
            find_visible_area_at(&self.shell.mesh, ix, iy).unwrap_or(self.focused_area);
        let space = self
            .shell
            .mesh
            .area(target_area)
            .map_or(SpaceKind::Editor, ScrArea::active_space);

        match space {
            SpaceKind::Editor => {
                let top = self.shell.editor_mut(target_area).scroll_by_lines(lines);
                self.shell.emit_notifier(Notifier {
                    mask: NotifierMask::ND_BUFFER,
                    action: NotifierAction::SelectionChanged,
                    target: None,
                });
                self.status_banner = format!("Editor scrolled to line {}", top + 1);
                self.overlay_dirty = true;
            }
            SpaceKind::Vcs => self.scroll_vcs_lanes(lines),
            SpaceKind::Agent
            | SpaceKind::Terminal
            | SpaceKind::CommandCentre
            | SpaceKind::Creative => {}
        }
    }

    fn scroll_vcs_lanes(&mut self, lines: i32) {
        let cur = self.shell.vcs.state().top_row;
        let max_row = u32::try_from(self.shell.vcs.state().visible_lanes.len().saturating_sub(1))
            .unwrap_or(0);
        let next = if lines >= 0 {
            cur.saturating_add(lines as u32).min(max_row)
        } else {
            cur.saturating_sub(lines.unsigned_abs())
        };
        let facts = PreparedVcsFacts {
            lane_slices: self.shell.vcs.state().visible_lanes.clone(),
            ..PreparedVcsFacts::default()
        };
        let _ = self
            .shell
            .vcs
            .dispatch(VcsMsg::UpdateVisibleLanes { top_row: next }, &facts);
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_VCS,
            action: NotifierAction::SelectionChanged,
            target: None,
        });
        self.status_banner = format!("VCS DAG scrolled to row {next}");
        self.overlay_dirty = true;
    }

    fn on_key_pressed(&mut self, code: KeyCode, modifiers: ModifiersState) {
        if code == KeyCode::Escape {
            self.handle_escape_key();
            return;
        }
        if modifiers.ctrl && code == KeyCode::Tab {
            self.cycle_tab(modifiers.shift);
            return;
        }
        if (modifiers.ctrl || modifiers.alt)
            && let Some(tab_space) = digit_to_tool_tab(code)
        {
            self.switch_tab(tab_space);
            return;
        }
        if modifiers.ctrl && code == KeyCode::Space {
            let mode = self.shell.toggle_maximize_area(self.focused_area);
            self.status_banner = match mode {
                ScreenOverrideMode::Maximized(a) => format!("Maximized area #{} (Ctrl+Space)", a.0),
                ScreenOverrideMode::DistractionFree(a) => format!("Distraction-free area #{}", a.0),
                ScreenOverrideMode::None => "Restored workspace layout".to_owned(),
            };
            self.overlay_dirty = true;
            self.force_full_damage = true;
            return;
        }
        if let Some(target_space) = fkey_to_space(code) {
            self.switch_tab(target_space);
            return;
        }
        if modifiers.alt && matches!(code, KeyCode::Char('/' | '?')) {
            self.toggle_quick_ask_hud();
            return;
        }
        if modifiers.ctrl && !modifiers.alt && self.try_handle_space_ctrl_chord(code, modifiers) {
            return;
        }
        if modifiers.ctrl
            && !modifiers.shift
            && matches!(code, KeyCode::Char('s' | 'S'))
            && !modifiers.alt
        {
            self.handle_save_chord();
            return;
        }
        if modifiers.ctrl && matches!(code, KeyCode::Char('z' | 'Z' | 'y' | 'Y')) {
            self.handle_undo_redo_chord(code, modifiers.shift);
            return;
        }
        self.handle_editing_key(code, modifiers);
    }

    fn handle_escape_key(&mut self) {
        if self.share_active {
            let _ = self.trigger_hardware_esc_kill_switch();
            return;
        }
        if self.show_quick_ask_hud {
            self.show_quick_ask_hud = false;
            self.status_banner = "Quick-Ask HUD closed (0 WAL mutations)".to_owned();
            self.overlay_dirty = true;
            self.force_full_damage = true;
        } else if self.splitter_drag.take().is_some() {
            self.status_banner = "Cancelled splitter drag".to_owned();
            self.overlay_dirty = true;
        } else if self.creative_drag_anchor.take().is_some() {
            self.status_banner = "Cancelled studio drag".to_owned();
            self.overlay_dirty = true;
        }
    }

    fn handle_save_chord(&mut self) {
        match self.focused_space() {
            SpaceKind::Creative => {
                self.shell.creative.mark_clean();
                self.shell.emit_notifier(Notifier {
                    mask: NotifierMask::ND_CREATIVE,
                    action: NotifierAction::Saved,
                    target: None,
                });
                self.status_banner = "SpaceCreative saved (clean epoch set)".to_owned();
                self.overlay_dirty = true;
            }
            SpaceKind::CommandCentre => {
                self.mark_pm_dirty();
                self.shell.emit_notifier(Notifier {
                    mask: NotifierMask::ND_COMMAND_CENTRE,
                    action: NotifierAction::Saved,
                    target: None,
                });
                self.status_banner = "Command Centre save requested (PM sync queued)".to_owned();
                self.overlay_dirty = true;
            }
            SpaceKind::Editor | SpaceKind::Vcs | SpaceKind::Agent | SpaceKind::Terminal => {}
        }
    }

    fn toggle_quick_ask_hud(&mut self) {
        self.show_quick_ask_hud = !self.show_quick_ask_hud;
        if self.show_quick_ask_hud {
            let preview_q = if self.prompt_draft.trim().is_empty() {
                "Inspect active symbol contract"
            } else {
                self.prompt_draft.as_str()
            };
            if let Ok(receipt) = self.shell.agent.run_quick_ask_ephemeral(preview_q, None) {
                self.last_quick_ask = Some(receipt);
            }
            self.status_banner =
                "Quick-Ask HUD active (CacheReadEphemeral | 0 WAL mutations)".to_owned();
        } else {
            self.status_banner = "Quick-Ask HUD hidden".to_owned();
        }
        self.overlay_dirty = true;
        self.force_full_damage = true;
    }

    fn handle_undo_redo_chord(&mut self, code: KeyCode, shift: bool) {
        let is_redo = shift || matches!(code, KeyCode::Char('y' | 'Y'));
        let ok = if self.focused_space() == SpaceKind::Creative {
            let applied = if is_redo {
                self.shell.creative.redo()
            } else {
                self.shell.creative.undo()
            };
            if applied {
                self.shell.emit_notifier(Notifier {
                    mask: NotifierMask::ND_CREATIVE,
                    action: NotifierAction::Edited,
                    target: None,
                });
            }
            applied
        } else if is_redo {
            self.shell.redo()
        } else {
            self.shell.undo()
        };
        self.status_banner = match (is_redo, ok) {
            (true, true) => "Redo applied".to_owned(),
            (true, false) => "Nothing to redo".to_owned(),
            (false, true) => "Undo applied".to_owned(),
            (false, false) => "Nothing to undo".to_owned(),
        };
        self.overlay_dirty = true;
    }

    fn handle_editing_key(&mut self, code: KeyCode, modifiers: ModifiersState) {
        if modifiers.ctrl || modifiers.alt || modifiers.meta {
            return;
        }
        if !self.show_quick_ask_hud
            && self.focused_space() == SpaceKind::Creative
            && self.handle_creative_key(code, modifiers.shift)
        {
            return;
        }
        match code {
            KeyCode::Tab => self.overlay_ui.press_tab(modifiers.shift),
            KeyCode::Backspace => self.on_backspace(),
            KeyCode::Enter => self.on_enter(),
            _ => {}
        }
    }

    fn handle_creative_key(&mut self, code: KeyCode, shift: bool) -> bool {
        let nudge_step = if shift { 10.0 } else { 2.0 };
        let frame_step = if shift { 10 } else { 1 };
        match code {
            KeyCode::Left => self.nudge_creative(-nudge_step, 0.0),
            KeyCode::Right => self.nudge_creative(nudge_step, 0.0),
            KeyCode::Up => self.nudge_creative(0.0, -nudge_step),
            KeyCode::Down => self.nudge_creative(0.0, nudge_step),
            KeyCode::Char('[') => self.step_creative_frames(-frame_step),
            KeyCode::Char(']') => self.step_creative_frames(frame_step),
            KeyCode::Tab => {
                let next_tool = self.shell.creative.cycle_tool();
                self.shell.emit_notifier(Notifier {
                    mask: NotifierMask::ND_CREATIVE,
                    action: NotifierAction::SelectionChanged,
                    target: None,
                });
                self.status_banner = format!("Studio Tool -> {}", next_tool.label());
                self.overlay_dirty = true;
            }
            _ => return false,
        }
        true
    }

    fn nudge_creative(&mut self, dx: f64, dy: f64) {
        self.shell.creative.apply_nudge(dx, dy);
        let (ox, oy) = self.shell.creative.canvas_offset();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_CREATIVE,
            action: NotifierAction::Edited,
            target: None,
        });
        self.status_banner = format!("Studio nudge -> ({ox:.1}, {oy:.1})");
        self.overlay_dirty = true;
    }

    fn step_creative_frames(&mut self, delta_frames: i64) {
        let _ = self.shell.creative.step_frames(delta_frames);
        let frame = self.shell.creative.playhead_frame().unwrap_or(0);
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_CREATIVE,
            action: NotifierAction::SelectionChanged,
            target: None,
        });
        self.status_banner = format!("Studio playhead -> Frame {frame}");
        self.overlay_dirty = true;
    }

    fn is_ui_text_input_focused(&self) -> bool {
        self.overlay_ui.slabs().focus.focused().is_some_and(|node| {
            self.overlay_ui.slabs().a11y.roles.get(node.slot()).copied()
                == Some(A11yRole::TextInput)
        })
    }

    fn on_text_input(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.overlay_ui.push_text_input(text);

        if self.show_quick_ask_hud || self.focused_space() == SpaceKind::Agent {
            if !self.is_ui_text_input_focused() {
                self.prompt_draft.push_str(text);
            }
            self.overlay_dirty = true;
            return;
        }

        match self.focused_space() {
            SpaceKind::Editor => {
                if self
                    .shell
                    .editor_mut(self.focused_area)
                    .insert_text_at_caret(text)
                {
                    self.emit_editor_edit_notifier();
                }
            }
            SpaceKind::Terminal => self.forward_terminal_input(text.as_bytes()),
            SpaceKind::Vcs | SpaceKind::Agent | SpaceKind::CommandCentre | SpaceKind::Creative => {}
        }
    }

    fn on_backspace(&mut self) {
        self.overlay_ui.press_backspace();

        if self.show_quick_ask_hud || self.focused_space() == SpaceKind::Agent {
            if !self.is_ui_text_input_focused() {
                let _ = self.prompt_draft.pop();
            }
            self.overlay_dirty = true;
            return;
        }

        match self.focused_space() {
            SpaceKind::Editor => {
                if self
                    .shell
                    .editor_mut(self.focused_area)
                    .backspace_at_caret()
                {
                    self.emit_editor_edit_notifier();
                }
            }
            SpaceKind::Terminal => self.forward_terminal_input(&[0x08]),
            SpaceKind::Vcs | SpaceKind::Agent | SpaceKind::CommandCentre | SpaceKind::Creative => {}
        }
    }

    fn on_enter(&mut self) {
        self.overlay_ui.press_enter();

        if self.show_quick_ask_hud {
            self.submit_quick_ask_query();
            return;
        }

        match self.focused_space() {
            SpaceKind::Agent => self.submit_agent_prompt_turn(),
            SpaceKind::Editor => {
                if self
                    .shell
                    .editor_mut(self.focused_area)
                    .insert_text_at_caret("\n")
                {
                    self.emit_editor_edit_notifier();
                }
            }
            SpaceKind::Terminal => self.forward_terminal_input(b"\r\n"),
            SpaceKind::Vcs | SpaceKind::CommandCentre | SpaceKind::Creative => {}
        }
    }

    fn emit_editor_edit_notifier(&mut self) {
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_BUFFER | NotifierMask::ND_CORTEX,
            action: NotifierAction::Edited,
            target: None,
        });
        self.overlay_dirty = true;
    }

    fn submit_quick_ask_query(&mut self) {
        let query = if self.prompt_draft.trim().is_empty() {
            "Summarize active green snapshot".to_owned()
        } else {
            std::mem::take(&mut self.prompt_draft)
        };
        if let Ok(receipt) = self.shell.agent.run_quick_ask_ephemeral(&query, None) {
            self.status_banner = format!(
                "Quick-Ask CacheReadEphemeral ok (green={:02x}{:02x}, WAL={})",
                receipt.snapshot_green.0[0],
                receipt.snapshot_green.0[1],
                self.shell.agent.wal_len()
            );
            self.last_quick_ask = Some(receipt);
        }
        self.overlay_dirty = true;
    }

    fn submit_agent_prompt_turn(&mut self) {
        let submitted = std::mem::take(&mut self.prompt_draft);
        let text = if submitted.trim().is_empty() {
            "status".to_owned()
        } else {
            submitted
        };
        let text_len = text.len();
        let turn = self.shell.agent.alloc_turn();
        self.shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
            turn,
            part: PartSeq(0),
            payload: SpacePart::Prose {
                text,
                is_user: true,
                synthetic: false,
            },
        });

        let active_file = self
            .shell
            .editor(self.editor_area)
            .and_then(|e| e.active_path())
            .unwrap_or(STARTER_EDITOR_PATH)
            .to_owned();
        let commits = self.shell.vcs.state().visible_lanes.len().max(1);
        let reply = format!(
            "Workspace '{}' ready (active file: {active_file}, {commits} commits indexed).",
            self.repo_title
        );
        self.shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
            turn,
            part: PartSeq(1),
            payload: SpacePart::Prose {
                text: reply,
                is_user: false,
                synthetic: false,
            },
        });

        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_AGENT,
            action: NotifierAction::StreamDelta,
            target: None,
        });
        self.status_banner = format!("Submitted Turn #{} ({text_len} chars)", turn.0);
        self.overlay_dirty = true;
    }

    fn forward_terminal_input(&mut self, bytes: &[u8]) {
        let area = self.focused_area;
        if let Some(session) = self.terminal_sessions.get_mut(&area) {
            let _ = session.write_input(bytes);
            return;
        }
        self.shell.terminal_mut(area).feed_bytes(bytes);
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_TERMINAL,
            action: NotifierAction::StreamDelta,
            target: None,
        });
        self.overlay_dirty = true;
    }

    fn poll_terminal_epochs(&mut self) {
        let mut any_changed = false;
        for aid in self.shell.mesh.visible_area_ids() {
            let Some(term) = self.shell.terminal(aid) else {
                continue;
            };
            let cur_epoch = term.output_epoch();
            let prev = self.terminal_epochs.entry(aid).or_insert(0);
            if *prev != cur_epoch {
                *prev = cur_epoch;
                any_changed = true;
            }
        }
        if any_changed {
            self.shell.emit_notifier(Notifier {
                mask: NotifierMask::ND_TERMINAL,
                action: NotifierAction::StreamDelta,
                target: None,
            });
            self.overlay_dirty = true;
        }
    }

    fn render_and_present_if_dirty(&mut self, presenter: &mut dyn FramePresenter) {
        let shell_frame = self.shell.render_frame(
            &mut self.ui,
            &mut self.rhi,
            self.viewport_px,
            self.scale_factor,
        );

        if shell_frame.skipped_idle
            && !self.overlay_dirty
            && !self.force_full_damage
            && self.overlay_ui.is_idle()
            && self.has_presented_once
        {
            self.last_damage.clear();
            return;
        }

        let overlay_frame = self.build_legible_overlays();
        self.overlay_dirty = false;

        if shell_frame.skipped_idle
            && overlay_frame.skipped_idle
            && !self.force_full_damage
            && self.has_presented_once
        {
            self.last_damage.clear();
            return;
        }

        self.update_cached_batches(&shell_frame, &overlay_frame);
        let damage = self.collect_combined_damage(&shell_frame.damage, &overlay_frame.damage);
        self.force_full_damage = false;

        let combined = UiFrameOutput {
            opaque_instances: merge_opaque_layers(
                &self.last_overlay_opaque,
                &self.last_shell_opaque,
            ),
            alpha_instances: merge_alpha_layers(&self.last_shell_alpha, &self.last_overlay_alpha),
            damage,
            frame_fingerprint: shell_frame.frame_fingerprint ^ overlay_frame.frame_fingerprint,
            skipped_idle: false,
        };

        let [w, h] = self.viewport_px;
        self.cpu_surface.resize(w, h);
        let painted_damage = self
            .overlay_ui
            .rasterize_tier_c_persistent(&mut self.cpu_surface, &combined);
        self.last_damage = painted_damage;

        self.publish_ime_and_present(presenter, w, h, &self.last_damage);
        self.has_presented_once = true;
    }

    fn publish_ime_and_present(
        &self,
        presenter: &mut dyn FramePresenter,
        w: u32,
        h: u32,
        damage: &[DamageRect],
    ) {
        let caret_rect = DamageRect::new(
            self.last_ime_caret_px[0],
            self.last_ime_caret_px[1],
            self.last_ime_caret_px[2].max(2),
            self.last_ime_caret_px[3].max(12),
        );
        let line_rect = DamageRect::new(
            caret_rect.x.saturating_sub(16),
            caret_rect.y,
            240,
            caret_rect.h,
        );
        presenter.set_ime_cursor_area(ImeCandidateRect::from_caret(
            caret_rect,
            line_rect,
            self.scale_factor,
            false,
        ));
        presenter.present_rgba8(w, h, self.cpu_surface.pixels_rgba8(), damage);
    }

    fn update_cached_batches(
        &mut self,
        shell_frame: &UiFrameOutput,
        overlay_frame: &UiFrameOutput,
    ) {
        if !shell_frame.skipped_idle {
            self.last_shell_opaque
                .clone_from(&shell_frame.opaque_instances);
            self.last_shell_alpha
                .clone_from(&shell_frame.alpha_instances);
        }
        if !overlay_frame.skipped_idle {
            self.last_overlay_opaque = shift_z_order(&overlay_frame.opaque_instances);
            self.last_overlay_alpha = shift_z_order(&overlay_frame.alpha_instances);
        }
    }

    fn collect_combined_damage(
        &self,
        shell_dmg: &[DamageRect],
        overlay_dmg: &[DamageRect],
    ) -> Vec<DamageRect> {
        let vw = i32::try_from(self.viewport_px[0]).unwrap_or(i32::MAX);
        let vh = i32::try_from(self.viewport_px[1]).unwrap_or(i32::MAX);
        let full = DamageRect::new(0, 0, vw, vh);
        if self.force_full_damage || !self.has_presented_once {
            return vec![full];
        }
        let mut out = Vec::with_capacity(shell_dmg.len() + overlay_dmg.len());
        out.extend_from_slice(shell_dmg);
        out.extend_from_slice(overlay_dmg);
        if out.is_empty() {
            out.push(full);
        }
        out
    }

    fn build_legible_overlays(&mut self) -> UiFrameOutput {
        let safe_scale = if self.scale_factor.is_finite() && self.scale_factor > 0.0 {
            self.scale_factor.max(0.25)
        } else {
            1.0
        };
        if self.overlay_dirty {
            self.overlay_ui.request_repaint();
        }
        let mut ctx = OverlayBuildCtx {
            shell: &self.shell,
            command_controller: &self.command_controller,
            repo_title: &self.repo_title,
            status_banner: &self.status_banner,
            commit_log_rows: &self.commit_log_rows,
            commit_authors: &self.commit_authors,
            commit_dates: &self.commit_dates,
            vcs_branch: &self.vcs_branch,
            vcs_local_branches: &self.vcs_local_branches,
            vcs_remote_branches: &self.vcs_remote_branches,
            vcs_unstaged: &self.vcs_unstaged,
            vcs_staged: &self.vcs_staged,
            prompt_draft: &mut self.prompt_draft,
            focused_area: self.focused_area,
            show_quick_ask_hud: self.show_quick_ask_hud,
            share_active: self.share_active,
            share_kill_switch_revoked: self.share_kill_switch_revoked,
            last_quick_ask: self.last_quick_ask.as_ref(),
            ime_caret_out: &mut self.last_ime_caret_px,
            viewport_px: self.viewport_px,
            scale: safe_scale,
        };
        self.overlay_ui
            .build_frame(self.viewport_px, safe_scale, |ui| {
                build_overlay_tree(ui, &mut ctx);
            })
    }
}

const fn digit_to_tool_tab(code: KeyCode) -> Option<SpaceKind> {
    match code {
        KeyCode::Char('1') => Some(SpaceKind::Editor),
        KeyCode::Char('2') => Some(SpaceKind::Vcs),
        KeyCode::Char('3') => Some(SpaceKind::Agent),
        KeyCode::Char('4') => Some(SpaceKind::Terminal),
        KeyCode::Char('5') => Some(SpaceKind::CommandCentre),
        KeyCode::Char('6') => Some(SpaceKind::Creative),
        _ => None,
    }
}

const fn fkey_to_space(code: KeyCode) -> Option<SpaceKind> {
    match code {
        KeyCode::F1 => Some(SpaceKind::Vcs),
        KeyCode::F2 => Some(SpaceKind::Editor),
        KeyCode::F3 => Some(SpaceKind::Agent),
        KeyCode::F4 => Some(SpaceKind::Terminal),
        KeyCode::F5 => Some(SpaceKind::CommandCentre),
        _ => None,
    }
}

fn find_visible_area_at(mesh: &PlanarScreenMesh, x: i32, y: i32) -> Option<AreaId> {
    for aid in mesh.visible_area_ids() {
        if let Some(area) = mesh.area(aid) {
            let [rx, ry, rw, rh] = area.rect_px;
            if x >= rx && x < rx + rw && y >= ry && y < ry + rh {
                return Some(aid);
            }
        }
    }
    None
}

fn hit_test_interior_splitter(
    mesh: &PlanarScreenMesh,
    x: i32,
    y: i32,
    tol: i32,
) -> Option<SplitterDragState> {
    for eid in mesh.edge_ids() {
        if let Some(hit) = classify_edge_splitter_hit(mesh, eid, (x, y), tol) {
            return Some(hit);
        }
    }
    None
}

fn classify_edge_splitter_hit(
    mesh: &PlanarScreenMesh,
    eid: EdgeId,
    pt: (i32, i32),
    tol: i32,
) -> Option<SplitterDragState> {
    let edge = mesh.edge(eid)?;
    if edge.is_boundary {
        return None;
    }
    let v1 = mesh.vert(edge.v1)?;
    let v2 = mesh.vert(edge.v2)?;
    let (x, y) = pt;

    if v1.px_x == v2.px_x {
        let within_y = y >= v1.px_y.min(v2.px_y) && y <= v1.px_y.max(v2.px_y);
        return ((x - v1.px_x).abs() <= tol && within_y).then_some(SplitterDragState {
            edge_id: eid,
            orientation: SplitOrientation::Vertical,
        });
    }
    if v1.px_y == v2.px_y {
        let within_x = x >= v1.px_x.min(v2.px_x) && x <= v1.px_x.max(v2.px_x);
        return ((y - v1.px_y).abs() <= tol && within_x).then_some(SplitterDragState {
            edge_id: eid,
            orientation: SplitOrientation::Horizontal,
        });
    }
    None
}

fn shift_z_order(instances: &[UberPrimitiveInstance]) -> Vec<UberPrimitiveInstance> {
    let mut out = Vec::with_capacity(instances.len());
    for inst in instances {
        let mut copy = *inst;
        copy.z_order = copy.z_order.saturating_add(OVERLAY_Z_OFFSET);
        out.push(copy);
    }
    out
}

fn merge_opaque_layers(
    front_overlay: &[UberPrimitiveInstance],
    back_shell: &[UberPrimitiveInstance],
) -> Vec<UberPrimitiveInstance> {
    let mut out = Vec::with_capacity(front_overlay.len() + back_shell.len());
    out.extend_from_slice(front_overlay);
    out.extend_from_slice(back_shell);
    out.sort_by_key(|inst| std::cmp::Reverse(inst.z_order));
    out
}

fn merge_alpha_layers(
    back_shell: &[UberPrimitiveInstance],
    front_overlay: &[UberPrimitiveInstance],
) -> Vec<UberPrimitiveInstance> {
    let mut out = Vec::with_capacity(back_shell.len() + front_overlay.len());
    out.extend_from_slice(back_shell);
    out.extend_from_slice(front_overlay);
    out.sort_by_key(|inst| inst.z_order);
    out
}

fn seed_starter_vcs(shell: &mut WorkstationShell) {
    let oids = [[1u8; 20], [2u8; 20], [3u8; 20], [4u8; 20]];
    let parents = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let topo = CommitTopology::from_commits(&oids, &parents);
    let lane_slices = LaneCheckpoints::build(&topo).layout_range(&topo, 0, 4);

    let mut deltas = BTreeMap::new();
    deltas.insert(
        SymbolId(1),
        SymbolDelta {
            symbol_id: SymbolId(1),
            location_path: None,
            new_contract_hash: None,
            new_body: Some(STARTER_EDITOR_SOURCE.to_owned()),
            new_trivia: None,
            callees: Vec::new(),
        },
    );
    let track = LayerTrack {
        id: blake3_hash(b"index"),
        name: "index".to_owned(),
        muted: false,
        solo: false,
        deltas,
    };
    let facts = PreparedVcsFacts {
        logical_now_ms: 10_000,
        lane_slices,
        ..PreparedVcsFacts::default()
    };
    let _ = shell.vcs.dispatch(VcsMsg::SetLayers(vec![track]), &facts);
    let _ = shell
        .vcs
        .dispatch(VcsMsg::UpdateVisibleLanes { top_row: 0 }, &facts);
}

fn seed_starter_editor(shell: &mut WorkstationShell, editor_area: AreaId) {
    let ed = shell.editor_mut(editor_area);
    let _ = ed.open_buffer(STARTER_EDITOR_PATH, STARTER_EDITOR_SOURCE);
    ed.place_caret_at_end();
}

fn seed_starter_agent(shell: &mut WorkstationShell) {
    let green = OverlayGreenTree::from_sources(&[(STARTER_EDITOR_PATH, STARTER_EDITOR_SOURCE)]);
    let base_green = green.current_id();
    shell.agent = SpaceAgentState::new(green);
    shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(1),
        part: PartSeq(0),
        payload: SpacePart::Assumption(AssumptionPill {
            id: AssumptionId([3; 16]),
            checkpoint_green: base_green,
            question_short: "Overflow".to_owned(),
            chosen_default: "wrapping".to_owned(),
            alternatives: vec!["saturating".to_owned()],
            state: AssumptionState::Speculative,
            dependent_specs: vec![WorkSpecId([4; 16])],
        }),
    });
    let _ = shell.agent.dispatch_zero_history_worker(WorkSpec {
        spec_id: WorkSpecId([4; 16]),
        base_green,
        target_layer: [1; 32],
        write_set: Vec::new(),
        read_set: Vec::new(),
        verify_tests: Vec::new(),
        required_primitives: PrimitiveSet::default(),
        autonomy_tier: 1,
        assumption_deps: vec![AssumptionId([3; 16])],
        contract: "Verify workstation invariants".to_owned(),
    });
}

fn seed_starter_terminal(shell: &mut WorkstationShell, area_id: AreaId) {
    shell
        .terminal_mut(area_id)
        .feed_bytes(b"Interlinked Mia Terminal (VT500) -- type a command and press Enter\r\n");
}

fn sanitize_branch_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| sanitize_ascii_line(&s, 64))
        .filter(|s| !s.is_empty())
        .take(12)
        .collect()
}

fn seed_starter_command_centre(shell: &mut WorkstationShell, project_name: &str) {
    let mut tx = DataCoreTx::begin(shell.history.current());
    tx.mutate_command_centre(|cc| {
        cc.mounted_projects = vec![project_name.to_owned()];
        cc.active_project_index = 0;
    });
    shell.history.commit_tx(tx, &mut shell.bus);
}
