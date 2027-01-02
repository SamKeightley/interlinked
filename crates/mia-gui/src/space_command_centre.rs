//! First-party Phase-7 `SpaceCommandCentre`: multi-project workspace rail, Ring-1
//! `interlinked-pm` OKR/WIP/idea-cluster summary quads, and living-spec
//! `CONTRACT_DRIFT` badges.

use std::collections::BTreeMap;

use interlinked_core::PrefixedId;
use interlinked_pm::{IdeaCluster, MAX_FOCUS_WIP, PmError, ProjectWorkspace};
use mia_gpu::{PrimKind, UberPrimitiveInstance};

use crate::planar_mesh::{RegionSlot, SpaceKind};
use crate::rna_notifier::{
    NotifierMask, RnaDefault, RnaDomain, RnaPropFlags, RnaPropType, RnaPropertyDesc, RnaStructDesc,
};
use crate::shell::{PluginPaintCtx, SpacePlugin};

const COLOR_RAIL_ACTIVE: u32 = 0x61AF_EFFF;
const COLOR_RAIL_INACTIVE: u32 = 0x3E44_51FF;
const COLOR_TRACK_BG: u32 = 0x2C31_3CFF;
const COLOR_OKR_FILL: u32 = 0x56B6_C2FF;
const COLOR_WIP_OK_GREEN: u32 = 0x98C3_79FF;
const COLOR_WIP_FULL_AMBER: u32 = 0xE5C0_7BFF;
const COLOR_IDEA_PILL: u32 = 0xC678_DDFF;
const COLOR_DRIFT_RED: u32 = 0xE06C_75FF;

const MAX_RAIL_ROWS: usize = 8;
const MAX_IDEA_PILLS: usize = 6;
const MAX_WIP_SLOTS_RENDERED: usize = 8;

static CMD_CENTRE_PROPS: [RnaPropertyDesc; 1] = [RnaPropertyDesc {
    identifier: "active_project_index",
    label: "Active Project",
    prop_type: RnaPropType::Int { min: 0, max: 256 },
    default_val: RnaDefault::Int(0),
    flags: RnaPropFlags::UNDOABLE,
    emits_notifier: NotifierMask::ND_COMMAND_CENTRE,
}];

static CMD_CENTRE_SCHEMA: RnaStructDesc = RnaStructDesc {
    identifier: "SpaceCommandCentre",
    label: "Project Command Centre",
    domain: RnaDomain::CommandCentre,
    properties: &CMD_CENTRE_PROPS,
};

/// Read-only Ring-1 PM projection consumed by `SpaceCommandCentre` to render
/// Ideon idea clusters, Leantime OKR progress, neurodivergent `FocusQueue` WIP
/// slots, and symbol `CONTRACT_DRIFT` alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCentrePmView {
    pub idea_clusters: Vec<IdeaCluster>,
    pub okr_progress_permille: u16,
    pub focus_wip_count: usize,
    pub focus_wip_limit: usize,
    pub contract_drift_count: usize,
    pub total_work_items: usize,
}

impl Default for CommandCentrePmView {
    fn default() -> Self {
        Self {
            idea_clusters: Vec::new(),
            okr_progress_permille: 0,
            focus_wip_count: 0,
            focus_wip_limit: MAX_FOCUS_WIP,
            contract_drift_count: 0,
            total_work_items: 0,
        }
    }
}

impl CommandCentrePmView {
    /// Projects a Ring-1 [`ProjectWorkspace`] and current symbol digest map into a
    /// deterministic Command Centre summary view.
    #[must_use]
    pub fn from_workspace(
        ws: &ProjectWorkspace,
        current_symbol_hashes: &BTreeMap<(String, String), [u8; 32]>,
    ) -> Self {
        let idea_clusters = ws.ideas.cluster_by_shared_tags();
        let okr_progress_permille = average_okr_permille(ws);
        let contract_drift_count = ws.detect_contract_drift(current_symbol_hashes).len();

        Self {
            idea_clusters,
            okr_progress_permille,
            focus_wip_count: ws.focus.len(),
            focus_wip_limit: MAX_FOCUS_WIP,
            contract_drift_count,
            total_work_items: ws.items.len(),
        }
    }
}

/// Interactive controller wrapping a Ring-1 [`ProjectWorkspace`] with a monotonic
/// sequence counter for deterministic [`PrefixedId`] minting and low-WIP focus toggling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCentreController {
    workspace: ProjectWorkspace,
    next_seq: u64,
}

impl Default for CommandCentreController {
    fn default() -> Self {
        Self::new(ProjectWorkspace::new())
    }
}

impl CommandCentreController {
    /// Creates a new interactive Command Centre controller over `workspace`.
    #[must_use]
    pub const fn new(workspace: ProjectWorkspace) -> Self {
        Self {
            workspace,
            next_seq: 1,
        }
    }

    /// Captures a new idea with a deterministic sortable `idea_` [`PrefixedId`].
    pub fn capture_idea(
        &mut self,
        title: &str,
        summary: &str,
        tags: Vec<String>,
        timestamp_ms: u64,
    ) -> Result<PrefixedId, PmError> {
        let id = self.make_prefixed_id("idea", timestamp_ms)?;
        self.workspace
            .ideas
            .capture_idea(id.clone(), title, summary, tags)?;
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(id)
    }

    /// Increments the vote tally for an existing idea card and returns the new total.
    pub fn upvote_idea(&mut self, id: &PrefixedId) -> Result<u32, PmError> {
        self.workspace.ideas.upvote(id)
    }

    /// Promotes an existing idea into a tracked work item with a deterministic `wi_` [`PrefixedId`].
    pub fn promote_idea(
        &mut self,
        idea_id: &PrefixedId,
        timestamp_ms: u64,
    ) -> Result<PrefixedId, PmError> {
        let work_item_id = self.make_prefixed_id("wi", timestamp_ms)?;
        self.workspace.promote_idea(idea_id, work_item_id.clone())?;
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(work_item_id)
    }

    /// Toggles `id` in the neurodivergent `FocusQueue`:
    /// - Removes (completes) `id` and returns `Ok(false)` when already focused.
    /// - Adds `id` and returns `Ok(true)` when unfocused, enforcing [`MAX_FOCUS_WIP`].
    pub fn toggle_focus_item(&mut self, id: &PrefixedId) -> Result<bool, PmError> {
        if self.workspace.focus.complete(id) {
            return Ok(false);
        }
        self.workspace.focus.push(id.clone())?;
        Ok(true)
    }

    /// Projects the current workspace and live symbol digests into a [`CommandCentrePmView`].
    #[must_use]
    pub fn refresh_view(
        &self,
        current_symbol_hashes: &BTreeMap<(String, String), [u8; 32]>,
    ) -> CommandCentrePmView {
        CommandCentrePmView::from_workspace(&self.workspace, current_symbol_hashes)
    }

    /// Returns a read-only reference to the underlying Ring-1 [`ProjectWorkspace`].
    #[must_use]
    pub const fn workspace(&self) -> &ProjectWorkspace {
        &self.workspace
    }

    fn make_prefixed_id(&self, prefix: &str, timestamp_ms: u64) -> Result<PrefixedId, PmError> {
        let mut entropy = [0u8; 10];
        entropy[2..10].copy_from_slice(&self.next_seq.to_be_bytes());
        PrefixedId::from_parts(prefix, timestamp_ms, entropy)
            .map_err(|err| PmError::InvalidId(err.to_string()))
    }
}

fn average_okr_permille(ws: &ProjectWorkspace) -> u16 {
    let goal_count = ws.goals.len() as u64;
    if goal_count == 0 {
        return 0;
    }
    let total: u64 = ws
        .goals
        .keys()
        .map(|goal_id| u64::from(ws.okr_rollup_permille(goal_id)))
        .sum();
    (total / goal_count).min(1_000) as u16
}

/// Emits alpha-blended `UberPrimitiveInstance` summary quads for a [`CommandCentrePmView`]:
/// 1. Red `CONTRACT_DRIFT` alert banner when `view.contract_drift_count > 0`.
/// 2. Proportional OKR progress bar (`0..=1000` permille fill over track background).
/// 3. Leantime `FocusQueue` WIP slots (green when under limit, amber when full).
/// 4. Ideon idea-cluster vote-proportional pill bars.
pub fn emit_pm_summary_quads(
    view: &CommandCentrePmView,
    rect_px: [i32; 4],
    z_base: u32,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let [rx, ry, rw, rh] = rect_px;
    if rw <= 12 || rh <= 12 {
        return;
    }
    let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
    let inner_x = (rx + 8) as f32;
    let inner_w = (rw - 16).max(8) as f32;
    let max_y = (ry + rh) as f32;
    let mut cursor_y = (ry + 8) as f32;

    if view.contract_drift_count > 0 {
        cursor_y = paint_drift_banner(
            [inner_x, cursor_y, inner_w, 10.0],
            max_y,
            clip,
            z_base + 3,
            out_alpha,
        );
    }

    cursor_y = paint_okr_progress_bar(
        view.okr_progress_permille,
        [inner_x, cursor_y, inner_w, 10.0],
        max_y,
        clip,
        z_base + 1,
        out_alpha,
    );

    cursor_y = paint_focus_wip_slots(
        view.focus_wip_count,
        view.focus_wip_limit,
        [inner_x, cursor_y, inner_w, 12.0],
        max_y,
        clip,
        z_base + 2,
        out_alpha,
    );

    paint_idea_cluster_pills(
        &view.idea_clusters,
        [inner_x, cursor_y, inner_w, 10.0],
        max_y,
        clip,
        z_base + 2,
        out_alpha,
    );
}

fn paint_drift_banner(
    bounds: [f32; 4],
    max_y: f32,
    clip: [f32; 4],
    z_order: u32,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) -> f32 {
    let [x, y, w, h] = bounds;
    if y + h > max_y {
        return y;
    }
    out_alpha.push(rail_quad([x, y, w, h], clip, COLOR_DRIFT_RED, z_order));
    y + h + 6.0
}

fn paint_okr_progress_bar(
    permille: u16,
    bounds: [f32; 4],
    max_y: f32,
    clip: [f32; 4],
    z_order: u32,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) -> f32 {
    let [x, y, w, h] = bounds;
    if y + h > max_y {
        return y;
    }
    out_alpha.push(rail_quad([x, y, w, h], clip, COLOR_TRACK_BG, z_order));
    let clamped = permille.min(1_000);
    if clamped > 0 {
        let fill_w = (w * f32::from(clamped) / 1_000.0).clamp(2.0_f32.min(w), w);
        out_alpha.push(rail_quad(
            [x, y, fill_w, h],
            clip,
            COLOR_OKR_FILL,
            z_order + 1,
        ));
    }
    y + h + 6.0
}

fn paint_focus_wip_slots(
    wip_count: usize,
    wip_limit: usize,
    bounds: [f32; 4],
    max_y: f32,
    clip: [f32; 4],
    z_order: u32,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) -> f32 {
    let [x, y, w, h] = bounds;
    if y + h > max_y {
        return y;
    }
    let slot_count = wip_limit.clamp(1, MAX_WIP_SLOTS_RENDERED);
    let is_full = wip_count >= slot_count;
    let active_color = if is_full {
        COLOR_WIP_FULL_AMBER
    } else {
        COLOR_WIP_OK_GREEN
    };
    let gap = 6.0;
    let total_gap = gap * (slot_count.saturating_sub(1) as f32);
    let slot_w = ((w - total_gap) / (slot_count as f32)).max(4.0);

    for slot_idx in 0..slot_count {
        let sx = x + (slot_idx as f32) * (slot_w + gap);
        let color = if slot_idx < wip_count {
            active_color
        } else {
            COLOR_TRACK_BG
        };
        out_alpha.push(rail_quad([sx, y, slot_w, h], clip, color, z_order));
    }
    y + h + 6.0
}

fn paint_idea_cluster_pills(
    clusters: &[IdeaCluster],
    bounds: [f32; 4],
    max_y: f32,
    clip: [f32; 4],
    z_order: u32,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    if clusters.is_empty() {
        return;
    }
    let [x, mut y, w, h] = bounds;
    let max_votes = clusters
        .iter()
        .map(|cluster| cluster.total_votes)
        .max()
        .unwrap_or(1)
        .max(1);

    for cluster in clusters.iter().take(MAX_IDEA_PILLS) {
        if y + h > max_y {
            break;
        }
        let ratio = (cluster.total_votes.max(1) as f32) / (max_votes as f32);
        let pill_w = (w * ratio).clamp(16.0_f32.min(w), w);
        out_alpha.push(rail_quad([x, y, pill_w, h], clip, COLOR_IDEA_PILL, z_order));
        y += h + 4.0;
    }
}

/// First-party Phase-7 Command Centre plugin registered on [`SpaceKind::CommandCentre`].
#[derive(Debug, Default)]
pub struct SpaceCommandCentrePlugin;

/// Compatibility alias for the earlier Phase-7 seam type name.
pub type CommandCentreSeamPlugin = SpaceCommandCentrePlugin;

impl SpacePlugin for SpaceCommandCentrePlugin {
    fn kind(&self) -> SpaceKind {
        SpaceKind::CommandCentre
    }

    fn subscribed_notifiers(&self) -> NotifierMask {
        NotifierMask::ND_COMMAND_CENTRE | NotifierMask::ND_CORTEX
    }

    fn rna_schema(&self) -> &'static RnaStructDesc {
        &CMD_CENTRE_SCHEMA
    }

    fn emit_region_primitives(
        &self,
        ctx: &PluginPaintCtx<'_>,
        _out_opaque: &mut Vec<UberPrimitiveInstance>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        if ctx.slot != RegionSlot::Main {
            return;
        }
        let [rx, ry, rw, rh] = ctx.rect_px;
        if rw <= 12 || rh <= 12 {
            return;
        }
        let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
        let has_drift = ctx.snapshot.command_centre.contract_drift_count > 0;
        if has_drift {
            paint_drift_badge(ctx, rx, ry, rw, clip, out_alpha);
        }
        let rail_top = if has_drift { ry + 18 } else { ry + 8 };
        let strip_reserve = if rh >= 64 { 32 } else { 0 };
        let rail_bottom = (ry + rh - strip_reserve).max(rail_top);
        paint_workspace_rail(ctx, [rx, rail_top, rw, rail_bottom], clip, out_alpha);
        if strip_reserve > 0 {
            paint_wip_okr_strip(ctx, [rx, ry + rh - 28, rw, 20], clip, out_alpha);
        }
    }
}

fn paint_workspace_rail(
    ctx: &PluginPaintCtx<'_>,
    rail_span: [i32; 4],
    clip: [f32; 4],
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let [rx, rail_top, rw, rail_bottom] = rail_span;
    let project_count = ctx.snapshot.command_centre.mounted_projects.len().max(1);
    for idx in 0..project_count.min(MAX_RAIL_ROWS) {
        let y = (rail_top + (idx as i32) * 24) as f32;
        if y + 18.0 > rail_bottom as f32 {
            break;
        }
        let active = idx == ctx.snapshot.command_centre.active_project_index;
        let color = if active {
            COLOR_RAIL_ACTIVE
        } else {
            COLOR_RAIL_INACTIVE
        };
        out_alpha.push(rail_quad(
            [(rx + 8) as f32, y, (rw - 16).max(8) as f32, 18.0],
            clip,
            color,
            ctx.z_base + 1,
        ));
    }
}

fn paint_wip_okr_strip(
    ctx: &PluginPaintCtx<'_>,
    strip_rect: [i32; 4],
    clip: [f32; 4],
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let [rx, sy, rw, sh] = strip_rect;
    let inner_x = (rx + 8) as f32;
    let inner_w = (rw - 16).max(8) as f32;
    let max_y = (sy + sh) as f32;
    let okr_w = (inner_w * 0.55).max(8.0);
    let wip_x = inner_x + okr_w + 8.0;
    let wip_w = (inner_w - okr_w - 8.0).max(8.0);

    let mounted = ctx.snapshot.command_centre.mounted_projects.len();
    let baseline_permille = if mounted == 0 {
        0
    } else if ctx.snapshot.command_centre.contract_drift_count == 0 {
        1_000
    } else {
        500
    };
    let active_wip = mounted.min(MAX_FOCUS_WIP);

    let _ = paint_okr_progress_bar(
        baseline_permille,
        [inner_x, (sy + 4) as f32, okr_w, 10.0],
        max_y,
        clip,
        ctx.z_base + 1,
        out_alpha,
    );
    let _ = paint_focus_wip_slots(
        active_wip,
        MAX_FOCUS_WIP,
        [wip_x, (sy + 3) as f32, wip_w, 12.0],
        max_y,
        clip,
        ctx.z_base + 2,
        out_alpha,
    );
}

fn paint_drift_badge(
    ctx: &PluginPaintCtx<'_>,
    rx: i32,
    ry: i32,
    rw: i32,
    clip: [f32; 4],
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    if ctx.snapshot.command_centre.contract_drift_count == 0 {
        return;
    }
    out_alpha.push(rail_quad(
        [
            (rx + 8) as f32,
            (ry + 8) as f32,
            (rw - 16).max(8) as f32,
            6.0,
        ],
        clip,
        COLOR_DRIFT_RED,
        ctx.z_base + 2,
    ));
}

fn rail_quad(
    bounds_px: [f32; 4],
    clip_px: [f32; 4],
    color_fill: u32,
    z_order: u32,
) -> UberPrimitiveInstance {
    UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a: [4.0, 4.0, 4.0, 4.0],
        param_b: [0.0; 4],
        color_fill,
        color_alt: color_fill,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use interlinked_core::PrefixedId;
    use interlinked_cortex::WorkItemState;
    use interlinked_pm::{GoalOkr, PmError, ProjectWorkspace, SymbolLink, WorkItem};

    use super::*;
    use crate::planar_mesh::{AreaId, RegionSlot};
    use crate::rna_notifier::DataCoreSnapshot;
    use crate::shell::PluginPaintCtx;

    fn make_id(prefix: &str, ts: u64, byte: u8) -> Result<PrefixedId, PmError> {
        PrefixedId::from_parts(prefix, ts, [byte; 10])
            .map_err(|err| PmError::InvalidId(err.to_string()))
    }

    fn make_work_item(
        id: PrefixedId,
        title: &str,
        state: WorkItemState,
        goal_id: Option<&str>,
        symbol_links: Vec<SymbolLink>,
    ) -> WorkItem {
        WorkItem {
            id,
            title: title.to_string(),
            state,
            cycle_id: None,
            module_id: None,
            goal_id: goal_id.map(str::to_string),
            priority: 1,
            symbol_links,
        }
    }

    #[test]
    fn command_centre_paints_rail_and_drift_badge() {
        let mut snap = DataCoreSnapshot::default();
        let mut cc = (*snap.command_centre).clone();
        cc.mounted_projects = vec!["interlinked".into(), "drongo".into()];
        cc.active_project_index = 1;
        cc.contract_drift_count = 2;
        snap.command_centre = Arc::new(cc);
        let ctx = PluginPaintCtx {
            area_id: AreaId(1),
            slot: RegionSlot::Main,
            rect_px: [0, 0, 320, 200],
            snapshot: &snap,
            z_base: 1,
        };
        let plugin = SpaceCommandCentrePlugin;
        let mut opaque = Vec::new();
        let mut alpha = Vec::new();
        plugin.emit_region_primitives(&ctx, &mut opaque, &mut alpha);
        assert!(alpha.len() >= 3);
        assert!(alpha.iter().any(|q| q.color_fill == COLOR_DRIFT_RED));
        assert!(alpha.iter().any(|q| q.color_fill == COLOR_RAIL_ACTIVE));
        assert!(alpha.iter().any(|q| q.color_fill == COLOR_OKR_FILL));
        assert!(alpha.iter().any(|q| q.color_fill == COLOR_WIP_OK_GREEN));
    }

    #[test]
    fn pm_view_from_workspace_aggregates_ideas_okrs_wip_and_drift() -> Result<(), PmError> {
        let mut ws = ProjectWorkspace::new();

        let idea_a = make_id("idea", 1_000, 1)?;
        let idea_b = make_id("idea", 2_000, 2)?;
        ws.ideas.capture_idea(
            idea_a.clone(),
            "Unified Command Centre",
            "Surface PM telemetry in Mia-GUI",
            vec!["ui".to_string(), "pm".to_string()],
        )?;
        ws.ideas.capture_idea(
            idea_b.clone(),
            "WIP Guardrails",
            "Keep FocusQueue capped at 3",
            vec!["pm".to_string(), "ux".to_string()],
        )?;
        ws.ideas.upvote(&idea_a)?;
        ws.ideas.upvote(&idea_a)?;
        ws.ideas.upvote(&idea_b)?;

        ws.add_goal(GoalOkr {
            id: "okr-a".to_string(),
            title: "Ship Wave H".to_string(),
            target_units: 10,
            completed_units: 8,
        })?;
        ws.add_goal(GoalOkr {
            id: "okr-b".to_string(),
            title: "Zero Drift".to_string(),
            target_units: 10,
            completed_units: 4,
        })?;

        let wi1 = make_id("wi", 3_000, 3)?;
        let wi2 = make_id("wi", 4_000, 4)?;
        ws.upsert_item(make_work_item(
            wi1.clone(),
            "Wire PM summary",
            WorkItemState::Merged,
            Some("okr-a"),
            vec![SymbolLink {
                path: "crates/mia-gui/src/space_command_centre.rs".to_string(),
                symbol_name: "emit_pm_summary_quads".to_string(),
                contract_hash: [0xAA; 32],
            }],
        ))?;
        ws.upsert_item(make_work_item(
            wi2.clone(),
            "Audit symbol links",
            WorkItemState::Working,
            Some("okr-b"),
            vec![SymbolLink {
                path: "crates/interlinked-pm/src/work.rs".to_string(),
                symbol_name: "ProjectWorkspace::detect_contract_drift".to_string(),
                contract_hash: [0xBB; 32],
            }],
        ))?;
        ws.focus.push(wi1)?;
        ws.focus.push(wi2)?;

        let mut current_hashes = BTreeMap::new();
        current_hashes.insert(
            (
                "crates/mia-gui/src/space_command_centre.rs".to_string(),
                "emit_pm_summary_quads".to_string(),
            ),
            [0xAA; 32],
        );
        current_hashes.insert(
            (
                "crates/interlinked-pm/src/work.rs".to_string(),
                "ProjectWorkspace::detect_contract_drift".to_string(),
            ),
            [0xCC; 32],
        );

        let view = CommandCentrePmView::from_workspace(&ws, &current_hashes);
        // okr-a: direct 800, linked 1/1 merged (1000) -> rollup 900.
        // okr-b: direct 400, linked 0/1 merged (0) -> rollup 200.
        // Average across both goals: (900 + 200) / 2 = 550.
        assert_eq!(view.okr_progress_permille, 550);
        assert_eq!(view.focus_wip_count, 2);
        assert_eq!(view.focus_wip_limit, MAX_FOCUS_WIP);
        assert_eq!(view.contract_drift_count, 1);
        assert_eq!(view.total_work_items, 2);
        assert_eq!(view.idea_clusters.len(), 3);
        assert_eq!(view.idea_clusters[0].tag, "pm");
        assert_eq!(view.idea_clusters[0].total_votes, 3);
        Ok(())
    }

    #[test]
    fn emit_pm_summary_quads_paints_okr_wip_green_and_amber_ideas_and_drift() -> Result<(), PmError>
    {
        let mut ws = ProjectWorkspace::new();
        let idea = make_id("idea", 10, 1)?;
        ws.ideas.capture_idea(
            idea.clone(),
            "Idea Pill",
            "Cluster rendering",
            vec!["alpha".to_string(), "beta".to_string()],
        )?;
        ws.ideas.upvote(&idea)?;
        ws.add_goal(GoalOkr {
            id: "okr-half".to_string(),
            title: "Halfway".to_string(),
            target_units: 100,
            completed_units: 50,
        })?;
        let w1 = make_id("wi", 11, 1)?;
        let w2 = make_id("wi", 12, 2)?;
        let w3 = make_id("wi", 13, 3)?;
        ws.upsert_item(make_work_item(
            w1.clone(),
            "Task 1",
            WorkItemState::Working,
            None,
            vec![SymbolLink {
                path: "src/lib.rs".to_string(),
                symbol_name: "entry".to_string(),
                contract_hash: [1u8; 32],
            }],
        ))?;
        ws.upsert_item(make_work_item(
            w2.clone(),
            "Task 2",
            WorkItemState::Working,
            None,
            Vec::new(),
        ))?;
        ws.upsert_item(make_work_item(
            w3.clone(),
            "Task 3",
            WorkItemState::Working,
            None,
            Vec::new(),
        ))?;
        ws.focus.push(w1)?;
        ws.focus.push(w2)?;

        let mut matching_hashes = BTreeMap::new();
        matching_hashes.insert(("src/lib.rs".to_string(), "entry".to_string()), [1u8; 32]);

        // Under WIP limit (2/3) + zero drift -> green WIP slots, no red drift banner.
        let healthy_view = CommandCentrePmView::from_workspace(&ws, &matching_hashes);
        assert_eq!(healthy_view.okr_progress_permille, 500);
        assert_eq!(healthy_view.contract_drift_count, 0);
        let mut healthy_quads = Vec::new();
        emit_pm_summary_quads(&healthy_view, [0, 0, 320, 200], 10, &mut healthy_quads);

        assert!(
            !healthy_quads
                .iter()
                .any(|q| q.color_fill == COLOR_DRIFT_RED)
        );
        let okr_fill = healthy_quads
            .iter()
            .find(|q| q.color_fill == COLOR_OKR_FILL);
        assert!(okr_fill.is_some());
        if let Some(fill) = okr_fill {
            // inner_w = 320 - 16 = 304 -> 500 permille = 152.0px
            assert!((fill.bounds_px[2] - 152.0).abs() < 0.01);
        }
        assert_eq!(
            healthy_quads
                .iter()
                .filter(|q| q.color_fill == COLOR_WIP_OK_GREEN)
                .count(),
            2
        );
        assert_eq!(
            healthy_quads
                .iter()
                .filter(|q| q.color_fill == COLOR_IDEA_PILL)
                .count(),
            2
        );

        // Full WIP (3/3) + drifted symbol hash -> amber WIP slots + red CONTRACT_DRIFT banner.
        ws.focus.push(w3)?;
        let drifted_hashes = BTreeMap::new();
        let full_drifted_view = CommandCentrePmView::from_workspace(&ws, &drifted_hashes);
        assert_eq!(full_drifted_view.focus_wip_count, MAX_FOCUS_WIP);
        assert_eq!(full_drifted_view.contract_drift_count, 1);

        let mut drifted_quads = Vec::new();
        emit_pm_summary_quads(&full_drifted_view, [0, 0, 320, 200], 10, &mut drifted_quads);
        assert_eq!(
            drifted_quads
                .iter()
                .filter(|q| q.color_fill == COLOR_DRIFT_RED)
                .count(),
            1
        );
        assert_eq!(
            drifted_quads
                .iter()
                .filter(|q| q.color_fill == COLOR_WIP_FULL_AMBER)
                .count(),
            MAX_FOCUS_WIP
        );
        assert!(
            !drifted_quads
                .iter()
                .any(|q| q.color_fill == COLOR_WIP_OK_GREEN)
        );
        Ok(())
    }

    #[test]
    fn controller_captures_upvotes_promotes_and_refreshes_deterministically() -> Result<(), PmError>
    {
        let mut ctrl = CommandCentreController::new(ProjectWorkspace::new());
        let idea_a = ctrl.capture_idea(
            "Geospatial CAD Viewport",
            "Anti-jitter camera origin shifting",
            vec!["cad".to_string(), "gpu".to_string()],
            1_700_000_000_000,
        )?;
        let idea_b = ctrl.capture_idea(
            "Rational Timeline",
            "254.016 GHz drift-free playhead",
            vec!["gpu".to_string(), "timeline".to_string()],
            1_700_000_000_000,
        )?;

        // Same timestamp yields distinct, strictly ordered deterministic IDs via monotonic seq.
        assert_ne!(idea_a, idea_b);
        assert!(idea_a < idea_b);
        assert_eq!(idea_a.prefix(), "idea");
        assert_eq!(idea_b.prefix(), "idea");

        // Replaying the same sequence on a fresh controller reproduces bit-identical IDs.
        let mut replay = CommandCentreController::default();
        let replay_a = replay.capture_idea(
            "Geospatial CAD Viewport",
            "Anti-jitter camera origin shifting",
            vec!["cad".to_string(), "gpu".to_string()],
            1_700_000_000_000,
        )?;
        assert_eq!(idea_a, replay_a);

        assert_eq!(ctrl.upvote_idea(&idea_a)?, 1);
        assert_eq!(ctrl.upvote_idea(&idea_a)?, 2);
        assert_eq!(ctrl.upvote_idea(&idea_b)?, 1);

        let wi_a = ctrl.promote_idea(&idea_a, 1_700_000_001_000)?;
        assert_eq!(wi_a.prefix(), "wi");
        assert!(ctrl.workspace().items.contains_key(&wi_a));
        assert!(matches!(
            ctrl.promote_idea(&idea_a, 1_700_000_002_000),
            Err(PmError::DuplicateEntry(_))
        ));

        let view = ctrl.refresh_view(&BTreeMap::new());
        assert_eq!(view.total_work_items, 1);
        assert_eq!(view.focus_wip_count, 0);
        assert_eq!(view.focus_wip_limit, MAX_FOCUS_WIP);
        assert_eq!(view.idea_clusters[0].tag, "gpu");
        assert_eq!(view.idea_clusters[0].total_votes, 3);
        Ok(())
    }

    #[test]
    fn controller_toggle_focus_item_enforces_max_wip_and_toggles_off() -> Result<(), PmError> {
        let mut ctrl = CommandCentreController::new(ProjectWorkspace::new());
        let mut work_ids = Vec::new();
        for idx in 0..4u64 {
            let idea_id = ctrl.capture_idea(
                &format!("Idea {idx}"),
                "Summary",
                vec!["focus".to_string()],
                10_000 + idx,
            )?;
            let wi_id = ctrl.promote_idea(&idea_id, 20_000 + idx)?;
            work_ids.push(wi_id);
        }

        assert!(ctrl.toggle_focus_item(&work_ids[0])?);
        assert!(ctrl.toggle_focus_item(&work_ids[1])?);
        assert!(ctrl.toggle_focus_item(&work_ids[2])?);
        assert_eq!(ctrl.workspace().focus.len(), MAX_FOCUS_WIP);
        assert_eq!(
            ctrl.toggle_focus_item(&work_ids[3]),
            Err(PmError::FocusQueueFull {
                limit: MAX_FOCUS_WIP,
            })
        );

        // Toggling an already-focused item completes/removes it and frees a WIP slot.
        assert!(!ctrl.toggle_focus_item(&work_ids[1])?);
        assert_eq!(ctrl.workspace().focus.len(), MAX_FOCUS_WIP - 1);
        assert!(ctrl.toggle_focus_item(&work_ids[3])?);
        assert_eq!(ctrl.workspace().focus.len(), MAX_FOCUS_WIP);

        let view = ctrl.refresh_view(&BTreeMap::new());
        assert_eq!(view.focus_wip_count, MAX_FOCUS_WIP);
        assert_eq!(view.total_work_items, 4);
        Ok(())
    }
}
