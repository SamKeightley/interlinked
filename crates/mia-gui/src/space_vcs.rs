//! Clean-room `SpaceVcs`: ambient-free deterministic MVU `VcsStore` (`reduce(state, msg, facts)`
//! with zero syscalls/clocks inside `reduce`), **Warm-3 repository handle cache** (`1` active +
//! `2` MRU warm repos, `on_emfile_pressure()` dropping warm budget to `0` for `30 s`), GPU-quad
//! Lane DAG emitter (`drongo_graph::RowLaneSlice` -> `mia_gpu::UberPrimitiveInstance` coalescing
//! excess lanes onto an overflow rail), DAW Layer `Mute`/`Solo` mixer (`drongo_graph::compose_layers`),
//! `unbraid` PR stack model, `SymbolId` Move Portal detector, and zero-marker `SuperpositionFork`
//! variant cards.
//!
//! Zero cross-Space imports (`0` imports from `space_editor`, `space_agent`, or `space_terminal`).

use std::collections::{BTreeMap, VecDeque};

use drongo_cas::ObjectId;
use drongo_graph::{
    ContractDriftWarning, HOLE_TARGET, LayerTrack, MergeOutcome, OpLog, RowLaneSlice,
    SuperpositionFork, compose_layers, detect_contract_cone_drift, unbraid_with_loc_budget,
};
use drongo_syntax::{SymbolId, SymbolNode, parse_source, reconcile_symbol_ids};
use interlinked_base::{histogram_diff_lines, synthesize_subhunk_patch};
use mia_gpu::{PrimKind, UberPrimitiveInstance};
use mia_ui::{FontAtlas, GlyphRunSpec, TtfFont};

use crate::rna_notifier::NotifierMask;

/// Default MRU warm background repository cap (`1` active + `2` warm = Warm-3).
pub const DEFAULT_WARM_REPO_BUDGET: usize = 2;
/// Duration (`30,000 ms` = `30 s`) during which `EMFILE`/`ENFILE` drops warm budget to `0`.
pub const EMFILE_COOLDOWN_MS: u64 = 30_000;

/// Warm-3 repository handle cache (`1` active + up to `2` MRU warm background repos, dropping
/// warm budget to `0` for `30 s` upon `on_emfile_pressure`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmRepoCache {
    active_repo: Option<u64>,
    warm_mru: VecDeque<u64>,
    emfile_cooldown_until_ms: Option<u64>,
}

impl Default for WarmRepoCache {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmRepoCache {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_repo: None,
            warm_mru: VecDeque::new(),
            emfile_cooldown_until_ms: None,
        }
    }

    #[must_use]
    pub const fn active_repo(&self) -> Option<u64> {
        self.active_repo
    }

    #[must_use]
    pub fn warm_repos(&self) -> Vec<u64> {
        self.warm_mru.iter().copied().collect()
    }

    #[must_use]
    pub fn effective_warm_budget(&self, now_ms: u64) -> usize {
        match self.emfile_cooldown_until_ms {
            Some(until) if now_ms < until => 0,
            _ => DEFAULT_WARM_REPO_BUDGET,
        }
    }

    #[must_use]
    pub fn resident_count(&self) -> usize {
        usize::from(self.active_repo.is_some()) + self.warm_mru.len()
    }

    /// Switches `repo_id` to the active slot, demoting the previous active repo into the MRU
    /// warm queue and returning any evicted repository IDs exceeding the current warm budget.
    pub fn activate(&mut self, repo_id: u64, now_ms: u64) -> Vec<u64> {
        if self.emfile_cooldown_until_ms.is_some_and(|u| now_ms >= u) {
            self.emfile_cooldown_until_ms = None;
        }
        self.warm_mru.retain(|&id| id != repo_id);

        if let Some(prev_active) = self.active_repo.replace(repo_id)
            && prev_active != repo_id
        {
            self.warm_mru.push_front(prev_active);
        }

        let budget = self.effective_warm_budget(now_ms);
        let mut evicted = Vec::new();
        while self.warm_mru.len() > budget {
            if let Some(old_id) = self.warm_mru.pop_back() {
                evicted.push(old_id);
            }
        }
        evicted
    }

    /// Self-healing descriptor-exhaustion hook: immediately drops warm budget to `0` for `30 s`
    /// and evicts all non-active warm repository handles.
    pub fn on_emfile_pressure(&mut self, now_ms: u64) -> Vec<u64> {
        self.emfile_cooldown_until_ms = Some(now_ms.saturating_add(EMFILE_COOLDOWN_MS));
        self.warm_mru.drain(..).collect()
    }
}

/// Cross-file / renamed structural move portal computed over `SymbolId` lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovePortal {
    pub symbol_id: SymbolId,
    pub old_name: String,
    pub new_name: String,
    pub from_path: String,
    pub from_bytes: (usize, usize),
    pub to_path: String,
    pub to_bytes: (usize, usize),
    pub body_modified: bool,
}

/// Detects `SymbolId` structural moves and renames across `old_files` and `new_files`.
#[must_use]
pub fn detect_move_portals(
    old_files: &[(String, String)],
    new_files: &[(String, String)],
) -> Vec<MovePortal> {
    let parsed_old: Vec<(String, _)> = old_files
        .iter()
        .map(|(p, s)| (p.clone(), parse_source(p, s)))
        .collect();
    let mut parsed_new: Vec<(String, _)> = new_files
        .iter()
        .map(|(p, s)| (p.clone(), parse_source(p, s)))
        .collect();

    reconcile_symbol_ids(&parsed_old, &mut parsed_new);

    let mut old_index: BTreeMap<SymbolId, (&str, &SymbolNode)> = BTreeMap::new();
    for (path, parsed) in &parsed_old {
        for sym in &parsed.symbols {
            old_index.insert(sym.id, (path.as_str(), sym));
        }
    }

    let mut portals = Vec::new();
    for (new_path, parsed) in &parsed_new {
        for new_sym in &parsed.symbols {
            if let Some(&(old_path, old_sym)) = old_index.get(&new_sym.id)
                && (old_path != new_path.as_str() || old_sym.name != new_sym.name)
            {
                portals.push(MovePortal {
                    symbol_id: new_sym.id,
                    old_name: old_sym.name.clone(),
                    new_name: new_sym.name.clone(),
                    from_path: old_path.to_string(),
                    from_bytes: old_sym.byte_range,
                    to_path: new_path.clone(),
                    to_bytes: new_sym.byte_range,
                    body_modified: old_sym.body_hash != new_sym.body_hash,
                });
            }
        }
    }
    portals
}

/// Zero-conflict-marker `SuperpositionFork` variant card rendered inline in `SpaceVcs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperpositionCard {
    pub symbol_id: SymbolId,
    pub selected_variant: usize,
    pub variants: Vec<(String, String)>,
    pub fork_digest: [u8; 32],
}

impl SuperpositionCard {
    #[must_use]
    pub fn from_fork(fork: &SuperpositionFork, selected_variant: usize) -> Self {
        let clamped = if fork.variants.is_empty() {
            0
        } else {
            selected_variant % fork.variants.len()
        };
        Self {
            symbol_id: fork.symbol_id,
            selected_variant: clamped,
            variants: fork.variants.clone(),
            fork_digest: fork.fork_digest(),
        }
    }

    /// Returns the marker-free compilable source body for the currently selected variant (`DRG-04`).
    #[must_use]
    pub fn active_compilable_source(&self) -> &str {
        self.variants
            .get(self.selected_variant)
            .map_or("", |(_, body)| body.as_str())
    }
}

/// Single stacked PR slice produced by `unbraid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnbraidPrSlice {
    pub slice_index: usize,
    pub symbols: Vec<SymbolId>,
}

/// Pre-lock ambient facts prepared outside the pure MVU reducer.
#[derive(Debug, Clone, Default)]
pub struct PreparedVcsFacts {
    pub logical_now_ms: u64,
    pub dirty_symbols: Vec<SymbolNode>,
    pub old_files: Vec<(String, String)>,
    pub new_files: Vec<(String, String)>,
    pub lane_slices: Vec<RowLaneSlice>,
}

/// Immutable `SpaceVcs` MVU state.
#[derive(Debug, Clone, Default)]
pub struct VcsState {
    pub repo_cache: WarmRepoCache,
    pub layers: Vec<LayerTrack>,
    pub clean_merged_count: usize,
    pub superposition_cards: Vec<SuperpositionCard>,
    pub drift_warnings: Vec<ContractDriftWarning>,
    pub unbraid_stack: Vec<UnbraidPrSlice>,
    pub move_portals: Vec<MovePortal>,
    pub oplog: OpLog,
    pub visible_lanes: Vec<RowLaneSlice>,
    pub top_row: u32,
}

/// Inbound message to the pure `SpaceVcs` MVU reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VcsMsg {
    ActivateRepo {
        repo_id: u64,
    },
    EmfilePressure,
    SetLayers(Vec<LayerTrack>),
    ToggleLayerMute {
        track_index: usize,
    },
    ToggleLayerSolo {
        track_index: usize,
    },
    SelectSuperpositionVariant {
        symbol_id: SymbolId,
        variant_index: usize,
    },
    RecomputeUnbraid {
        max_slice_loc: usize,
    },
    RefreshMovePortals,
    StageSubhunk {
        path: String,
        old_text: String,
        new_text: String,
        hunk_index: usize,
        selected_line_indices: Vec<usize>,
        reverse: bool,
    },
    RecordGreenAnchor(ObjectId),
    RewindGreen,
    UpdateVisibleLanes {
        top_row: u32,
    },
}

/// Side-effect command emitted by the pure `SpaceVcs` MVU reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VcsEffect {
    EmitNotifier(NotifierMask),
    ParkRepoHandles(Vec<u64>),
    ProjectLayerOutcome {
        clean_symbols: usize,
        fork_count: usize,
    },
    ApplyUnifiedPatch {
        path: String,
        patch: String,
        reverse: bool,
    },
    RestoredGreenRoot(ObjectId),
}

/// Ambient-free deterministic MVU reducer: zero syscalls, zero filesystem reads, and zero
/// wall-clock reads inside `reduce`.
#[must_use]
pub fn reduce(
    state: &VcsState,
    msg: VcsMsg,
    facts: &PreparedVcsFacts,
) -> (VcsState, Vec<VcsEffect>) {
    let mut next = state.clone();
    let mut effects = Vec::new();

    match msg {
        VcsMsg::ActivateRepo { repo_id } => {
            let evicted = next.repo_cache.activate(repo_id, facts.logical_now_ms);
            if !evicted.is_empty() {
                effects.push(VcsEffect::ParkRepoHandles(evicted));
            }
            effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
        }
        VcsMsg::EmfilePressure => {
            let evicted = next.repo_cache.on_emfile_pressure(facts.logical_now_ms);
            if !evicted.is_empty() {
                effects.push(VcsEffect::ParkRepoHandles(evicted));
            }
        }
        VcsMsg::SetLayers(_)
        | VcsMsg::ToggleLayerMute { .. }
        | VcsMsg::ToggleLayerSolo { .. }
        | VcsMsg::SelectSuperpositionVariant { .. } => {
            apply_layer_or_fork_msg(&mut next, msg, &mut effects);
        }
        VcsMsg::RecomputeUnbraid { max_slice_loc } => {
            let raw_slices = unbraid_with_loc_budget(&facts.dirty_symbols, max_slice_loc);
            next.unbraid_stack = raw_slices
                .into_iter()
                .enumerate()
                .map(|(slice_index, symbols)| UnbraidPrSlice {
                    slice_index,
                    symbols,
                })
                .collect();
            effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
        }
        VcsMsg::RefreshMovePortals => {
            next.move_portals = detect_move_portals(&facts.old_files, &facts.new_files);
            effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
        }
        VcsMsg::StageSubhunk {
            path,
            old_text,
            new_text,
            hunk_index,
            selected_line_indices,
            reverse,
        } => {
            let hunks = histogram_diff_lines(&old_text, &new_text);
            if let Some(hunk) = hunks.get(hunk_index) {
                let patch = synthesize_subhunk_patch(&path, hunk, &selected_line_indices, reverse);
                effects.push(VcsEffect::ApplyUnifiedPatch {
                    path,
                    patch,
                    reverse,
                });
                effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
            }
        }
        VcsMsg::RecordGreenAnchor(root) => {
            next.oplog.record_green(root);
            effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
        }
        VcsMsg::RewindGreen => {
            if let Some(green) = next.oplog.rewind_green() {
                effects.push(VcsEffect::RestoredGreenRoot(green));
                effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
            }
        }
        VcsMsg::UpdateVisibleLanes { top_row } => {
            next.top_row = top_row;
            next.visible_lanes.clone_from(&facts.lane_slices);
            effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
        }
    }

    (next, effects)
}

fn apply_layer_or_fork_msg(state: &mut VcsState, msg: VcsMsg, effects: &mut Vec<VcsEffect>) {
    match msg {
        VcsMsg::SetLayers(layers) => {
            state.layers = layers;
            recompute_daw_mix(state, effects);
        }
        VcsMsg::ToggleLayerMute { track_index } => {
            if let Some(track) = state.layers.get_mut(track_index) {
                track.muted = !track.muted;
                recompute_daw_mix(state, effects);
            }
        }
        VcsMsg::ToggleLayerSolo { track_index } => {
            if let Some(track) = state.layers.get_mut(track_index) {
                track.solo = !track.solo;
                recompute_daw_mix(state, effects);
            }
        }
        VcsMsg::SelectSuperpositionVariant {
            symbol_id,
            variant_index,
        } => {
            if let Some(card) = state
                .superposition_cards
                .iter_mut()
                .find(|c| c.symbol_id == symbol_id)
                && !card.variants.is_empty()
            {
                card.selected_variant = variant_index % card.variants.len();
                effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
            }
        }
        _ => {}
    }
}

fn recompute_daw_mix(state: &mut VcsState, effects: &mut Vec<VcsEffect>) {
    let prev_choices: BTreeMap<SymbolId, usize> = state
        .superposition_cards
        .iter()
        .map(|c| (c.symbol_id, c.selected_variant))
        .collect();

    match compose_layers(&state.layers) {
        MergeOutcome::Clean(clean) => {
            state.clean_merged_count = clean.len();
            state.superposition_cards.clear();
        }
        MergeOutcome::Superposition { clean, forks } => {
            state.clean_merged_count = clean.len();
            state.superposition_cards = forks
                .iter()
                .map(|f| {
                    let sel = prev_choices.get(&f.symbol_id).copied().unwrap_or(0);
                    SuperpositionCard::from_fork(f, sel)
                })
                .collect();
        }
    }

    let mut drift = Vec::new();
    for i in 0..state.layers.len() {
        if state.layers[i].muted {
            continue;
        }
        for j in (i + 1)..state.layers.len() {
            if !state.layers[j].muted {
                drift.extend(detect_contract_cone_drift(
                    &state.layers[i],
                    &state.layers[j],
                ));
            }
        }
    }
    state.drift_warnings = drift;

    effects.push(VcsEffect::ProjectLayerOutcome {
        clean_symbols: state.clean_merged_count,
        fork_count: state.superposition_cards.len(),
    });
    effects.push(VcsEffect::EmitNotifier(NotifierMask::ND_VCS));
}

/// Stateful host container driving [`reduce`] for `SpaceVcs`.
#[derive(Debug, Clone, Default)]
pub struct VcsStore {
    state: VcsState,
}

impl VcsStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn state(&self) -> &VcsState {
        &self.state
    }

    pub fn dispatch(&mut self, msg: VcsMsg, facts: &PreparedVcsFacts) -> Vec<VcsEffect> {
        let (next, effects) = reduce(&self.state, msg, facts);
        self.state = next;
        effects
    }
}

/// Physical column-header height above the GitKraken-style commit graph.
pub const VCS_GRAPH_HEADER_PX: i32 = 22;
/// Physical WIP row height pinned above commit history.
pub const VCS_WIP_ROW_PX: i32 = 22;
/// Physical Branch/Tag column width sitting left of the graph.
pub const VCS_BRANCH_COL_PX: i32 = 132;
/// Physical graph column width holding colored lanes and commit nodes.
pub const VCS_GRAPH_COL_PX: i32 = 108;

/// Layout parameters for [`emit_lane_dag_quads`].
#[derive(Debug, Clone, Copy)]
pub struct LaneDagRenderConfig {
    pub viewport_px: [i32; 4],
    pub row_height_px: f32,
    pub lane_pitch_px: f32,
    pub max_visible_lanes: usize,
    pub z_base: u32,
}

impl LaneDagRenderConfig {
    #[must_use]
    pub const fn default_in(viewport_px: [i32; 4], z_base: u32) -> Self {
        Self {
            viewport_px,
            row_height_px: 22.0,
            lane_pitch_px: 14.0,
            max_visible_lanes: 6,
            z_base,
        }
    }
}

/// Graph viewport sitting under the column header and WIP row, right of Branch/Tag.
#[must_use]
pub fn vcs_graph_viewport(main_rect: [i32; 4]) -> [i32; 4] {
    let [rx, ry, rw, rh] = main_rect;
    let branch_w = VCS_BRANCH_COL_PX.min((rw / 3).max(48));
    let graph_w = VCS_GRAPH_COL_PX.min((rw - branch_w).max(24));
    let top = VCS_GRAPH_HEADER_PX + VCS_WIP_ROW_PX;
    [rx + branch_w, ry + top, graph_w, (rh - top).max(0)]
}

/// GPU-quad Lane DAG emitter converting `drongo_graph::RowLaneSlice`s into hardware SDF
/// `UberPrimitiveInstance` quads while coalescing excess columns (`>= max_visible_lanes`) onto
/// a single right-edge overflow rail (`VCS-01`).
#[must_use]
pub fn emit_lane_dag_quads(
    slices: &[RowLaneSlice],
    cfg: &LaneDagRenderConfig,
) -> Vec<UberPrimitiveInstance> {
    let [vx, vy, vw, vh] = cfg.viewport_px;
    if vw <= 4 || vh <= 4 || slices.is_empty() {
        return Vec::new();
    }
    let clip = [vx as f32, vy as f32, vw as f32, vh as f32];
    let max_lanes = cfg.max_visible_lanes.max(1);
    let mut quads = Vec::with_capacity(slices.len() * 4);

    for (vis_idx, slice) in slices.iter().enumerate() {
        let row_y = (vy as f32) + (vis_idx as f32) * cfg.row_height_px;
        if row_y >= (vy + vh) as f32 {
            break;
        }
        emit_single_lane_row(slice, row_y, max_lanes, clip, cfg, &mut quads);
    }
    quads
}

fn emit_single_lane_row(
    slice: &RowLaneSlice,
    row_y: f32,
    max_lanes: usize,
    clip: [f32; 4],
    cfg: &LaneDagRenderConfig,
    quads: &mut Vec<UberPrimitiveInstance>,
) {
    let vx_f = cfg.viewport_px[0] as f32;
    let mut has_overflow = false;
    let mut first_vis: Option<usize> = None;
    let mut last_vis: Option<usize> = None;

    for (col_idx, &(target, color_idx)) in slice.active_cols.iter().enumerate() {
        if target == HOLE_TARGET {
            continue;
        }
        if col_idx >= max_lanes {
            has_overflow = true;
            continue;
        }
        first_vis = Some(first_vis.map_or(col_idx, |v| v.min(col_idx)));
        last_vis = Some(last_vis.map_or(col_idx, |v| v.max(col_idx)));
        let lane_x = vx_f + 10.0 + (col_idx as f32) * cfg.lane_pitch_px;
        quads.push(UberPrimitiveInstance {
            bounds_px: [lane_x, row_y, 3.0, cfg.row_height_px],
            clip_px: clip,
            param_a: [1.5; 4],
            param_b: [0.0; 4],
            color_fill: lane_palette_rgba(color_idx),
            color_alt: lane_palette_rgba(color_idx),
            kind_tex_flags: PrimKind::RoundedQuad as u32,
            z_order: cfg.z_base,
        });
    }

    if let (Some(first), Some(last)) = (first_vis, last_vis)
        && last > first
    {
        let x0 = vx_f + 10.0 + (first as f32) * cfg.lane_pitch_px;
        let x1 = vx_f + 13.0 + (last as f32) * cfg.lane_pitch_px;
        let join_y = row_y + (cfg.row_height_px - 2.0) * 0.5;
        quads.push(UberPrimitiveInstance {
            bounds_px: [x0, join_y, (x1 - x0).max(3.0), 2.0],
            clip_px: clip,
            param_a: [1.0; 4],
            param_b: [0.0; 4],
            color_fill: 0x8B93_A7FF,
            color_alt: 0x8B93_A7FF,
            kind_tex_flags: PrimKind::RoundedQuad as u32,
            z_order: cfg.z_base,
        });
    }

    let effective_col = slice.commit_col.min(max_lanes);
    let commit_color = slice
        .active_cols
        .get(slice.commit_col)
        .map_or(1, |&(_, c)| c);
    let node_x = vx_f + 5.5 + (effective_col as f32) * cfg.lane_pitch_px;
    let node_y = row_y + (cfg.row_height_px - 12.0) * 0.5;
    quads.push(UberPrimitiveInstance {
        bounds_px: [node_x, node_y, 12.0, 12.0],
        clip_px: clip,
        param_a: [6.0; 4],
        param_b: [0.0; 4],
        color_fill: lane_palette_rgba(commit_color),
        color_alt: lane_palette_rgba(commit_color),
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order: cfg.z_base + 1,
    });

    if has_overflow {
        let rail_x = vx_f + 8.0 + (max_lanes as f32) * cfg.lane_pitch_px;
        quads.push(UberPrimitiveInstance {
            bounds_px: [rail_x, row_y + 1.0, 4.0, cfg.row_height_px - 2.0],
            clip_px: clip,
            param_a: [2.0; 4],
            param_b: [0.0; 4],
            color_fill: 0x8289_97FF,
            color_alt: 0x8289_97FF,
            kind_tex_flags: PrimKind::RoundedQuad as u32,
            z_order: cfg.z_base,
        });
    }
}

const fn lane_palette_rgba(color_idx: u8) -> u32 {
    match color_idx & 7 {
        0 => 0x3DCC_C7FF,
        1 => 0x7C6B_F2FF,
        2 => 0xF0A0_5AFF,
        3 => 0x4C9A_FFFF,
        4 => 0x5DCA_A5FF,
        5 => 0xE06C_9FFF,
        6 => 0xE5C0_7BFF,
        _ => 0x61AF_EFFF,
    }
}

impl VcsStore {
    /// Emits `SpaceVcs` foreground quads (GPU-quad Lane DAG and WIP node).
    pub fn emit_vcs_primitives(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let mut local_atlas = FontAtlas::new();
        self.emit_vcs_primitives_with_atlas(rect_px, z_base, &mut local_atlas, None, out_alpha);
    }

    /// Emits `SpaceVcs` Lane DAG quads in the GitKraken-style graph column.
    pub fn emit_vcs_primitives_with_atlas(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        atlas: &mut FontAtlas,
        ttf: Option<&TtfFont>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [_rx, _ry, rw, rh] = rect_px;
        if rw <= 8 || rh <= 8 {
            return;
        }
        emit_vcs_main_glyphs(rect_px, z_base, atlas, ttf, out_alpha);
        emit_wip_graph_node(rect_px, z_base, out_alpha);
        let graph_rect = vcs_graph_viewport(rect_px);
        let cfg = LaneDagRenderConfig::default_in(graph_rect, z_base);
        if self.state.visible_lanes.is_empty() {
            let fallback = [
                RowLaneSlice {
                    row: 0,
                    active_cols: vec![(1, 1), (2, 3)],
                    commit_col: 0,
                },
                RowLaneSlice {
                    row: 1,
                    active_cols: vec![(2, 1), (2, 3)],
                    commit_col: 1,
                },
            ];
            out_alpha.extend(emit_lane_dag_quads(&fallback, &cfg));
        } else {
            let top = (self.state.top_row as usize).min(self.state.visible_lanes.len());
            out_alpha.extend(emit_lane_dag_quads(&self.state.visible_lanes[top..], &cfg));
        }
    }
}

fn emit_vcs_main_glyphs(
    rect_px: [i32; 4],
    z_base: u32,
    atlas: &mut FontAtlas,
    ttf: Option<&TtfFont>,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let [rx, ry, rw, rh] = rect_px;
    let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
    let [gx, _, _, _] = vcs_graph_viewport(rect_px);
    let header_y = (ry + 6) as f32;
    let wip_y = (ry + VCS_GRAPH_HEADER_PX + 5) as f32;
    let graph_w = VCS_GRAPH_COL_PX.min((rw / 2).max(24));
    let msg_x = (gx + graph_w) as f32;
    let runs = [
        ((rx + 8) as f32, header_y, "BRANCH / TAG"),
        (gx as f32 + 4.0, header_y, "GRAPH"),
        (msg_x + 8.0, header_y, "COMMIT MESSAGE"),
        ((rx + 8) as f32, wip_y, "WIP"),
        (msg_x + 8.0, wip_y, "working tree"),
    ];
    for (x, y, text) in runs {
        let _ = atlas.shape_text_run(
            ttf,
            text,
            GlyphRunSpec {
                origin_px: [x, y],
                font_size_px: 8.5,
                color_rgba: 0x8B93_A7FF,
                clip_px: clip,
                z_order: z_base + 3,
                subpixel: true,
            },
            out_alpha,
        );
    }
}

fn emit_wip_graph_node(
    main_rect: [i32; 4],
    z_base: u32,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let [gx, _gy, gw, gh] = vcs_graph_viewport(main_rect);
    if gw <= 8 || gh <= 4 {
        return;
    }
    let clip = [
        main_rect[0] as f32,
        main_rect[1] as f32,
        main_rect[2] as f32,
        main_rect[3] as f32,
    ];
    let node_x = (gx as f32) + 5.5;
    let node_y = (main_rect[1] + VCS_GRAPH_HEADER_PX) as f32 + 5.0;
    out_alpha.push(UberPrimitiveInstance {
        bounds_px: [node_x, node_y, 12.0, 12.0],
        clip_px: clip,
        param_a: [6.0; 4],
        param_b: [1.5; 4],
        color_fill: 0x2124_2CFF,
        color_alt: 0x8B93_A7FF,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order: z_base + 1,
    });
    out_alpha.push(UberPrimitiveInstance {
        bounds_px: [(gx as f32) + 10.0, node_y + 12.0, 3.0, 10.0],
        clip_px: clip,
        param_a: [1.5; 4],
        param_b: [0.0; 4],
        color_fill: 0x3DCC_C7FF,
        color_alt: 0x3DCC_C7FF,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order: z_base,
    });
}

#[cfg(test)]
mod tests {
    use drongo_graph::SymbolDelta;
    use interlinked_crypto::blake3_hash;

    use super::*;

    fn make_layer(name: &str, sym: SymbolId, body: &str) -> LayerTrack {
        let mut deltas = BTreeMap::new();
        deltas.insert(
            sym,
            SymbolDelta {
                symbol_id: sym,
                location_path: None,
                new_contract_hash: None,
                new_body: Some(body.to_string()),
                new_trivia: None,
                callees: Vec::new(),
            },
        );
        LayerTrack {
            id: blake3_hash(name.as_bytes()),
            name: name.to_string(),
            muted: false,
            solo: false,
            deltas,
        }
    }

    #[test]
    fn warm3_repo_cache_eviction_and_30s_emfile_self_healing() {
        let mut store = VcsStore::new();
        let mut facts = PreparedVcsFacts {
            logical_now_ms: 1_000,
            ..PreparedVcsFacts::default()
        };

        // Open 3 repos: 1 active (30) + 2 warm (20, 10) -> 0 evictions
        assert!(
            !store
                .dispatch(VcsMsg::ActivateRepo { repo_id: 10 }, &facts)
                .iter()
                .any(|e| matches!(e, VcsEffect::ParkRepoHandles(_)))
        );
        let _ = store.dispatch(VcsMsg::ActivateRepo { repo_id: 20 }, &facts);
        let _ = store.dispatch(VcsMsg::ActivateRepo { repo_id: 30 }, &facts);
        assert_eq!(store.state().repo_cache.resident_count(), 3);
        assert_eq!(store.state().repo_cache.active_repo(), Some(30));
        assert_eq!(store.state().repo_cache.warm_repos(), vec![20, 10]);

        // Opening 4th repo (40) evicts oldest warm repo (10)!
        let fx4 = store.dispatch(VcsMsg::ActivateRepo { repo_id: 40 }, &facts);
        assert!(fx4.contains(&VcsEffect::ParkRepoHandles(vec![10])));
        assert_eq!(store.state().repo_cache.resident_count(), 3);

        // EMFILE pressure drops warm budget to 0 for 30,000 ms, evicting [30, 20] immediately!
        facts.logical_now_ms = 5_000;
        let fx_emfile = store.dispatch(VcsMsg::EmfilePressure, &facts);
        assert!(fx_emfile.contains(&VcsEffect::ParkRepoHandles(vec![30, 20])));
        assert_eq!(store.state().repo_cache.resident_count(), 1);
        assert_eq!(store.state().repo_cache.effective_warm_budget(34_999), 0);

        // At 35,000 ms (after 30s cooldown), warm budget recovers to 2!
        facts.logical_now_ms = 35_000;
        let _ = store.dispatch(VcsMsg::ActivateRepo { repo_id: 50 }, &facts);
        assert_eq!(store.state().repo_cache.resident_count(), 2);
        assert_eq!(store.state().repo_cache.warm_repos(), vec![40]);
    }

    #[test]
    fn daw_layer_mixer_superposition_cards_move_portals_unbraid_and_overflow_lane_quads() {
        let mut store = VcsStore::new();
        let sym = SymbolId(77);
        let layers = vec![
            make_layer("feat-a", sym, "pub fn rate() -> u32 { 10 }"),
            make_layer("feat-b", sym, "pub fn rate() -> u32 { 25 }"),
        ];
        let facts = PreparedVcsFacts::default();
        let _ = store.dispatch(VcsMsg::SetLayers(layers), &facts);

        // Conflicting active layers produce a zero-marker SuperpositionCard!
        assert_eq!(store.state().superposition_cards.len(), 1);
        let src_a = store.state().superposition_cards[0].active_compilable_source();
        assert_eq!(src_a, "pub fn rate() -> u32 { 10 }");
        assert!(!src_a.contains("<<<<<<<"));

        let _ = store.dispatch(
            VcsMsg::SelectSuperpositionVariant {
                symbol_id: sym,
                variant_index: 1,
            },
            &facts,
        );
        assert_eq!(
            store.state().superposition_cards[0].active_compilable_source(),
            "pub fn rate() -> u32 { 25 }"
        );

        // Muting layer 1 resolves the superposition cleanly!
        let _ = store.dispatch(VcsMsg::ToggleLayerMute { track_index: 1 }, &facts);
        assert!(store.state().superposition_cards.is_empty());
        assert_eq!(store.state().clean_merged_count, 1);

        // SymbolId Move Portal detection across file relocation + rename
        let portals = detect_move_portals(
            &[(
                "src/auth.rs".to_string(),
                "pub fn check_jwt(tok: u64) -> bool { tok != 0 }\n".to_string(),
            )],
            &[(
                "src/session/token.rs".to_string(),
                "pub fn verify_jwt(tok: u64) -> bool { tok != 0 }\n".to_string(),
            )],
        );
        assert_eq!(portals.len(), 1);
        assert_eq!(portals[0].from_path, "src/auth.rs");
        assert_eq!(portals[0].to_path, "src/session/token.rs");
        assert!(!portals[0].body_modified);

        // GPU-quad Lane DAG emitter coalesces 500 excess lanes onto 1 overflow rail quad!
        let wide_cols: Vec<(u32, u8)> = (0..500u32).map(|i| (i + 10, (i as u8) & 7)).collect();
        let slice = RowLaneSlice {
            row: 0,
            active_cols: wide_cols,
            commit_col: 250,
        };
        let cfg = LaneDagRenderConfig {
            viewport_px: [0, 0, 600, 200],
            row_height_px: 20.0,
            lane_pitch_px: 10.0,
            max_visible_lanes: 8,
            z_base: 10,
        };
        let quads = emit_lane_dag_quads(&[slice], &cfg);
        // 8 visible lane quads + 1 merge join + 1 commit badge + 1 coalesced overflow rail == 11.
        assert_eq!(quads.len(), 11);
    }
}
