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
            lane_pitch_px: 12.0,
            max_visible_lanes: 16,
            z_base,
        }
    }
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

    for (col_idx, &(target, color_idx)) in slice.active_cols.iter().enumerate() {
        if target == HOLE_TARGET {
            continue;
        }
        if col_idx >= max_lanes {
            has_overflow = true;
            continue;
        }
        let lane_x = vx_f + 8.0 + (col_idx as f32) * cfg.lane_pitch_px;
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

    let effective_col = slice.commit_col.min(max_lanes);
    let commit_color = slice
        .active_cols
        .get(slice.commit_col)
        .map_or(1, |&(_, c)| c);
    let node_x = vx_f + 5.5 + (effective_col as f32) * cfg.lane_pitch_px;
    let node_y = row_y + (cfg.row_height_px - 8.0) * 0.5;
    quads.push(UberPrimitiveInstance {
        bounds_px: [node_x, node_y, 8.0, 8.0],
        clip_px: clip,
        param_a: [4.0; 4],
        param_b: [1.0; 4],
        color_fill: lane_palette_rgba(commit_color),
        color_alt: 0xFFFF_FFFF,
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
        0 => 0x61AF_EFFF,
        1 => 0x98C3_79FF,
        2 => 0xE5C0_7BFF,
        3 => 0xC678_DDFF,
        4 => 0x56B6_C2FF,
        5 => 0xE06C_75FF,
        6 => 0xD19A_66FF,
        _ => 0x7DC4_FFFF,
    }
}

impl VcsStore {
    /// Emits `SpaceVcs` foreground quads and glyphs (GPU-quad Lane DAG, branch/commit status
    /// headers, symbol diff labels, and DAW Layer `[M][S]` pills with layer names).
    pub fn emit_vcs_primitives(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let mut local_atlas = FontAtlas::new();
        self.emit_vcs_primitives_with_atlas(rect_px, z_base, &mut local_atlas, None, out_alpha);
    }

    /// Emits `SpaceVcs` Lane DAG quads, branch/commit status headers, symbol diff labels, and
    /// DAW layer names backed by the caller's shared [`FontAtlas`].
    pub fn emit_vcs_primitives_with_atlas(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        atlas: &mut FontAtlas,
        ttf: Option<&TtfFont>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 8 || rh <= 8 {
            return;
        }
        let cfg = LaneDagRenderConfig::default_in(rect_px, z_base);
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

        let pill_w = 72.0f32.min(((rw / 3).max(28)) as f32);
        let text_x = (rx + 42).min(rx + rw - 8) as f32;
        let text_w = ((rx + rw) as f32 - text_x - pill_w - 10.0).max(24.0);
        let text_clip = [text_x, ry as f32, text_w, vh_f32(rh)];

        let status_header = format!(
            "HEAD main r{} +{} !{}",
            self.state.top_row,
            self.state.clean_merged_count,
            self.state.superposition_cards.len()
        );
        let _ = atlas.shape_text_run(
            ttf,
            &status_header,
            GlyphRunSpec {
                origin_px: [text_x, (ry + 5) as f32],
                font_size_px: 8.5,
                color_rgba: 0xE5C0_7BFF,
                clip_px: text_clip,
                z_order: z_base + 3,
                subpixel: true,
            },
            out_alpha,
        );

        let max_rows = (((rh - 26) / 18).max(1)) as usize;
        for (idx, (label, color)) in collect_vcs_diff_labels(&self.state, max_rows)
            .into_iter()
            .enumerate()
        {
            let row_y = (ry + 24 + (idx as i32) * 18) as f32;
            let _ = atlas.shape_text_run(
                ttf,
                &label,
                GlyphRunSpec {
                    origin_px: [text_x, row_y],
                    font_size_px: 8.5,
                    color_rgba: color,
                    clip_px: text_clip,
                    z_order: z_base + 3,
                    subpixel: true,
                },
                out_alpha,
            );
        }

        emit_daw_layer_pills(&self.state, rect_px, pill_w, z_base, atlas, ttf, out_alpha);
    }
}

fn collect_vcs_diff_labels(state: &VcsState, max_rows: usize) -> Vec<(String, u32)> {
    let mut labels = Vec::with_capacity(max_rows.min(8));
    for card in &state.superposition_cards {
        if labels.len() >= max_rows {
            return labels;
        }
        labels.push((
            format!(
                "! fork sym#{:04x} ({}v)",
                card.symbol_id.0 & 0xFFFF,
                card.variants.len()
            ),
            0xE06C_75FF,
        ));
    }
    for portal in &state.move_portals {
        if labels.len() >= max_rows {
            return labels;
        }
        labels.push((
            format!("> {}->{}", portal.old_name, portal.new_name),
            0x56B6_C2FF,
        ));
    }
    for layer in state.layers.iter().filter(|l| !l.muted) {
        for sym_id in layer.deltas.keys() {
            if labels.len() >= max_rows {
                return labels;
            }
            labels.push((
                format!("~ {}:sym#{:04x}", layer.name, sym_id.0 & 0xFFFF),
                0x98C3_79FF,
            ));
        }
    }
    if labels.is_empty() {
        labels.push(("~ HEAD:sym#0000 clean".to_string(), 0xABB2_BFFF));
    }
    labels
}

fn emit_daw_layer_pills(
    state: &VcsState,
    rect_px: [i32; 4],
    pill_w: f32,
    z_base: u32,
    atlas: &mut FontAtlas,
    ttf: Option<&TtfFont>,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let [rx, ry, rw, rh] = rect_px;
    let clip = [rx as f32, ry as f32, rw as f32, vh_f32(rh)];
    let pill_x = ((rx + rw) as f32 - pill_w - 6.0).max((rx + 4) as f32);

    if state.layers.is_empty() {
        let pill_y = (ry + 6) as f32;
        out_alpha.push(make_vcs_pill(
            [pill_x, pill_y, pill_w, 15.0],
            clip,
            0x3238_44FF,
            z_base + 2,
        ));
        let _ = atlas.shape_text_run(
            ttf,
            "L:work",
            GlyphRunSpec {
                origin_px: [pill_x + 4.0, pill_y + 2.5],
                font_size_px: 8.0,
                color_rgba: 0xD8DE_E9FF,
                clip_px: [pill_x, pill_y, (pill_w - 2.0).max(4.0), 15.0],
                z_order: z_base + 4,
                subpixel: true,
            },
            out_alpha,
        );
        return;
    }

    for (idx, layer) in state.layers.iter().take(4).enumerate() {
        let pill_y = (ry + 6 + (idx as i32) * 20) as f32;
        if pill_y + 15.0 > (ry + rh) as f32 {
            break;
        }
        let (pill_color, ink_color, prefix) = if layer.muted {
            (0x3238_44FF, 0xABB2_BFFF, "M:")
        } else if layer.solo {
            (0xE5C0_7BFF, 0x1115_1CFF, "S:")
        } else {
            (0x98C3_79FF, 0x1115_1CFF, "L:")
        };
        out_alpha.push(make_vcs_pill(
            [pill_x, pill_y, pill_w, 15.0],
            clip,
            pill_color,
            z_base + 2,
        ));
        let tag = format!("{prefix}{}", layer.name);
        let _ = atlas.shape_text_run(
            ttf,
            &tag,
            GlyphRunSpec {
                origin_px: [pill_x + 4.0, pill_y + 2.5],
                font_size_px: 8.0,
                color_rgba: ink_color,
                clip_px: [pill_x, pill_y, (pill_w - 2.0).max(4.0), 15.0],
                z_order: z_base + 4,
                subpixel: true,
            },
            out_alpha,
        );
    }
}

fn make_vcs_pill(
    bounds_px: [f32; 4],
    clip_px: [f32; 4],
    color_fill: u32,
    z_order: u32,
) -> UberPrimitiveInstance {
    UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a: [4.0; 4],
        param_b: [0.0; 4],
        color_fill,
        color_alt: color_fill,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order,
    }
}

const fn vh_f32(rh: i32) -> f32 {
    rh as f32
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
        // 8 visible lane quads + 1 commit badge + 1 coalesced overflow rail == 10 quads (NOT 501)!
        assert_eq!(quads.len(), 10);
    }
}
