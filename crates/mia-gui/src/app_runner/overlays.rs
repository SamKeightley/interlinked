//! Declarative [`UiBuilder`] legible tool-tabbed HUD & 5-Space overlay builders for [`super::WorkstationApp`].

use mia_ui::{BoxSpec, Sizing, Style, TextInputResponse, UiBuilder, VisualStyle};

use super::{STARTER_EDITOR_PATH, STARTER_EDITOR_SOURCE};
use crate::planar_mesh::{AreaId, RegionSlot, ScreenOverrideMode, SpaceKind};
use crate::shell::WorkstationShell;
use crate::space_agent::{AgentMode, QuickAskEphemeralReceipt, SpacePart, WorkerTypestate};

const TAB_START_LOGICAL_X: f32 = 8.0;
const TAB_WIDTH_LOGICAL: f32 = 124.0;
const TAB_HEIGHT_LOGICAL: f32 = 22.0;
const TAB_GAP_LOGICAL: f32 = 6.0;
const TAB_TOP_PAD_LOGICAL: f32 = 3.0;

pub(crate) const EDITOR_NAV_MAX_FILES: usize = 8;
const EDITOR_NAV_HEADER_Y_LOGICAL: f32 = 22.0;
const EDITOR_NAV_ROW_STRIDE_LOGICAL: f32 = 19.0;

/// Canonical 5-tab tool order across the top workstation tab strip.
pub const TOOL_TABS: [(SpaceKind, &str, u32); 5] = [
    (SpaceKind::Editor, "1: Code", 0x61AF_EFFF),
    (SpaceKind::Vcs, "2: Drongo", 0x98C3_79FF),
    (SpaceKind::Agent, "3: Agent", 0xC678_DDFF),
    (SpaceKind::Terminal, "4: Terminal", 0xE5C0_7BFF),
    (SpaceKind::CommandCentre, "5: Command", 0x56B6_C2FF),
];

/// Returns the human-readable tab title for `kind`.
#[must_use]
pub const fn tool_tab_title(kind: SpaceKind) -> &'static str {
    match kind {
        SpaceKind::Editor => "1: Code",
        SpaceKind::Vcs => "2: Drongo",
        SpaceKind::Agent => "3: Agent",
        SpaceKind::Terminal => "4: Terminal",
        SpaceKind::CommandCentre => "5: Command",
    }
}

/// Computes the physical pixel rectangle `[x, y, w, h]` of top-bar tool tab `tab_idx`.
#[must_use]
pub fn tab_button_rect_px(tab_idx: usize, top_bar_h: i32, scale: f32) -> [i32; 4] {
    let s = scale.max(0.25);
    let lx = TAB_START_LOGICAL_X + (tab_idx as f32) * (TAB_WIDTH_LOGICAL + TAB_GAP_LOGICAL);
    let x = (lx * s).round() as i32;
    let y = (TAB_TOP_PAD_LOGICAL * s).round() as i32;
    let w = (TAB_WIDTH_LOGICAL * s).round() as i32;
    let h = ((TAB_HEIGHT_LOGICAL * s).round() as i32).min((top_bar_h - y * 2).max(12));
    [x, y, w, h]
}

/// Hit-tests `(px, py)` in physical window coordinates against the 5 top-bar tool tabs.
#[must_use]
pub fn hit_test_tool_tab(px: i32, py: i32, top_bar_h: i32, scale: f32) -> Option<SpaceKind> {
    if py < 0 || py >= top_bar_h {
        return None;
    }
    for (idx, &(kind, _, _)) in TOOL_TABS.iter().enumerate() {
        let [rx, ry, rw, rh] = tab_button_rect_px(idx, top_bar_h, scale);
        if px >= rx && px < rx + rw && py >= ry && py < ry + rh {
            return Some(kind);
        }
    }
    None
}

/// Hit-tests `(px, py)` against open file rows inside the `1: Code` left navigation sidebar.
#[must_use]
pub fn hit_test_editor_nav_file_index(
    px: i32,
    py: i32,
    nav_rect_px: [i32; 4],
    file_count: usize,
    scale: f32,
) -> Option<usize> {
    let [nx, ny, nw, nh] = nav_rect_px;
    if file_count == 0 || px < nx || px >= nx + nw || py < ny || py >= ny + nh {
        return None;
    }
    let s = scale.max(0.25);
    let rel_y_logical = ((py - ny) as f32) / s - EDITOR_NAV_HEADER_Y_LOGICAL;
    if rel_y_logical < 0.0 {
        return None;
    }
    let idx = (rel_y_logical / EDITOR_NAV_ROW_STRIDE_LOGICAL).floor() as usize;
    (idx < file_count.min(EDITOR_NAV_MAX_FILES)).then_some(idx)
}

/// Hit-tests `(px, py)` against DAW layer rows inside the `2: Drongo` left navigation sidebar.
#[must_use]
pub fn hit_test_vcs_nav_layer_index(
    px: i32,
    py: i32,
    nav_rect_px: [i32; 4],
    layer_count: usize,
    scale: f32,
) -> Option<usize> {
    hit_test_editor_nav_file_index(px, py, nav_rect_px, layer_count.min(5), scale)
}

pub(super) struct OverlayBuildCtx<'a> {
    pub(super) shell: &'a WorkstationShell,
    pub(super) repo_title: &'a str,
    pub(super) status_banner: &'a str,
    pub(super) commit_log_rows: &'a [String],
    pub(super) prompt_draft: &'a mut String,
    pub(super) focused_area: AreaId,
    pub(super) show_quick_ask_hud: bool,
    pub(super) last_quick_ask: Option<&'a QuickAskEphemeralReceipt>,
    pub(super) ime_caret_out: &'a mut [i32; 4],
    pub(super) viewport_px: [u32; 2],
    pub(super) scale: f32,
}

pub(super) fn build_overlay_tree(ui: &mut UiBuilder<'_>, ctx: &mut OverlayBuildCtx<'_>) {
    let vp_w = i32::try_from(ctx.viewport_px[0]).unwrap_or(i32::MAX);
    let vp_h = i32::try_from(ctx.viewport_px[1]).unwrap_or(i32::MAX);
    let logical_w = (vp_w as f32) / ctx.scale;
    let logical_h = (vp_h as f32) / ctx.scale;
    let (top_h, status_h, canvas_h) = WorkstationShell::bar_layout_px(ctx.viewport_px, ctx.scale);

    ui.panel(
        "workstation_root_stack",
        BoxSpec::stack().fixed(logical_w, logical_h),
        |ui| {
            render_top_bar_overlay(ui, ctx, [0, 0, vp_w, top_h]);

            let visible_ids = ctx.shell.mesh.visible_area_ids();
            for aid in visible_ids {
                render_single_area_overlay(ui, ctx, aid);
            }

            if ctx.show_quick_ask_hud {
                render_quick_ask_hud_overlay(ui, ctx, [0, top_h, vp_w, canvas_h]);
            }

            let status_y = (vp_h - status_h).max(0);
            render_bottom_status_overlay(ui, ctx, [0, status_y, vp_w, status_h]);
        },
    );
}

pub(super) fn sanitize_ascii_line(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for ch in raw.chars() {
        if out.len() >= max_chars {
            break;
        }
        match ch {
            '\r' | '\n' => {}
            '\t' => out.push_str("    "),
            ' '..='~' => out.push(ch),
            _ => out.push('?'),
        }
    }
    out
}

fn place_at_px_rect(
    ui: &mut UiBuilder<'_>,
    key: &str,
    rect_px: [i32; 4],
    scale: f32,
    vis: VisualStyle,
    build: impl FnOnce(&mut UiBuilder<'_>),
) {
    let [rx, ry, rw, rh] = rect_px;
    if rw <= 8 || rh <= 6 {
        return;
    }
    let lx = (rx.max(0) as f32) / scale;
    let ly = (ry.max(0) as f32) / scale;
    let lw = (rw as f32) / scale;
    let lh = (rh as f32) / scale;

    let mut anchor_spec = BoxSpec::col().fixed(lx + lw, ly + lh);
    anchor_spec.pad = [lx, ly, 0.0, 0.0];
    let anchor_key = format!("anch_{key}");

    ui.panel(&anchor_key, anchor_spec, |ui| {
        let box_spec = BoxSpec::col().fixed(lw, lh).clipped(true, true);
        ui.panel(key, (box_spec, vis), build);
    });
}

fn render_top_bar_overlay(ui: &mut UiBuilder<'_>, ctx: &OverlayBuildCtx<'_>, rect_px: [i32; 4]) {
    let active_space = ctx
        .shell
        .mesh
        .area(ctx.focused_area)
        .map_or(SpaceKind::Editor, crate::planar_mesh::ScrArea::active_space);
    let right_hint = format!("{}  |  Ctrl+1..5 / Tab  |  Alt+/ Quick-Ask", ctx.repo_title);

    place_at_px_rect(
        ui,
        "top_tool_tab_bar",
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1316_1FFF),
        |ui| {
            ui.row(
                BoxSpec::row()
                    .fill()
                    .pad_xy(TAB_START_LOGICAL_X, TAB_TOP_PAD_LOGICAL)
                    .gap(TAB_GAP_LOGICAL)
                    .align_center(),
                |ui| {
                    for (idx, &(kind, label, accent)) in TOOL_TABS.iter().enumerate() {
                        emit_tool_tab_pill(ui, idx, label, kind == active_space, accent);
                    }
                    ui.spacer();
                    ui.label_styled(&right_hint, 12.5, 0x8AAD_F4FF);
                },
            );
        },
    );
}

fn emit_tool_tab_pill(
    ui: &mut UiBuilder<'_>,
    idx: usize,
    label: &str,
    is_active: bool,
    accent_rgba: u32,
) {
    let (bg, border, bw, text_col) = if is_active {
        (0x282E_3FFF, accent_rgba, 1.5, 0xFFFF_FFFF)
    } else {
        (0x1B1F_2BFF, 0x2F36_48FF, 1.0, 0xA5AD_CBFF)
    };
    let style = Style {
        layout: BoxSpec::row()
            .fixed(TAB_WIDTH_LOGICAL, TAB_HEIGHT_LOGICAL)
            .pad_xy(10.0, 3.0)
            .align_center(),
        visual: VisualStyle::solid(bg).radius(5.0).border(bw, border),
    };
    let key = format!("tool_tab_{idx}");
    ui.panel(&key, style, |ui| {
        ui.label_styled(label, 13.0, text_col);
    });
}

fn render_bottom_status_overlay(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    rect_px: [i32; 4],
) {
    let active_space = ctx
        .shell
        .mesh
        .area(ctx.focused_area)
        .map_or(SpaceKind::Editor, crate::planar_mesh::ScrArea::active_space);
    let mode_tag = match ctx.shell.mesh.override_mode() {
        ScreenOverrideMode::None if ctx.shell.mesh.visible_area_ids().len() <= 1 => "TABBED",
        ScreenOverrideMode::None => "SPLIT",
        ScreenOverrideMode::Maximized(_) => "MAXIMIZED",
        ScreenOverrideMode::DistractionFree(_) => "ZEN",
    };
    let banner = sanitize_ascii_line(ctx.status_banner, 78);
    let right_meta = format!(
        "{mode_tag} | Active: {} | WAL:{} | {:.2}x",
        tool_tab_title(active_space),
        ctx.shell.agent.wal_len(),
        ctx.scale
    );

    place_at_px_rect(
        ui,
        "bottom_status_bar",
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1114_1CFF),
        |ui| {
            ui.row(
                BoxSpec::row()
                    .fill()
                    .pad_xy(10.0, 4.0)
                    .gap(8.0)
                    .align_center(),
                |ui| {
                    ui.label_styled(&banner, 12.0, 0xA6DA_95FF);
                    ui.spacer();
                    ui.label_styled(&right_meta, 12.0, 0xA5AD_CBFF);
                },
            );
        },
    );
}

fn render_single_area_overlay(
    ui: &mut UiBuilder<'_>,
    ctx: &mut OverlayBuildCtx<'_>,
    area_id: AreaId,
) {
    let Some(area) = ctx.shell.mesh.area(area_id) else {
        return;
    };
    let kind = area.active_space();
    let is_focused = area_id == ctx.focused_area;
    let hdr_rect = area.region(RegionSlot::Header).rect_px;
    let nav_rect = area.region(RegionSlot::Navigation).rect_px;
    let main_rect = area.region(RegionSlot::Main).rect_px;
    let foot_rect = area.region(RegionSlot::Footer).rect_px;

    render_area_header(ui, ctx, (area_id, kind, is_focused, hdr_rect));
    if nav_rect[2] >= 48 {
        render_area_nav(ui, ctx, (area_id, kind, nav_rect));
    }
    render_area_main(ui, ctx, (area_id, kind, is_focused, main_rect));
    if foot_rect[3] >= 12 {
        render_area_footer(ui, ctx, (area_id, kind, foot_rect));
    }
}

fn render_area_header(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    info: (AreaId, SpaceKind, bool, [i32; 4]),
) {
    let (aid, kind, is_focused, rect_px) = info;
    let multi_pane = ctx.shell.mesh.visible_area_ids().len() > 1;
    let focus_tag = if is_focused && multi_pane {
        "*FOCUS*"
    } else {
        ""
    };
    let (badge, accent) = match kind {
        SpaceKind::Editor => ("CODE EDITOR", 0x61AF_EFFF),
        SpaceKind::Vcs => ("DRONGO VCS", 0x98C3_79FF),
        SpaceKind::Agent => ("AGENT CHAT", 0xC678_DDFF),
        SpaceKind::Terminal => ("TERMINAL", 0xE5C0_7BFF),
        SpaceKind::CommandCentre => ("COMMAND CENTRE", 0x56B6_C2FF),
    };
    let detail = area_header_detail(ctx.shell, aid, kind);
    let title = sanitize_ascii_line(&detail, 64);
    let key = format!("area_hdr_{}", aid.0);

    place_at_px_rect(
        ui,
        &key,
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1B1F_2BFF),
        |ui| {
            ui.row(
                BoxSpec::row()
                    .fill()
                    .pad_xy(10.0, 4.0)
                    .gap(10.0)
                    .align_center(),
                |ui| {
                    ui.label_styled(badge, 13.0, accent);
                    ui.label_styled("|", 13.0, 0x494D_64FF);
                    ui.label_styled(&title, 13.0, 0xEDEE_F5FF);
                    ui.spacer();
                    if !focus_tag.is_empty() {
                        ui.label_styled(focus_tag, 12.0, 0xEED4_9FFF);
                    }
                },
            );
        },
    );
}

fn area_header_detail(shell: &WorkstationShell, aid: AreaId, kind: SpaceKind) -> String {
    match kind {
        SpaceKind::Editor => shell
            .editor(aid)
            .and_then(|e| e.active_path())
            .unwrap_or(STARTER_EDITOR_PATH)
            .to_owned(),
        SpaceKind::Vcs => format!(
            "Topological Commit DAG ({} commits) + DAW Layer Mixer",
            shell.vcs.state().visible_lanes.len().max(1)
        ),
        SpaceKind::Agent => match shell.agent.mode {
            AgentMode::DivergePlanL0 => {
                "Architect Diverge (L0) -- Speculative Swimlanes".to_owned()
            }
            AgentMode::ConvergeExecute => "Architect Converge -- Verified Execution".to_owned(),
        },
        SpaceKind::Terminal => "Integrated VT500 Shell & Subprocess Stream".to_owned(),
        SpaceKind::CommandCentre => "Workspace Command Centre (Phase-7 Plugin Seam)".to_owned(),
    }
}

fn render_area_nav(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    info: (AreaId, SpaceKind, [i32; 4]),
) {
    let (aid, kind, rect_px) = info;
    let key = format!("area_nav_{}", aid.0);
    place_at_px_rect(
        ui,
        &key,
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x161A_24FF),
        |ui| {
            ui.col(
                BoxSpec::col().fill().pad_all(6.0).gap(3.0),
                |ui| match kind {
                    SpaceKind::Vcs => emit_vcs_nav_labels(ui, ctx.shell),
                    SpaceKind::Editor => emit_editor_nav_labels(ui, ctx.shell, aid),
                    SpaceKind::Agent => emit_agent_nav_labels(ui, ctx.shell),
                    SpaceKind::Terminal => emit_terminal_nav_labels(ui, ctx.shell, aid),
                    SpaceKind::CommandCentre => emit_command_nav_labels(ui, ctx.shell),
                },
            );
        },
    );
}

fn emit_vcs_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell) {
    let st = shell.vcs.state();
    ui.label_styled("DAW LAYERS (click)", 12.0, 0x98C3_79FF);
    for (idx, layer) in st.layers.iter().take(5).enumerate() {
        let (state_badge, col) = if layer.muted {
            ("[M]", 0x6E73_8DFF)
        } else if layer.solo {
            ("[S]", 0xE5C0_7BFF)
        } else {
            ("[ON]", 0xCAD3_F5FF)
        };
        let row = format!(
            "T{idx} {} {state_badge} ({})",
            sanitize_ascii_line(&layer.name, 10),
            layer.deltas.len()
        );
        ui.row(
            BoxSpec::row()
                .fill_x()
                .with_height(Sizing::Fixed(16.0))
                .align_center(),
            |ui| {
                ui.label_styled(&row, 12.0, col);
            },
        );
    }
    ui.spacer();
    let mix = format!(
        "Clean:{}  Forks:{}",
        st.clean_merged_count,
        st.superposition_cards.len()
    );
    ui.label_styled(&mix, 12.0, 0xA5AD_CBFF);
}

fn emit_editor_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, aid: AreaId) {
    ui.label_styled("OPEN FILES", 12.0, 0x61AF_EFFF);
    if let Some(ed) = shell.editor(aid) {
        let active_id = ed.active_buffer_id();
        for (bid, path) in ed.open_buffer_paths(EDITOR_NAV_MAX_FILES) {
            let short_name = compact_sidebar_file_label(&path);
            let is_cur = Some(bid) == active_id;
            let prefix = if is_cur { "> " } else { "  " };
            let col = if is_cur { 0xFFFF_FFFF } else { 0xA5AD_CBFF };
            let label = format!("{prefix}{}", sanitize_ascii_line(&short_name, 23));
            ui.row(
                BoxSpec::row()
                    .fill_x()
                    .with_height(Sizing::Fixed(16.0))
                    .align_center(),
                |ui| {
                    ui.label_styled(&label, 12.0, col);
                },
            );
        }

        ui.label_styled("CST SYMBOLS", 12.0, 0x8AAD_F4FF);
        let names = ed.active_symbol_names(7);
        if names.is_empty() {
            ui.label_styled("  (no symbols)", 11.5, 0x6E73_8DFF);
        } else {
            for sym in names {
                let label = format!("  fn {}", sanitize_ascii_line(&sym, 19));
                ui.label_styled(&label, 12.0, 0xCAD3_F5FF);
            }
        }
        ui.spacer();
        let meta = format!(
            "Diag:{}  Trivia:{}",
            ed.active_diagnostic_count(),
            ed.trivia_sidecar.len()
        );
        ui.label_styled(&meta, 11.5, 0x939A_B7FF);
    }
}

fn compact_sidebar_file_label(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        [.., crate_dir, "src", leaf] => format!("{crate_dir}/{leaf}"),
        [.., parent, leaf] => format!("{parent}/{leaf}"),
        [only] => (*only).to_owned(),
        [] => path.to_owned(),
    }
}

fn emit_agent_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell) {
    ui.label_styled("SWIMLANES", 12.0, 0xC678_DDFF);
    let mut lane_rows = 0usize;
    for part in shell.agent.transcript_parts().values() {
        if lane_rows >= 7 {
            break;
        }
        match part {
            SpacePart::SwimlaneCard {
                spec_id,
                typestate,
                autonomy_tier,
                ..
            } => {
                let ts = match typestate {
                    WorkerTypestate::AwaitingRed => "RED",
                    WorkerTypestate::AwaitingGreen { .. } => "GREEN",
                    WorkerTypestate::RefactorPure { .. } => "PURE",
                };
                let line = format!("W{:02x} L{autonomy_tier} [{ts}]", spec_id.0[0]);
                ui.label_styled(&line, 12.0, 0xEDEE_F5FF);
                lane_rows += 1;
            }
            SpacePart::Assumption(pill) => {
                let line = format!(
                    "? {}: {}",
                    sanitize_ascii_line(&pill.question_short, 11),
                    sanitize_ascii_line(&pill.chosen_default, 9)
                );
                ui.label_styled(&line, 12.0, 0xE5C0_7BFF);
                lane_rows += 1;
            }
            _ => {}
        }
    }
    ui.spacer();
    ui.label_styled("Alt+/ Quick-Ask", 11.5, 0x8AAD_F4FF);
}

fn emit_terminal_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, aid: AreaId) {
    ui.label_styled("SESSION", 12.0, 0xE5C0_7BFF);
    if let Some(term) = shell.terminal(aid) {
        let snap = term.snapshot_visible_viewport();
        ui.label_styled(
            &format!("Grid: {}x{}", snap.cols, snap.rows),
            12.0,
            0xCAD3_F5FF,
        );
        ui.label_styled(
            &format!("Ring: {} rows", term.total_ring_rows()),
            12.0,
            0xA5AD_CBFF,
        );
        ui.label_styled(
            &format!("Cursor: ({}, {})", snap.cursor_row, snap.cursor_col),
            11.5,
            0x939A_B7FF,
        );
    }
    ui.spacer();
    ui.label_styled("Type + Enter", 11.5, 0xA6DA_95FF);
}

fn emit_command_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell) {
    ui.label_styled("WORKSPACES", 12.0, 0x56B6_C2FF);
    let snap = shell.history.current();
    if snap.command_centre.mounted_projects.is_empty() {
        ui.label_styled("> interlinked", 12.0, 0xFFFF_FFFF);
    } else {
        for (idx, proj) in snap.command_centre.mounted_projects.iter().enumerate() {
            let active = idx == snap.command_centre.active_project_index;
            let prefix = if active { "> " } else { "  " };
            let col = if active { 0xFFFF_FFFF } else { 0xCAD3_F5FF };
            ui.label_styled(
                &format!("{prefix}{}", sanitize_ascii_line(proj, 20)),
                12.0,
                col,
            );
        }
    }
}

fn render_area_main(
    ui: &mut UiBuilder<'_>,
    ctx: &mut OverlayBuildCtx<'_>,
    info: (AreaId, SpaceKind, bool, [i32; 4]),
) {
    let (aid, kind, is_focused, rect_px) = info;
    let key = format!("area_main_{}", aid.0);
    let max_lines = (((rect_px[3] as f32) / ctx.scale - 16.0) / 16.0)
        .floor()
        .max(1.0) as usize;

    match kind {
        SpaceKind::Vcs => {
            let lane_gutter = (42.0 * ctx.scale).round() as i32;
            let text_rect = [
                rect_px[0] + lane_gutter,
                rect_px[1],
                (rect_px[2] - lane_gutter).max(0),
                rect_px[3],
            ];
            let shell = ctx.shell;
            let log_rows = ctx.commit_log_rows;
            place_at_px_rect(
                ui,
                &key,
                text_rect,
                ctx.scale,
                VisualStyle::solid(0x1C22_2CFF),
                |ui| {
                    emit_vcs_main_rows(ui, shell, log_rows, max_lines);
                },
            );
        }
        SpaceKind::Editor => {
            if is_focused && !ctx.show_quick_ask_hud {
                *ctx.ime_caret_out = compute_editor_caret_px(ctx.shell, aid, rect_px);
            }
            let shell = ctx.shell;
            place_at_px_rect(
                ui,
                &key,
                rect_px,
                ctx.scale,
                VisualStyle::solid(0x1E22_2EFF),
                |ui| {
                    emit_editor_main_rows(ui, shell, aid, max_lines);
                },
            );
        }
        SpaceKind::Agent => {
            render_agent_main_overlay(ui, ctx, &key, rect_px, max_lines, is_focused);
        }
        SpaceKind::Terminal => {
            let shell = ctx.shell;
            place_at_px_rect(
                ui,
                &key,
                rect_px,
                ctx.scale,
                VisualStyle::solid(0x1014_1CFF),
                |ui| {
                    emit_terminal_main_rows(ui, shell, aid, max_lines);
                },
            );
        }
        SpaceKind::CommandCentre => {
            let shell = ctx.shell;
            let repo_title = ctx.repo_title;
            place_at_px_rect(
                ui,
                &key,
                rect_px,
                ctx.scale,
                VisualStyle::solid(0x1A21_2BFF),
                |ui| {
                    emit_command_centre_main(ui, shell, repo_title);
                },
            );
        }
    }
}

fn emit_vcs_main_rows(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    commit_log_rows: &[String],
    max_lines: usize,
) {
    let st = shell.vcs.state();
    let top = st.top_row as usize;

    ui.col(BoxSpec::col().fill().pad_xy(8.0, 6.0).gap(3.0), |ui| {
        if st.visible_lanes.is_empty() {
            ui.label_styled("c00 [HEAD -> main] workspace clean", 13.5, 0xA6DA_95FF);
            ui.label_styled("c01 [root] initial repository snapshot", 13.5, 0xA5AD_CBFF);
        } else {
            for slice in st.visible_lanes.iter().skip(top).take(max_lines.min(28)) {
                let idx = slice.row as usize;
                let summary = commit_log_rows.get(idx).map_or_else(
                    || {
                        let tag = if slice.row == 0 { "HEAD" } else { "commit" };
                        format!(
                            "c{:02} [lane {} | {} active] {tag}",
                            slice.row,
                            slice.commit_col,
                            slice.active_cols.len()
                        )
                    },
                    |s| sanitize_ascii_line(s, 118),
                );
                let col = if slice.row == 0 {
                    0xA6DA_95FF
                } else {
                    0xD8DE_E9FF
                };
                ui.label_styled(&summary, 13.5, col);
            }
        }
        for card in st.superposition_cards.iter().take(2) {
            let fork_txt = format!(
                "SUPERPOSITION FORK sym#{:x} -- variant {}/{}",
                card.symbol_id.0 & 0xFFFF,
                card.selected_variant + 1,
                card.variants.len()
            );
            ui.label_styled(&fork_txt, 13.0, 0xE5C0_7BFF);
        }
    });
}

fn emit_editor_main_rows(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    aid: AreaId,
    max_lines: usize,
) {
    let (raw_text, top_row, caret_row) = match shell.editor(aid) {
        Some(ed) => (
            ed.active_text()
                .unwrap_or_else(|| STARTER_EDITOR_SOURCE.to_owned()),
            ed.top_scroll_row(),
            ed.primary_caret_line_col().0,
        ),
        None => (STARTER_EDITOR_SOURCE.to_owned(), 0, 0),
    };

    ui.col(BoxSpec::col().fill().pad_xy(8.0, 6.0).gap(3.0), |ui| {
        for (vis_idx, line) in raw_text
            .split('\n')
            .skip(top_row)
            .take(max_lines.min(36))
            .enumerate()
        {
            let doc_row = top_row + vis_idx;
            let clean = sanitize_ascii_line(line, 112);
            let marker = if doc_row == caret_row { '>' } else { ' ' };
            let numbered = format!("{marker}{:>4} | {clean}", doc_row + 1);
            let trimmed = clean.trim_start();
            let color = if trimmed.starts_with("//") || trimmed.starts_with("#!") {
                0x8C95_B3FF
            } else if trimmed.starts_with("pub ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("use ")
                || trimmed.starts_with("struct ")
                || trimmed.starts_with("enum ")
                || trimmed.starts_with("impl")
            {
                0x89B4_FAFF
            } else if doc_row == caret_row {
                0xFFFF_FFFF
            } else {
                0xE6E9_F4FF
            };
            ui.label_styled(&numbered, 14.0, color);
        }
    });
}

fn render_agent_main_overlay(
    ui: &mut UiBuilder<'_>,
    ctx: &mut OverlayBuildCtx<'_>,
    key: &str,
    rect_px: [i32; 4],
    max_lines: usize,
    is_focused: bool,
) {
    let transcript_budget = max_lines.saturating_sub(4).clamp(1, 22);
    let lines = collect_agent_transcript_lines(ctx.shell, transcript_budget);
    let scale = ctx.scale;
    let capture_ime = is_focused && !ctx.show_quick_ask_hud;
    let draft = &mut *ctx.prompt_draft;
    let ime_out = &mut *ctx.ime_caret_out;

    place_at_px_rect(
        ui,
        key,
        rect_px,
        scale,
        VisualStyle::solid(0x1D20_2DFF),
        |ui| {
            ui.col(BoxSpec::col().fill().pad_all(10.0).gap(5.0), |ui| {
                ui.label_styled(
                    "AGENT CONVERSATION & ZERO-HISTORY WORKER WAL (type message below + press Enter)",
                    12.5,
                    0x939A_B7FF,
                );
                for (text, color) in &lines {
                    ui.label_styled(text, 13.5, *color);
                }
                ui.spacer();
                let resp: TextInputResponse = ui.text_input("agent_prompt_input", draft);
                if capture_ime {
                    *ime_out = resp.ime_caret_px;
                }
            });
        },
    );
}

fn collect_agent_transcript_lines(shell: &WorkstationShell, limit: usize) -> Vec<(String, u32)> {
    let parts = shell.agent.transcript_parts();
    let skip_n = parts.len().saturating_sub(limit);
    let mut out = Vec::with_capacity(limit);

    for ((turn, part_seq), part) in parts.iter().skip(skip_n) {
        out.push(format_transcript_part(turn.0, part_seq.0, part));
    }
    out
}

fn format_transcript_part(turn: u64, part_seq: u32, part: &SpacePart) -> (String, u32) {
    match part {
        SpacePart::Prose { text, is_user, .. } => {
            let role = if *is_user { "USER" } else { "AGENT" };
            let col = if *is_user { 0x8AAD_F4FF } else { 0xA6DA_95FF };
            (
                format!(
                    "[T{turn}.{part_seq}] {role}: {}",
                    sanitize_ascii_line(text, 88)
                ),
                col,
            )
        }
        SpacePart::Assumption(pill) => (
            format!(
                "[T{turn}.{part_seq}] ASSUMPTION {} = {} (speculative default)",
                sanitize_ascii_line(&pill.question_short, 28),
                sanitize_ascii_line(&pill.chosen_default, 20)
            ),
            0xE5C0_7BFF,
        ),
        SpacePart::SwimlaneCard {
            spec_id,
            autonomy_tier,
            ..
        } => (
            format!(
                "[T{turn}.{part_seq}] WORKER #{:02x} dispatched (Autonomy Tier L{autonomy_tier})",
                spec_id.0[0]
            ),
            0xC678_DDFF,
        ),
        SpacePart::ToolCall { tool_name, .. } => (
            format!(
                "[T{turn}.{part_seq}] TOOL {}",
                sanitize_ascii_line(tool_name, 44)
            ),
            0x61AF_EFFF,
        ),
        SpacePart::AdvisorCheckpoint(cp) => (
            format!(
                "[T{turn}.{part_seq}] ADVISOR {}",
                sanitize_ascii_line(&cp.brief, 44)
            ),
            0xF5A9_7FFF,
        ),
        _ => (format!("[T{turn}.{part_seq}] EVENT"), 0xA5AD_CBFF),
    }
}

fn emit_terminal_main_rows(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    aid: AreaId,
    max_lines: usize,
) {
    ui.col(BoxSpec::col().fill().pad_all(8.0).gap(3.0), |ui| {
        let Some(term) = shell.terminal(aid) else {
            ui.label_styled("$ mia-terminal ready", 14.0, 0xA6DA_95FF);
            return;
        };
        let snap = term.snapshot_visible_viewport();
        let mut emitted = 0usize;
        for r in 0..snap.rows.min(max_lines.min(34)) {
            let line = snap.row_text(r);
            if !line.is_empty() {
                ui.label_styled(&sanitize_ascii_line(&line, 120), 14.0, 0xD8DE_E9FF);
                emitted += 1;
            }
        }
        if emitted == 0 {
            ui.label_styled(
                "$ mia-terminal (VT500 live shell -- type a command and press Enter)",
                14.0,
                0xA6DA_95FF,
            );
        }
    });
}

fn emit_command_centre_main(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, repo_title: &str) {
    let snap = shell.history.current();
    let commits = shell.vcs.state().visible_lanes.len().max(1);
    let layers = shell.vcs.state().layers.len();
    let wal_len = shell.agent.wal_len();

    ui.col(BoxSpec::col().fill().pad_all(14.0).gap(8.0), |ui| {
        ui.label_styled(
            &format!("PROJECT COMMAND CENTRE :: {repo_title}"),
            16.0,
            0x56B6_C2FF,
        );
        ui.label_styled(
            "Dedicated tab hosting the polymorphic SpaceCommandCentre plugin seam (Phase 7).",
            13.0,
            0xA5AD_CBFF,
        );
        ui.label_styled(
            &format!(
                "Active Telemetry  --  Commits: {commits}  |  Drongo DAW Tracks: {layers}  |  Agent WAL Events: {wal_len}"
            ),
            13.5,
            0xA6DA_95FF,
        );
        if snap.command_centre.mounted_projects.is_empty() {
            ui.label_styled(
                &format!("  [0] {repo_title} (active workspace)"),
                13.5,
                0xEDEE_F5FF,
            );
        } else {
            for (idx, proj) in snap.command_centre.mounted_projects.iter().enumerate() {
                let tag = if idx == snap.command_centre.active_project_index {
                    " (active)"
                } else {
                    ""
                };
                let line = format!("  [{idx}] {}{tag}", sanitize_ascii_line(proj, 48));
                ui.label_styled(&line, 13.5, 0xEDEE_F5FF);
            }
        }
    });
}

fn render_area_footer(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    info: (AreaId, SpaceKind, [i32; 4]),
) {
    let (aid, kind, rect_px) = info;
    let footer_text = match kind {
        SpaceKind::Editor => {
            let (ln, col) = ctx
                .shell
                .editor(aid)
                .map_or((0, 0), |e| e.primary_caret_line_col());
            let file_count = ctx
                .shell
                .editor(aid)
                .map_or(0, |e| e.open_buffer_paths(64).len());
            format!(
                "Ln {}, Col {}  |  Open Buffers: {}  |  UTF-8  |  LF  |  Mouse Wheel: Scroll",
                ln + 1,
                col + 1,
                file_count
            )
        }
        SpaceKind::Vcs => format!(
            "Top Commit Row: {}  |  Total Commits Loaded: {}  |  Mouse Wheel: Scroll DAG",
            ctx.shell.vcs.state().top_row,
            ctx.shell.vcs.state().visible_lanes.len()
        ),
        SpaceKind::Agent => format!(
            "WAL Deltas: {}  |  Enter: Submit Prompt  |  Alt+/: Ephemeral Quick-Ask",
            ctx.shell.agent.wal_len()
        ),
        SpaceKind::Terminal => {
            "VT500 Subprocess Pipe  |  FairMutex <0.2ms Snapshot  |  0.0% Idle Waker".to_owned()
        }
        SpaceKind::CommandCentre => {
            "SpaceCommandCentre Plugin Slot  |  NotifierMask::ND_COMMAND_CENTRE".to_owned()
        }
    };
    let key = format!("area_ftr_{}", aid.0);
    place_at_px_rect(
        ui,
        &key,
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1518_22FF),
        |ui| {
            ui.row(
                BoxSpec::row().fill().pad_xy(10.0, 3.0).align_center(),
                |ui| {
                    ui.label_styled(&footer_text, 12.0, 0x939A_B7FF);
                },
            );
        },
    );
}

fn render_quick_ask_hud_overlay(
    ui: &mut UiBuilder<'_>,
    ctx: &mut OverlayBuildCtx<'_>,
    canvas_px: [i32; 4],
) {
    let [cx, cy, cw, ch] = canvas_px;
    let hud_w = (cw * 3 / 5).clamp(240, 620).min(cw.saturating_sub(16));
    let hud_h = 120.min(ch.saturating_sub(16));
    if hud_w <= 32 || hud_h <= 32 {
        return;
    }
    let hx = cx + (cw - hud_w) / 2;
    let hy = cy + ((ch - hud_h) / 4).max(8);

    let receipt_line = match ctx.last_quick_ask {
        Some(r) => format!(
            "CacheReadEphemeral | green={:02x}{:02x} | WAL={} (0 mutations)",
            r.snapshot_green.0[0],
            r.snapshot_green.0[1],
            ctx.shell.agent.wal_len()
        ),
        None => "CacheReadEphemeral | Enter to query warm prefix | Esc to dismiss".to_owned(),
    };
    let vis = VisualStyle::solid(0x1819_26F5)
        .radius(8.0)
        .border(1.5, 0x8AAD_F4FF)
        .shadow(10.0, 2.0, 0x0000_0099);

    let scale = ctx.scale;
    let draft = &mut *ctx.prompt_draft;
    let ime_out = &mut *ctx.ime_caret_out;

    place_at_px_rect(
        ui,
        "quick_ask_hud",
        [hx, hy, hud_w, hud_h],
        scale,
        vis,
        |ui| {
            ui.col(Style::fill().pad(10.0).gap(6.0), |ui| {
                ui.label_styled(
                    "QUICK-ASK SIDE QUERY HUD [Alt+/ | Esc Close]",
                    11.0,
                    0x8AAD_F4FF,
                );
                ui.label_styled(&receipt_line, 10.5, 0xA6DA_95FF);
                let resp = ui.text_input("quick_ask_prompt_input", draft);
                *ime_out = resp.ime_caret_px;
            });
        },
    );
}

fn compute_editor_caret_px(shell: &WorkstationShell, aid: AreaId, main_rect: [i32; 4]) -> [i32; 4] {
    let (row, col, top) = match shell.editor(aid) {
        Some(ed) => {
            let (r, c) = ed.primary_caret_line_col();
            (r, c, ed.top_scroll_row())
        }
        None => (0, 0, 0),
    };
    let vis_row = i32::try_from(row.saturating_sub(top)).unwrap_or(0);
    let vis_col = i32::try_from(col.min(96)).unwrap_or(0);
    let x = (main_rect[0] + 54 + vis_col * 8).min(main_rect[0] + main_rect[2].saturating_sub(4));
    let y = (main_rect[1] + 6 + vis_row * 17).min(main_rect[1] + main_rect[3].saturating_sub(16));
    [x, y, 2, 15]
}
