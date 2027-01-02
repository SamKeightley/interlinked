//! Declarative [`UiBuilder`] legible tool-tabbed HUD & 6-Space overlay builders for [`super::WorkstationApp`].

use mia_ui::{BoxSpec, Sizing, Style, TextInputResponse, UiBuilder, VisualStyle};

use super::creative_overlay::{
    emit_creative_hud_overlay, emit_creative_nav_labels, emit_share_status_badge,
    share_badge_reserve_logical,
};
use super::{STARTER_EDITOR_PATH, STARTER_EDITOR_SOURCE};
use crate::planar_mesh::{AreaId, RegionSlot, ScreenOverrideMode, SpaceKind};
use crate::shell::WorkstationShell;
use crate::space_agent::{AgentMode, QuickAskEphemeralReceipt, SpacePart, WorkerTypestate};
use crate::space_command_centre::CommandCentreController;
use crate::space_vcs::{VCS_BRANCH_COL_PX, VCS_GRAPH_COL_PX, VCS_GRAPH_HEADER_PX, VCS_WIP_ROW_PX};

const TAB_START_LOGICAL_X: f32 = 8.0;
const TAB_WIDTH_LOGICAL: f32 = 96.0;
const TAB_HEIGHT_LOGICAL: f32 = 22.0;
const TAB_GAP_LOGICAL: f32 = 4.0;
const TAB_TOP_PAD_LOGICAL: f32 = 3.0;

/// Physical pixel row height matching [`crate::space_vcs::LaneDagRenderConfig::default_in`] (`22.0 px`).
const VCS_DAG_ROW_HEIGHT_PX: f32 = 22.0;
const CODE_LINE_HEIGHT_LOGICAL: f32 = 19.0;

pub(crate) const EDITOR_NAV_MAX_FILES: usize = 8;
const EDITOR_NAV_HEADER_Y_LOGICAL: f32 = 22.0;
const EDITOR_NAV_ROW_STRIDE_LOGICAL: f32 = 19.0;

/// Canonical 6-tab tool order across the top workstation tab strip.
pub const TOOL_TABS: [(SpaceKind, &str, u32); 6] = [
    (SpaceKind::Editor, "1: Code", 0x61AF_EFFF),
    (SpaceKind::Vcs, "2: Drongo", 0x3DCC_C7FF),
    (SpaceKind::Agent, "3: Agent", 0xC678_DDFF),
    (SpaceKind::Terminal, "4: Terminal", 0xE5C0_7BFF),
    (SpaceKind::CommandCentre, "5: Command", 0x56B6_C2FF),
    (SpaceKind::Creative, "6: Studio", 0x98C3_79FF),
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
        SpaceKind::Creative => "6: Studio",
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

const VCS_NAV_PAD_LOGICAL: f32 = 6.0;
const VCS_NAV_ROW_LOGICAL: f32 = 18.0;
const VCS_NAV_SECTION_LOGICAL: f32 = 16.0;
const VCS_NAV_BRANCH_CAP: usize = 6;
const VCS_NAV_LAYER_CAP: usize = 5;

fn vcs_nav_shown(count: usize, cap: usize) -> usize {
    count.min(cap)
}

fn vcs_nav_branch_rows(count: usize) -> usize {
    vcs_nav_shown(count, VCS_NAV_BRANCH_CAP).max(1)
}

fn vcs_nav_layer_origin_logical(local_count: usize, remote_count: usize) -> f32 {
    VCS_NAV_PAD_LOGICAL
        + VCS_NAV_ROW_LOGICAL
        + VCS_NAV_SECTION_LOGICAL
        + (vcs_nav_branch_rows(local_count) as f32) * VCS_NAV_ROW_LOGICAL
        + VCS_NAV_SECTION_LOGICAL
        + (vcs_nav_branch_rows(remote_count) as f32) * VCS_NAV_ROW_LOGICAL
        + VCS_NAV_SECTION_LOGICAL
        + VCS_NAV_ROW_LOGICAL
        + VCS_NAV_SECTION_LOGICAL * 3.0
}

/// Hit-tests `(px, py)` against DAW layer rows inside the `2: Drongo` left navigation sidebar.
#[must_use]
pub fn hit_test_vcs_nav_layer_index(
    px: i32,
    py: i32,
    nav_rect_px: [i32; 4],
    counts: (usize, usize, usize),
    scale: f32,
) -> Option<usize> {
    let (local_count, remote_count, layer_count) = counts;
    let [nx, ny, nw, nh] = nav_rect_px;
    if layer_count == 0 || px < nx || px >= nx + nw || py < ny || py >= ny + nh {
        return None;
    }
    let s = scale.max(0.25);
    let rel_y_logical = ((py - ny) as f32) / s;
    let origin = vcs_nav_layer_origin_logical(local_count, remote_count);
    if rel_y_logical < origin {
        return None;
    }
    let idx = ((rel_y_logical - origin) / VCS_NAV_ROW_LOGICAL).floor() as usize;
    (idx < layer_count.min(VCS_NAV_LAYER_CAP)).then_some(idx)
}

pub(super) struct OverlayBuildCtx<'a> {
    pub(super) shell: &'a WorkstationShell,
    pub(super) command_controller: &'a CommandCentreController,
    pub(super) repo_title: &'a str,
    pub(super) status_banner: &'a str,
    pub(super) commit_log_rows: &'a [String],
    pub(super) commit_authors: &'a [String],
    pub(super) commit_dates: &'a [String],
    pub(super) vcs_branch: &'a str,
    pub(super) vcs_local_branches: &'a [String],
    pub(super) vcs_remote_branches: &'a [String],
    pub(super) vcs_unstaged: &'a [String],
    pub(super) vcs_staged: &'a [String],
    pub(super) prompt_draft: &'a mut String,
    pub(super) focused_area: AreaId,
    pub(super) show_quick_ask_hud: bool,
    pub(super) share_active: bool,
    pub(super) share_kill_switch_revoked: bool,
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
    if max_chars == 0 {
        return String::new();
    }
    let mut clean = String::with_capacity(raw.len().min(max_chars + 4));
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => {}
            '\t' => clean.push_str("    "),
            ' '..='~' => clean.push(ch),
            _ => clean.push('?'),
        }
    }
    if clean.len() <= max_chars {
        return clean;
    }
    if max_chars <= 3 {
        clean.truncate(max_chars);
        return clean;
    }
    clean.truncate(max_chars - 3);
    clean.push_str("...");
    clean
}

/// Computes the maximum single-line character budget that comfortably fits inside `logical_w`
/// after subtracting `pad_x`, leaving a clean margin before the right edge.
#[must_use]
pub(super) fn max_chars_for_width(logical_w: f32, font_size_px: f32, pad_x: f32) -> usize {
    let char_adv = (font_size_px * 0.58).max(4.0);
    let usable = (logical_w - pad_x).max(0.0);
    (usable / char_adv).floor() as usize
}

/// Emits a strictly single-line clipped row so text never soft-wraps or overlaps sibling rows.
pub(super) fn single_line_row(
    ui: &mut UiBuilder<'_>,
    row_height_logical: f32,
    text: &str,
    font_size_px: f32,
    color_rgba: u32,
) {
    ui.row(
        BoxSpec::row()
            .fill_x()
            .with_height(Sizing::Fixed(row_height_logical))
            .align_center()
            .clipped(true, true),
        |ui| {
            ui.label_styled(text, font_size_px, color_rgba);
        },
    );
}

pub(super) fn place_at_px_rect(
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
    let bar_logical_w = (rect_px[2] as f32) / ctx.scale;
    let tabs_span_w = TAB_START_LOGICAL_X
        + (TOOL_TABS.len() as f32) * TAB_WIDTH_LOGICAL
        + ((TOOL_TABS.len() - 1) as f32) * TAB_GAP_LOGICAL;
    let share_reserve =
        share_badge_reserve_logical(ctx.share_active, ctx.share_kill_switch_revoked);
    let right_budget = max_chars_for_width(bar_logical_w - tabs_span_w - share_reserve, 11.5, 24.0);
    let full_hint = format!("{}  |  Ctrl+1..6 / Tab  |  Alt+/ Quick-Ask", ctx.repo_title);
    let right_hint = if right_budget >= 8 {
        sanitize_ascii_line(&full_hint, right_budget)
    } else {
        String::new()
    };

    place_at_px_rect(
        ui,
        "top_tool_tab_bar",
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1316_1FFF),
        |ui| {
            let mut row_spec = BoxSpec::row()
                .fill()
                .gap(TAB_GAP_LOGICAL)
                .align_center()
                .clipped(true, true);
            row_spec.pad = [
                TAB_START_LOGICAL_X,
                TAB_TOP_PAD_LOGICAL,
                8.0,
                TAB_TOP_PAD_LOGICAL,
            ];
            ui.row(row_spec, |ui| {
                for (idx, &(kind, label, accent)) in TOOL_TABS.iter().enumerate() {
                    emit_tool_tab_pill(ui, idx, label, kind == active_space, accent);
                }
                ui.spacer();
                if !right_hint.is_empty() {
                    ui.label_styled(&right_hint, 11.5, 0x8AAD_F4FF);
                }
                emit_share_status_badge(ui, ctx.share_active, ctx.share_kill_switch_revoked);
            });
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
            .pad_xy(6.0, 3.0)
            .align_center()
            .clipped(true, true),
        visual: VisualStyle::solid(bg).radius(5.0).border(bw, border),
    };
    let key = format!("tool_tab_{idx}");
    ui.panel(&key, style, |ui| {
        ui.label_styled(label, 12.0, text_col);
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
    let bar_logical_w = (rect_px[2] as f32) / ctx.scale;
    let total_chars = max_chars_for_width(bar_logical_w, 12.0, 36.0);
    let right_raw = format!(
        "{mode_tag} | Active: {} | WAL:{} | {:.2}x",
        tool_tab_title(active_space),
        ctx.shell.agent.wal_len(),
        ctx.scale
    );
    let right_meta = sanitize_ascii_line(&right_raw, total_chars / 2);
    let left_budget = total_chars.saturating_sub(right_meta.len() + 4);
    let banner = sanitize_ascii_line(ctx.status_banner, left_budget);

    place_at_px_rect(
        ui,
        "bottom_status_bar",
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1114_1CFF),
        |ui| {
            let mut row_spec = BoxSpec::row()
                .fill()
                .gap(12.0)
                .align_center()
                .clipped(true, true);
            row_spec.pad = [12.0, 3.0, 16.0, 3.0];
            ui.row(row_spec, |ui| {
                ui.label_styled(&banner, 12.0, 0xA6DA_95FF);
                ui.spacer();
                ui.label_styled(&right_meta, 12.0, 0xA5AD_CBFF);
            });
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
    let tool_rect = area.region(RegionSlot::ToolHeader).rect_px;
    let nav_rect = area.region(RegionSlot::Navigation).rect_px;
    let main_rect = area.region(RegionSlot::Main).rect_px;
    let insp_rect = area.region(RegionSlot::Inspector).rect_px;
    let foot_rect = area.region(RegionSlot::Footer).rect_px;

    render_area_header(ui, ctx, (area_id, kind, is_focused, hdr_rect));
    if kind == SpaceKind::Vcs && tool_rect[3] >= 12 {
        render_vcs_toolbar(ui, ctx, tool_rect);
    }
    if nav_rect[2] >= 48 {
        render_area_nav(ui, ctx, (area_id, kind, nav_rect));
    }
    render_area_main(ui, ctx, (area_id, kind, is_focused, main_rect));
    if kind == SpaceKind::Vcs && insp_rect[2] >= 48 {
        render_vcs_commit_panel(ui, ctx, insp_rect);
    }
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
        SpaceKind::Vcs => ("COMMIT GRAPH", 0x3DCC_C7FF),
        SpaceKind::Agent => ("AGENT CHAT", 0xC678_DDFF),
        SpaceKind::Terminal => ("TERMINAL", 0xE5C0_7BFF),
        SpaceKind::CommandCentre => ("COMMAND CENTRE", 0x56B6_C2FF),
        SpaceKind::Creative => ("ARTCRAFT STUDIO", 0x98C3_79FF),
    };
    let hdr_logical_w = (rect_px[2] as f32) / ctx.scale;
    let reserved_chars = badge.len() + focus_tag.len() + 6;
    let detail_budget =
        max_chars_for_width(hdr_logical_w, 13.0, 32.0).saturating_sub(reserved_chars);
    let detail = area_header_detail(ctx, aid, kind);
    let title = sanitize_ascii_line(&detail, detail_budget);
    let key = format!("area_hdr_{}", aid.0);

    place_at_px_rect(
        ui,
        &key,
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1B1F_2BFF),
        |ui| {
            let mut row_spec = BoxSpec::row()
                .fill()
                .gap(10.0)
                .align_center()
                .clipped(true, true);
            row_spec.pad = [12.0, 3.0, 16.0, 3.0];
            ui.row(row_spec, |ui| {
                ui.label_styled(badge, 13.0, accent);
                if !title.is_empty() {
                    ui.label_styled("|", 13.0, 0x494D_64FF);
                    ui.label_styled(&title, 13.0, 0xEDEE_F5FF);
                }
                ui.spacer();
                if !focus_tag.is_empty() {
                    ui.label_styled(focus_tag, 12.0, 0xEED4_9FFF);
                }
            });
        },
    );
}

fn area_header_detail(ctx: &OverlayBuildCtx<'_>, aid: AreaId, kind: SpaceKind) -> String {
    match kind {
        SpaceKind::Editor => ctx
            .shell
            .editor(aid)
            .and_then(|e| e.active_path())
            .unwrap_or(STARTER_EDITOR_PATH)
            .to_owned(),
        SpaceKind::Vcs => format!("{}  /  {}", ctx.repo_title, ctx.vcs_branch),
        SpaceKind::Agent => match ctx.shell.agent.mode {
            AgentMode::DivergePlanL0 => {
                "Architect Diverge (L0) -- Speculative Swimlanes".to_owned()
            }
            AgentMode::ConvergeExecute => "Architect Converge -- Verified Execution".to_owned(),
        },
        SpaceKind::Terminal => "Integrated VT500 Shell & Subprocess Stream".to_owned(),
        SpaceKind::CommandCentre => "Workspace Command Centre".to_owned(),
        SpaceKind::Creative => {
            let frame = ctx.shell.creative.playhead_frame().unwrap_or(0);
            let save = if ctx.shell.creative.is_clean() {
                "CLEAN"
            } else {
                "DIRTY"
            };
            format!(
                "{}  |  Frame {frame}  |  [{save}]",
                ctx.shell.creative.active_tool.label()
            )
        }
    }
}

fn render_vcs_toolbar(ui: &mut UiBuilder<'_>, ctx: &OverlayBuildCtx<'_>, rect_px: [i32; 4]) {
    place_at_px_rect(
        ui,
        "vcs_toolbar",
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x2326_2EFF),
        |ui| {
            let mut row_spec = BoxSpec::row()
                .fill()
                .gap(14.0)
                .align_center()
                .clipped(true, true);
            row_spec.pad = [12.0, 4.0, 16.0, 4.0];
            ui.row(row_spec, |ui| {
                ui.label_styled("Undo", 12.0, 0x8B93_A7FF);
                ui.label_styled("Redo", 12.0, 0x8B93_A7FF);
                ui.label_styled("|", 12.0, 0x3A40_4CFF);
                ui.label_styled("Pull", 12.0, 0xD6D9_E0FF);
                ui.label_styled("Push", 12.0, 0xD6D9_E0FF);
                ui.label_styled("|", 12.0, 0x3A40_4CFF);
                ui.label_styled("Branch", 12.0, 0xD6D9_E0FF);
                ui.label_styled("Stash", 12.0, 0xD6D9_E0FF);
                ui.label_styled("Pop", 12.0, 0xD6D9_E0FF);
                ui.spacer();
                ui.label_styled(ctx.vcs_branch, 12.0, 0x3DCC_C7FF);
            });
        },
    );
}

fn render_area_nav(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    info: (AreaId, SpaceKind, [i32; 4]),
) {
    let (aid, kind, rect_px) = info;
    let nav_chars = max_chars_for_width((rect_px[2] as f32) / ctx.scale, 12.0, 16.0).max(10);
    let key = format!("area_nav_{}", aid.0);
    place_at_px_rect(
        ui,
        &key,
        rect_px,
        ctx.scale,
        VisualStyle::solid(if kind == SpaceKind::Vcs {
            0x1B1E_26FF
        } else {
            0x161A_24FF
        }),
        |ui| {
            ui.col(
                BoxSpec::col()
                    .fill()
                    .pad_all(6.0)
                    .gap(if kind == SpaceKind::Vcs { 0.0 } else { 2.0 })
                    .clipped(true, true),
                |ui| match kind {
                    SpaceKind::Vcs => emit_vcs_nav_labels(ui, ctx, nav_chars),
                    SpaceKind::Editor => emit_editor_nav_labels(ui, ctx.shell, aid, nav_chars),
                    SpaceKind::Agent => emit_agent_nav_labels(ui, ctx.shell, nav_chars),
                    SpaceKind::Terminal => emit_terminal_nav_labels(ui, ctx.shell, aid),
                    SpaceKind::CommandCentre => emit_command_nav_labels(ui, ctx.shell, nav_chars),
                    SpaceKind::Creative => emit_creative_nav_labels(ui, ctx.shell, nav_chars),
                },
            );
        },
    );
}

fn emit_vcs_nav_labels(ui: &mut UiBuilder<'_>, ctx: &OverlayBuildCtx<'_>, max_chars: usize) {
    single_line_row(
        ui,
        VCS_NAV_ROW_LOGICAL,
        "Filter branches",
        11.5,
        0x6E73_8DFF,
    );
    emit_vcs_nav_section(ui, "LOCAL");
    emit_vcs_branch_rows(
        ui,
        ctx.vcs_local_branches,
        ctx.vcs_branch,
        max_chars,
        0x3DCC_C7FF,
    );
    emit_vcs_nav_section(ui, "REMOTE");
    emit_vcs_branch_rows(ui, ctx.vcs_remote_branches, "", max_chars, 0x7C6B_F2FF);
    emit_vcs_nav_section(ui, "PULL REQUESTS");
    single_line_row(ui, VCS_NAV_ROW_LOGICAL, "  (none)", 12.0, 0x6E73_8DFF);
    emit_vcs_nav_section(ui, "ISSUES");
    emit_vcs_nav_section(ui, "TEAMS");
    emit_vcs_nav_section(ui, "LAYERS");
    emit_vcs_layer_rows(ui, ctx.shell, max_chars);
}

fn emit_vcs_nav_section(ui: &mut UiBuilder<'_>, title: &str) {
    single_line_row(ui, VCS_NAV_SECTION_LOGICAL, title, 11.0, 0x8B93_A7FF);
}

fn emit_vcs_branch_rows(
    ui: &mut UiBuilder<'_>,
    branches: &[String],
    current: &str,
    max_chars: usize,
    accent: u32,
) {
    if branches.is_empty() {
        single_line_row(ui, VCS_NAV_ROW_LOGICAL, "  (none)", 12.0, 0x6E73_8DFF);
        return;
    }
    for name in branches.iter().take(VCS_NAV_BRANCH_CAP) {
        let active = !current.is_empty() && name == current;
        let prefix = if active { "* " } else { "  " };
        let row = sanitize_ascii_line(&format!("{prefix}{name}"), max_chars);
        let col = if active { accent } else { 0xD6D9_E0FF };
        single_line_row(ui, VCS_NAV_ROW_LOGICAL, &row, 12.0, col);
    }
}

fn emit_vcs_layer_rows(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, max_chars: usize) {
    let st = shell.vcs.state();
    if st.layers.is_empty() {
        single_line_row(ui, VCS_NAV_ROW_LOGICAL, "  work", 12.0, 0xD6D9_E0FF);
        return;
    }
    for layer in st.layers.iter().take(VCS_NAV_LAYER_CAP) {
        let (badge, col) = if layer.muted {
            ("M", 0x6E73_8DFF)
        } else if layer.solo {
            ("S", 0xE5C0_7BFF)
        } else {
            ("L", 0x5DCA_A5FF)
        };
        let raw = format!("  [{badge}] {}", layer.name);
        let row = sanitize_ascii_line(&raw, max_chars);
        single_line_row(ui, VCS_NAV_ROW_LOGICAL, &row, 12.0, col);
    }
}

fn emit_editor_nav_labels(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    aid: AreaId,
    max_chars: usize,
) {
    single_line_row(ui, 18.0, "OPEN FILES", 12.0, 0x61AF_EFFF);
    if let Some(ed) = shell.editor(aid) {
        let active_id = ed.active_buffer_id();
        for (bid, path) in ed.open_buffer_paths(EDITOR_NAV_MAX_FILES) {
            let short_name = compact_sidebar_file_label(&path);
            let is_cur = Some(bid) == active_id;
            let prefix = if is_cur { "> " } else { "  " };
            let col = if is_cur { 0xFFFF_FFFF } else { 0xA5AD_CBFF };
            let label = sanitize_ascii_line(&format!("{prefix}{short_name}"), max_chars);
            single_line_row(ui, 18.0, &label, 12.0, col);
        }

        single_line_row(ui, 18.0, "CST SYMBOLS", 12.0, 0x8AAD_F4FF);
        let names = ed.active_symbol_names(8);
        if names.is_empty() {
            single_line_row(ui, 17.0, "  (no symbols)", 11.5, 0x6E73_8DFF);
        } else {
            for sym in names {
                let label = sanitize_ascii_line(&format!("  fn {sym}"), max_chars);
                single_line_row(ui, 17.0, &label, 12.0, 0xCAD3_F5FF);
            }
        }
        ui.spacer();
        let meta = sanitize_ascii_line(
            &format!(
                "Diag:{} Trivia:{}",
                ed.active_diagnostic_count(),
                ed.trivia_sidecar.len()
            ),
            max_chars,
        );
        single_line_row(ui, 17.0, &meta, 11.5, 0x939A_B7FF);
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

fn emit_agent_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, max_chars: usize) {
    single_line_row(ui, 18.0, "SWIMLANES", 12.0, 0xC678_DDFF);
    let mut lane_rows = 0usize;
    for part in shell.agent.transcript_parts().values() {
        if lane_rows >= 8 {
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
                let line = sanitize_ascii_line(
                    &format!("W{:02x} L{autonomy_tier} [{ts}]", spec_id.0[0]),
                    max_chars,
                );
                single_line_row(ui, 18.0, &line, 12.0, 0xEDEE_F5FF);
                lane_rows += 1;
            }
            SpacePart::Assumption(pill) => {
                let line = sanitize_ascii_line(
                    &format!("? {}: {}", pill.question_short, pill.chosen_default),
                    max_chars,
                );
                single_line_row(ui, 18.0, &line, 12.0, 0xE5C0_7BFF);
                lane_rows += 1;
            }
            _ => {}
        }
    }
    ui.spacer();
    single_line_row(ui, 17.0, "Alt+/ Quick-Ask", 11.5, 0x8AAD_F4FF);
}

fn emit_terminal_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, aid: AreaId) {
    single_line_row(ui, 18.0, "SESSION", 12.0, 0xE5C0_7BFF);
    if let Some(term) = shell.terminal(aid) {
        let snap = term.snapshot_visible_viewport();
        single_line_row(
            ui,
            18.0,
            &format!("Grid: {}x{}", snap.cols, snap.rows),
            12.0,
            0xCAD3_F5FF,
        );
        single_line_row(
            ui,
            18.0,
            &format!("Ring: {} rows", term.total_ring_rows()),
            12.0,
            0xA5AD_CBFF,
        );
        single_line_row(
            ui,
            18.0,
            &format!("Cursor: ({}, {})", snap.cursor_row, snap.cursor_col),
            11.5,
            0x939A_B7FF,
        );
    }
    ui.spacer();
    single_line_row(ui, 17.0, "Type + Enter", 11.5, 0xA6DA_95FF);
}

fn emit_command_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, max_chars: usize) {
    single_line_row(ui, 18.0, "WORKSPACES", 12.0, 0x56B6_C2FF);
    let snap = shell.history.current();
    if snap.command_centre.mounted_projects.is_empty() {
        single_line_row(ui, 18.0, "> interlinked", 12.0, 0xFFFF_FFFF);
    } else {
        for (idx, proj) in snap.command_centre.mounted_projects.iter().enumerate() {
            let active = idx == snap.command_centre.active_project_index;
            let prefix = if active { "> " } else { "  " };
            let col = if active { 0xFFFF_FFFF } else { 0xCAD3_F5FF };
            let row = sanitize_ascii_line(&format!("{prefix}{proj}"), max_chars);
            single_line_row(ui, 18.0, &row, 12.0, col);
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
    let scale = ctx.scale;

    match kind {
        SpaceKind::Vcs => {
            place_at_px_rect(ui, &key, rect_px, scale, VisualStyle::default(), |ui| {
                emit_vcs_main_rows(ui, ctx, rect_px, scale);
            });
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
                scale,
                VisualStyle::solid(0x1E22_2EFF),
                |ui| {
                    emit_editor_main_rows(ui, shell, aid, rect_px, scale);
                },
            );
        }
        SpaceKind::Agent => {
            render_agent_main_overlay(ui, ctx, &key, rect_px, is_focused);
        }
        SpaceKind::Terminal => {
            let shell = ctx.shell;
            place_at_px_rect(
                ui,
                &key,
                rect_px,
                scale,
                VisualStyle::solid(0x1014_1CFF),
                |ui| {
                    emit_terminal_main_rows(ui, shell, aid, rect_px, scale);
                },
            );
        }
        SpaceKind::CommandCentre => {
            let shell = ctx.shell;
            let command_controller = ctx.command_controller;
            let repo_title = ctx.repo_title;
            place_at_px_rect(
                ui,
                &key,
                rect_px,
                scale,
                VisualStyle::solid(0x1A21_2BFF),
                |ui| {
                    emit_command_centre_main(
                        ui,
                        shell,
                        command_controller,
                        repo_title,
                        rect_px,
                        scale,
                    );
                },
            );
        }
        SpaceKind::Creative => {
            emit_creative_hud_overlay(ui, ctx.shell, &key, rect_px, scale);
        }
    }
}

fn emit_vcs_main_rows(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    text_rect_px: [i32; 4],
    scale: f32,
) {
    let st = ctx.shell.vcs.state();
    let top = st.top_row as usize;
    let row_h = VCS_DAG_ROW_HEIGHT_PX / scale;
    let header_h = (VCS_GRAPH_HEADER_PX as f32) / scale;
    let reserved = ((VCS_GRAPH_HEADER_PX + VCS_WIP_ROW_PX) as f32).max(1.0);
    let max_rows = (((text_rect_px[3] as f32) - reserved) / VCS_DAG_ROW_HEIGHT_PX)
        .floor()
        .max(1.0) as usize;
    let cols = vcs_column_widths(text_rect_px[2], scale);
    let msg_chars = max_chars_for_width(cols.message, 13.0, 12.0).max(12);

    ui.col(BoxSpec::col().fill().gap(0.0).clipped(true, true), |ui| {
        emit_vcs_column_header(ui, cols, header_h);
        emit_vcs_wip_row(ui, ctx, cols, row_h);
        if st.visible_lanes.is_empty() {
            emit_vcs_commit_row(
                ui,
                cols,
                row_h,
                VcsCommitDraw {
                    branch: "main",
                    subject: "workspace clean",
                    sha: "",
                    is_head: true,
                },
            );
            emit_vcs_commit_row(
                ui,
                cols,
                row_h,
                VcsCommitDraw {
                    branch: "",
                    subject: "initial repository snapshot",
                    sha: "",
                    is_head: false,
                },
            );
        } else {
            for slice in st.visible_lanes.iter().skip(top).take(max_rows) {
                let idx = slice.row as usize;
                let raw = ctx
                    .commit_log_rows
                    .get(idx)
                    .map(String::as_str)
                    .unwrap_or("");
                let parsed = parse_commit_log_row(raw, slice.row == 0);
                let subject = sanitize_ascii_line(parsed.subject, msg_chars);
                let branch = if parsed.is_head { ctx.vcs_branch } else { "" };
                emit_vcs_commit_row(
                    ui,
                    cols,
                    row_h,
                    VcsCommitDraw {
                        branch,
                        subject: &subject,
                        sha: parsed.sha,
                        is_head: parsed.is_head,
                    },
                );
            }
        }
    });
}

#[derive(Clone, Copy)]
struct VcsColumnWidths {
    branch: f32,
    graph: f32,
    message: f32,
    sha: f32,
}

fn vcs_column_widths(main_w_px: i32, scale: f32) -> VcsColumnWidths {
    let logical_w = (main_w_px as f32) / scale.max(0.25);
    let branch = (VCS_BRANCH_COL_PX as f32).min((logical_w / 3.0).max(48.0));
    let graph = (VCS_GRAPH_COL_PX as f32).min((logical_w - branch).max(24.0));
    let sha = 72.0_f32.min((logical_w - branch - graph).max(36.0) * 0.22);
    let message = (logical_w - branch - graph - sha).max(48.0);
    VcsColumnWidths {
        branch,
        graph,
        message,
        sha,
    }
}

fn emit_vcs_column_header(ui: &mut UiBuilder<'_>, cols: VcsColumnWidths, row_h: f32) {
    ui.row(
        BoxSpec::row()
            .fill_x()
            .with_height(Sizing::Fixed(row_h))
            .align_center()
            .clipped(true, true),
        |ui| {
            emit_vcs_fixed_label(
                ui,
                cols.branch,
                "  BRANCH / TAG",
                11.0,
                0x8B93_A7FF,
                0x1B1E_26FF,
            );
            emit_vcs_fixed_label(ui, cols.graph, "GRAPH", 11.0, 0x8B93_A7FF, 0x1B1E_26FF);
            emit_vcs_grow_label(ui, "COMMIT MESSAGE", 11.0, 0x8B93_A7FF, 0x1B1E_26FF);
            emit_vcs_fixed_label(ui, cols.sha, "SHA", 11.0, 0x8B93_A7FF, 0x1B1E_26FF);
        },
    );
}

fn emit_vcs_wip_row(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    cols: VcsColumnWidths,
    row_h: f32,
) {
    let dirty = ctx.vcs_unstaged.len() + ctx.vcs_staged.len();
    let msg = if dirty == 0 {
        "WIP  clean working tree".to_owned()
    } else {
        format!("WIP  {dirty} uncommitted change(s)")
    };
    ui.row(
        BoxSpec::row()
            .fill_x()
            .with_height(Sizing::Fixed(row_h))
            .align_center()
            .clipped(true, true),
        |ui| {
            emit_vcs_fixed_label(ui, cols.branch, "  WIP", 12.0, 0xE5C0_7BFF, 0x252A_34FF);
            emit_vcs_graph_spacer(ui, cols.graph);
            emit_vcs_grow_label(ui, &msg, 12.5, 0xE5C0_7BFF, 0x252A_34FF);
            emit_vcs_fixed_label(ui, cols.sha, "", 12.0, 0x8B93_A7FF, 0x252A_34FF);
        },
    );
}

struct VcsCommitDraw<'a> {
    branch: &'a str,
    subject: &'a str,
    sha: &'a str,
    is_head: bool,
}

fn emit_vcs_commit_row(
    ui: &mut UiBuilder<'_>,
    cols: VcsColumnWidths,
    row_h: f32,
    draw: VcsCommitDraw<'_>,
) {
    let bg = if draw.is_head {
        0x2A33_40FF
    } else {
        0x2124_2CFF
    };
    ui.row(
        BoxSpec::row()
            .fill_x()
            .with_height(Sizing::Fixed(row_h))
            .align_center()
            .clipped(true, true),
        |ui| {
            emit_vcs_branch_pill(ui, cols.branch, draw.branch, draw.is_head, bg);
            emit_vcs_graph_spacer(ui, cols.graph);
            let msg_col = if draw.is_head {
                0xF4F7_FBFF
            } else {
                0xD6D9_E0FF
            };
            emit_vcs_grow_label(ui, draw.subject, 12.5, msg_col, bg);
            emit_vcs_fixed_label(ui, cols.sha, draw.sha, 12.0, 0x8B93_A7FF, bg);
        },
    );
}

fn emit_vcs_branch_pill(ui: &mut UiBuilder<'_>, width: f32, branch: &str, is_head: bool, bg: u32) {
    ui.row(
        (
            BoxSpec::row()
                .with_width(Sizing::Fixed(width))
                .fill_y()
                .align_center()
                .clipped(true, true),
            VisualStyle::solid(bg),
        ),
        |ui| {
            if branch.is_empty() {
                return;
            }
            let fill = if is_head { 0x3DCC_C7FF } else { 0x7C6B_F2FF };
            ui.panel(
                "vcs_branch_pill",
                (
                    BoxSpec::row()
                        .with_height(Sizing::Fixed(16.0))
                        .pad_xy(6.0, 1.0)
                        .align_center(),
                    VisualStyle::solid(fill).radius(8.0),
                ),
                |ui| {
                    ui.label_styled(branch, 11.0, 0x1115_1CFF);
                },
            );
        },
    );
}

fn emit_vcs_graph_spacer(ui: &mut UiBuilder<'_>, width: f32) {
    ui.row(
        BoxSpec::row()
            .with_width(Sizing::Fixed(width))
            .fill_y()
            .clipped(true, true),
        |_| {},
    );
}

fn emit_vcs_fixed_label(
    ui: &mut UiBuilder<'_>,
    width: f32,
    text: &str,
    font_size_px: f32,
    color_rgba: u32,
    bg: u32,
) {
    ui.row(
        (
            BoxSpec::row()
                .with_width(Sizing::Fixed(width))
                .fill_y()
                .align_center()
                .clipped(true, true),
            VisualStyle::solid(bg),
        ),
        |ui| {
            ui.label_styled(text, font_size_px, color_rgba);
        },
    );
}

fn emit_vcs_grow_label(
    ui: &mut UiBuilder<'_>,
    text: &str,
    font_size_px: f32,
    color_rgba: u32,
    bg: u32,
) {
    ui.row(
        (
            BoxSpec::row()
                .fill_x()
                .fill_y()
                .align_center()
                .clipped(true, true),
            VisualStyle::solid(bg),
        ),
        |ui| {
            ui.label_styled(text, font_size_px, color_rgba);
        },
    );
}

struct ParsedCommitRow<'a> {
    sha: &'a str,
    subject: &'a str,
    is_head: bool,
}

fn parse_commit_log_row(raw: &str, fallback_head: bool) -> ParsedCommitRow<'_> {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed.as_bytes()[..7].iter().all(u8::is_ascii_hexdigit) {
        let sha = &trimmed[..7];
        let rest = trimmed[7..].trim();
        if let Some(subject) = rest.strip_prefix("[HEAD]") {
            return ParsedCommitRow {
                sha,
                subject: subject.trim(),
                is_head: true,
            };
        }
        return ParsedCommitRow {
            sha,
            subject: rest,
            is_head: fallback_head,
        };
    }
    ParsedCommitRow {
        sha: "",
        subject: if trimmed.is_empty() {
            "commit"
        } else {
            trimmed
        },
        is_head: fallback_head,
    }
}

fn render_vcs_commit_panel(ui: &mut UiBuilder<'_>, ctx: &OverlayBuildCtx<'_>, rect_px: [i32; 4]) {
    let max_chars = max_chars_for_width((rect_px[2] as f32) / ctx.scale, 12.0, 16.0).max(12);
    let top = ctx.shell.vcs.state().top_row as usize;
    let raw = ctx
        .commit_log_rows
        .get(top)
        .map(String::as_str)
        .unwrap_or("");
    let parsed = parse_commit_log_row(raw, top == 0);
    let author = ctx
        .commit_authors
        .get(top)
        .map(String::as_str)
        .unwrap_or("local");
    let date = ctx.commit_dates.get(top).map(String::as_str).unwrap_or("");
    place_at_px_rect(
        ui,
        "vcs_commit_panel",
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1B1E_26FF),
        |ui| {
            ui.col(
                BoxSpec::col()
                    .fill()
                    .pad_all(8.0)
                    .gap(3.0)
                    .clipped(true, true),
                |ui| {
                    emit_vcs_commit_panel_body(ui, ctx, parsed, author, date, max_chars);
                },
            );
        },
    );
}

fn emit_vcs_commit_panel_body(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    parsed: ParsedCommitRow<'_>,
    author: &str,
    date: &str,
    max_chars: usize,
) {
    single_line_row(ui, 16.0, "COMMIT", 11.0, 0x8B93_A7FF);
    let sha_line = sanitize_ascii_line(parsed.sha, max_chars);
    single_line_row(ui, 18.0, &sha_line, 12.5, 0x3DCC_C7FF);
    let subject = sanitize_ascii_line(parsed.subject, max_chars);
    single_line_row(ui, 18.0, &subject, 12.5, 0xF4F7_FBFF);
    let meta = sanitize_ascii_line(&format!("{author}  {date}"), max_chars);
    single_line_row(ui, 16.0, &meta, 11.5, 0x8B93_A7FF);
    ui.spacer();
    let unstaged_h = format!("UNSTAGED FILES ({})", ctx.vcs_unstaged.len());
    single_line_row(ui, 16.0, &unstaged_h, 11.0, 0x8B93_A7FF);
    emit_vcs_file_rows(ui, ctx.vcs_unstaged, max_chars, 0xE5C0_7BFF);
    let staged_h = format!("STAGED FILES ({})", ctx.vcs_staged.len());
    single_line_row(ui, 16.0, &staged_h, 11.0, 0x8B93_A7FF);
    emit_vcs_file_rows(ui, ctx.vcs_staged, max_chars, 0x5DCA_A5FF);
    ui.spacer();
    single_line_row(ui, 16.0, "COMMIT MESSAGE", 11.0, 0x8B93_A7FF);
    single_line_row(ui, 18.0, &subject, 12.0, 0xD6D9_E0FF);
}

fn emit_vcs_file_rows(ui: &mut UiBuilder<'_>, files: &[String], max_chars: usize, color: u32) {
    if files.is_empty() {
        single_line_row(ui, 16.0, "  (none)", 11.5, 0x6E73_8DFF);
        return;
    }
    for path in files.iter().take(6) {
        let row = sanitize_ascii_line(&format!("  {path}"), max_chars);
        single_line_row(ui, 16.0, &row, 11.5, color);
    }
}

fn emit_editor_main_rows(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    aid: AreaId,
    rect_px: [i32; 4],
    scale: f32,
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

    let logical_w = (rect_px[2] as f32) / scale;
    let logical_h = (rect_px[3] as f32) / scale;
    let max_lines = ((logical_h - 12.0) / CODE_LINE_HEIGHT_LOGICAL)
        .floor()
        .max(1.0) as usize;
    let code_budget = max_chars_for_width(logical_w, 14.0, 28.0)
        .saturating_sub(8)
        .max(16);

    let mut col_spec = BoxSpec::col().fill().gap(0.0).clipped(true, true);
    col_spec.pad = [8.0, 6.0, 16.0, 6.0];

    ui.col(col_spec, |ui| {
        for (vis_idx, line) in raw_text
            .split('\n')
            .skip(top_row)
            .take(max_lines)
            .enumerate()
        {
            let doc_row = top_row + vis_idx;
            let clean = sanitize_ascii_line(line, code_budget);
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
            single_line_row(ui, CODE_LINE_HEIGHT_LOGICAL, &numbered, 14.0, color);
        }
    });
}

fn render_agent_main_overlay(
    ui: &mut UiBuilder<'_>,
    ctx: &mut OverlayBuildCtx<'_>,
    key: &str,
    rect_px: [i32; 4],
    is_focused: bool,
) {
    let scale = ctx.scale;
    let logical_w = (rect_px[2] as f32) / scale;
    let logical_h = (rect_px[3] as f32) / scale;
    let max_chars = max_chars_for_width(logical_w, 13.5, 32.0).max(24);
    let transcript_budget = (((logical_h - 68.0) / 21.0).floor().max(1.0) as usize).min(48);
    let lines = collect_agent_transcript_lines(ctx.shell, transcript_budget, max_chars);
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
            let mut col_spec = BoxSpec::col().fill().gap(2.0).clipped(true, true);
            col_spec.pad = [10.0, 8.0, 16.0, 10.0];
            ui.col(col_spec, |ui| {
                let heading = sanitize_ascii_line(
                    "AGENT CONVERSATION & ZERO-HISTORY WORKER WAL (type message below + press Enter)",
                    max_chars,
                );
                single_line_row(ui, 19.0, &heading, 12.5, 0x939A_B7FF);
                for (text, color) in &lines {
                    single_line_row(ui, 20.0, text, 13.5, *color);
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

fn collect_agent_transcript_lines(
    shell: &WorkstationShell,
    limit: usize,
    max_chars: usize,
) -> Vec<(String, u32)> {
    let parts = shell.agent.transcript_parts();
    let skip_n = parts.len().saturating_sub(limit);
    let mut out = Vec::with_capacity(limit);

    for ((turn, part_seq), part) in parts.iter().skip(skip_n) {
        out.push(format_transcript_part(turn.0, part_seq.0, part, max_chars));
    }
    out
}

fn format_transcript_part(
    turn: u64,
    part_seq: u32,
    part: &SpacePart,
    max_chars: usize,
) -> (String, u32) {
    let (raw, col) = match part {
        SpacePart::Prose { text, is_user, .. } => {
            let role = if *is_user { "USER" } else { "AGENT" };
            let c = if *is_user { 0x8AAD_F4FF } else { 0xA6DA_95FF };
            (format!("[T{turn}.{part_seq}] {role}: {text}"), c)
        }
        SpacePart::Assumption(pill) => (
            format!(
                "[T{turn}.{part_seq}] ASSUMPTION {} = {} (speculative default)",
                pill.question_short, pill.chosen_default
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
            format!("[T{turn}.{part_seq}] TOOL {tool_name}"),
            0x61AF_EFFF,
        ),
        SpacePart::AdvisorCheckpoint(cp) => (
            format!("[T{turn}.{part_seq}] ADVISOR {}", cp.brief),
            0xF5A9_7FFF,
        ),
        _ => (format!("[T{turn}.{part_seq}] EVENT"), 0xA5AD_CBFF),
    };
    (sanitize_ascii_line(&raw, max_chars), col)
}

fn emit_terminal_main_rows(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    aid: AreaId,
    rect_px: [i32; 4],
    scale: f32,
) {
    let logical_w = (rect_px[2] as f32) / scale;
    let logical_h = (rect_px[3] as f32) / scale;
    let max_lines = ((logical_h - 14.0) / CODE_LINE_HEIGHT_LOGICAL)
        .floor()
        .max(1.0) as usize;
    let max_chars = max_chars_for_width(logical_w, 14.0, 24.0).max(20);

    let mut col_spec = BoxSpec::col().fill().gap(0.0).clipped(true, true);
    col_spec.pad = [8.0, 6.0, 16.0, 6.0];

    ui.col(col_spec, |ui| {
        let Some(term) = shell.terminal(aid) else {
            single_line_row(
                ui,
                CODE_LINE_HEIGHT_LOGICAL,
                "$ mia-terminal ready",
                14.0,
                0xA6DA_95FF,
            );
            return;
        };
        let snap = term.snapshot_visible_viewport();
        let mut emitted = 0usize;
        for r in 0..snap.rows.min(max_lines) {
            let line = snap.row_text(r);
            if !line.is_empty() {
                single_line_row(
                    ui,
                    CODE_LINE_HEIGHT_LOGICAL,
                    &sanitize_ascii_line(&line, max_chars),
                    14.0,
                    0xD8DE_E9FF,
                );
                emitted += 1;
            }
        }
        if emitted == 0 {
            let msg = sanitize_ascii_line(
                "$ mia-terminal (VT500 live shell -- type a command and press Enter)",
                max_chars,
            );
            single_line_row(ui, CODE_LINE_HEIGHT_LOGICAL, &msg, 14.0, 0xA6DA_95FF);
        }
    });
}

fn emit_command_centre_main(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    command_controller: &CommandCentreController,
    repo_title: &str,
    rect_px: [i32; 4],
    scale: f32,
) {
    let snap = shell.history.current();
    let commits = shell.vcs.state().visible_lanes.len().max(1);
    let layers = shell.vcs.state().layers.len();
    let wal_len = shell.agent.wal_len();
    let ws = command_controller.workspace();
    let idea_count = ws.ideas.ideas().len();
    let work_count = ws.items.len();
    let focus_count = ws.focus.len();
    let logical_w = (rect_px[2] as f32) / scale;
    let max_chars = max_chars_for_width(logical_w, 13.5, 36.0).max(24);

    ui.col(BoxSpec::col().fill().pad_all(14.0).gap(6.0).clipped(true, true), |ui| {
        single_line_row(
            ui,
            22.0,
            &sanitize_ascii_line(&format!("PROJECT COMMAND CENTRE :: {repo_title}"), max_chars),
            16.0,
            0x56B6_C2FF,
        );
        single_line_row(
            ui,
            19.0,
            &sanitize_ascii_line(
                "Shortcuts: Ctrl+N Capture Idea  |  Ctrl+P Promote Latest  |  Ctrl+F Toggle Focus",
                max_chars,
            ),
            13.0,
            0xA5AD_CBFF,
        );
        single_line_row(
            ui,
            20.0,
            &sanitize_ascii_line(
                &format!(
                    "PM Board  --  Ideas: {idea_count}  |  Work Items: {work_count}  |  Focus WIP: {focus_count}/{}",
                    interlinked_pm::MAX_FOCUS_WIP
                ),
                max_chars,
            ),
            13.5,
            0xE5C0_7BFF,
        );
        single_line_row(
            ui,
            20.0,
            &sanitize_ascii_line(
                &format!(
                    "Active Telemetry  --  Commits: {commits}  |  Drongo DAW Tracks: {layers}  |  Agent WAL Events: {wal_len}"
                ),
                max_chars,
            ),
            13.5,
            0xA6DA_95FF,
        );
        if snap.command_centre.mounted_projects.is_empty() {
            single_line_row(
                ui,
                20.0,
                &sanitize_ascii_line(&format!("  [0] {repo_title} (active workspace)"), max_chars),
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
                let line = sanitize_ascii_line(&format!("  [{idx}] {proj}{tag}"), max_chars);
                single_line_row(ui, 20.0, &line, 13.5, 0xEDEE_F5FF);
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
    let footer_raw = match kind {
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
            "{}  |  {} commits  |  WIP {}  |  Ctrl+Shift+S Stage  |  Scroll graph",
            ctx.vcs_branch,
            ctx.shell.vcs.state().visible_lanes.len(),
            ctx.vcs_unstaged.len() + ctx.vcs_staged.len()
        ),
        SpaceKind::Agent => format!(
            "WAL Deltas: {}  |  Enter: Submit Prompt  |  Alt+/: Ephemeral Quick-Ask",
            ctx.shell.agent.wal_len()
        ),
        SpaceKind::Terminal => {
            "VT500 Subprocess Pipe  |  FairMutex <0.2ms Snapshot  |  0.0% Idle Waker".to_owned()
        }
        SpaceKind::CommandCentre => {
            "SpaceCommandCentre  |  Ctrl+N Idea  |  Ctrl+P Promote  |  Ctrl+F Focus".to_owned()
        }
        SpaceKind::Creative => {
            let frame = ctx.shell.creative.playhead_frame().unwrap_or(0);
            let save = if ctx.shell.creative.is_clean() {
                "CLEAN"
            } else {
                "DIRTY"
            };
            format!(
                "Tool: {}  |  Frame: {frame}  |  Save: {save}  |  Tab/Arrows/[]/Ctrl+S",
                ctx.shell.creative.active_tool.label()
            )
        }
    };
    let budget = max_chars_for_width((rect_px[2] as f32) / ctx.scale, 12.0, 28.0);
    let footer_text = sanitize_ascii_line(&footer_raw, budget);
    let key = format!("area_ftr_{}", aid.0);
    place_at_px_rect(
        ui,
        &key,
        rect_px,
        ctx.scale,
        VisualStyle::solid(0x1518_22FF),
        |ui| {
            let mut row_spec = BoxSpec::row().fill().align_center().clipped(true, true);
            row_spec.pad = [12.0, 2.0, 16.0, 2.0];
            ui.row(row_spec, |ui| {
                ui.label_styled(&footer_text, 12.0, 0x939A_B7FF);
            });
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
    let max_chars = max_chars_for_width((hud_w as f32) / scale, 12.0, 28.0).max(20);
    let receipt_clamped = sanitize_ascii_line(&receipt_line, max_chars);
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
                single_line_row(
                    ui,
                    18.0,
                    "QUICK-ASK SIDE QUERY HUD [Alt+/ | Esc Close]",
                    12.5,
                    0x8AAD_F4FF,
                );
                single_line_row(ui, 18.0, &receipt_clamped, 12.0, 0xA6DA_95FF);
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
    let vis_col = i32::try_from(col.min(128)).unwrap_or(0);
    let x = (main_rect[0] + 66 + vis_col * 8).min(main_rect[0] + main_rect[2].saturating_sub(4));
    let y = (main_rect[1] + 6 + vis_row * 19).min(main_rect[1] + main_rect[3].saturating_sub(16));
    [x, y, 2, 16]
}
