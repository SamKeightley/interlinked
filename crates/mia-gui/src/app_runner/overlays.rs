//! Declarative [`UiBuilder`] legible 3-Space text & HUD overlay builders for [`super::WorkstationApp`].

use mia_ui::{BoxSpec, Style, TextInputResponse, UiBuilder, VisualStyle};

use super::{STARTER_EDITOR_PATH, STARTER_EDITOR_SOURCE};
use crate::planar_mesh::{AreaId, RegionSlot, ScreenOverrideMode, SpaceKind};
use crate::shell::WorkstationShell;
use crate::space_agent::{AgentMode, QuickAskEphemeralReceipt, SpacePart, WorkerTypestate};

pub(super) struct OverlayBuildCtx<'a> {
    pub(super) shell: &'a WorkstationShell,
    pub(super) repo_title: &'a str,
    pub(super) status_banner: &'a str,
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
            '\t' => out.push_str("  "),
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
    let visible_ids = ctx.shell.mesh.visible_area_ids();
    let mut modes = Vec::with_capacity(visible_ids.len());
    let mut sym_count = 0usize;
    for aid in &visible_ids {
        if let Some(area) = ctx.shell.mesh.area(*aid) {
            modes.push(area.active_space().label());
        }
        if let Some(ed) = ctx.shell.editor(*aid) {
            sym_count += ed.active_symbol_count();
        }
    }
    let lane_count = ctx.shell.vcs.state().visible_lanes.len().max(1);
    let left_summary = format!(
        "MIA :: {} [{}] Syms:{} Commits:{}",
        ctx.repo_title,
        modes.join(" | "),
        sym_count,
        lane_count
    );

    place_at_px_rect(
        ui,
        "top_status_bar",
        rect_px,
        ctx.scale,
        VisualStyle::default(),
        |ui| {
            ui.row(
                BoxSpec::row()
                    .fill()
                    .pad_xy(10.0, 4.0)
                    .gap(8.0)
                    .align_center(),
                |ui| {
                    ui.label_styled(&left_summary, 11.0, 0xEDEE_F5FF);
                    ui.spacer();
                    ui.label_styled(
                        "[F1 VCS | F2 Editor | F3 Agent | F4 Term | Ctrl+Space Max | Alt+/ Quick-Ask]",
                        10.0,
                        0x8AAD_F4FF,
                    );
                },
            );
        },
    );
}

fn render_bottom_status_overlay(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    rect_px: [i32; 4],
) {
    let override_tag = match ctx.shell.mesh.override_mode() {
        ScreenOverrideMode::None => "SPLIT",
        ScreenOverrideMode::Maximized(_) => "MAXIMIZED",
        ScreenOverrideMode::DistractionFree(_) => "ZEN",
    };
    let banner = sanitize_ascii_line(ctx.status_banner, 72);
    let right_meta = format!(
        "{override_tag} | Focus:#{} | WAL:{} | {:.2}x",
        ctx.focused_area.0,
        ctx.shell.agent.wal_len(),
        ctx.scale
    );

    place_at_px_rect(
        ui,
        "bottom_status_bar",
        rect_px,
        ctx.scale,
        VisualStyle::default(),
        |ui| {
            ui.row(
                BoxSpec::row()
                    .fill()
                    .pad_xy(10.0, 3.0)
                    .gap(8.0)
                    .align_center(),
                |ui| {
                    ui.label_styled(&banner, 10.0, 0xA6DA_95FF);
                    ui.spacer();
                    ui.label_styled(&right_meta, 10.0, 0xA5AD_CBFF);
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
    let focus_tag = if is_focused { "*FOCUS*" } else { "" };
    let badge = match kind {
        SpaceKind::Editor => "EDIT",
        SpaceKind::Vcs => "VCS",
        SpaceKind::Agent => "AGNT",
        SpaceKind::Terminal => "TERM",
        SpaceKind::CommandCentre => "CMDC",
    };
    let detail = match kind {
        SpaceKind::Editor => ctx
            .shell
            .editor(aid)
            .and_then(|e| e.active_path())
            .unwrap_or(STARTER_EDITOR_PATH),
        SpaceKind::Vcs => "Lane DAG + DAW Mixer",
        SpaceKind::Agent => match ctx.shell.agent.mode {
            AgentMode::DivergePlanL0 => "Architect Diverge (L0)",
            AgentMode::ConvergeExecute => "Architect Converge",
        },
        SpaceKind::Terminal => "VT500 Subprocess Pipe",
        SpaceKind::CommandCentre => "Command Centre Seam",
    };
    let title = sanitize_ascii_line(detail, 36);
    let key = format!("area_hdr_{}", aid.0);
    let pill_w_logical = (64.0 / ctx.scale).max(36.0);

    place_at_px_rect(ui, &key, rect_px, ctx.scale, VisualStyle::default(), |ui| {
        ui.row(
            BoxSpec::row()
                .fill()
                .pad_xy(8.0, 4.0)
                .gap(8.0)
                .align_center(),
            |ui| {
                ui.row(
                    BoxSpec::row()
                        .fixed(pill_w_logical, 18.0)
                        .pad_xy(6.0, 2.0)
                        .align_center(),
                    |ui| {
                        ui.label_styled(badge, 10.0, 0x1115_1CFF);
                    },
                );
                ui.label_styled(&title, 11.0, 0xEDEE_F5FF);
                ui.spacer();
                if !focus_tag.is_empty() {
                    ui.label_styled(focus_tag, 10.0, 0xEED4_9FFF);
                }
            },
        );
    });
}

fn render_area_nav(
    ui: &mut UiBuilder<'_>,
    ctx: &OverlayBuildCtx<'_>,
    info: (AreaId, SpaceKind, [i32; 4]),
) {
    let (aid, kind, rect_px) = info;
    let key = format!("area_nav_{}", aid.0);
    place_at_px_rect(ui, &key, rect_px, ctx.scale, VisualStyle::default(), |ui| {
        ui.col(
            BoxSpec::col().fill().pad_all(6.0).gap(4.0),
            |ui| match kind {
                SpaceKind::Vcs => emit_vcs_nav_labels(ui, ctx.shell),
                SpaceKind::Editor => emit_editor_nav_labels(ui, ctx.shell, aid),
                SpaceKind::Agent => emit_agent_nav_labels(ui, ctx.shell),
                SpaceKind::Terminal => emit_terminal_nav_labels(ui, ctx.shell, aid),
                SpaceKind::CommandCentre => {
                    ui.label_styled("PROJECTS", 10.0, 0x8AAD_F4FF);
                }
            },
        );
    });
}

fn emit_vcs_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell) {
    let st = shell.vcs.state();
    ui.label_styled("DAW LAYERS", 10.0, 0x98C3_79FF);
    for (idx, layer) in st.layers.iter().take(5).enumerate() {
        let state_badge = if layer.muted {
            "[M]"
        } else if layer.solo {
            "[S]"
        } else {
            "[ON]"
        };
        let row = format!(
            "T{idx} {} {state_badge} ({})",
            sanitize_ascii_line(&layer.name, 10),
            layer.deltas.len()
        );
        ui.label_styled(&row, 10.0, 0xCAD3_F5FF);
    }
    let mix = format!(
        "Clean:{} Forks:{}",
        st.clean_merged_count,
        st.superposition_cards.len()
    );
    ui.label_styled(&mix, 10.0, 0xA5AD_CBFF);
}

fn emit_editor_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, aid: AreaId) {
    ui.label_styled("CST SYMBOLS", 10.0, 0x61AF_EFFF);
    if let Some(ed) = shell.editor(aid) {
        let names = ed.active_symbol_names(6);
        if names.is_empty() {
            ui.label_styled("(no symbols)", 10.0, 0x6E73_8DFF);
        } else {
            for sym in names {
                let label = format!("fn {}", sanitize_ascii_line(&sym, 16));
                ui.label_styled(&label, 10.0, 0xCAD3_F5FF);
            }
        }
        let meta = format!(
            "H1:{} Trivia:{}",
            ed.active_diagnostic_count(),
            ed.trivia_sidecar.len()
        );
        ui.label_styled(&meta, 10.0, 0xA5AD_CBFF);
    }
}

fn emit_agent_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell) {
    ui.label_styled("SWIMLANES", 10.0, 0xC678_DDFF);
    let mut lane_rows = 0usize;
    for part in shell.agent.transcript_parts().values() {
        if lane_rows >= 5 {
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
                ui.label_styled(&line, 10.0, 0xEDEE_F5FF);
                lane_rows += 1;
            }
            SpacePart::Assumption(pill) => {
                let line = format!(
                    "? {}: {}",
                    sanitize_ascii_line(&pill.question_short, 10),
                    sanitize_ascii_line(&pill.chosen_default, 8)
                );
                ui.label_styled(&line, 10.0, 0xE5C0_7BFF);
                lane_rows += 1;
            }
            _ => {}
        }
    }
}

fn emit_terminal_nav_labels(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, aid: AreaId) {
    ui.label_styled("TERMINAL", 10.0, 0xE5C0_7BFF);
    if let Some(term) = shell.terminal(aid) {
        let snap = term.snapshot_visible_viewport();
        ui.label_styled(
            &format!("Grid: {}x{}", snap.cols, snap.rows),
            10.0,
            0xCAD3_F5FF,
        );
        ui.label_styled(
            &format!("Ring: {}", term.total_ring_rows()),
            10.0,
            0xA5AD_CBFF,
        );
    }
}

fn render_area_main(
    ui: &mut UiBuilder<'_>,
    ctx: &mut OverlayBuildCtx<'_>,
    info: (AreaId, SpaceKind, bool, [i32; 4]),
) {
    let (aid, kind, is_focused, rect_px) = info;
    let key = format!("area_main_{}", aid.0);
    let max_lines = (((rect_px[3] as f32) / ctx.scale - 16.0) / 15.0)
        .floor()
        .max(1.0) as usize;

    match kind {
        SpaceKind::Vcs => {
            let shell = ctx.shell;
            place_at_px_rect(ui, &key, rect_px, ctx.scale, VisualStyle::default(), |ui| {
                emit_vcs_main_rows(ui, shell, max_lines);
            });
        }
        SpaceKind::Editor => {
            if is_focused && !ctx.show_quick_ask_hud {
                *ctx.ime_caret_out = compute_editor_caret_px(ctx.shell, aid, rect_px);
            }
            let shell = ctx.shell;
            let backdrop = VisualStyle::solid(0x181C_26DC);
            place_at_px_rect(ui, &key, rect_px, ctx.scale, backdrop, |ui| {
                emit_editor_main_rows(ui, shell, aid, max_lines);
            });
        }
        SpaceKind::Agent => {
            render_agent_main_overlay(ui, ctx, &key, rect_px, max_lines, is_focused);
        }
        SpaceKind::Terminal => {
            let shell = ctx.shell;
            let backdrop = VisualStyle::solid(0x0E12_18DC);
            place_at_px_rect(ui, &key, rect_px, ctx.scale, backdrop, |ui| {
                emit_terminal_main_rows(ui, shell, aid, max_lines);
            });
        }
        SpaceKind::CommandCentre => {
            let snap = ctx.shell.history.current();
            place_at_px_rect(ui, &key, rect_px, ctx.scale, VisualStyle::default(), |ui| {
                ui.col(BoxSpec::col().fill().pad_all(8.0).gap(4.0), |ui| {
                    for (idx, proj) in snap.command_centre.mounted_projects.iter().enumerate() {
                        let line = format!("[{idx}] {}", sanitize_ascii_line(proj, 32));
                        ui.label_styled(&line, 11.0, 0xCAD3_F5FF);
                    }
                });
            });
        }
    }
}

fn emit_vcs_main_rows(ui: &mut UiBuilder<'_>, shell: &WorkstationShell, max_lines: usize) {
    let st = shell.vcs.state();
    let top = st.top_row as usize;
    let mut pad_spec = BoxSpec::col().fill().gap(4.0);
    pad_spec.pad = [44.0, 6.0, 8.0, 6.0];

    ui.col(pad_spec, |ui| {
        if st.visible_lanes.is_empty() {
            ui.label_styled("c00 [L0] HEAD -> main (clean)", 11.0, 0xCAD3_F5FF);
            ui.label_styled("c01 [L1] root commit", 11.0, 0xA5AD_CBFF);
        } else {
            for slice in st.visible_lanes.iter().skip(top).take(max_lines.min(12)) {
                let tag = if slice.row == 0 { "HEAD" } else { "node" };
                let row_str = format!(
                    "c{:02} [col {} | {} lanes] {tag}",
                    slice.row,
                    slice.commit_col,
                    slice.active_cols.len()
                );
                let col = if slice.row == 0 {
                    0xA6DA_95FF
                } else {
                    0xCAD3_F5FF
                };
                ui.label_styled(&row_str, 11.0, col);
            }
        }
        for card in st.superposition_cards.iter().take(2) {
            let fork_txt = format!(
                "FORK sym#{:x} variant {}/{}",
                card.symbol_id.0 & 0xFFFF,
                card.selected_variant + 1,
                card.variants.len()
            );
            ui.label_styled(&fork_txt, 10.0, 0xE5C0_7BFF);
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

    ui.col(BoxSpec::col().fill().pad_xy(6.0, 4.0).gap(2.0), |ui| {
        for (vis_idx, line) in raw_text
            .split('\n')
            .skip(top_row)
            .take(max_lines.min(28))
            .enumerate()
        {
            let doc_row = top_row + vis_idx;
            let clean = sanitize_ascii_line(line, 72);
            let marker = if doc_row == caret_row { '>' } else { ' ' };
            let numbered = format!("{marker}{:>3} | {clean}", doc_row + 1);
            let color = if clean.trim_start().starts_with("//") {
                0x939A_B7FF
            } else if doc_row == caret_row {
                0xFFFF_FFFF
            } else {
                0xEDEE_F5FF
            };
            ui.label_styled(&numbered, 11.0, color);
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
    let transcript_budget = max_lines.saturating_sub(3).clamp(1, 14);
    let lines = collect_agent_transcript_lines(ctx.shell, transcript_budget);
    let scale = ctx.scale;
    let capture_ime = is_focused && !ctx.show_quick_ask_hud;
    let draft = &mut *ctx.prompt_draft;
    let ime_out = &mut *ctx.ime_caret_out;
    let backdrop = VisualStyle::solid(0x191C_28E0);

    place_at_px_rect(ui, key, rect_px, scale, backdrop, |ui| {
        ui.col(BoxSpec::col().fill().pad_all(6.0).gap(4.0), |ui| {
            for (text, color) in &lines {
                ui.label_styled(text, 10.0, *color);
            }
            ui.spacer();
            let resp: TextInputResponse = ui.text_input("agent_prompt_input", draft);
            if capture_ime {
                *ime_out = resp.ime_caret_px;
            }
        });
    });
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
            let col = if *is_user { 0x8AAD_F4FF } else { 0xCAD3_F5FF };
            (
                format!(
                    "[T{turn}.{part_seq}] {role}: {}",
                    sanitize_ascii_line(text, 44)
                ),
                col,
            )
        }
        SpacePart::Assumption(pill) => (
            format!(
                "[T{turn}.{part_seq}] ASSUME {}={}",
                sanitize_ascii_line(&pill.question_short, 18),
                sanitize_ascii_line(&pill.chosen_default, 14)
            ),
            0xE5C0_7BFF,
        ),
        SpacePart::SwimlaneCard {
            spec_id,
            autonomy_tier,
            ..
        } => (
            format!(
                "[T{turn}.{part_seq}] WORKER #{:02x} (Tier L{autonomy_tier})",
                spec_id.0[0]
            ),
            0xC678_DDFF,
        ),
        SpacePart::ToolCall { tool_name, .. } => (
            format!(
                "[T{turn}.{part_seq}] TOOL {}",
                sanitize_ascii_line(tool_name, 28)
            ),
            0x61AF_EFFF,
        ),
        SpacePart::AdvisorCheckpoint(cp) => (
            format!(
                "[T{turn}.{part_seq}] ADVISOR {}",
                sanitize_ascii_line(&cp.brief, 28)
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
    ui.col(BoxSpec::col().fill().pad_all(6.0).gap(2.0), |ui| {
        let Some(term) = shell.terminal(aid) else {
            ui.label_styled("$ ready", 11.0, 0xA6DA_95FF);
            return;
        };
        let snap = term.snapshot_visible_viewport();
        let mut emitted = 0usize;
        for r in 0..snap.rows.min(max_lines) {
            let line = snap.row_text(r);
            if !line.is_empty() {
                ui.label_styled(&sanitize_ascii_line(&line, 76), 11.0, 0xD8DE_E9FF);
                emitted += 1;
            }
        }
        if emitted == 0 {
            ui.label_styled("$ mia-terminal (VT500 ready)", 11.0, 0xA6DA_95FF);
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
            format!("Ln {}, Col {} | UTF-8 | LF", ln + 1, col + 1)
        }
        SpaceKind::Vcs => format!("Top Row: {}", ctx.shell.vcs.state().top_row),
        SpaceKind::Agent => format!("WAL Deltas: {}", ctx.shell.agent.wal_len()),
        SpaceKind::Terminal => "VT500 | FairMutex <0.2ms".to_owned(),
        SpaceKind::CommandCentre => "Phase-7 Seam".to_owned(),
    };
    let key = format!("area_ftr_{}", aid.0);
    place_at_px_rect(ui, &key, rect_px, ctx.scale, VisualStyle::default(), |ui| {
        ui.row(
            BoxSpec::row().fill().pad_xy(8.0, 2.0).align_center(),
            |ui| {
                ui.label_styled(&footer_text, 10.0, 0x939A_B7FF);
            },
        );
    });
}

fn render_quick_ask_hud_overlay(
    ui: &mut UiBuilder<'_>,
    ctx: &mut OverlayBuildCtx<'_>,
    canvas_px: [i32; 4],
) {
    let [cx, cy, cw, ch] = canvas_px;
    let hud_w = (cw * 3 / 5).clamp(220, 560).min(cw.saturating_sub(16));
    let hud_h = 116.min(ch.saturating_sub(16));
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
                ui.label_styled(&receipt_line, 10.0, 0xA6DA_95FF);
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
    let vis_col = i32::try_from(col.min(80)).unwrap_or(0);
    let x = (main_rect[0] + 42 + vis_col * 7).min(main_rect[0] + main_rect[2].saturating_sub(4));
    let y = (main_rect[1] + 6 + vis_row * 15).min(main_rect[1] + main_rect[3].saturating_sub(16));
    [x, y, 2, 14]
}
