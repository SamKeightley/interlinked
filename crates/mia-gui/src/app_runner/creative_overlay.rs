//! Declarative HUD & sidebar overlays for `SpaceKind::Creative` and the top-bar URSDP Live Share badge.

use mia_ui::{BoxSpec, Sizing, Style, UiBuilder, VisualStyle};

use super::overlays::{
    max_chars_for_width, place_at_px_rect, sanitize_ascii_line, single_line_row,
};
use crate::shell::WorkstationShell;
use crate::space_creative::CreativeStudioTool;

/// Emits the compact right-aligned URSDP Live Share status badge inside the top bar.
pub(super) fn emit_share_status_badge(
    ui: &mut UiBuilder<'_>,
    share_active: bool,
    share_revoked: bool,
) {
    let (label, bg, border, text_col) = if share_active {
        (
            "SHARE: ON [Esc=KILL]",
            0x3A1D_24FF,
            0xE06C_75FF,
            0xF38B_A8FF,
        )
    } else if share_revoked {
        ("SHARE: REVOKED", 0x362B_1AFF, 0xE5C0_7BFF, 0xE5C0_7BFF)
    } else {
        ("SHARE: OFF", 0x1B1F_2BFF, 0x2F36_48FF, 0x939A_B7FF)
    };
    let style = Style {
        layout: BoxSpec::row()
            .with_height(Sizing::Fixed(20.0))
            .pad_xy(7.0, 2.0)
            .align_center()
            .clipped(true, true),
        visual: VisualStyle::solid(bg).radius(4.0).border(1.0, border),
    };
    ui.panel("live_share_badge", style, |ui| {
        ui.label_styled(label, 11.0, text_col);
    });
}

/// Estimated logical width reserved for the right-aligned URSDP Share badge.
#[must_use]
pub(super) const fn share_badge_reserve_logical(share_active: bool, share_revoked: bool) -> f32 {
    if share_active {
        156.0
    } else if share_revoked {
        118.0
    } else {
        92.0
    }
}

/// Renders the `6: Studio` left navigation rail showing all six [`CreativeStudioTool`] modes
/// and active studio shortcuts.
pub(super) fn emit_creative_nav_labels(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    max_chars: usize,
) {
    single_line_row(ui, 18.0, "ARTCRAFT STUDIOS", 12.0, 0x98C3_79FF);
    for tool in CreativeStudioTool::ALL {
        let active = tool == shell.creative.active_tool;
        let prefix = if active { "> " } else { "  " };
        let col = if active {
            tool.accent_rgba()
        } else {
            0xA5AD_CBFF
        };
        let row = sanitize_ascii_line(&format!("{prefix}{}", tool.label()), max_chars);
        single_line_row(ui, 18.0, &row, 12.0, col);
    }
    ui.spacer();
    single_line_row(ui, 16.0, "Tab: Cycle Tool", 11.0, 0x8AAD_F4FF);
    single_line_row(ui, 16.0, "Arrows: Nudge", 11.0, 0x8AAD_F4FF);
    single_line_row(ui, 16.0, "[ / ]: Step Tick", 11.0, 0x8AAD_F4FF);
    single_line_row(ui, 16.0, "Ctrl+Z/Y | Ctrl+S", 11.0, 0x8AAD_F4FF);
}

/// Renders a floating legible HUD over `SpaceCreative`'s main viewport without occluding
/// the underlying 3D origin gizmo or rational timeline scrubber.
pub(super) fn emit_creative_hud_overlay(
    ui: &mut UiBuilder<'_>,
    shell: &WorkstationShell,
    key: &str,
    rect_px: [i32; 4],
    scale: f32,
) {
    let [rx, ry, rw, rh] = rect_px;
    let hud_w = (rw - 24).clamp(160, 420).min(rw.saturating_sub(12));
    let hud_h = 112.min(rh.saturating_sub(36));
    if hud_w <= 64 || hud_h <= 48 {
        return;
    }
    let creative = &shell.creative;
    let origin = creative.camera_origin();
    let offset = creative.canvas_offset();
    let frame = creative.playhead_frame().unwrap_or(0);
    let tick_raw = creative.playhead().0;
    let (save_label, save_color) = if creative.is_clean() {
        ("SAVE: CLEAN", 0x98C3_79FF)
    } else {
        ("SAVE: DIRTY (Ctrl+S)", 0xE5C0_7BFF)
    };
    let max_chars = max_chars_for_width((hud_w as f32) / scale, 12.0, 20.0).max(16);
    let tool_line = sanitize_ascii_line(
        &format!("TOOL: {}", creative.active_tool.label()),
        max_chars,
    );
    let origin_line = sanitize_ascii_line(
        &format!(
            "ORIGIN: ({:.1}, {:.1}, {:.1}) q={:.1}",
            origin.origin.x, origin.origin.y, origin.origin.z, origin.quant_step
        ),
        max_chars,
    );
    let offset_line = sanitize_ascii_line(
        &format!("OFFSET: ({:.1}, {:.1})", offset.0, offset.1),
        max_chars,
    );
    let tick_line = sanitize_ascii_line(&format!("FRAME: {frame} | TICK: {tick_raw}"), max_chars);
    let save_line = sanitize_ascii_line(save_label, max_chars);

    let vis = VisualStyle::solid(0x161B_24E6)
        .radius(6.0)
        .border(1.0, creative.active_tool.accent_rgba());
    place_at_px_rect(
        ui,
        key,
        [rx + 10, ry + 10, hud_w, hud_h],
        scale,
        vis,
        |ui| {
            ui.col(
                BoxSpec::col()
                    .fill()
                    .pad_all(8.0)
                    .gap(2.0)
                    .clipped(true, true),
                |ui| {
                    single_line_row(
                        ui,
                        18.0,
                        &tool_line,
                        12.5,
                        creative.active_tool.accent_rgba(),
                    );
                    single_line_row(ui, 17.0, &origin_line, 11.5, 0xCAD3_F5FF);
                    single_line_row(ui, 17.0, &offset_line, 11.5, 0xA5AD_CBFF);
                    single_line_row(ui, 17.0, &tick_line, 11.5, 0xE5C0_7BFF);
                    single_line_row(ui, 17.0, &save_line, 11.5, save_color);
                },
            );
        },
    );
}
