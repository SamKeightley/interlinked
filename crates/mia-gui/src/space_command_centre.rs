//! First-party Phase-7 `SpaceCommandCentre`: multi-project workspace rail, living-spec
//! `CONTRACT_DRIFT` badges, and `CollabNode` review capsule placeholders.

use mia_gpu::{PrimKind, UberPrimitiveInstance};

use crate::planar_mesh::{RegionSlot, SpaceKind};
use crate::rna_notifier::{
    NotifierMask, RnaDefault, RnaDomain, RnaPropFlags, RnaPropType, RnaPropertyDesc, RnaStructDesc,
};
use crate::shell::{PluginPaintCtx, SpacePlugin};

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
        paint_workspace_rail(ctx, rx, ry, rw, rh, clip, out_alpha);
        paint_drift_badge(ctx, rx, ry, rw, clip, out_alpha);
    }
}

fn paint_workspace_rail(
    ctx: &PluginPaintCtx<'_>,
    rx: i32,
    ry: i32,
    rw: i32,
    rh: i32,
    clip: [f32; 4],
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let project_count = ctx.snapshot.command_centre.mounted_projects.len().max(1);
    for idx in 0..project_count.min(8) {
        let y = (ry + 8 + (idx as i32) * 24) as f32;
        if y + 18.0 > (ry + rh) as f32 {
            break;
        }
        let active = idx == ctx.snapshot.command_centre.active_project_index;
        let color = if active { 0x61AF_EFFF } else { 0x3E44_51FF };
        out_alpha.push(rail_quad(
            [(rx + 8) as f32, y, (rw - 16).max(8) as f32, 18.0],
            clip,
            color,
            ctx.z_base + 1,
        ));
    }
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
        0xE06C_75FF,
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
    use super::*;
    use crate::planar_mesh::{AreaId, RegionSlot};
    use crate::rna_notifier::DataCoreSnapshot;
    use crate::shell::PluginPaintCtx;

    #[test]
    fn command_centre_paints_rail_and_drift_badge() {
        let mut snap = DataCoreSnapshot::default();
        let mut cc = (*snap.command_centre).clone();
        cc.mounted_projects = vec!["interlinked".into(), "drongo".into()];
        cc.active_project_index = 1;
        cc.contract_drift_count = 2;
        snap.command_centre = std::sync::Arc::new(cc);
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
    }
}
