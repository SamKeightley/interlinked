//! Clean-room GTK4 `GskOffload` direct-scanout eligibility predicate.
//!
//! Deterministically decides whether a [`SurfaceView`] can bypass GPU composition and scan out
//! directly onto a local hardware display plane without violating opacity, alignment, clipping,
//! rotation, occlusion, or [`HostKillSwitch`] invariants.

use interlinked_surface_proto::HostKillSwitch;

use crate::surface_graph::{CompositorOutput, SurfaceState, SurfaceView};

const OVERLAY_PLANE_MODULUS: u32 = 15;

/// Deterministic reason why a [`SurfaceView`] cannot use zero-copy direct scanout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OffloadRejectReason {
    NotOpaque,
    OutOfBoundsOrMisaligned,
    Rotated,
    Clipped,
    OccludedByFrontView,
    SurfaceOrOutputEmpty,
    KillSwitchRevoked,
    NonLocalOutput,
}

/// Hardware plane offload decision for a single [`SurfaceView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OffloadDecision {
    /// Eligible for zero-copy direct scanout on hardware plane `plane_id` (`0` = primary).
    DirectScanout { plane_id: u32 },
    /// Must go through the GPU compositor for the specified reason.
    CompositeRequired(OffloadRejectReason),
}

/// Evaluates whether `view` presenting `surface` on `output` qualifies for direct scanout.
///
/// Direct scanout is approved ONLY for non-revoked, [`crate::OutputKind::LocalDisplay`],
/// non-empty, opaque, integer-scaled 1:1 in-bounds, unclipped, unrotated, unoccluded views.
#[must_use]
pub fn evaluate_direct_scanout(
    view: &SurfaceView,
    surface: &SurfaceState,
    output: &CompositorOutput,
    occluded_by_front: bool,
    kill_switch: &HostKillSwitch,
) -> OffloadDecision {
    if kill_switch.is_revoked() {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::KillSwitchRevoked);
    }
    if !output.kind.is_local_display() {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::NonLocalOutput);
    }
    if has_empty_extent(view, surface, output) {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::SurfaceOrOutputEmpty);
    }
    if !surface.opaque {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::NotOpaque);
    }
    if view.rotated {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::Rotated);
    }
    if view.clipped {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::Clipped);
    }
    if occluded_by_front {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::OccludedByFrontView);
    }
    if !is_in_bounds_and_aligned(view, surface, output) {
        return OffloadDecision::CompositeRequired(OffloadRejectReason::OutOfBoundsOrMisaligned);
    }

    let plane_id = select_hardware_plane(view, output);
    OffloadDecision::DirectScanout { plane_id }
}

const fn has_empty_extent(
    view: &SurfaceView,
    surface: &SurfaceState,
    output: &CompositorOutput,
) -> bool {
    surface.buffer_size_px[0] == 0
        || surface.buffer_size_px[1] == 0
        || output.size_px[0] == 0
        || output.size_px[1] == 0
        || view.bounds_px[2] <= 0
        || view.bounds_px[3] <= 0
}

fn is_in_bounds_and_aligned(
    view: &SurfaceView,
    surface: &SurfaceState,
    output: &CompositorOutput,
) -> bool {
    if view.surface_id != surface.id || view.output_id != output.id {
        return false;
    }
    if output.scale_milli == 0 || !output.scale_milli.is_multiple_of(1000) {
        return false;
    }
    let [vx, vy, vw, vh] = view.bounds_px;
    if vx < 0 || vy < 0 {
        return false;
    }
    let vw_i64 = i64::from(vw);
    let vh_i64 = i64::from(vh);
    let matches_buffer = vw_i64 == i64::from(surface.buffer_size_px[0])
        && vh_i64 == i64::from(surface.buffer_size_px[1]);
    let within_output = i64::from(vx) + vw_i64 <= i64::from(output.size_px[0])
        && i64::from(vy) + vh_i64 <= i64::from(output.size_px[1]);
    matches_buffer && within_output
}

fn select_hardware_plane(view: &SurfaceView, output: &CompositorOutput) -> u32 {
    let [vx, vy, vw, vh] = view.bounds_px;
    let is_fullscreen = vx == 0
        && vy == 0
        && i64::from(vw) == i64::from(output.size_px[0])
        && i64::from(vh) == i64::from(output.size_px[1]);
    if is_fullscreen {
        0
    } else {
        (view.z_order % OVERLAY_PLANE_MODULUS) + 1
    }
}
