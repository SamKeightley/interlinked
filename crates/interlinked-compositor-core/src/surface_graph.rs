//! Clean-room Qt `QWaylandSurface` 1-to-N multi-view composition graph.
//!
//! Decouples logical surfaces ([`SurfaceState`]) from their attached output presentations
//! ([`SurfaceView`]) so one surface can simultaneously project onto a local monitor, a live
//! URSDP remote peer stream, and a headless overview thumbnail with deterministic damage fanout
//! and instant [`HostKillSwitch`] virtual-output cutoff.

use std::collections::BTreeMap;

use interlinked_model::FocusEpoch;
use interlinked_surface_proto::HostKillSwitch;
use mia_gpu::{DamageAccumulator, DamageRect};

use crate::domain_frame::TrustDomain;

/// Stable 64-bit compositor surface handle.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SurfaceId(pub u64);

/// Stable 64-bit surface-view placement handle.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ViewId(pub u64);

/// Stable 32-bit compositor output handle.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct OutputId(pub u32);

/// Physical or virtual presentation target managed by the compositor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputKind {
    /// Hardware-attached local workstation display.
    LocalDisplay,
    /// Virtual URSDP live-sharing output streaming to a remote peer.
    VirtualUrsdpPeer { peer_key_id: [u8; 32] },
    /// Off-screen overview/thumbnail compositor target.
    HeadlessOverview,
}

impl OutputKind {
    /// Returns `true` when this output is a hardware-attached [`OutputKind::LocalDisplay`].
    #[must_use]
    pub const fn is_local_display(&self) -> bool {
        matches!(self, Self::LocalDisplay)
    }

    /// Returns `true` when this output streams to a remote URSDP peer.
    #[must_use]
    pub const fn is_virtual_ursdp(&self) -> bool {
        matches!(self, Self::VirtualUrsdpPeer { .. })
    }
}

/// Registered compositor output descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompositorOutput {
    pub id: OutputId,
    pub kind: OutputKind,
    /// Output resolution `[width, height]` in physical pixels.
    pub size_px: [u32; 2],
    /// Fixed-point output scale factor in thousandths (`1000 == 1.0x`, `2000 == 2.0x`).
    pub scale_milli: u32,
}

/// Logical surface state independent of how many outputs/views present it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceState {
    pub id: SurfaceId,
    pub title: String,
    pub domain: TrustDomain,
    /// Committed surface buffer dimensions `[width, height]` in physical pixels.
    pub buffer_size_px: [u32; 2],
    pub opaque: bool,
    pub focus_epoch: FocusEpoch,
    pub pending_damage: Vec<DamageRect>,
}

/// Single output-scoped view referencing a [`SurfaceState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SurfaceView {
    pub view_id: ViewId,
    pub surface_id: SurfaceId,
    pub output_id: OutputId,
    /// Placement `[x, y, width, height]` in target output physical pixels.
    pub bounds_px: [i32; 4],
    pub z_order: u32,
    pub clipped: bool,
    pub rotated: bool,
}

impl SurfaceView {
    /// Converts `bounds_px` into a [`DamageRect`] in target output coordinates.
    #[must_use]
    pub const fn bounds_rect(&self) -> DamageRect {
        DamageRect::new(
            self.bounds_px[0],
            self.bounds_px[1],
            self.bounds_px[2],
            self.bounds_px[3],
        )
    }
}

/// Ring-1 Sans-I/O compositor scene managing 1-to-N surface views across outputs.
#[derive(Debug, Clone, Default)]
pub struct CompositorScene {
    outputs: BTreeMap<OutputId, CompositorOutput>,
    surfaces: BTreeMap<SurfaceId, SurfaceState>,
    views: BTreeMap<ViewId, SurfaceView>,
}

impl CompositorScene {
    /// Creates an empty compositor scene.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces an output target, returning the previous output if present.
    pub fn add_output(&mut self, output: CompositorOutput) -> Option<CompositorOutput> {
        self.outputs.insert(output.id, output)
    }

    /// Looks up a registered output by [`OutputId`].
    #[must_use]
    pub fn output(&self, id: OutputId) -> Option<&CompositorOutput> {
        self.outputs.get(&id)
    }

    /// Registers or replaces a logical surface, returning the previous state if present.
    pub fn create_surface(&mut self, surface: SurfaceState) -> Option<SurfaceState> {
        self.surfaces.insert(surface.id, surface)
    }

    /// Looks up a registered surface by [`SurfaceId`].
    #[must_use]
    pub fn surface(&self, id: SurfaceId) -> Option<&SurfaceState> {
        self.surfaces.get(&id)
    }

    /// Attaches a [`SurfaceView`] linking an existing surface to an existing output.
    ///
    /// Multiple views may attach one [`SurfaceId`] across local displays, virtual URSDP peer
    /// streams, and headless overview thumbnails simultaneously. Fails closed (`false`) if either
    /// `view.surface_id` or `view.output_id` is not registered.
    pub fn attach_view(&mut self, view: SurfaceView) -> bool {
        if !self.surfaces.contains_key(&view.surface_id)
            || !self.outputs.contains_key(&view.output_id)
        {
            return false;
        }
        self.views.insert(view.view_id, view);
        true
    }

    /// Looks up an attached view by [`ViewId`].
    #[must_use]
    pub fn view(&self, id: ViewId) -> Option<&SurfaceView> {
        self.views.get(&id)
    }

    /// Detaches and returns a view if present.
    pub fn detach_view(&mut self, view_id: ViewId) -> Option<SurfaceView> {
        self.views.remove(&view_id)
    }

    /// Returns all views currently attached to `surface_id` in deterministic [`ViewId`] order.
    #[must_use]
    pub fn views_for_surface(&self, surface_id: SurfaceId) -> Vec<&SurfaceView> {
        self.views
            .values()
            .filter(|view| view.surface_id == surface_id)
            .collect()
    }

    /// Commits pending and newly supplied surface-local `damage` rectangles and fans them out to
    /// every attached view's output.
    ///
    /// All [`OutputKind::VirtualUrsdpPeer`] outputs are skipped immediately whenever
    /// `kill_switch.is_revoked()` is `true`. Returned per-output damage rectangles are mapped into
    /// output physical pixels, clipped to view and output bounds, and coalesced via
    /// [`DamageAccumulator`].
    #[must_use]
    pub fn commit_surface_damage(
        &mut self,
        surface_id: SurfaceId,
        damage: &[DamageRect],
        kill_switch: &HostKillSwitch,
    ) -> BTreeMap<OutputId, Vec<DamageRect>> {
        let Some(surface) = self.surfaces.get_mut(&surface_id) else {
            return BTreeMap::new();
        };
        let buffer_size_px = surface.buffer_size_px;
        let mut combined = std::mem::take(&mut surface.pending_damage);
        combined.extend(damage.iter().copied().filter(|rect| !rect.is_empty()));
        if combined.is_empty() || buffer_size_px[0] == 0 || buffer_size_px[1] == 0 {
            return BTreeMap::new();
        }

        let mut per_output: BTreeMap<OutputId, DamageAccumulator> = BTreeMap::new();
        for view in self
            .views
            .values()
            .filter(|view| view.surface_id == surface_id)
        {
            let Some(output) = self.outputs.get(&view.output_id) else {
                continue;
            };
            if is_output_revoked(output, kill_switch) {
                continue;
            }
            let acc = per_output.entry(output.id).or_default();
            for &rect in &combined {
                if let Some(mapped) = project_damage_to_output(rect, buffer_size_px, view, output) {
                    acc.push(mapped);
                }
            }
        }

        let mut out = BTreeMap::new();
        for (output_id, acc) in per_output {
            if !acc.is_empty() {
                out.insert(output_id, acc.rects().to_vec());
            }
        }
        out
    }

    /// Returns all active views for `output_id` sorted back-to-front by `(z_order, view_id)`.
    ///
    /// Immediately returns an empty vector for any [`OutputKind::VirtualUrsdpPeer`] output when
    /// `kill_switch.is_revoked()` is `true`.
    #[must_use]
    pub fn active_views_for_output(
        &self,
        output_id: OutputId,
        kill_switch: &HostKillSwitch,
    ) -> Vec<&SurfaceView> {
        let Some(output) = self.outputs.get(&output_id) else {
            return Vec::new();
        };
        if is_output_revoked(output, kill_switch) {
            return Vec::new();
        }
        let mut views: Vec<&SurfaceView> = self
            .views
            .values()
            .filter(|view| {
                view.output_id == output_id && self.surfaces.contains_key(&view.surface_id)
            })
            .collect();
        views.sort_by_key(|view| (view.z_order, view.view_id));
        views
    }

    /// Returns `true` when any active higher-z view on the same output overlaps `view_id`.
    #[must_use]
    pub fn is_view_occluded(&self, view_id: ViewId, kill_switch: &HostKillSwitch) -> bool {
        let Some(target) = self.views.get(&view_id) else {
            return false;
        };
        let target_rect = target.bounds_rect();
        if target_rect.is_empty() {
            return false;
        }
        let target_key = (target.z_order, target.view_id);
        self.active_views_for_output(target.output_id, kill_switch)
            .into_iter()
            .any(|other| {
                (other.z_order, other.view_id) > target_key
                    && other.bounds_rect().intersects(target_rect)
            })
    }
}

const fn is_output_revoked(output: &CompositorOutput, kill_switch: &HostKillSwitch) -> bool {
    output.kind.is_virtual_ursdp() && kill_switch.is_revoked()
}

fn project_damage_to_output(
    rect: DamageRect,
    buffer_size_px: [u32; 2],
    view: &SurfaceView,
    output: &CompositorOutput,
) -> Option<DamageRect> {
    if rect.is_empty()
        || view.bounds_px[2] <= 0
        || view.bounds_px[3] <= 0
        || output.size_px[0] == 0
        || output.size_px[1] == 0
    {
        return None;
    }

    let sw = i64::from(buffer_size_px[0]);
    let sh = i64::from(buffer_size_px[1]);
    let sx0 = i64::from(rect.x).clamp(0, sw);
    let sy0 = i64::from(rect.y).clamp(0, sh);
    let sx1 = (i64::from(rect.x) + i64::from(rect.w)).clamp(0, sw);
    let sy1 = (i64::from(rect.y) + i64::from(rect.h)).clamp(0, sh);
    if sx1 <= sx0 || sy1 <= sy0 {
        return None;
    }

    let vx = i64::from(view.bounds_px[0]);
    let vy = i64::from(view.bounds_px[1]);
    let vw = i64::from(view.bounds_px[2]);
    let vh = i64::from(view.bounds_px[3]);

    let ox0 = vx + (sx0 * vw) / sw;
    let oy0 = vy + (sy0 * vh) / sh;
    let ox1 = vx + ceil_div_nonneg(sx1 * vw, sw);
    let oy1 = vy + ceil_div_nonneg(sy1 * vh, sh);

    let out_w = i64::from(output.size_px[0]);
    let out_h = i64::from(output.size_px[1]);
    let cx0 = ox0.max(vx).max(0);
    let cy0 = oy0.max(vy).max(0);
    let cx1 = ox1.min(vx + vw).min(out_w);
    let cy1 = oy1.min(vy + vh).min(out_h);
    if cx1 <= cx0 || cy1 <= cy0 {
        return None;
    }

    Some(DamageRect::new(
        clamp_i64_to_i32(cx0),
        clamp_i64_to_i32(cy0),
        clamp_i64_to_i32(cx1 - cx0),
        clamp_i64_to_i32(cy1 - cy0),
    ))
}

const fn ceil_div_nonneg(num: i64, den: i64) -> i64 {
    (num + den - 1) / den
}

fn clamp_i64_to_i32(value: i64) -> i32 {
    value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}
