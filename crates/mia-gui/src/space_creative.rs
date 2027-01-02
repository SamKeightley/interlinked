//! Clean-room `SpaceCreative` viewport state and primitive emitter:
//! - Power-of-2 quantized `f64 -> f32` anti-jitter 3D/CAD camera origin shifting
//!   ([`mia_gpu::CameraOrigin`], [`mia_gpu::DVec3`], [`mia_gpu::choose_origin_3d`]).
//! - Drift-free `254.016 GHz` rational timeline playhead stepping
//!   ([`interlinked_model::Tick`], [`interlinked_model::FrameRate`]).
//! - Coalesced stroke/nudge undo history with `MergedToNoOp` self-cancellation and
//!   `clean_epoch` save barrier ([`interlinked_model::CoalescedHistory`]).

use interlinked_model::{CoalescableTx, CoalescedHistory, FrameRate, MergeOutcome, Tick};
use mia_gpu::{
    CameraOrigin, DVec3, PrimKind, UberPrimitiveInstance, ZOOM_QUANTIZE_RATIO, choose_origin_3d,
};

const STROKE_NOOP_EPSILON: f64 = 1e-9;
const DEFAULT_TIMELINE_FRAMES: i64 = 240;
const TIMELINE_BAR_RESERVE_PX: i32 = 28;
const GIZMO_ARM_HALF_LEN_PX: f32 = 18.0;
const GIZMO_ARM_THICKNESS_PX: f32 = 2.0;
const GIZMO_PIVOT_SIZE_PX: f32 = 6.0;

const COLOR_VIEWPORT_BG: u32 = 0x1E22_2AFF;
const COLOR_GIZMO_X: u32 = 0xE06C_75FF;
const COLOR_GIZMO_Y: u32 = 0x98C3_79FF;
const COLOR_GIZMO_ORIGIN: u32 = 0x61AF_EFFF;
const COLOR_TIMELINE_TRACK: u32 = 0x2C31_3CFF;
const COLOR_TIMELINE_FILL: u32 = 0x56B6_C2FF;
const COLOR_PLAYHEAD: u32 = 0xE5C0_7BFF;

/// Reversible 2D viewport stroke/nudge delta implementing [`CoalescableTx`] with
/// automatic [`MergeOutcome::MergedToNoOp`] self-cancellation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CreativeStrokeTx {
    pub delta_x: f64,
    pub delta_y: f64,
}

impl CreativeStrokeTx {
    /// Constructs a new stroke delta transaction.
    #[must_use]
    pub const fn new(delta_x: f64, delta_y: f64) -> Self {
        Self { delta_x, delta_y }
    }
}

impl CoalescableTx<(f64, f64)> for CreativeStrokeTx {
    fn apply(&mut self, state: &mut (f64, f64)) {
        state.0 += self.delta_x;
        state.1 += self.delta_y;
    }

    fn undo(&mut self, state: &mut (f64, f64)) {
        state.0 -= self.delta_x;
        state.1 -= self.delta_y;
    }

    fn merge_with(&mut self, next: &Self) -> MergeOutcome {
        let merged_x = self.delta_x + next.delta_x;
        let merged_y = self.delta_y + next.delta_y;
        if merged_x.abs() <= STROKE_NOOP_EPSILON && merged_y.abs() <= STROKE_NOOP_EPSILON {
            self.delta_x = 0.0;
            self.delta_y = 0.0;
            MergeOutcome::MergedToNoOp
        } else {
            self.delta_x = merged_x;
            self.delta_y = merged_y;
            MergeOutcome::Merged
        }
    }

    fn label(&self) -> &str {
        "creative.stroke"
    }
}

/// Interactive state for a 3D/CAD and rational-timeline creative viewport.
pub struct CreativeViewportState {
    bounds_center: DVec3,
    bounds_extent: f64,
    view_center: DVec3,
    view_span: f64,
    camera_origin: CameraOrigin,
    playhead: Tick,
    timeline_duration: Tick,
    frame_rate: FrameRate,
    canvas_offset: (f64, f64),
    history: CoalescedHistory<(f64, f64), CreativeStrokeTx>,
}

impl Default for CreativeViewportState {
    fn default() -> Self {
        Self::new(DVec3::ZERO, 1_000.0, 100.0, FrameRate::FPS_24)
    }
}

impl CreativeViewportState {
    /// Creates a new [`CreativeViewportState`] anchored around `bounds_center` with
    /// an exact rational timeline at `frame_rate`.
    #[must_use]
    pub fn new(
        bounds_center: DVec3,
        bounds_extent: f64,
        view_span: f64,
        frame_rate: FrameRate,
    ) -> Self {
        let camera_origin =
            choose_origin_3d(bounds_center, bounds_extent, bounds_center, view_span);
        let timeline_duration = Tick::from_frames(DEFAULT_TIMELINE_FRAMES, frame_rate)
            .or_else(|| Tick::from_seconds(10))
            .unwrap_or(Tick::ZERO);
        Self {
            bounds_center,
            bounds_extent,
            view_center: bounds_center,
            view_span,
            camera_origin,
            playhead: Tick::ZERO,
            timeline_duration,
            frame_rate,
            canvas_offset: (0.0, 0.0),
            history: CoalescedHistory::new(),
        }
    }

    /// Updates the camera view center and span, preserving the active [`CameraOrigin`]
    /// while inside its drift hysteresis envelope and re-anchoring via [`choose_origin_3d`]
    /// when drifting out of bounds or entering deep zoom quantization.
    pub fn set_view(&mut self, view_center: DVec3, view_span: f64) {
        self.view_center = view_center;
        self.view_span = view_span;
        let should_quantize = view_span.is_finite()
            && view_span > 0.0
            && self.bounds_extent > 0.0
            && view_span < self.bounds_extent / ZOOM_QUANTIZE_RATIO;
        let entered_quant_regime = should_quantize && self.camera_origin.quant_step == 0.0;
        if entered_quant_regime || !self.camera_origin.origin_usable(view_center, view_span) {
            self.camera_origin = choose_origin_3d(
                self.bounds_center,
                self.bounds_extent,
                view_center,
                view_span,
            );
        }
    }

    /// Translates the 3D camera center by `delta` in double-precision world units.
    pub fn pan_world(&mut self, delta: DVec3) {
        let next = DVec3::new(
            self.view_center.x + delta.x,
            self.view_center.y + delta.y,
            self.view_center.z + delta.z,
        );
        self.set_view(next, self.view_span);
    }

    /// Projects a double-precision world point into camera-origin-relative `[f32; 3]`
    /// GPU coordinates without precision collapse at geospatial scales (`1e7`).
    #[must_use]
    pub fn rel_f32(&self, world: DVec3) -> [f32; 3] {
        self.camera_origin.rel_f32(world)
    }

    /// Returns the active anti-jitter [`CameraOrigin`].
    #[must_use]
    pub const fn camera_origin(&self) -> CameraOrigin {
        self.camera_origin
    }

    /// Returns the current double-precision camera target center.
    #[must_use]
    pub const fn view_center(&self) -> DVec3 {
        self.view_center
    }

    /// Returns the current viewport world span.
    #[must_use]
    pub const fn view_span(&self) -> f64 {
        self.view_span
    }

    /// Advances or rewinds the rational `254.016 GHz` timeline playhead by `delta_frames`
    /// without floating-point accumulation drift, clamping at `Tick::ZERO`.
    pub fn step_frames(&mut self, delta_frames: i64) -> Option<Tick> {
        let next = if let Some(tpf) = self.frame_rate.ticks_per_frame_exact() {
            let delta_ticks = delta_frames.checked_mul(tpf)?;
            self.playhead.checked_add(Tick(delta_ticks))?
        } else {
            let current_frame = self.playhead.to_frame_floor(self.frame_rate)?;
            let target_frame = current_frame.checked_add(delta_frames)?;
            Tick::from_frames(target_frame, self.frame_rate)?
        };
        let clamped = Tick(next.0.max(0));
        self.playhead = clamped;
        Some(clamped)
    }

    /// Updates the timeline total duration to an exact frame count at the active frame rate.
    pub fn set_timeline_duration_frames(&mut self, frames: i64) -> Option<Tick> {
        if frames <= 0 {
            return None;
        }
        let duration = Tick::from_frames(frames, self.frame_rate)?;
        self.timeline_duration = duration;
        Some(duration)
    }

    /// Returns the current rational playhead position in `254.016 GHz` ticks.
    #[must_use]
    pub const fn playhead(&self) -> Tick {
        self.playhead
    }

    /// Returns the floored integer frame index corresponding to the current playhead.
    #[must_use]
    pub fn playhead_frame(&self) -> Option<i64> {
        self.playhead.to_frame_floor(self.frame_rate)
    }

    /// Returns the configured rational [`FrameRate`].
    #[must_use]
    pub const fn frame_rate(&self) -> FrameRate {
        self.frame_rate
    }

    /// Returns the configured timeline duration in ticks.
    #[must_use]
    pub const fn timeline_duration(&self) -> Tick {
        self.timeline_duration
    }

    /// Applies a reversible `(delta_x, delta_y)` drag/nudge stroke through the coalesced
    /// undo history (respecting `clean_epoch` save barriers and `MergedToNoOp` cancellation).
    pub fn apply_stroke(&mut self, delta_x: f64, delta_y: f64) {
        self.history.push(
            &mut self.canvas_offset,
            CreativeStrokeTx::new(delta_x, delta_y),
        );
    }

    /// Undoes the most recent stroke entry.
    pub fn undo_stroke(&mut self) -> bool {
        self.history.undo(&mut self.canvas_offset)
    }

    /// Redoes the next undone stroke entry.
    pub fn redo_stroke(&mut self) -> bool {
        self.history.redo(&mut self.canvas_offset)
    }

    /// Establishes a `clean_epoch` save barrier at the current history cursor, preventing
    /// subsequent strokes from coalescing across the saved boundary.
    pub fn mark_clean(&mut self) {
        self.history.mark_clean();
    }

    /// Returns `true` when the history cursor sits at the persisted `clean_epoch`.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.history.is_clean()
    }

    /// Returns the current accumulated `(x, y)` stroke offset.
    #[must_use]
    pub const fn canvas_offset(&self) -> (f64, f64) {
        self.canvas_offset
    }

    /// Returns a read-only view of the underlying [`CoalescedHistory`].
    #[must_use]
    pub const fn history(&self) -> &CoalescedHistory<(f64, f64), CreativeStrokeTx> {
        &self.history
    }

    /// Emits alpha-blended `UberPrimitiveInstance` quads for the creative viewport:
    /// 1. Viewport background canvas quad.
    /// 2. 3D camera-origin crosshair gizmo (X red, Y green, origin cyan pivot).
    /// 3. Rational `254.016 GHz` timeline scrubber track, progress fill, and playhead needle.
    pub fn emit_creative_quads(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 12 || rh <= 12 {
            return;
        }
        let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
        out_alpha.push(creative_quad(clip, clip, COLOR_VIEWPORT_BG, z_base));

        let reserve = if rh >= 48 { TIMELINE_BAR_RESERVE_PX } else { 0 };
        let canvas_rect = [rx, ry, rw, (rh - reserve).max(8)];
        self.paint_origin_gizmo(canvas_rect, clip, z_base + 1, out_alpha);

        if reserve > 0 {
            let timeline_rect = [rx, ry + rh - reserve, rw, reserve];
            self.paint_timeline_scrubber(timeline_rect, clip, z_base + 1, out_alpha);
        }
    }

    fn paint_origin_gizmo(
        &self,
        canvas_rect: [i32; 4],
        clip: [f32; 4],
        z_order: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [cx0, cy0, cw, ch] = canvas_rect;
        let rel = self.camera_origin.rel_f32(self.view_center);
        let scale = if self.view_span.is_finite() && self.view_span > 0.0 {
            ((cw.min(ch) as f64) * 0.25 / self.view_span) as f32
        } else {
            1.0
        };
        let raw_x =
            (cx0 as f32) + (cw as f32) * 0.5 + rel[0] * scale + (self.canvas_offset.0 as f32);
        let raw_y =
            (cy0 as f32) + (ch as f32) * 0.5 - rel[1] * scale + (self.canvas_offset.1 as f32);
        let min_x = (cx0 as f32) + 8.0;
        let max_x = ((cx0 + cw) as f32 - 8.0).max(min_x);
        let min_y = (cy0 as f32) + 8.0;
        let max_y = ((cy0 + ch) as f32 - 8.0).max(min_y);
        let gx = raw_x.clamp(min_x, max_x);
        let gy = raw_y.clamp(min_y, max_y);

        out_alpha.push(creative_quad(
            [
                gx - GIZMO_ARM_HALF_LEN_PX,
                gy - GIZMO_ARM_THICKNESS_PX * 0.5,
                GIZMO_ARM_HALF_LEN_PX * 2.0,
                GIZMO_ARM_THICKNESS_PX,
            ],
            clip,
            COLOR_GIZMO_X,
            z_order,
        ));
        out_alpha.push(creative_quad(
            [
                gx - GIZMO_ARM_THICKNESS_PX * 0.5,
                gy - GIZMO_ARM_HALF_LEN_PX,
                GIZMO_ARM_THICKNESS_PX,
                GIZMO_ARM_HALF_LEN_PX * 2.0,
            ],
            clip,
            COLOR_GIZMO_Y,
            z_order,
        ));
        out_alpha.push(creative_quad(
            [
                gx - GIZMO_PIVOT_SIZE_PX * 0.5,
                gy - GIZMO_PIVOT_SIZE_PX * 0.5,
                GIZMO_PIVOT_SIZE_PX,
                GIZMO_PIVOT_SIZE_PX,
            ],
            clip,
            COLOR_GIZMO_ORIGIN,
            z_order + 1,
        ));
    }

    fn paint_timeline_scrubber(
        &self,
        bar_rect: [i32; 4],
        clip: [f32; 4],
        z_order: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [bx, by, bw, bh] = bar_rect;
        let track_x = (bx + 8) as f32;
        let track_w = (bw - 16).max(8) as f32;
        let track_h = 8.0;
        let track_y = (by as f32) + ((bh as f32) - track_h) * 0.5;

        out_alpha.push(creative_quad(
            [track_x, track_y, track_w, track_h],
            clip,
            COLOR_TIMELINE_TRACK,
            z_order,
        ));

        let ratio = if self.timeline_duration.0 > 0 {
            ((self.playhead.0 as f64) / (self.timeline_duration.0 as f64)).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        if ratio > 0.0 {
            let fill_w = (track_w * ratio).clamp(2.0_f32.min(track_w), track_w);
            out_alpha.push(creative_quad(
                [track_x, track_y, fill_w, track_h],
                clip,
                COLOR_TIMELINE_FILL,
                z_order + 1,
            ));
        }

        let needle_w = 4.0;
        let needle_h = 16.0;
        let needle_x = (track_x + track_w * ratio - needle_w * 0.5)
            .clamp(track_x, track_x + track_w - needle_w);
        let needle_y = (by as f32) + ((bh as f32) - needle_h) * 0.5;
        out_alpha.push(creative_quad(
            [needle_x, needle_y, needle_w, needle_h],
            clip,
            COLOR_PLAYHEAD,
            z_order + 2,
        ));
    }
}

fn creative_quad(
    bounds_px: [f32; 4],
    clip_px: [f32; 4],
    color_fill: u32,
    z_order: u32,
) -> UberPrimitiveInstance {
    UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a: [2.0, 2.0, 2.0, 2.0],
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

    #[test]
    fn geospatial_scale_camera_origin_keeps_sub_millimeter_precision_and_hysteresis() {
        let bounds_center = DVec3::new(10_000_000.0, 10_000_000.0, 10_000_000.0);
        let mut vp = CreativeViewportState::new(bounds_center, 100_000.0, 2.0, FrameRate::FPS_24);

        let initial_origin = vp.camera_origin();
        assert_eq!(initial_origin.quant_step, 128.0);

        // Small pan inside hysteresis envelope preserves camera_origin without jitter.
        vp.pan_world(DVec3::new(0.4, 1.4, 2.4));
        assert_eq!(vp.camera_origin(), initial_origin);

        let world_point = DVec3::new(10_000_000.5, 10_000_001.5, 10_000_002.5);
        let rel = vp.rel_f32(world_point);
        let reconstructed = DVec3::new(
            initial_origin.origin.x + f64::from(rel[0]),
            initial_origin.origin.y + f64::from(rel[1]),
            initial_origin.origin.z + f64::from(rel[2]),
        );
        let err = reconstructed.sub(world_point).max_abs_component();
        assert!(err < 1e-3, "expected sub-millimeter precision, got {err}");

        // Large pan beyond MAX_ORIGIN_DRIFT_FACTOR * view_span re-anchors origin cleanly.
        vp.pan_world(DVec3::new(500.0, 0.0, 0.0));
        assert_ne!(vp.camera_origin().origin, initial_origin.origin);
        assert_eq!(vp.camera_origin().quant_step, 128.0);
    }

    #[test]
    fn rational_timeline_steps_exact_frames_at_ntsc_without_drift() {
        let mut vp = CreativeViewportState::new(DVec3::ZERO, 1_000.0, 50.0, FrameRate::FPS_23_976);
        assert_eq!(vp.playhead(), Tick::ZERO);
        assert_eq!(vp.playhead_frame(), Some(0));

        for _ in 0..1_000 {
            assert!(vp.step_frames(1).is_some());
        }
        assert_eq!(vp.playhead_frame(), Some(1_000));
        assert_eq!(
            Some(vp.playhead()),
            Tick::from_frames(1_000, FrameRate::FPS_23_976)
        );

        // Step backward 1,000 frames -> returns to exact Tick::ZERO with 0 ticks drift.
        assert_eq!(vp.step_frames(-1_000), Some(Tick::ZERO));
        assert_eq!(vp.playhead(), Tick::ZERO);
        assert_eq!(vp.playhead_frame(), Some(0));

        // Stepping below zero clamps cleanly at Tick::ZERO.
        assert_eq!(vp.step_frames(-5), Some(Tick::ZERO));
    }

    #[test]
    fn coalesced_stroke_history_merges_cancels_noop_and_honors_clean_epoch() {
        let mut vp = CreativeViewportState::default();
        assert!(vp.is_clean());

        // Consecutive strokes coalesce into a single undo entry.
        vp.apply_stroke(10.0, 5.0);
        vp.apply_stroke(4.0, -2.0);
        assert_eq!(vp.canvas_offset(), (14.0, 3.0));
        assert_eq!(vp.history().len(), 1);
        assert!(!vp.is_clean());

        // Cancelling delta triggers MergedToNoOp and auto-pops back to clean_epoch.
        vp.apply_stroke(-14.0, -3.0);
        assert_eq!(vp.canvas_offset(), (0.0, 0.0));
        assert_eq!(vp.history().len(), 0);
        assert!(vp.is_clean());

        // Save barrier (clean_epoch) blocks coalescing across persisted boundary.
        vp.apply_stroke(8.0, 0.0);
        vp.mark_clean();
        assert!(vp.is_clean());
        assert_eq!(vp.history().len(), 1);

        vp.apply_stroke(2.0, 0.0);
        assert_eq!(vp.canvas_offset(), (10.0, 0.0));
        assert_eq!(vp.history().len(), 2);
        assert!(!vp.is_clean());

        // Undo returns to saved clean_epoch; redo restores post-save stroke.
        assert!(vp.undo_stroke());
        assert_eq!(vp.canvas_offset(), (8.0, 0.0));
        assert!(vp.is_clean());
        assert!(vp.redo_stroke());
        assert_eq!(vp.canvas_offset(), (10.0, 0.0));
        assert!(!vp.is_clean());
    }

    #[test]
    fn emit_creative_quads_paints_bg_gizmo_and_moving_timeline_scrubber() {
        let mut vp = CreativeViewportState::new(
            DVec3::new(10_000_000.0, 10_000_000.0, 0.0),
            100_000.0,
            2.0,
            FrameRate::FPS_24,
        );
        assert!(vp.set_timeline_duration_frames(100).is_some());

        let mut quads_start = Vec::new();
        vp.emit_creative_quads([0, 0, 320, 200], 10, &mut quads_start);
        assert!(
            quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_VIEWPORT_BG)
        );
        assert!(quads_start.iter().any(|q| q.color_fill == COLOR_GIZMO_X));
        assert!(quads_start.iter().any(|q| q.color_fill == COLOR_GIZMO_Y));
        assert!(
            quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_GIZMO_ORIGIN)
        );
        assert!(
            quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_TIMELINE_TRACK)
        );
        assert!(
            !quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_TIMELINE_FILL)
        );
        let playhead_start = quads_start
            .iter()
            .find(|q| q.color_fill == COLOR_PLAYHEAD)
            .map(|q| q.bounds_px[0]);
        assert!(playhead_start.is_some());

        // Advance playhead to 50% (50 / 100 frames) -> scrubber fill appears & playhead shifts right.
        assert!(vp.step_frames(50).is_some());
        let mut quads_mid = Vec::new();
        vp.emit_creative_quads([0, 0, 320, 200], 10, &mut quads_mid);
        assert!(
            quads_mid
                .iter()
                .any(|q| q.color_fill == COLOR_TIMELINE_FILL)
        );
        let playhead_mid = quads_mid
            .iter()
            .find(|q| q.color_fill == COLOR_PLAYHEAD)
            .map(|q| q.bounds_px[0]);
        assert!(playhead_mid > playhead_start);
    }
}
