//! Power-of-2 quantized `f64 -> f32` anti-jitter 3D camera origin shifting (ArtCraft `CADCraft`
//! invariant generalized to 3D [`DVec3`]).
//!
//! Large world coordinates (such as UTM/geospatial coordinates near `10_000_000.0 m`) lose
//! sub-meter precision when cast directly from `f64` to `f32` (`ULP = 1.0 m` above `2^23`).
//! Shifting vertices into camera-relative space against a power-of-2 quantized [`CameraOrigin`]
//! keeps GPU `f32` coordinates small (sub-millimeter precision) while preventing frame-to-frame
//! origin-shift jitter during pans and zooms.

#![forbid(unsafe_code)]

/// Maximum view-center drift from the active origin, in multiples of `view_span`, before the
/// origin should be re-anchored.
pub const MAX_ORIGIN_DRIFT_FACTOR: f64 = 128.0;

/// Ratio of `bounds_extent` to `view_span` above which origin quantization activates.
pub const ZOOM_QUANTIZE_RATIO: f64 = 2_000.0;

/// Minimum effective span floor guarding against division/log2 degeneracy near zero.
const MIN_VIEW_SPAN: f64 = 1e-9;

/// Double-precision 3D world-space vector used for camera-origin anchoring.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct DVec3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl DVec3 {
    /// World-space zero vector `(0.0, 0.0, 0.0)`.
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };

    /// Constructs a new `DVec3`.
    #[must_use]
    pub const fn new(x: f64, y: f64, z: f64) -> Self {
        Self { x, y, z }
    }

    /// Returns the component-wise difference `self - rhs`.
    #[must_use]
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: Self) -> Self {
        Self {
            x: self.x - rhs.x,
            y: self.y - rhs.y,
            z: self.z - rhs.z,
        }
    }

    /// Returns the infinity norm (`max(|x|, |y|, |z|)`).
    #[must_use]
    pub fn max_abs_component(self) -> f64 {
        self.x.abs().max(self.y.abs()).max(self.z.abs())
    }
}

impl std::ops::Sub for DVec3 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self::sub(self, rhs)
    }
}

/// Active camera-relative `f64` origin and its quantization grid step (`0.0` when anchored
/// directly to scene `bounds_center`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CameraOrigin {
    pub origin: DVec3,
    pub quant_step: f64,
}

impl CameraOrigin {
    /// Returns `true` while `view_center` remains within the drift hysteresis envelope of this
    /// origin (`max_abs_component(view_center - origin) <= view_span.max(1e-9) * 128.0`).
    #[must_use]
    pub fn origin_usable(&self, view_center: DVec3, view_span: f64) -> bool {
        let drift = view_center.sub(self.origin).max_abs_component();
        let limit = view_span.max(MIN_VIEW_SPAN) * MAX_ORIGIN_DRIFT_FACTOR;
        drift <= limit
    }

    /// Converts a world-space `f64` coordinate into a camera-origin-relative `[f32; 3]` position
    /// suitable for GPU vertex upload without large-coordinate precision collapse.
    #[must_use]
    pub fn rel_f32(&self, world: DVec3) -> [f32; 3] {
        let delta = world.sub(self.origin);
        [delta.x as f32, delta.y as f32, delta.z as f32]
    }
}

fn quantize_to_step(value: f64, step: f64) -> f64 {
    (value / step).round() * step
}

/// Selects a 3D [`CameraOrigin`] for the current scene bounds and camera view.
///
/// When zoomed deep into a large scene (`view_span > 0.0`, `bounds_extent > 0.0`, and
/// `view_span < bounds_extent / ZOOM_QUANTIZE_RATIO`), `view_center` is quantized to multiples of
/// `step = 2^floor(log2(max(view_span, 1e-9) * 64.0))` so the origin stays power-of-2 exact and
/// stable across small pans. Otherwise the origin anchors directly at `bounds_center` with
/// `quant_step = 0.0`.
#[must_use]
pub fn choose_origin_3d(
    bounds_center: DVec3,
    bounds_extent: f64,
    view_center: DVec3,
    view_span: f64,
) -> CameraOrigin {
    if view_span.is_finite()
        && view_span > 0.0
        && bounds_extent > 0.0
        && view_span < bounds_extent / ZOOM_QUANTIZE_RATIO
    {
        let step = 2.0_f64.powf((view_span.max(MIN_VIEW_SPAN) * 64.0).log2().floor());
        CameraOrigin {
            origin: DVec3::new(
                quantize_to_step(view_center.x, step),
                quantize_to_step(view_center.y, step),
                quantize_to_step(view_center.z, step),
            ),
            quant_step: step,
        }
    } else {
        CameraOrigin {
            origin: bounds_center,
            quant_step: 0.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dvec3_basic_operations() {
        assert_eq!(DVec3::ZERO, DVec3::new(0.0, 0.0, 0.0));
        let a = DVec3::new(10.5, -4.25, 3.0);
        let b = DVec3::new(2.5, 5.75, -1.0);
        let diff = a.sub(b);
        assert_eq!(diff, DVec3::new(8.0, -10.0, 4.0));
        assert_eq!(diff.max_abs_component(), 10.0);
    }

    #[test]
    fn sub_millimeter_f32_precision_at_utm_geospatial_coordinates() {
        // Near 10,000,000 m (UTM northing scale), f32 ULP is 1.0 m: raw f64 -> f32 loses >= 0.5 m.
        let world_point = DVec3::new(10_000_000.5, 10_000_001.5, 10_000_002.5);
        let raw_x_error = (f64::from(world_point.x as f32) - world_point.x).abs();
        assert!(
            raw_x_error >= 0.5,
            "expected raw f32 cast at 10_000_000 m to lose >= 0.5 m, got {raw_x_error}"
        );

        let bounds_center = DVec3::new(10_000_000.0, 10_000_000.0, 10_000_000.0);
        let bounds_extent = 100_000.0;
        let view_center = DVec3::new(10_000_000.4, 10_000_001.4, 10_000_002.4);
        let view_span = 2.0; // 2.0 < 100_000.0 / 2000.0 (50.0) -> triggers quantization

        let cam_origin = choose_origin_3d(bounds_center, bounds_extent, view_center, view_span);
        assert_eq!(cam_origin.quant_step, 128.0);
        assert!(cam_origin.origin_usable(view_center, view_span));

        let rel = cam_origin.rel_f32(world_point);
        let reconstructed = DVec3::new(
            cam_origin.origin.x + f64::from(rel[0]),
            cam_origin.origin.y + f64::from(rel[1]),
            cam_origin.origin.z + f64::from(rel[2]),
        );
        let err = reconstructed.sub(world_point).max_abs_component();
        assert!(
            err < 1e-3,
            "expected sub-millimeter (< 1e-3 m) f32 precision after origin shift, got {err}"
        );
    }

    #[test]
    fn choose_origin_anchors_to_bounds_center_when_zoomed_out() {
        let bounds_center = DVec3::new(500.0, -250.0, 125.0);
        let view_center = DVec3::new(510.0, -240.0, 130.0);

        // view_span (100.0) >= bounds_extent / 2000.0 (50.0) -> no quantization.
        let origin = choose_origin_3d(bounds_center, 100_000.0, view_center, 100.0);
        assert_eq!(origin.origin, bounds_center);
        assert_eq!(origin.quant_step, 0.0);

        // Non-positive span or extent also falls back cleanly to bounds_center.
        let fallback_zero = choose_origin_3d(bounds_center, 100_000.0, view_center, 0.0);
        assert_eq!(fallback_zero.origin, bounds_center);
        assert_eq!(fallback_zero.quant_step, 0.0);
    }

    #[test]
    fn origin_usable_drift_hysteresis() {
        let origin = CameraOrigin {
            origin: DVec3::new(1024.0, 2048.0, -512.0),
            quant_step: 64.0,
        };
        let view_span = 1.0;
        let max_drift = view_span * MAX_ORIGIN_DRIFT_FACTOR;

        // Exactly at boundary on any axis remains usable.
        assert!(origin.origin_usable(
            DVec3::new(1024.0 + max_drift, 2048.0 - max_drift, -512.0 + max_drift),
            view_span
        ));

        // Exceeding boundary on X, Y, or Z invalidates the origin for re-anchoring.
        assert!(!origin.origin_usable(
            DVec3::new(1024.0 + max_drift + 0.01, 2048.0, -512.0),
            view_span
        ));
        assert!(!origin.origin_usable(
            DVec3::new(1024.0, 2048.0 - max_drift - 0.01, -512.0),
            view_span
        ));
        assert!(!origin.origin_usable(
            DVec3::new(1024.0, 2048.0, -512.0 + max_drift + 0.01),
            view_span
        ));

        // Zooming in tightens the drift envelope proportionally.
        assert!(!origin.origin_usable(DVec3::new(1024.0 + 32.0, 2048.0, -512.0), 0.1));
        assert!(origin.origin_usable(DVec3::new(1024.0 + 12.8, 2048.0, -512.0), 0.1));
    }
}
