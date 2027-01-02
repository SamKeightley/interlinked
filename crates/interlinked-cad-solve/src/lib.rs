//! Ring-1 Sans-I/O 2D parametric CAD constraint solver and sparse CAS tile surface.
//!
//! - [`constraints`]: Weighted minimum-norm Levenberg-Marquardt 2D sketch solver with
//!   Householder QR degrees-of-freedom analysis and zero-mutation conflict probing.
//! - [`tile_surface`]: Sparse copy-on-write raster tile surface backed by `drongo_cas::ObjectId`
//!   (`BLAKE3`) with native `F16` support and uniform solid-tile interning.

#![forbid(unsafe_code)]

pub mod constraints;
mod linalg;
pub mod tile_surface;

pub use constraints::{
    Constraint, ConstraintId, ConstraintKind, PointId, SketchPoint, SolveConfig, SolveReport,
    jacobian_rank_qr, solve_sketch, solve_sketch_weighted,
};
pub use tile_surface::{
    CasTileSurface, SampleType, TileBlobStore, TileCoord, TileError, TileInterner, TileSize,
    f16_bits_to_f32, f32_to_f16_bits,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-cad-solve"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_matches_package_name() {
        assert_eq!(crate_id(), "interlinked-cad-solve");
    }

    #[test]
    fn right_triangle_3_4_5_converges_below_1e_9() {
        let mut points = vec![
            SketchPoint::fixed(0.0, 0.0),
            SketchPoint::new(2.4, 0.7),
            SketchPoint::new(3.6, 3.3),
        ];
        let constraints = vec![
            Constraint::new(
                1,
                ConstraintKind::Horizontal {
                    a: PointId(0),
                    b: PointId(1),
                },
            ),
            Constraint::new(
                2,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 3.0,
                },
            ),
            Constraint::new(
                3,
                ConstraintKind::Perpendicular {
                    a1: PointId(0),
                    a2: PointId(1),
                    b1: PointId(1),
                    b2: PointId(2),
                },
            ),
            Constraint::new(
                4,
                ConstraintKind::Distance {
                    a: PointId(1),
                    b: PointId(2),
                    dist: 4.0,
                },
            ),
        ];

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(report.converged, "expected convergence, got {report:?}");
        assert!(report.max_residual < 1e-9);
        assert_eq!(report.degrees_of_freedom, 0);
        assert!(report.conflicting_ids.is_empty());

        let hyp = (points[2].x - points[0].x).hypot(points[2].y - points[0].y);
        assert!((points[1].x - 3.0).abs() < 1e-9);
        assert!(points[1].y.abs() < 1e-9);
        assert!((points[2].x - 3.0).abs() < 1e-9);
        assert!((points[2].y - 4.0).abs() < 1e-9);
        assert!((hyp - 5.0).abs() < 1e-9);
    }

    #[test]
    fn constrained_rectangle_has_exact_zero_dof() {
        let mut points = vec![
            SketchPoint::fixed(0.0, 0.0),
            SketchPoint::new(9.5, 0.8),
            SketchPoint::new(10.6, 5.7),
            SketchPoint::new(-0.4, 4.9),
        ];
        let constraints = vec![
            Constraint::new(
                10,
                ConstraintKind::Horizontal {
                    a: PointId(0),
                    b: PointId(1),
                },
            ),
            Constraint::new(
                11,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 10.0,
                },
            ),
            Constraint::new(
                12,
                ConstraintKind::Vertical {
                    a: PointId(1),
                    b: PointId(2),
                },
            ),
            Constraint::new(
                13,
                ConstraintKind::Distance {
                    a: PointId(1),
                    b: PointId(2),
                    dist: 6.0,
                },
            ),
            Constraint::new(
                14,
                ConstraintKind::Horizontal {
                    a: PointId(2),
                    b: PointId(3),
                },
            ),
            Constraint::new(
                15,
                ConstraintKind::Vertical {
                    a: PointId(0),
                    b: PointId(3),
                },
            ),
        ];

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(report.converged);
        assert!(report.max_residual < 1e-9);
        assert_eq!(report.degrees_of_freedom, 0);
        assert!(report.conflicting_ids.is_empty());

        assert!((points[1].x - 10.0).abs() < 1e-9);
        assert!(points[1].y.abs() < 1e-9);
        assert!((points[2].x - 10.0).abs() < 1e-9);
        assert!((points[2].y - 6.0).abs() < 1e-9);
        assert!(points[3].x.abs() < 1e-9);
        assert!((points[3].y - 6.0).abs() < 1e-9);
    }

    #[test]
    fn under_constrained_point_takes_minimal_motion_with_dof_one() {
        // Free point starts at (3.0, 4.0) (distance 5 from origin); target distance is 10.0.
        // Minimum-norm motion scales radially along the (3, 4) ray to (6.0, 8.0).
        let mut points = vec![SketchPoint::fixed(0.0, 0.0), SketchPoint::new(3.0, 4.0)];
        let constraints = vec![Constraint::new(
            1,
            ConstraintKind::Distance {
                a: PointId(0),
                b: PointId(1),
                dist: 10.0,
            },
        )];

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(report.converged);
        assert!(report.max_residual < 1e-9);
        assert_eq!(report.degrees_of_freedom, 1);
        assert!(report.conflicting_ids.is_empty());

        assert!((points[1].x - 6.0).abs() < 1e-8);
        assert!((points[1].y - 8.0).abs() < 1e-8);
    }

    #[test]
    fn weighted_minimum_norm_prefers_moving_lighter_point() {
        let mut points = vec![SketchPoint::new(0.0, 0.0), SketchPoint::new(10.0, 0.0)];
        let constraints = vec![Constraint::new(
            1,
            ConstraintKind::Coincident {
                a: PointId(0),
                b: PointId(1),
            },
        )];
        // Point 0 is 9x heavier than point 1 -> point 0 moves 1.0, point 1 moves 9.0 -> meet at x=1.0.
        let weights = [9.0, 1.0];
        let report = solve_sketch_weighted(
            &mut points,
            &constraints,
            Some(&weights),
            &SolveConfig::default(),
        );
        assert!(report.converged);
        assert!(report.max_residual < 1e-9);
        assert_eq!(report.degrees_of_freedom, 2);
        assert!(
            (points[0].x - 1.0).abs() < 1e-7,
            "expected ~1.0, got {}",
            points[0].x
        );
        assert!(
            (points[1].x - 1.0).abs() < 1e-7,
            "expected ~1.0, got {}",
            points[1].x
        );
    }

    #[test]
    fn contradictory_distances_report_conflicts_without_mutating_points() {
        let initial = vec![SketchPoint::fixed(0.0, 0.0), SketchPoint::new(4.0, 0.5)];
        let mut points = initial.clone();
        let constraints = vec![
            Constraint::new(
                100,
                ConstraintKind::Horizontal {
                    a: PointId(0),
                    b: PointId(1),
                },
            ),
            Constraint::new(
                200,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 3.0,
                },
            ),
            Constraint::new(
                300,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 7.0,
                },
            ),
        ];

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(!report.converged);
        assert!(report.max_residual > 1.0);
        // Zero mutation on failure.
        assert_eq!(points, initial);
        // Exact conflict isolation: 200 and 300 conflict, 100 (Horizontal) does not.
        assert_eq!(
            report.conflicting_ids,
            vec![ConstraintId(200), ConstraintId(300)]
        );
    }

    #[test]
    fn fixed_x_and_fixed_y_constraints_and_coincident_zero_distance_start() {
        // Points start coincident at (0, 0) with positive distance target -> must separate cleanly.
        let mut points = vec![SketchPoint::new(0.0, 0.0), SketchPoint::new(0.0, 0.0)];
        let constraints = vec![
            Constraint::new(
                1,
                ConstraintKind::FixedX {
                    p: PointId(0),
                    x: 1.0,
                },
            ),
            Constraint::new(
                2,
                ConstraintKind::FixedY {
                    p: PointId(0),
                    y: 2.0,
                },
            ),
            Constraint::new(
                3,
                ConstraintKind::Horizontal {
                    a: PointId(0),
                    b: PointId(1),
                },
            ),
            Constraint::new(
                4,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 5.0,
                },
            ),
        ];

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(report.converged);
        assert_eq!(report.degrees_of_freedom, 0);
        assert!((points[0].x - 1.0).abs() < 1e-9);
        assert!((points[0].y - 2.0).abs() < 1e-9);
        let dist = (points[1].x - points[0].x).hypot(points[1].y - points[0].y);
        assert!((dist - 5.0).abs() < 1e-9);
    }

    #[test]
    fn redundant_consistent_constraint_preserves_zero_dof() {
        let mut points = vec![
            SketchPoint::fixed(0.0, 0.0),
            SketchPoint::new(2.8, 0.3),
            SketchPoint::new(3.2, 4.1),
        ];
        let constraints = vec![
            Constraint::new(
                1,
                ConstraintKind::Horizontal {
                    a: PointId(0),
                    b: PointId(1),
                },
            ),
            Constraint::new(
                2,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 3.0,
                },
            ),
            Constraint::new(
                3,
                ConstraintKind::Vertical {
                    a: PointId(1),
                    b: PointId(2),
                },
            ),
            Constraint::new(
                4,
                ConstraintKind::Distance {
                    a: PointId(1),
                    b: PointId(2),
                    dist: 4.0,
                },
            ),
            // Redundant but consistent with 3-4-5 right triangle.
            Constraint::new(
                5,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(2),
                    dist: 5.0,
                },
            ),
        ];

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(report.converged);
        assert!(report.max_residual < 1e-9);
        assert_eq!(report.degrees_of_freedom, 0);
        assert!(report.conflicting_ids.is_empty());
    }

    #[test]
    fn sample_type_tile_size_and_f16_conversion_roundtrip() {
        assert_eq!(SampleType::U8.bytes_per_sample(), 1);
        assert_eq!(SampleType::U16.bytes_per_sample(), 2);
        assert_eq!(SampleType::F16.bytes_per_sample(), 2);
        assert_eq!(SampleType::F32.bytes_per_sample(), 4);
        assert_eq!(TileSize::T64.side_px(), 64);
        assert_eq!(TileSize::T256.side_px(), 256);
        assert!((f16_bits_to_f32(f32_to_f16_bits(0.5)) - 0.5).abs() < 1e-6);
        assert!((f16_bits_to_f32(f32_to_f16_bits(-3.25)) + 3.25).abs() < 1e-6);
    }

    #[test]
    fn f16_tile_surface_uniform_interning_and_cow_snapshot_dedup() -> Result<(), TileError> {
        let mut store = TileBlobStore::new();
        let mut f16_surface = CasTileSurface::new(SampleType::F16, 4, TileSize::T64)?;
        assert_eq!(f16_surface.pixel_stride_bytes(), 8);
        assert_eq!(f16_surface.tile_byte_len(), 64 * 64 * 8);

        let half_one = f32_to_f16_bits(1.0).to_le_bytes();
        let half_half = f32_to_f16_bits(0.5).to_le_bytes();
        let half_zero = f32_to_f16_bits(0.0).to_le_bytes();
        let solid_f16_px = [
            half_one[0],
            half_one[1],
            half_half[0],
            half_half[1],
            half_zero[0],
            half_zero[1],
            half_one[0],
            half_one[1],
        ];
        let oid_a =
            f16_surface.write_uniform_tile(&mut store, TileCoord::new(0, 0), &solid_f16_px)?;
        let oid_b =
            f16_surface.write_uniform_tile(&mut store, TileCoord::new(1, 0), &solid_f16_px)?;
        let oid_c =
            f16_surface.write_uniform_tile(&mut store, TileCoord::new(-2, 3), &solid_f16_px)?;
        assert_eq!(oid_a, oid_b);
        assert_eq!(oid_b, oid_c);
        assert_eq!(f16_surface.tile_count(), 3);
        assert_eq!(f16_surface.unique_blob_count(&store), 1);
        assert_eq!(store.interner().len(), 1);

        // CoW snapshot duplicates only 32-byte OIDs; mutating one tile allocates 1 new blob.
        let snap = f16_surface.snapshot();
        let mut painted = vec![0u8; f16_surface.tile_byte_len()];
        painted[..8].copy_from_slice(&solid_f16_px);
        painted[8..16].copy_from_slice(&[0xFF; 8]);
        let painted_oid = f16_surface.write_tile(&mut store, TileCoord::new(1, 0), &painted)?;
        assert_ne!(painted_oid, oid_a);
        assert_eq!(snap.tile_oid(TileCoord::new(1, 0)), Some(oid_a));
        assert_eq!(
            f16_surface.tile_oid(TileCoord::new(1, 0)),
            Some(painted_oid)
        );
        assert_eq!(f16_surface.unique_blob_count(&store), 2);
        assert_eq!(snap.unique_blob_count(&store), 1);
        assert_eq!(store.len(), 2);
        Ok(())
    }

    #[test]
    fn u8_tile_surface_raw_and_uniform_blake3_dedup() -> Result<(), TileError> {
        let mut store = TileBlobStore::new();
        let mut u8_surface = CasTileSurface::new(SampleType::U8, 4, TileSize::T256)?;
        assert_eq!(u8_surface.tile_byte_len(), 256 * 256 * 4);

        let red_px = [255u8, 0, 0, 255];
        let uniform_red_oid =
            u8_surface.write_uniform_tile(&mut store, TileCoord::new(0, 0), &red_px)?;
        let raw_red: Vec<u8> = red_px
            .iter()
            .copied()
            .cycle()
            .take(u8_surface.tile_byte_len())
            .collect();
        let raw_red_oid = u8_surface.write_tile(&mut store, TileCoord::new(1, 1), &raw_red)?;

        assert_eq!(uniform_red_oid, raw_red_oid);
        assert_eq!(u8_surface.tile_count(), 2);
        assert_eq!(u8_surface.unique_blob_count(&store), 1);
        assert_eq!(store.len(), 1);
        assert_eq!(
            u8_surface.read_tile(&store, TileCoord::new(0, 0)),
            Some(raw_red.as_slice())
        );
        Ok(())
    }

    #[test]
    fn tile_surface_rejects_invalid_channels_and_lengths() -> Result<(), TileError> {
        let mut store = TileBlobStore::new();
        assert_eq!(
            CasTileSurface::new(SampleType::U8, 0, TileSize::T64),
            Err(TileError::InvalidChannelCount(0))
        );

        let mut u8_surface = CasTileSurface::new(SampleType::U8, 4, TileSize::T256)?;
        assert_eq!(
            u8_surface.write_tile(&mut store, TileCoord::new(2, 2), &[1, 2, 3]),
            Err(TileError::TileByteLengthMismatch {
                expected: 256 * 256 * 4,
                actual: 3,
            })
        );
        assert_eq!(
            u8_surface.write_uniform_tile(&mut store, TileCoord::new(2, 2), &[1, 2]),
            Err(TileError::PixelByteLengthMismatch {
                expected: 4,
                actual: 2,
            })
        );
        Ok(())
    }
}
