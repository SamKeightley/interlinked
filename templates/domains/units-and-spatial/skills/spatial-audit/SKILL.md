---
name: spatial-audit
description: Audits unit newtypes, coordinate frames, exact predicates, and mesh topology. Use when changing spatial, GIS, or vision code. Skip dimensionless UI.
---

# Spatial Audit

Apply `.agents/rules/units-and-spatial.md`. Trace every quantity from input unit, origin, and frame through conversion or predicate evaluation to its topological or residual certificate.

## Skip
Skip dimensionless UI layout, CSS pixels, and pure business counts with no physical unit, frame, image grid, SRID, or geometric predicate.

## Steps
1. **Units, Offsets & Decibels:** List lengths, angles, durations, temperatures, decibels, and money. Replace raw `f64`/`f32` mixes with newtypes (`Meters`, `Radians`, `Degrees`, `MinorUnits`), split affine points from intervals (`TempCelsius` vs `DeltaCelsius`), and convert `dBm`/`dBFS` to linear domain before addition.
2. **3D Frames & 2D Vision Grids:** Name each 3D pose (`WorldPos`, `LocalPos`, `ENU`/`NED`, `Y-up`/`Z-up`, handedness, matrix layout) with typed transforms and periodic quaternion/rotation renormalization. On 2D vision tensors, verify explicit `PixelCenter` vs `PixelCorner` half-pixel coordinates, `RgbLinear`/`Srgb8`/`Bgr8` tags, `antialias=True` low-pass filtering before strided downsampling, and Hartley isotropic normalization before DLT/homography SVD.
3. **GIS:** Attach EPSG/SRID and axis order (`lon/lat` vs `lat/lon`) to every geometry. Compute distance/area on the ellipsoid. Test antimeridian (`±180°`) and polar edges.
4. **Exact Predicates & Topological $\chi$ Certificates:** Flag raw IEEE-754 determinant sign branching (`orient2d`/`orient3d`/`incircle`) and non-transitive `1e-9` epsilon-fudging on topology; require Shewchuk adaptive filtered/exact or indirect predicates, plus post-boolean 2-manifold, winding, non-self-intersection, and Euler characteristic ($\chi = V - E + F = 2 - 2g$) checks under $1\text{-ULP}$ near-collinear fuzzing.
5. **Solvers:** Accept kinematics or optimization output only after residual, constraint, or KKT/certificate checks against the stated tolerance.

## Verdict
Issue **`PASS — Units, Frames & Tolerances Verified`** with the unit/frame table, predicate/topology certificates, and edge tests. Otherwise **`BLOCKED`** with the mixed unit, implicit frame/origin, raw float predicate, or broken $\chi$/tolerance invariant.
