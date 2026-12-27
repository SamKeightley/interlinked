---
name: spatial-audit
description: Audits unit newtypes, coordinate frames, and tolerances. Use when changing spatial, GIS, or geometry code. Skip dimensionless UI.
---

# Spatial Audit

Apply `.agents/rules/units-and-spatial.md`. Trace every quantity from input unit and frame through conversion to the accepted tolerance.

## Skip
Skip dimensionless UI layout, CSS pixels, and pure business counts with no physical unit, frame, SRID, or geometric predicate.

## Steps
1. **Units:** List lengths, angles, durations, and money. Replace raw `f64`/`f32` mixes with newtypes (`Meters`, `Radians`, `Degrees`, `MinorUnits`). Reject silent meter/foot or radian/degree arithmetic.
2. **Frames:** Name each pose (`WorldPos`, `LocalPos`, `ENU`/`NED`, `Y-up`/`Z-up`, handedness, row- vs column-major). Require typed transforms. Renormalize quaternions or orthonormalize rotations on long update chains.
3. **GIS:** Attach EPSG/SRID and axis order (`lon/lat` vs `lat/lon`) to every geometry. Compute distance/area on the ellipsoid. Test antimeridian and polar edges.
4. **Tolerances:** Parameterize intersections with scale-aware epsilon or exact orientation/in-circle predicates. Check winding, manifoldness, and self-intersection.
5. **Solvers:** Accept kinematics or optimization output only after residual, constraint, or KKT/certificate checks against the stated tolerance.

## Verdict
Issue **`PASS — Units, Frames & Tolerances Verified`** with the unit/frame table and edge tests. Otherwise **`BLOCKED`** with the mixed unit, implicit frame, or missing tolerance.
