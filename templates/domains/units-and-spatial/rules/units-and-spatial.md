---
description: Dimensional unit, coordinate frame, GIS projection, and geometric solver standards enforcing unit newtypes, explicit handedness and frame conversions, SRID/geodesic discipline, and tolerance/certificate checks.
---

# Units, Coordinate Frames & Spatial Standards

- **Dimensional safety via distinct newtypes:** Represent physical quantities, angles, durations, and currency minor units with distinct newtypes (`Meters`, `Seconds`, `Radians`, `Degrees`, `MinorUnits`) or compile-time dimensional-analysis types—forbid raw `f64`/`f32` mixing of meters with feet, radians with degrees, or incompatible frames/currencies.
- **Explicit coordinate frames & handedness:** Encode spatial reference frames and conventions in types and module contracts (`WorldPos`, `LocalPos`, `ENU` vs. `NED`, `Y-up` vs. `Z-up`, left- vs. right-handed basis, row- vs. column-major matrices); require explicit typed frame transforms and periodically normalize quaternions or orthonormalize rotation matrices to prevent drift and gimbal lock.
- **GIS / SRID projection & geodesic discipline:** Attach explicit EPSG/SRID identifiers (`EPSG:4326` WGS84 vs. `EPSG:3857` Web Mercator vs. local UTM) and axis order (`lon/lat` vs. `lat/lon`) to every geometry; compute geographic distances/areas on the ellipsoid/geodesic rather than planar Euclidean approximations, and test antimeridian (`±180°` dateline) crossings and polar edge cases explicitly.
- **Geometric tolerance & exact predicates:** Parameterize intersections and spatial queries with scale-aware epsilon tolerances (or adaptive exact predicates for orientation and in-circle tests), and verify polygon/mesh topological invariants (winding order, manifoldness, non-self-intersection).
- **Iterative solver & optimization certificates:** Validate converged solutions from numerical, kinematics, or geometric optimization solvers against explicit residual, constraint-violation, or KKT/certificate tolerances before accepting outputs.
