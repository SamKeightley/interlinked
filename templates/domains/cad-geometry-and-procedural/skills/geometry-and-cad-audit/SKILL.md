---
name: geometry-and-cad-audit
description: "Audits B-Rep topology/TNP, sketch Jacobian rank, STEP/glTF/USD fidelity, Bezier booleans, and procedural PBR. Use on CAD or 2D/3D geometry. Skip UI."
---

# Parametric CAD, B-Rep/NURBS, Vector Boolean & Procedural PBR Audit

Verify B-Rep manifold Euler-Poincare invariants, Topological Naming resilience, sketch Jacobian rank diagnostics, `STEP AP242` / `glTF` / `OpenUSD` interchange fidelity, 2D Bezier boolean/offset robustness, and procedural PBR mip energy conservation against `.agents/rules/cad-geometry-and-procedural.md`.

## Skip
Skip 2D CSS/DOM application UI, CRUD endpoints, or business logic that does not compute CAD B-Rep/NURBS topology, geometric constraint solves, 2D vector path booleans/offsets, 3D asset interchange, or procedural PBR textures.

## Ground Rules
- **Topological & Metric Proof Before Visuals:** Shaded viewport previews hide naked edges, flipped normals, unit mismatches, and TNP index fragility—gate every verdict on numerical Euler-Poincare, Jacobian rank, volume/area parity, and validator checks.
- **Quote-First & Zero-Findings Permission:** Cite exact `file:line` invariants and numerical residuals (`|\Delta V|/V`, `rank(J)`, seam error); issue `PASS` cleanly when all geometric and PBR gates hold.

## Audit Steps

1. **B-Rep Manifold Topology, TNP Provenance & Sewing Tolerances:**
   - Block direct half-edge pointer splicing outside Euler-Poincare operators ($V - E + F - (L - F) = 2(S - G)$) and any feature selector indexing raw face/edge arrays instead of `(feature_id, generator_entities, split_merge_tag)` TNP provenance DAGs.
   - Verify 3D edge and 2D UV p-curve trim tolerances stay synchronized across NURBS boolean/fillet sewing (`0` naked edges on closed solids).
2. **Constraint Solver Rank & `STEP` / `glTF` / `OpenUSD` Interchange:**
   - Confirm sketch solvers decompose $J$ via `QR`/`SVD` to report exact DoF and minimal conflicting constraint sets prior to damped Gauss-Newton/Dogleg iteration, and preserve signed orientation chirality.
   - Check `STEP AP242` exports for analytic/NURBS retention and explicit `mm`/`m` unit headers; check `3MF`/`STL` meshes for watertightness; check `glTF`/`.glb` and `.usd`/`.usdc` assets for `+Y`/`+Z` up-axis, meter scale, grounded pivots, hierarchy integrity, and `meshopt`/Draco/KTX2 parity.
3. **2D Bezier Offsets/Booleans & Procedural PBR Mip Conservation:**
   - Verify cubic offsets subdivide at inflections and $\kappa(t) \cdot d = 1$ cusps, and `NonZero`/`EvenOdd` booleans use exact/adaptive predicates surviving 1-ULP near-collinear/tangent fuzzing without `NaN` spikes.
   - Confirm procedural texture DAGs wrap periodically on $\mathbb{T}^2$ (`2x2` seam diff `== 0`), clamp octaves via `fwidth` Nyquist bounds, enforce dielectric $F_0 \in [0.02, 0.08]$ vs. conductor zero-diffuse PBR ranges with linear/sRGB tags, and fold normal variance into mip roughness (Toksvig/LEAN).
4. **Execute Deterministic Gates:**
   - Run Euler-Poincare & watertight shell assertions, upstream-sketch perturbation TNP rebind tests, 1-ULP Bezier boolean fuzzing, `gltf-validator` / `usdchecker` / `STEP` round-trip volume/area parity (`|\Delta V|/V <= 1e-6`), and `2x2` toroidal wrap seam checks.

## Verdict
Issue **`PASS — CAD, Geometry & Procedural Invariants Verified`** with Quote-First solver/validator outputs, or **`BLOCKED`** citing the non-manifold edge, TNP index dependency, singular Jacobian path, unit/axis mismatch, cusp spike, or PBR seam defect (`file:line`).
