---
description: "Parametric CAD, B-Rep/NURBS topology, 2D Bezier vector booleans, 3D interchange, and procedural PBR material standards covering Euler-Poincare manifold operators, Topological Naming provenance DAGs, QR/SVD sketch constraint Jacobians, STEP AP242 and glTF/OpenUSD fidelity, cusp-safe Bezier offsets, and toroidal mip-roughness-conserving textures."
---

# Parametric CAD, B-Rep/NURBS, Vector Booleans & Procedural Asset Standards

- **Manifold B-Rep topology & Topological Naming (TNP) resilience:**
  - Mutate half-edge or winged-edge B-Rep solids exclusively via **Euler-Poincare-preserving operators** ($V - E + F - (L - F) = 2(S - G)$ across vertices $V$, edges $E$, faces $F$, loops $L$, shells $S$, and through-hole genus $G$), asserting closed 2-manifold twin pairing (`he.twin.twin == he`) and positive outward-oriented shell volume after every boolean, fillet, or shell rebuild.
  - Address downstream feature targets (fillets, chamfers, extrudes, assembly mates) through persistent **Topological Naming provenance DAGs** `(feature_id, generator_entities, split_merge_tag)`—**never** raw face/edge/vertex array indices—so upstream sketch edits rebind deterministically or emit a localized conflict diagnostic on the orphaned feature instead of silently mutating unrelated geometry.
  - Synchronize explicit 3D edge/vertex tolerances ($\epsilon_{\text{3D}}$) with 2D `(u, v)` p-curve trim loop closures (`|S(c_2d(t)) - c_3d(t)| <= tol_edge`) across NURBS intersections and B-Rep sewing so trimmed solids remain watertight.

- **Sketch constraint Jacobian diagnostics & exact `STEP` / `glTF` / `OpenUSD` exchange:**
  - Factor the 2D/3D sketch constraint Jacobian $J = \partial \mathbf{r}/\partial \mathbf{x}$ via rank-revealing **`QR` or `SVD`** to report exact Degrees of Freedom ($\text{DoF} = \dim(\mathbf{x}) - \operatorname{rank}(J) - \text{gauge}$) and isolate minimal conflicting/redundant constraint subsets (`null(J^T)`) *before* running damped Gauss-Newton or Dogleg iterations, guarding against flipped chirality solutions via signed orientation determinants.
  - Export mechanical CAD solids as analytic/NURBS **`STEP AP242`** carrying explicit physical unit (`mm` vs. `m`) and sewing-uncertainty headers without silent triangle tessellation; reserve tessellated `3MF` (with unit tags) or `STL` exports for additive manufacturing gated on zero boundary holes, zero non-manifold edges, zero self-intersections, and bounded chordal sagitta error.
  - Validate runtime 3D scene interchange (**`glTF 2.0` / `.glb`** and **OpenUSD `.usd` / `.usdc`**) for explicit physical meter scale and up-axis convention (`+Y` vs. `+Z` up), base-grounded or articulation-aligned local pivots, intact named node hierarchies and normalized skin weights, and round-trip `EXT_meshopt_compression` / Draco / KTX2 (`ETC1S` vs. `UASTC`) transcoding parity.

- **Robust 2D Bezier booleans & parallel offset curves:**
  - Compute cubic Bezier parallel stroke offsets by subdividing at inflections ($\mathbf{B}' \times \mathbf{B}'' = 0$), extrema, and curvature cusps ($\kappa(t) \cdot d = 1$) before fitting bounded-error offset curves and trimming self-loops across clamped miter, round, and bevel joins—never by naively translating cubic control polygons.
  - Evaluate `NonZero` and `EvenOdd` 2D vector booleans via exact or adaptive predicates (expansion arithmetic / snap-rounded sweep-line arrangements) and winding-number topology; fuzz-test kernels on 1-ULP near-collinear overlaps, shared tangents, degenerate zero-length segments, and self-intersecting contours with zero `NaN` spikes or dropped loops.

- **Seamless procedural material/texture DAGs & mip roughness conservation:**
  - Wrap procedural noise, cellular, blur, convolution, and height-to-normal nodes on the **periodic 2-torus $\mathbb{T}^2$** so opposite tile edges satisfy $C^0/C^1$ seam continuity across `2x2` tiled evaluations, and band-limit procedural octaves via `fwidth` screen-space Nyquist clamping.
  - Enforce physically plausible PBR parameters—dielectric $F_0 \in [0.02, 0.08]$ with `metallic == 0` and unclipped linear albedo `[0.02, 0.90]` versus pure conductors (`metallic == 1`) with zero diffuse albedo, plus strict `sRGB` (`baseColor`/`emissive`) vs. `Linear` (`normal`/`roughness`/`metallic`/`AO`/`height`) tagging—and fold sub-texel normal variance into downsampled **mip roughness** ($\alpha'^2 = \alpha^2 + \sigma_{\mathbf{n}}^2$, Toksvig/LEAN) to prevent distant specular aliasing.
