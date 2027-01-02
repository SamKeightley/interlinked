//! 2D parametric sketch constraint solver (`CADCraft` clean-room implementation).
//!
//! Weighted minimum-norm Levenberg-Marquardt solver with central-difference Jacobians,
//! partial-pivoting Gaussian elimination, Householder QR with column pivoting for exact
//! degrees-of-freedom analysis, and rollback-safe conflict probing.

pub use crate::linalg::jacobian_rank_qr;
use crate::linalg::{build_weighted_normal_matrix, solve_linear_system};

/// Index of a point in a sketch slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PointId(pub usize);

/// Caller-assigned identifier for a geometric constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstraintId(pub usize);

/// A 2D sketch point that may be free or fixed in place.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SketchPoint {
    pub x: f64,
    pub y: f64,
    pub fixed: bool,
}

impl SketchPoint {
    /// Creates a free (movable) 2D sketch point.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y, fixed: false }
    }

    /// Creates a fixed (immovable) 2D sketch point.
    #[must_use]
    pub const fn fixed(x: f64, y: f64) -> Self {
        Self { x, y, fixed: true }
    }
}

/// Supported 2D geometric constraint equations.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConstraintKind {
    /// Pins a point's X coordinate (`p.x - x = 0`).
    FixedX { p: PointId, x: f64 },
    /// Pins a point's Y coordinate (`p.y - y = 0`).
    FixedY { p: PointId, y: f64 },
    /// Forces two points to coincide (`a.x - b.x = 0`, `a.y - b.y = 0`).
    Coincident { a: PointId, b: PointId },
    /// Forces two points onto a horizontal line (`a.y - b.y = 0`).
    Horizontal { a: PointId, b: PointId },
    /// Forces two points onto a vertical line (`a.x - b.x = 0`).
    Vertical { a: PointId, b: PointId },
    /// Fixes Euclidean distance between two points (`hypot(dx, dy) - dist = 0`).
    Distance { a: PointId, b: PointId, dist: f64 },
    /// Forces `(a1, a2)` perpendicular to `(b1, b2)` (`(a2 - a1) · (b2 - b1) = 0`).
    Perpendicular {
        a1: PointId,
        a2: PointId,
        b1: PointId,
        b2: PointId,
    },
}

impl ConstraintKind {
    /// Returns the number of scalar residual equations contributed by this constraint.
    #[must_use]
    pub const fn residual_count(&self) -> usize {
        match self {
            Self::Coincident { .. } => 2,
            _ => 1,
        }
    }

    fn references_valid(&self, n: usize) -> bool {
        match *self {
            Self::FixedX { p, .. } | Self::FixedY { p, .. } => p.0 < n,
            Self::Coincident { a, b }
            | Self::Horizontal { a, b }
            | Self::Vertical { a, b }
            | Self::Distance { a, b, .. } => a.0 < n && b.0 < n,
            Self::Perpendicular { a1, a2, b1, b2 } => a1.0 < n && a2.0 < n && b1.0 < n && b2.0 < n,
        }
    }
}

/// A uniquely identified geometric constraint.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Constraint {
    pub id: ConstraintId,
    pub kind: ConstraintKind,
}

impl Constraint {
    /// Creates a constraint with the given numeric identifier and geometric kind.
    #[must_use]
    pub const fn new(id: usize, kind: ConstraintKind) -> Self {
        Self {
            id: ConstraintId(id),
            kind,
        }
    }
}

/// Numerical configuration for the Levenberg-Marquardt sketch solver.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SolveConfig {
    pub max_iter: usize,
    pub tol: f64,
    pub damping_init: f64,
}

impl Default for SolveConfig {
    fn default() -> Self {
        Self {
            max_iter: 200,
            tol: 1e-9,
            damping_init: 1e-3,
        }
    }
}

/// Outcome of a sketch constraint solve, including exact DOF count and conflict diagnosis.
#[derive(Debug, Clone, PartialEq)]
pub struct SolveReport {
    pub converged: bool,
    pub iterations: usize,
    pub max_residual: f64,
    pub degrees_of_freedom: usize,
    pub conflicting_ids: Vec<ConstraintId>,
}

const FINITE_DIFF_STEP: f64 = 1e-7;
const DAMPING_MIN: f64 = 1e-12;
const DAMPING_MAX: f64 = 1e12;
const MAX_DAMPING_RETRIES: usize = 16;

struct VarMap {
    x_col: Vec<Option<usize>>,
    targets: Vec<(usize, bool)>,
}

impl VarMap {
    fn from_points(points: &[SketchPoint]) -> Self {
        let mut x_col = Vec::with_capacity(points.len());
        let mut targets = Vec::new();
        for (idx, pt) in points.iter().enumerate() {
            if pt.fixed {
                x_col.push(None);
            } else {
                x_col.push(Some(targets.len()));
                targets.push((idx, false));
                targets.push((idx, true));
            }
        }
        Self { x_col, targets }
    }

    const fn free_vars(&self) -> usize {
        self.targets.len()
    }

    fn extract(&self, points: &[SketchPoint]) -> Vec<f64> {
        self.targets
            .iter()
            .filter_map(|&(idx, is_y)| points.get(idx).map(|p| if is_y { p.y } else { p.x }))
            .collect()
    }

    fn apply(&self, points: &mut [SketchPoint], x: &[f64]) {
        for (&(idx, is_y), &val) in self.targets.iter().zip(x.iter()) {
            if let Some(pt) = points.get_mut(idx) {
                if is_y {
                    pt.y = val;
                } else {
                    pt.x = val;
                }
            }
        }
    }

    fn set_single(&self, points: &mut [SketchPoint], var_idx: usize, val: f64) {
        if let Some(&(idx, is_y)) = self.targets.get(var_idx)
            && let Some(pt) = points.get_mut(idx)
        {
            if is_y {
                pt.y = val;
            } else {
                pt.x = val;
            }
        }
    }

    fn inverse_weights(&self, point_weights: Option<&[f64]>) -> Vec<f64> {
        self.targets
            .iter()
            .map(|&(idx, _)| {
                let w = point_weights
                    .and_then(|ws| ws.get(idx).copied())
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .unwrap_or(1.0);
                1.0 / w
            })
            .collect()
    }
}

struct CoreOutcome {
    converged: bool,
    iterations: usize,
    max_residual: f64,
    residuals: Vec<f64>,
    jacobian: Vec<f64>,
}

struct LmStepInput<'a> {
    constraints: &'a [Constraint],
    var_map: &'a VarMap,
    inv_w: &'a [f64],
    jacobian: &'a [f64],
    normal_base: &'a [f64],
    tol: f64,
}

/// Solves a 2D parametric sketch with uniform Euclidean minimum-norm weighting.
///
/// On failure to converge, `points` is restored to its exact input state (zero mutation)
/// and `SolveReport::conflicting_ids` identifies conflicting constraints.
pub fn solve_sketch(
    points: &mut [SketchPoint],
    constraints: &[Constraint],
    config: &SolveConfig,
) -> SolveReport {
    solve_sketch_weighted(points, constraints, None, config)
}

/// Solves a 2D parametric sketch with optional per-point positive weights (`W`).
///
/// Uses the weighted minimum-norm LM step `(J W^-1 J^T + mu I) lambda = -r`,
/// `dx = W^-1 J^T lambda`. On failure to converge, `points` is restored unchanged and
/// conflicting constraints are probed individually.
pub fn solve_sketch_weighted(
    points: &mut [SketchPoint],
    constraints: &[Constraint],
    point_weights: Option<&[f64]>,
    config: &SolveConfig,
) -> SolveReport {
    let var_map = VarMap::from_points(points);
    let invalid_ids: Vec<ConstraintId> = constraints
        .iter()
        .filter(|c| !c.kind.references_valid(points.len()))
        .map(|c| c.id)
        .collect();
    if !invalid_ids.is_empty() {
        return SolveReport {
            converged: false,
            iterations: 0,
            max_residual: f64::INFINITY,
            degrees_of_freedom: var_map.free_vars(),
            conflicting_ids: invalid_ids,
        };
    }

    let original_points = points.to_vec();
    let inv_w = var_map.inverse_weights(point_weights);
    let outcome = run_lm_core(points, constraints, &var_map, &inv_w, config);
    let cols = var_map.free_vars();
    let rank = jacobian_rank_qr(&outcome.jacobian, outcome.residuals.len(), cols);
    let degrees_of_freedom = cols.saturating_sub(rank);

    if outcome.converged {
        return SolveReport {
            converged: true,
            iterations: outcome.iterations,
            max_residual: outcome.max_residual,
            degrees_of_freedom,
            conflicting_ids: Vec::new(),
        };
    }

    points.copy_from_slice(&original_points);
    let conflicting_ids = probe_conflicts(
        &original_points,
        constraints,
        &var_map,
        &inv_w,
        config,
        &outcome.residuals,
    );
    SolveReport {
        converged: false,
        iterations: outcome.iterations,
        max_residual: outcome.max_residual,
        degrees_of_freedom,
        conflicting_ids,
    }
}

fn run_lm_core(
    points: &mut [SketchPoint],
    constraints: &[Constraint],
    var_map: &VarMap,
    inv_w: &[f64],
    config: &SolveConfig,
) -> CoreOutcome {
    let rows: usize = constraints.iter().map(|c| c.kind.residual_count()).sum();
    let cols = var_map.free_vars();
    let mut residuals = vec![0.0; rows];
    evaluate_residuals(points, constraints, &mut residuals);
    let mut max_res = max_abs(&residuals);

    if rows == 0 || cols == 0 || max_res <= config.tol {
        let jacobian = compute_jacobian(points, constraints, var_map, rows);
        return CoreOutcome {
            converged: max_res <= config.tol,
            iterations: 0,
            max_residual: max_res,
            residuals,
            jacobian,
        };
    }

    let mut x = var_map.extract(points);
    let mut cost = half_norm_sq(&residuals);
    let mut mu = config.damping_init.clamp(DAMPING_MIN, DAMPING_MAX);
    let mut iterations = 0;

    for iter in 1..=config.max_iter {
        iterations = iter;
        let jacobian = compute_jacobian(points, constraints, var_map, rows);
        let normal_base = build_weighted_normal_matrix(&jacobian, inv_w, rows, cols);
        let step_in = LmStepInput {
            constraints,
            var_map,
            inv_w,
            jacobian: &jacobian,
            normal_base: &normal_base,
            tol: config.tol,
        };
        let accepted =
            attempt_damped_step(points, &step_in, &mut x, &mut residuals, &mut cost, &mut mu);
        max_res = max_abs(&residuals);
        if max_res <= config.tol || !accepted {
            break;
        }
    }

    let jacobian = compute_jacobian(points, constraints, var_map, rows);
    CoreOutcome {
        converged: max_res <= config.tol,
        iterations,
        max_residual: max_res,
        residuals,
        jacobian,
    }
}

fn attempt_damped_step(
    points: &mut [SketchPoint],
    input: &LmStepInput<'_>,
    x: &mut [f64],
    residuals: &mut Vec<f64>,
    cost: &mut f64,
    mu: &mut f64,
) -> bool {
    let rows = residuals.len();
    let mut cand_x = vec![0.0; x.len()];
    let mut cand_res = vec![0.0; rows];

    for _ in 0..MAX_DAMPING_RETRIES {
        let mut system = input.normal_base.to_vec();
        for i in 0..rows {
            system[i * rows + i] += *mu;
        }
        let mut rhs: Vec<f64> = residuals.iter().map(|&r| -r).collect();

        if let Some(lambda) = solve_linear_system(&mut system, &mut rhs, rows)
            && build_candidate_x(x, input.jacobian, input.inv_w, &lambda, &mut cand_x)
        {
            input.var_map.apply(points, &cand_x);
            evaluate_residuals(points, input.constraints, &mut cand_res);
            let cand_cost = half_norm_sq(&cand_res);
            if cand_cost < *cost || max_abs(&cand_res) <= input.tol {
                x.copy_from_slice(&cand_x);
                std::mem::swap(residuals, &mut cand_res);
                *cost = cand_cost;
                *mu = (*mu * 0.3).max(DAMPING_MIN);
                return true;
            }
            input.var_map.apply(points, x);
        }

        if *mu >= DAMPING_MAX {
            break;
        }
        *mu = (*mu * 10.0).min(DAMPING_MAX);
    }
    false
}

fn build_candidate_x(
    x: &[f64],
    jacobian: &[f64],
    inv_w: &[f64],
    lambda: &[f64],
    cand_x: &mut [f64],
) -> bool {
    let cols = x.len();
    for j in 0..cols {
        let sum: f64 = lambda
            .iter()
            .enumerate()
            .map(|(i, &lam)| jacobian[i * cols + j] * lam)
            .sum();
        let next = x[j] + inv_w[j] * sum;
        if !next.is_finite() {
            return false;
        }
        cand_x[j] = next;
    }
    true
}

fn probe_conflicts(
    original_points: &[SketchPoint],
    constraints: &[Constraint],
    var_map: &VarMap,
    inv_w: &[f64],
    config: &SolveConfig,
    final_residuals: &[f64],
) -> Vec<ConstraintId> {
    let mut conflicting = Vec::new();
    let mut subset = Vec::with_capacity(constraints.len().saturating_sub(1));

    for skip in 0..constraints.len() {
        subset.clear();
        subset.extend_from_slice(&constraints[..skip]);
        subset.extend_from_slice(&constraints[skip + 1..]);
        let mut probe_points = original_points.to_vec();
        if run_lm_core(&mut probe_points, &subset, var_map, inv_w, config).converged {
            conflicting.push(constraints[skip].id);
        }
    }
    if !conflicting.is_empty() {
        return conflicting;
    }

    let mut row = 0;
    for c in constraints {
        let count = c.kind.residual_count();
        if max_abs(final_residuals.get(row..row + count).unwrap_or(&[])) > config.tol {
            conflicting.push(c.id);
        }
        row += count;
    }
    conflicting
}

fn evaluate_residuals(points: &[SketchPoint], constraints: &[Constraint], out: &mut [f64]) {
    let mut row = 0;
    for c in constraints {
        match c.kind {
            ConstraintKind::FixedX { p, x } => out[row] = points[p.0].x - x,
            ConstraintKind::FixedY { p, y } => out[row] = points[p.0].y - y,
            ConstraintKind::Coincident { a, b } => {
                out[row] = points[a.0].x - points[b.0].x;
                out[row + 1] = points[a.0].y - points[b.0].y;
            }
            ConstraintKind::Horizontal { a, b } => out[row] = points[a.0].y - points[b.0].y,
            ConstraintKind::Vertical { a, b } => out[row] = points[a.0].x - points[b.0].x,
            ConstraintKind::Distance { a, b, dist } => {
                out[row] =
                    (points[a.0].x - points[b.0].x).hypot(points[a.0].y - points[b.0].y) - dist;
            }
            ConstraintKind::Perpendicular { a1, a2, b1, b2 } => {
                let (ux, uy) = (
                    points[a2.0].x - points[a1.0].x,
                    points[a2.0].y - points[a1.0].y,
                );
                let (vx, vy) = (
                    points[b2.0].x - points[b1.0].x,
                    points[b2.0].y - points[b1.0].y,
                );
                out[row] = ux * vx + uy * vy;
            }
        }
        row += c.kind.residual_count();
    }
}

fn compute_jacobian(
    points: &[SketchPoint],
    constraints: &[Constraint],
    var_map: &VarMap,
    rows: usize,
) -> Vec<f64> {
    let cols = var_map.free_vars();
    let mut jac = vec![0.0; rows * cols];
    if rows == 0 || cols == 0 {
        return jac;
    }

    let x_base = var_map.extract(points);
    let mut scratch = points.to_vec();
    let mut r_plus = vec![0.0; rows];
    let mut r_minus = vec![0.0; rows];

    for (j, &orig) in x_base.iter().enumerate() {
        let h = FINITE_DIFF_STEP * orig.abs().max(1.0);
        var_map.set_single(&mut scratch, j, orig + h);
        evaluate_residuals(&scratch, constraints, &mut r_plus);
        var_map.set_single(&mut scratch, j, orig - h);
        evaluate_residuals(&scratch, constraints, &mut r_minus);
        var_map.set_single(&mut scratch, j, orig);

        let inv_2h = 0.5 / h;
        for i in 0..rows {
            jac[i * cols + j] = (r_plus[i] - r_minus[i]) * inv_2h;
        }
    }

    break_zero_distance_symmetry(points, constraints, var_map, &mut jac, cols);
    jac
}

fn break_zero_distance_symmetry(
    points: &[SketchPoint],
    constraints: &[Constraint],
    var_map: &VarMap,
    jac: &mut [f64],
    cols: usize,
) {
    let mut row = 0;
    for c in constraints {
        if let ConstraintKind::Distance { a, b, dist } = c.kind
            && dist > 0.0
            && (points[a.0].x - points[b.0].x).hypot(points[a.0].y - points[b.0].y) == 0.0
        {
            let row_slice = &mut jac[row * cols..(row + 1) * cols];
            if row_slice.iter().all(|&v| v == 0.0) {
                if let Some(ca) = var_map.x_col[a.0] {
                    row_slice[ca] = 1.0;
                }
                if let Some(cb) = var_map.x_col[b.0] {
                    row_slice[cb] = -1.0;
                }
            }
        }
        row += c.kind.residual_count();
    }
}

fn half_norm_sq(values: &[f64]) -> f64 {
    0.5 * values.iter().map(|&v| v * v).sum::<f64>()
}

fn max_abs(values: &[f64]) -> f64 {
    values.iter().fold(0.0_f64, |acc, &v| acc.max(v.abs()))
}
