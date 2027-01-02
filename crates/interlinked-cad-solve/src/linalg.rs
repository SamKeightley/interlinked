//! Pure dense linear algebra kernels for the Ring-1 2D constraint solver.
//!
//! Provides weighted normal matrix formation (`J W^-1 J^T`), partial-pivoting Gaussian
//! elimination, and Householder QR with column pivoting for numerical rank computation.

const PIVOT_EPS: f64 = 1e-15;

/// Computes the numerical rank of a row-major `rows x cols` matrix using Householder QR
/// with column pivoting.
#[must_use]
pub fn jacobian_rank_qr(matrix: &[f64], rows: usize, cols: usize) -> usize {
    let k_max = rows.min(cols);
    if k_max == 0 || matrix.len() < rows * cols {
        return 0;
    }

    let mut r = matrix[..rows * cols].to_vec();
    let mut v = vec![0.0; rows];
    for k in 0..k_max {
        let Some((pivot_col, norm_sq)) = select_pivot_column(&r, rows, cols, k) else {
            break;
        };
        if norm_sq <= 0.0 || !norm_sq.is_finite() {
            break;
        }
        if pivot_col != k {
            for row in 0..rows {
                r.swap(row * cols + k, row * cols + pivot_col);
            }
        }
        apply_householder_step(&mut r, &mut v, rows, cols, k);
    }

    let r0 = r[0].abs();
    if r0 <= 1e-12 || !r0.is_finite() {
        return 0;
    }
    let rank_tol = ((rows.max(cols) as f64) * 1e-9 * r0).max(1e-10);
    (0..k_max)
        .filter(|&k| r[k * cols + k].abs() > rank_tol)
        .count()
}

pub(crate) fn build_weighted_normal_matrix(
    jac: &[f64],
    inv_w: &[f64],
    rows: usize,
    cols: usize,
) -> Vec<f64> {
    let mut normal = vec![0.0; rows * rows];
    for i in 0..rows {
        let row_i = &jac[i * cols..(i + 1) * cols];
        for k in i..rows {
            let row_k = &jac[k * cols..(k + 1) * cols];
            let sum: f64 = (0..cols).map(|j| row_i[j] * inv_w[j] * row_k[j]).sum();
            normal[i * rows + k] = sum;
            normal[k * rows + i] = sum;
        }
    }
    normal
}

pub(crate) fn solve_linear_system(a: &mut [f64], b: &mut [f64], dim: usize) -> Option<Vec<f64>> {
    if !forward_eliminate(a, b, dim) {
        return None;
    }
    back_substitute(a, b, dim)
}

fn forward_eliminate(a: &mut [f64], b: &mut [f64], dim: usize) -> bool {
    for col in 0..dim {
        let (mut pivot_row, mut max_val) = (col, a[col * dim + col].abs());
        for row in (col + 1)..dim {
            let val = a[row * dim + col].abs();
            if val > max_val {
                max_val = val;
                pivot_row = row;
            }
        }
        if max_val <= PIVOT_EPS || !max_val.is_finite() {
            return false;
        }
        if pivot_row != col {
            for k in col..dim {
                a.swap(col * dim + k, pivot_row * dim + k);
            }
            b.swap(col, pivot_row);
        }

        let diag = a[col * dim + col];
        for row in (col + 1)..dim {
            let factor = a[row * dim + col] / diag;
            a[row * dim + col] = 0.0;
            for k in (col + 1)..dim {
                a[row * dim + k] -= factor * a[col * dim + k];
            }
            b[row] -= factor * b[col];
        }
    }
    true
}

fn back_substitute(a: &[f64], b: &[f64], dim: usize) -> Option<Vec<f64>> {
    let mut sol = vec![0.0; dim];
    for row in (0..dim).rev() {
        let mut sum = b[row];
        for k in (row + 1)..dim {
            sum -= a[row * dim + k] * sol[k];
        }
        let diag = a[row * dim + row];
        if diag.abs() <= PIVOT_EPS || !diag.is_finite() {
            return None;
        }
        let val = sum / diag;
        if !val.is_finite() {
            return None;
        }
        sol[row] = val;
    }
    Some(sol)
}

fn select_pivot_column(r: &[f64], rows: usize, cols: usize, k: usize) -> Option<(usize, f64)> {
    let (mut best_col, mut best_norm_sq) = (k, -1.0_f64);
    for col in k..cols {
        let norm_sq: f64 = (k..rows)
            .map(|row| {
                let v = r[row * cols + col];
                v * v
            })
            .sum();
        if norm_sq > best_norm_sq {
            best_norm_sq = norm_sq;
            best_col = col;
        }
    }
    (best_norm_sq >= 0.0).then_some((best_col, best_norm_sq))
}

fn apply_householder_step(r: &mut [f64], v: &mut [f64], rows: usize, cols: usize, k: usize) {
    let len = rows - k;
    let mut norm_sq = 0.0;
    for i in 0..len {
        let val = r[(k + i) * cols + k];
        v[i] = val;
        norm_sq += val * val;
    }
    let norm = norm_sq.sqrt();
    if norm == 0.0 || !norm.is_finite() {
        return;
    }

    let alpha = if v[0] >= 0.0 { -norm } else { norm };
    v[0] -= alpha;
    let v_norm_sq: f64 = v[..len].iter().map(|&val| val * val).sum();
    if v_norm_sq <= 0.0 || !v_norm_sq.is_finite() {
        return;
    }
    let beta = 2.0 / v_norm_sq;

    for col in k..cols {
        let dot: f64 = (0..len).map(|i| v[i] * r[(k + i) * cols + col]).sum();
        let scale = beta * dot;
        for i in 0..len {
            r[(k + i) * cols + col] -= scale * v[i];
        }
    }
}
