//! Exact `i128` Q64.64 fixed-point `LinUcbBandit` (`SPECIFICATION.md` Section 2.3 & `CYB-01`).
//!
//! Stores sufficient statistics `(A, b)` in signed `i128` Q64.64 fixed-point so peer delta
//! merges over `refs/notes/interlinked/peers/*` form a strictly commutative, associative
//! abelian monoid across arbitrary `git fetch` and Drongo Mesh delivery permutations.

use interlinked_crypto::siphash24;

use crate::primitives_dag::PrimitiveCode;

/// Hashed contextual feature vector dimension (`16x16` dense `i128` matrix = `4 KiB`).
pub const DIM: usize = 16;

/// `1.0` in signed Q64.64 fixed-point (`2^64`).
pub const Q64_ONE: i128 = 1_i128 << 64;

/// Quantized commit-epoch exponential forgetting numerator (`64225 / 65536 ≈ 0.9800`).
pub const GAMMA_NUM: i128 = 64_225;

/// Quantized commit-epoch exponential forgetting denominator (`2^16`).
pub const GAMMA_DEN: i128 = 65_536;

const SIP_K0: u64 = 0x494C_4358_4241_4E44;
const SIP_K1: u64 = 0x5136_345F_4C49_4E55;

/// Simplex Cortex bandit exploration/reward objective (`SessionTypestate` `Diverge` vs `Converge`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewardMode {
    /// Exploits `k = 0` first-pass un-reverted gate satisfaction (`alpha = 0.50`).
    Converge,
    /// Boosts uncertainty exploration (`alpha = 2.00`) and Family `0x0E` structural novelty.
    Diverge,
}

impl RewardMode {
    #[must_use]
    pub const fn exploration_alpha(self) -> f64 {
        match self {
            Self::Converge => 0.50,
            Self::Diverge => 2.00,
        }
    }
}

/// Replicated per-peer `(ΔA, Δb)` sufficient-statistics delta pushed to
/// `refs/notes/interlinked/peers/<peer-id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerBanditDelta {
    pub peer_id: String,
    pub epoch: u64,
    pub delta_a: [[i128; DIM]; DIM],
    pub delta_b: [i128; DIM],
}

impl PeerBanditDelta {
    #[must_use]
    pub fn empty(peer_id: impl Into<String>, epoch: u64) -> Self {
        Self {
            peer_id: peer_id.into(),
            epoch,
            delta_a: [[0; DIM]; DIM],
            delta_b: [0; DIM],
        }
    }
}

/// Exact `i128` Q64.64 contextual linear bandit (`A = lambda * I + sum x_t x_t^T`, `b = sum r_t x_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinUcbBandit {
    pub ridge_lambda: i128,
    pub epoch: u64,
    pub a_mat: [[i128; DIM]; DIM],
    pub b_vec: [i128; DIM],
}

impl Default for LinUcbBandit {
    fn default() -> Self {
        Self::new()
    }
}

impl LinUcbBandit {
    /// Initializes `A_0 = 1.0 * I` (`Q64_ONE` on diagonal) and `b_0 = 0`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_ridge(Q64_ONE)
    }

    /// Initializes `A_0 = ridge_lambda * I` and `b_0 = 0`.
    #[must_use]
    pub fn with_ridge(ridge_lambda: i128) -> Self {
        let lambda = ridge_lambda.max(1);
        let mut a_mat = [[0_i128; DIM]; DIM];
        for (i, row) in a_mat.iter_mut().enumerate() {
            row[i] = lambda;
        }
        Self {
            ridge_lambda: lambda,
            epoch: 0,
            a_mat,
            b_vec: [0_i128; DIM],
        }
    }

    /// Applies exact integer commit-epoch forgetting (`gamma = 64225 / 65536`) per clean module
    /// touch while preserving the `ridge_lambda * I` prior floor on the diagonal.
    pub fn decay_commit_epoch(&mut self) {
        let lambda = self.ridge_lambda;
        for (i, row) in self.a_mat.iter_mut().enumerate() {
            for (j, cell) in row.iter_mut().enumerate() {
                if i == j {
                    let excess = cell.saturating_sub(lambda);
                    *cell = lambda.saturating_add(decay_q64_ratio(excess));
                } else {
                    *cell = decay_q64_ratio(*cell);
                }
            }
        }
        for b_cell in &mut self.b_vec {
            *b_cell = decay_q64_ratio(*b_cell);
        }
        self.epoch = self.epoch.saturating_add(1);
    }

    /// Folds one `(features, reward_q64)` observation into `(A, b)` in exact Q64.64 arithmetic.
    pub fn observe(&mut self, features: &[i128; DIM], reward_q64: i128) {
        for (i, row) in self.a_mat.iter_mut().enumerate() {
            let xi = features[i];
            if xi == 0 {
                continue;
            }
            for (j, cell) in row.iter_mut().enumerate() {
                let prod = q64_mul(xi, features[j]);
                *cell = cell.wrapping_add(prod);
            }
            let r_xi = q64_mul(reward_q64, xi);
            self.b_vec[i] = self.b_vec[i].wrapping_add(r_xi);
        }
    }

    /// Records an observation locally and emits the corresponding [`PeerBanditDelta`].
    pub fn observe_with_delta(
        &mut self,
        peer_id: impl Into<String>,
        features: &[i128; DIM],
        reward_q64: i128,
    ) -> PeerBanditDelta {
        let mut delta = PeerBanditDelta::empty(peer_id, self.epoch);
        for (i, &xi) in features.iter().enumerate() {
            if xi == 0 {
                continue;
            }
            for (j, &xj) in features.iter().enumerate() {
                let prod = q64_mul(xi, xj);
                delta.delta_a[i][j] = prod;
                self.a_mat[i][j] = self.a_mat[i][j].wrapping_add(prod);
            }
            let r_xi = q64_mul(reward_q64, xi);
            delta.delta_b[i] = r_xi;
            self.b_vec[i] = self.b_vec[i].wrapping_add(r_xi);
        }
        delta
    }

    /// Abelian monoid merge (`CYB-01`): `A <- A + delta_a`, `b <- b + delta_b`,
    /// `epoch <- max(epoch, delta.epoch)`. Strictly commutative and associative across all orders.
    pub fn merge_delta(&mut self, delta: &PeerBanditDelta) {
        for (row, d_row) in self.a_mat.iter_mut().zip(delta.delta_a.iter()) {
            for (cell, &d_val) in row.iter_mut().zip(d_row.iter()) {
                *cell = cell.wrapping_add(d_val);
            }
        }
        for (b_cell, &d_b) in self.b_vec.iter_mut().zip(delta.delta_b.iter()) {
            *b_cell = b_cell.wrapping_add(d_b);
        }
        self.epoch = self.epoch.max(delta.epoch);
    }

    /// Merges a slice of peer deltas into `self`.
    pub fn merge_deltas(&mut self, deltas: &[PeerBanditDelta]) {
        for delta in deltas {
            self.merge_delta(delta);
        }
    }

    /// Solves `theta = A^{-1} b` at read time without mutating exact `i128` state.
    #[must_use]
    pub fn estimate_theta(&self) -> [f64; DIM] {
        solve_spd_16(&self.a_mat, &self.b_vec)
    }

    /// Computes posterior mean expected reward `x^T A^{-1} b`.
    #[must_use]
    pub fn mean_reward(&self, features: &[i128; DIM]) -> f64 {
        let theta = self.estimate_theta();
        dot_q64_f64(features, &theta)
    }

    /// Computes the LinUCB upper-confidence score `x^T theta + alpha(mode) * sqrt(x^T A^{-1} x)`.
    #[must_use]
    pub fn ucb_score(&self, features: &[i128; DIM], mode: RewardMode) -> f64 {
        let theta = self.estimate_theta();
        let a_inv_x = solve_spd_16(&self.a_mat, features);
        let mean = dot_q64_f64(features, &theta);
        let variance = dot_q64_f64(features, &a_inv_x).max(0.0);
        mean + mode.exploration_alpha() * variance.sqrt()
    }

    /// Ranks `candidates` for `(module_path, hazard_tags)` under `mode` (`Diverge` vs `Converge`).
    #[must_use]
    pub fn rank_primitives(
        &self,
        module_path: &str,
        candidates: &[PrimitiveCode],
        hazard_tags: &[&str],
        mode: RewardMode,
    ) -> Vec<(PrimitiveCode, f64)> {
        let mut scored: Vec<(PrimitiveCode, f64)> = candidates
            .iter()
            .map(|&code| {
                let feats = encode_context_features(module_path, code, hazard_tags);
                let mut score = self.ucb_score(&feats, mode);
                // Family 0x0E creative divergence scaffold bonus during Diverge ideation
                if mode == RewardMode::Diverge && code.family() == 0x0E {
                    score += 0.35;
                }
                (code, score)
            })
            .collect();

        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.0.cmp(&b.0.0)));
        scored
    }
}

/// Encodes `(module_path, primitive, hazard_tags)` into a signed Q64.64 hashed feature vector
/// using Weinberger Rademacher feature hashing (`+- 0.5` in Q64.64) plus a bias intercept lane.
#[must_use]
pub fn encode_context_features(
    module_path: &str,
    primitive: PrimitiveCode,
    hazard_tags: &[&str],
) -> [i128; DIM] {
    let half = Q64_ONE >> 1;
    let mut x = [0_i128; DIM];
    x[0] = half; // Bias intercept in lane 0

    hash_feature_into(&mut x, module_path.as_bytes(), half);
    hash_feature_into(&mut x, &primitive.0.to_le_bytes(), half);
    hash_feature_into(&mut x, &[primitive.family()], half);

    let mut joint = Vec::with_capacity(module_path.len() + 16);
    joint.extend_from_slice(module_path.as_bytes());
    joint.push(b':');
    joint.extend_from_slice(&primitive.0.to_le_bytes());
    hash_feature_into(&mut x, &joint, half);

    for tag in hazard_tags {
        let mut tag_buf = Vec::with_capacity(tag.len() + 4);
        tag_buf.extend_from_slice(tag.as_bytes());
        tag_buf.push(b'#');
        tag_buf.extend_from_slice(&primitive.0.to_le_bytes());
        hash_feature_into(&mut x, &tag_buf, half);
    }
    x
}

fn hash_feature_into(x: &mut [i128; DIM], payload: &[u8], step_q64: i128) {
    let h = siphash24(SIP_K0, SIP_K1, payload);
    let lane = 1 + ((h as usize) % (DIM - 1));
    let sign = if ((h >> 63) & 1) == 0 {
        step_q64
    } else {
        -step_q64
    };
    x[lane] = x[lane].saturating_add(sign);
}

/// Multiplies two signed Q64.64 fixed-point `i128` numbers without intermediate overflow.
#[must_use]
pub fn q64_mul(a: i128, b: i128) -> i128 {
    if a == 0 || b == 0 {
        return 0;
    }
    let neg = (a < 0) ^ (b < 0);
    let ua = a.unsigned_abs();
    let ub = b.unsigned_abs();
    let a_hi = ua >> 64;
    let a_lo = ua & u128::from(u64::MAX);
    let b_hi = ub >> 64;
    let b_lo = ub & u128::from(u64::MAX);

    let mid = a_hi
        .saturating_mul(b_lo)
        .saturating_add(a_lo.saturating_mul(b_hi))
        .saturating_add((a_lo * b_lo) >> 64);
    let hi = a_hi.saturating_mul(b_hi).saturating_mul(1u128 << 64);
    let mag = hi.saturating_add(mid).min(i128::MAX as u128) as i128;
    if neg { -mag } else { mag }
}

/// Exact overflow-free integer decay `(val * 64225) / 65536`.
#[must_use]
pub const fn decay_q64_ratio(val: i128) -> i128 {
    let q = val / GAMMA_DEN;
    let r = val % GAMMA_DEN;
    (q * GAMMA_NUM) + ((r * GAMMA_NUM) / GAMMA_DEN)
}

#[must_use]
pub fn q64_to_f64(val: i128) -> f64 {
    let scale = (1_u128 << 64) as f64;
    (val as f64) / scale
}

fn dot_q64_f64(x_q64: &[i128; DIM], w: &[f64; DIM]) -> f64 {
    let mut sum = 0.0_f64;
    for (&xi, &wi) in x_q64.iter().zip(w.iter()) {
        sum += q64_to_f64(xi) * wi;
    }
    sum
}

/// Partial-pivoting Gaussian elimination over `16x16` matrix with Tikhonov safety floor.
fn solve_spd_16(a_q64: &[[i128; DIM]; DIM], rhs_q64: &[i128; DIM]) -> [f64; DIM] {
    let mut aug = build_augmented_16(a_q64, rhs_q64);
    eliminate_forward_16(&mut aug);
    back_substitute_16(&aug)
}

fn build_augmented_16(a_q64: &[[i128; DIM]; DIM], rhs_q64: &[i128; DIM]) -> [[f64; DIM + 1]; DIM] {
    let mut aug = [[0.0_f64; DIM + 1]; DIM];
    for (i, row) in aug.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().take(DIM).enumerate() {
            *cell = q64_to_f64(a_q64[i][j]);
        }
        if row[i].abs() < 1e-6 {
            row[i] = 1e-6;
        }
        row[DIM] = q64_to_f64(rhs_q64[i]);
    }
    aug
}

fn eliminate_forward_16(aug: &mut [[f64; DIM + 1]; DIM]) {
    for col in 0..DIM {
        let pivot_row = find_pivot_row(aug, col);
        if pivot_row != col {
            aug.swap(col, pivot_row);
        }
        let pivot = aug[col][col];
        if pivot.abs() < 1e-12 {
            continue;
        }
        let pivot_slice = aug[col];
        for row in aug.iter_mut().skip(col + 1) {
            let factor = row[col] / pivot;
            if factor != 0.0 {
                subtract_scaled_row(&mut row[col..=DIM], &pivot_slice[col..=DIM], factor);
            }
        }
    }
}

fn subtract_scaled_row(dst: &mut [f64], src: &[f64], factor: f64) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d -= factor * s;
    }
}

fn back_substitute_16(aug: &[[f64; DIM + 1]; DIM]) -> [f64; DIM] {
    let mut x = [0.0_f64; DIM];
    for i in (0..DIM).rev() {
        let mut acc = aug[i][DIM];
        for (&a_ij, &x_j) in aug[i][i + 1..DIM].iter().zip(&x[i + 1..DIM]) {
            acc -= a_ij * x_j;
        }
        let diag = aug[i][i];
        x[i] = if diag.abs() > 1e-12 { acc / diag } else { 0.0 };
    }
    x
}

fn find_pivot_row(aug: &[[f64; DIM + 1]; DIM], col: usize) -> usize {
    let mut best_row = col;
    let mut best_abs = aug[col][col].abs();
    for (r, row) in aug.iter().enumerate().skip(col + 1) {
        let cand = row[col].abs();
        if cand > best_abs {
            best_abs = cand;
            best_row = r;
        }
    }
    best_row
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyb01_all_six_permutations_of_three_peer_deltas_produce_bit_identical_matrices() {
        let mut scratch = LinUcbBandit::new();
        let f1 = encode_context_features(
            "crates/drongo-mesh/src/lib.rs",
            PrimitiveCode(0x1900),
            &["JIT:PQC-CRYPTO"],
        );
        let f2 = encode_context_features(
            "crates/drongo-cas/src/wal.rs",
            PrimitiveCode(0x040A),
            &["JIT:CRASH-FSYNC"],
        );
        let f3 = encode_context_features(
            "crates/mia-ui/src/layout.rs",
            PrimitiveCode(0x0403),
            &["JIT:MEMORY-CONCURRENCY"],
        );

        let mut d1 = scratch.observe_with_delta("peer-alpha", &f1, Q64_ONE);
        d1.epoch = 11;
        let mut d2 = scratch.observe_with_delta("peer-beta", &f2, 0);
        d2.epoch = 19;
        let mut d3 = scratch.observe_with_delta("peer-gamma", &f3, Q64_ONE >> 1);
        d3.epoch = 14;

        let deltas = [d1, d2, d3];
        let perms: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];

        let mut reference: Option<LinUcbBandit> = None;
        for perm in perms {
            let mut b = LinUcbBandit::new();
            for idx in perm {
                b.merge_delta(&deltas[idx]);
            }
            assert_eq!(b.epoch, 19);
            if let Some(ref expected) = reference {
                assert_eq!(
                    b.a_mat, expected.a_mat,
                    "A matrix differed on perm {perm:?}"
                );
                assert_eq!(
                    b.b_vec, expected.b_vec,
                    "b vector differed on perm {perm:?}"
                );
            } else {
                reference = Some(b);
            }
        }
    }

    #[test]
    fn epoch_decay_and_diverge_vs_converge_ucb_ranking_behave_correctly() {
        assert_eq!(decay_q64_ratio(65_536), 64_225);
        assert_eq!(decay_q64_ratio(-65_536), -64_225);
        assert_eq!(q64_mul(Q64_ONE, -Q64_ONE), -Q64_ONE);
        assert_eq!(q64_mul(Q64_ONE >> 1, Q64_ONE >> 1), Q64_ONE >> 2);

        let mut bandit = LinUcbBandit::new();
        let good_code = PrimitiveCode(0x1900);
        let bad_code = PrimitiveCode(0x0208);
        let creative_code = PrimitiveCode(0x0E02);

        let f_good = encode_context_features("src/kem.rs", good_code, &["JIT:PQC-CRYPTO"]);
        let f_bad = encode_context_features("src/kem.rs", bad_code, &["JIT:PQC-CRYPTO"]);

        for _ in 0..8 {
            bandit.observe(&f_good, Q64_ONE);
            bandit.observe(&f_bad, 0);
        }

        let conv = bandit.rank_primitives(
            "src/kem.rs",
            &[bad_code, good_code, creative_code],
            &["JIT:PQC-CRYPTO"],
            RewardMode::Converge,
        );
        assert_eq!(conv[0].0, good_code);
        assert!(bandit.mean_reward(&f_good) > bandit.mean_reward(&f_bad));

        // Under Diverge mode, under-explored Family 0x0E node gets exploration + novelty lift
        let div = bandit.rank_primitives(
            "src/kem.rs",
            &[bad_code, creative_code],
            &["JIT:PQC-CRYPTO"],
            RewardMode::Diverge,
        );
        assert_eq!(div[0].0, creative_code);

        let pre_decay_b = bandit.b_vec;
        bandit.decay_commit_epoch();
        assert_eq!(bandit.epoch, 1);
        assert!(
            bandit
                .b_vec
                .iter()
                .zip(pre_decay_b.iter())
                .any(|(a, b)| a.abs() < b.abs())
        );
        // Diagonal never decays below ridge_lambda
        for i in 0..DIM {
            assert!(bandit.a_mat[i][i] >= bandit.ridge_lambda);
        }
    }
}
